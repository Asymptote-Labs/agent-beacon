package asymptote

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"time"

	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/service"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/managedprivacy"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

var randRead = rand.Read

// CredentialCheckTimeout bounds the network call status makes; status must stay fast offline.
const CredentialCheckTimeout = 3 * time.Second

// ManagedIngestStatus is what `beacon endpoint status` reports about managed forwarding.
type ManagedIngestStatus struct {
	Enabled bool `json:"enabled"`
	// Unknown is true when this account lacked the permission to read the enrollment, so Enabled
	// is false only because nothing could be read. Message carries the reason.
	Unknown          bool   `json:"unknown,omitempty"`
	IngestURL        string `json:"ingest_url,omitempty"`
	DeviceID         string `json:"device_id,omitempty"`
	KeyPrefix        string `json:"key_prefix,omitempty"`
	OrganizationID   string `json:"organization_id,omitempty"`
	OrganizationName string `json:"organization_name,omitempty"`
	Email            string `json:"email,omitempty"`
	EnrolledAt       string `json:"enrolled_at,omitempty"`
	VectorBin        string `json:"vector_bin,omitempty"`
	PrivacyMode      string `json:"privacy_mode,omitempty"`
	// MetadataHash is the recorded metadata hash mode (plain, keyed or omit), which applies to
	// Metadata-only forwarding.
	MetadataHash string         `json:"metadata_hash,omitempty"`
	Forwarder    service.Status `json:"forwarder"`
	// Credential is "valid", "revoked", "unknown" (network unavailable) or "" when not
	// enabled. Revoked covers every 401 cause: revoked or expired key, or the approving
	// user leaving the organization.
	Credential        string `json:"credential,omitempty"`
	CredentialMessage string `json:"credential_message,omitempty"`
	// UnsentBytes is how much the forwarder has to send that Beacon Cloud has not confirmed yet:
	// its backlog, held in the runtime and inventory logs themselves (see UnsentBytes).
	UnsentBytes int64 `json:"unsent_bytes"`
	// LegacyQueuedEvents is how many events the forwarder an earlier Beacon version set up has in
	// its disk buffer, and so whether it still runs that version's config. While it runs, events
	// wait there for their batch; a repair stops it, which sends what it can, and switches it over
	// when the stop leaves nothing queued.
	LegacyQueuedEvents int64  `json:"legacy_queued_events,omitempty"`
	Message            string `json:"message,omitempty"`
	// ConnectIncomplete is true when a connect received a key from the server and then
	// failed before finishing. Enabled is false then: on a re-connect the server has rotated
	// the key the running forwarder holds, so it cannot upload until connect is run again.
	ConnectIncomplete bool `json:"connect_incomplete,omitempty"`
}

// StatusOptions tunes Status; zero values are the production defaults.
type StatusOptions struct {
	HTTPClient *http.Client
	// SkipCredentialCheck avoids the network call (tests, offline diagnostics).
	SkipCredentialCheck bool
}

// Status describes the managed-ingest state of this endpoint. It never reads the device key
// into the caller's structures: the key is used for one HEAD-equivalent GET and discarded.
func Status(userMode bool, opts StatusOptions) ManagedIngestStatus {
	incomplete := ConnectIncomplete(userMode)
	enrollment, err := LoadEnrollment(userMode)
	if err != nil {
		status := ManagedIngestStatus{Enabled: false, ConnectIncomplete: incomplete}
		switch {
		case errors.Is(err, fs.ErrPermission):
			status.Unknown = true
			status.Message = err.Error()
		case !errors.Is(err, ErrNotEnrolled):
			status.Message = err.Error()
		case incomplete:
			status.Message = "connect incomplete: this device was approved but connect did not finish; run `beacon endpoint connect` again"
		}
		return status
	}
	if incomplete {
		privacyMode, _ := managedprivacy.Normalize(enrollment.PrivacyMode)
		pending, pendingErr := loadConnectPending(userMode)
		message := "connect incomplete: this device was approved but connect did not finish; the partial forwarder was stopped; run `beacon endpoint connect` again"
		if pendingErr != nil {
			message = fmt.Sprintf("connect incomplete: could not read its state: %v; run `beacon endpoint connect` again", pendingErr)
		} else if pending.Reconnect {
			// The record and config are the previous connection's, and so is the key
			// prefix, which the server has rotated out; the key file may already hold
			// the new one, so a credential check would be misleading here.
			message = fmt.Sprintf("re-connect incomplete: the server rotated device %s's key but connect did not finish, so the forwarder cannot upload; run `beacon endpoint connect` again", enrollment.DeviceID)
		}
		return ManagedIngestStatus{
			Enabled:           false,
			ConnectIncomplete: true,
			DeviceID:          enrollment.DeviceID,
			OrganizationID:    enrollment.OrganizationID,
			OrganizationName:  enrollment.OrganizationName,
			PrivacyMode:       privacyMode,
			Forwarder:         ForwarderStatus(userMode),
			Message:           message,
		}
	}
	if _, err := statFile(VectorConfigPath(userMode)); errors.Is(err, fs.ErrPermission) {
		return ManagedIngestStatus{Unknown: true, DeviceID: enrollment.DeviceID, Message: err.Error()}
	}
	if !Connected(userMode) {
		privacyMode, _ := managedprivacy.Normalize(enrollment.PrivacyMode)
		// disconnect --keep-credentials leaves the record and key for a later connect.
		return ManagedIngestStatus{
			Enabled:          false,
			DeviceID:         enrollment.DeviceID,
			KeyPrefix:        enrollment.KeyPrefix,
			OrganizationID:   enrollment.OrganizationID,
			OrganizationName: enrollment.OrganizationName,
			PrivacyMode:      privacyMode,
			Message:          fmt.Sprintf("disconnected; credentials for device %s kept, run `beacon endpoint connect` to reuse them", enrollment.DeviceID),
		}
	}
	privacyMode, _ := managedprivacy.Normalize(enrollment.PrivacyMode)
	metadataHash, _ := asymptoteobserve.NormalizeMetadataHash(enrollment.MetadataHash)
	status := ManagedIngestStatus{
		Enabled:            true,
		IngestURL:          enrollment.IngestURL,
		DeviceID:           enrollment.DeviceID,
		KeyPrefix:          enrollment.KeyPrefix,
		OrganizationID:     enrollment.OrganizationID,
		OrganizationName:   enrollment.OrganizationName,
		Email:              enrollment.Email,
		EnrolledAt:         enrollment.EnrolledAt.UTC().Format(time.RFC3339),
		VectorBin:          enrollment.VectorBin,
		PrivacyMode:        privacyMode,
		MetadataHash:       metadataHash,
		Forwarder:          ForwarderStatus(userMode),
		UnsentBytes:        UnsentBytes(userMode, statusLogPath(userMode), enrollment),
		LegacyQueuedEvents: LegacyQueuedEvents(userMode),
	}
	if opts.SkipCredentialCheck {
		return status
	}
	status.Credential, status.CredentialMessage = CheckCredential(userMode, enrollment.IngestURL, opts.HTTPClient)
	return status
}

// statusLogPath is the runtime log the endpoint's config names, or the mode's default.
func statusLogPath(userMode bool) string {
	if cfg, err := endpointconfig.Load(userMode); err == nil && cfg.LogPath != "" {
		return cfg.LogPath
	}
	return endpointconfig.Default(userMode, "").LogPath
}

// CheckCredential asks the ingest service whether the stored key is still accepted.
func CheckCredential(userMode bool, ingestURL string, client *http.Client) (state string, message string) {
	key, err := ReadDeviceKey(userMode)
	if err != nil {
		return "unknown", err.Error()
	}
	if client == nil {
		client = &http.Client{Timeout: CredentialCheckTimeout}
	}
	ctx, cancel := context.WithTimeout(context.Background(), CredentialCheckTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ingestURL+CredentialCheckPath, nil)
	if err != nil {
		return "unknown", err.Error()
	}
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("User-Agent", "beacon-cli")
	resp, err := client.Do(req)
	if err != nil {
		return "unknown", fmt.Sprintf("ingest service unreachable: %v", err)
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK, http.StatusNoContent:
		return "valid", ""
	case http.StatusUnauthorized:
		return "revoked", "the device key is revoked, expired, or its approver is no longer a member; run `beacon endpoint connect` to re-enroll"
	case http.StatusForbidden:
		return "revoked", "managed ingest is not enabled for this organization"
	default:
		return "unknown", fmt.Sprintf("ingest service answered HTTP %d", resp.StatusCode)
	}
}
