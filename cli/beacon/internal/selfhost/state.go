package selfhost

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/asymptote"
)

// Credential prefixes. The CLI checks the first three itself before it uses a credential, so they
// are part of the contract with it.
const (
	prefixCLI     = "bcn_cli_"
	prefixDevice  = "bcn_device_"
	prefixMCP     = "bcn_mcp_"
	prefixAPI     = "bcn_api_"
	prefixRefresh = "bcn_mcpr_"
	prefixAdmin   = "bcn_admin_"
)

// Credential kinds.
const (
	kindCLI     = "cli"
	kindMCP     = "mcp"
	kindAPI     = "api"
	kindOAuth   = "oauth_access"
	kindRefresh = "oauth_refresh"
)

// Scopes. The first five are the CLI's own names; the MCP pair is this server's.
const (
	scopeProfileRead    = "profile:read"
	scopeDeviceEnroll   = "device:enroll"
	scopeMCPTokenCreate = "mcp:token:create"
	scopeTracesWrite    = "traces:write"
	scopeFeedbackWrite  = "feedback:write"
	scopeMCPRead        = "mcp:read"
	scopeMCPWrite       = "mcp:write"
)

var cliScopes = []string{scopeProfileRead, scopeDeviceEnroll, scopeMCPTokenCreate, scopeTracesWrite, scopeFeedbackWrite}

// Device is one enrolled machine. Its key is kept only as a hash.
type Device struct {
	ID             string     `json:"id"`
	InstallID      string     `json:"install_id"`
	Hostname       string     `json:"hostname"`
	OS             string     `json:"os,omitempty"`
	Arch           string     `json:"arch,omitempty"`
	BeaconVersion  string     `json:"beacon_version,omitempty"`
	InstallMode    string     `json:"install_mode,omitempty"`
	PrivacyMode    string     `json:"privacy_mode,omitempty"`
	KeyHash        string     `json:"key_hash"`
	KeyPrefix      string     `json:"key_prefix"`
	CreatedAt      time.Time  `json:"created_at"`
	KeyIssuedAt    time.Time  `json:"key_issued_at"`
	LastSeenAt     time.Time  `json:"last_seen_at,omitempty"`
	RuntimeEvents  int64      `json:"runtime_events"`
	InventoryLines int64      `json:"inventory_lines"`
	BackfillAt     time.Time  `json:"backfill_at,omitempty"`
	BackfillEvents int        `json:"backfill_events,omitempty"`
	BackfillTraces int        `json:"backfill_sessions,omitempty"`
	RevokedAt      *time.Time `json:"revoked_at,omitempty"`
}

// Credential is a bearer credential this server issued: a CLI sign-in, an MCP token, an API key,
// or an OAuth access or refresh token. The secret itself is never stored.
type Credential struct {
	ID         string     `json:"id"`
	Kind       string     `json:"kind"`
	Name       string     `json:"name,omitempty"`
	Hash       string     `json:"hash"`
	Prefix     string     `json:"prefix"`
	Scopes     []string   `json:"scopes"`
	ClientID   string     `json:"client_id,omitempty"`
	Grant      string     `json:"grant,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
	LastUsedAt time.Time  `json:"last_used_at,omitempty"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
}

func (c Credential) has(scope string) bool {
	for _, s := range c.Scopes {
		if s == scope {
			return true
		}
	}
	return false
}

func (c Credential) active(now time.Time) bool {
	return c.RevokedAt == nil && (c.ExpiresAt == nil || c.ExpiresAt.After(now))
}

// OAuthClient is an MCP client that registered itself (RFC 7591).
type OAuthClient struct {
	ID           string    `json:"id"`
	Name         string    `json:"name,omitempty"`
	RedirectURIs []string  `json:"redirect_uris"`
	CreatedAt    time.Time `json:"created_at"`
	// Keep the peer address and any pending approval in memory only.
	registeredBy string
	lastUsed     time.Time
}

// SharedTrace is a trace published by link. An uploaded one (`beacon share`) keeps the summary and
// events the CLI sent; a session one is built from the ingested session each time it is opened, so
// it follows the session.
type SharedTrace struct {
	ID               string          `json:"id"`
	ExternalID       string          `json:"external_id"`
	Source           string          `json:"source"`
	Visibility       string          `json:"visibility"`
	Title            string          `json:"title,omitempty"`
	Harness          string          `json:"harness,omitempty"`
	SessionID        string          `json:"session_id,omitempty"`
	Summary          json.RawMessage `json:"summary,omitempty"`
	Provenance       json.RawMessage `json:"provenance,omitempty"`
	RelatedTo        string          `json:"related_to,omitempty"`
	RelationshipType string          `json:"relationship_type,omitempty"`
	EventCount       int             `json:"event_count"`
	LastEventID      string          `json:"last_event_id,omitempty"`
	MaxNumber        int             `json:"max_number"`
	Views            int             `json:"views"`
	CreatedAt        time.Time       `json:"created_at"`
	UpdatedAt        time.Time       `json:"updated_at"`
}

const (
	traceSourceUpload  = "upload"
	traceSourceSession = "session"
)

// FindingReview is what the person said about one finding.
type FindingReview struct {
	Status    string    `json:"status,omitempty"`
	Helpful   *bool     `json:"helpful,omitempty"`
	Note      string    `json:"note,omitempty"`
	UpdatedAt time.Time `json:"updated_at"`
}

type persisted struct {
	SchemaVersion int `json:"schema_version"`
	// AdminSecretHash is read only to move an older data directory's hash to its own file
	// (adminHashFile); it is never written.
	AdminSecretHash string                    `json:"admin_secret_hash,omitempty"`
	Email           string                    `json:"email"`
	Name            string                    `json:"name,omitempty"`
	Devices         map[string]*Device        `json:"devices"`
	Credentials     map[string]*Credential    `json:"credentials"`
	OAuthClients    map[string]*OAuthClient   `json:"oauth_clients"`
	Traces          map[string]*SharedTrace   `json:"traces"`
	FindingReviews  map[string]*FindingReview `json:"finding_reviews,omitempty"`
	FeedbackReports int                       `json:"feedback_reports,omitempty"`
}

// store is the server's durable state: one JSON file, rewritten atomically. Everything in it is
// small (identities, hashes, the index of shared traces); events live in the runtime log.
type store struct {
	mu   sync.Mutex
	path string
	// adminPath holds the admin secret's hash, apart from state.json: a running server rewrites
	// state.json from memory, which would put back a hash `beacon server reset-admin-secret`
	// replaced, so the hash is read from this file whenever it is checked and written only by a
	// reset.
	adminPath string
	data      persisted
	byHash    map[string]string
	dirty     bool
}

// openStore reports whether the caller needs to create the first admin secret.
// Wait until the rest of the server has initialized before writing its hash.
func openStore(dir string) (st *store, needsAdminSecret bool, err error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, false, err
	}
	st = &store{path: filepath.Join(dir, "state.json"), adminPath: filepath.Join(dir, adminHashFile), byHash: map[string]string{}}
	raw, err := os.ReadFile(st.path)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, false, err
	default:
		if err := json.Unmarshal(raw, &st.data); err != nil {
			return nil, false, fmt.Errorf("parse %s: %w", st.path, err)
		}
	}
	st.data.SchemaVersion = 1
	if st.data.Devices == nil {
		st.data.Devices = map[string]*Device{}
	}
	if st.data.Credentials == nil {
		st.data.Credentials = map[string]*Credential{}
	}
	if st.data.OAuthClients == nil {
		st.data.OAuthClients = map[string]*OAuthClient{}
	}
	if st.data.Traces == nil {
		st.data.Traces = map[string]*SharedTrace{}
	}
	if st.data.FindingReviews == nil {
		st.data.FindingReviews = map[string]*FindingReview{}
	}
	for id, cred := range st.data.Credentials {
		st.byHash[cred.Hash] = id
	}
	switch current, err := st.adminHash(); {
	case err != nil && !errors.Is(err, os.ErrNotExist):
		return nil, false, err
	case current != "":
	case st.data.AdminSecretHash != "":
		// An older data directory kept the hash in state.json: move it to its own file.
		if err := writeFileAtomic(st.adminPath, []byte(st.data.AdminSecretHash+"\n")); err != nil {
			return nil, false, err
		}
		st.data.AdminSecretHash = ""
		if err := st.saveLocked(); err != nil {
			return nil, false, err
		}
	default:
		needsAdminSecret = true
	}
	return st, needsAdminSecret, nil
}

// adminHashFile is the file in the data directory holding the admin secret's hash.
const adminHashFile = "admin-secret.hash"

// adminHash is the current admin secret's hash, read from disk so a reset made by another process
// takes effect at once.
func (st *store) adminHash() (string, error) {
	raw, err := os.ReadFile(st.adminPath)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(raw)), nil
}

// resetAdminSecret replaces the admin secret and returns the new one. A running server reads the
// new hash on its next check, and its browser sessions signed in with the old secret end.
func (st *store) resetAdminSecret() (string, error) {
	secret := prefixAdmin + randomString(32)
	return secret, writeFileAtomic(st.adminPath, []byte(hashSecret(secret)+"\n"))
}

// checkAdmin reports whether secret is the admin secret, and returns the hash it was checked
// against, which a browser session records.
func (st *store) checkAdmin(secret string) (string, bool) {
	current, err := st.adminHash()
	if err != nil || current == "" {
		return "", false
	}
	return current, subtle.ConstantTimeCompare([]byte(hashSecret(strings.TrimSpace(secret))), []byte(current)) == 1
}

func (st *store) identity() (email, name string) {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.data.Email, st.data.Name
}

func (st *store) setIdentity(email, name string) error {
	st.mu.Lock()
	defer st.mu.Unlock()
	if email == st.data.Email && name == st.data.Name {
		return nil
	}
	st.data.Email, st.data.Name = email, name
	return st.saveLocked()
}

func (st *store) saveLocked() error {
	encoded, err := json.MarshalIndent(st.data, "", "  ")
	if err != nil {
		return err
	}
	st.dirty = false
	return writeFileAtomic(st.path, encoded)
}

// flush writes counters that changed on a hot path (a device's last-seen time, a token's last use).
func (st *store) flush() {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.dirty {
		_ = st.saveLocked()
	}
}

// --- devices

var errDeviceRevoked = errors.New("this device was revoked. Ask the admin to allow re-enrollment on the Devices page")

// enrollDevice registers a machine or, for an install id already enrolled, rotates its key in
// place. Only the browser flow supplies an admin approval time. Check it under the same lock
// as revocation and key rotation, including when a revocation followed an earlier approval.
func (st *store) enrollDevice(info asymptote.DeviceInfo, approvedAt, now time.Time) (Device, string, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	var device *Device
	for _, existing := range st.data.Devices {
		if existing.InstallID == info.InstallID {
			if existing.RevokedAt != nil && !approvedAt.After(*existing.RevokedAt) {
				return Device{}, "", errDeviceRevoked
			}
			device = existing
			break
		}
	}
	if device == nil {
		device = &Device{ID: "dev_" + randomString(12), InstallID: info.InstallID, CreatedAt: now}
		st.data.Devices[device.ID] = device
	}
	key := prefixDevice + randomString(32)
	device.Hostname = clip(info.Hostname, 255)
	device.OS, device.Arch = clip(info.OS, 32), clip(info.Arch, 32)
	device.BeaconVersion = clip(info.BeaconVersion, 64)
	device.InstallMode, device.PrivacyMode = clip(info.InstallMode, 32), clip(info.PrivacyMode, 32)
	device.KeyHash, device.KeyPrefix = hashSecret(key), key[:len(prefixDevice)+6]
	device.KeyIssuedAt = now
	device.RevokedAt = nil
	return *device, key, st.saveLocked()
}

func (st *store) deviceForKey(key string, now time.Time) (Device, bool) {
	if !strings.HasPrefix(key, prefixDevice) {
		return Device{}, false
	}
	hash := hashSecret(key)
	st.mu.Lock()
	defer st.mu.Unlock()
	for _, device := range st.data.Devices {
		if device.RevokedAt == nil && subtle.ConstantTimeCompare([]byte(device.KeyHash), []byte(hash)) == 1 {
			return *device, true
		}
	}
	return Device{}, false
}

func (st *store) touchDevice(id string, runtime, inventory int, now time.Time) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if device := st.data.Devices[id]; device != nil {
		device.RuntimeEvents += int64(runtime)
		device.InventoryLines += int64(inventory)
		device.LastSeenAt = now
		st.dirty = true
	}
}

func (st *store) recordBackfill(id string, sessions, events int, now time.Time) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if device := st.data.Devices[id]; device != nil {
		device.BackfillAt, device.BackfillTraces, device.BackfillEvents = now, sessions, events
		_ = st.saveLocked()
	}
}

func (st *store) revokeDevice(id string, now time.Time) error {
	st.mu.Lock()
	defer st.mu.Unlock()
	device := st.data.Devices[id]
	if device == nil {
		return fmt.Errorf("no device %s", id)
	}
	if device.RevokedAt == nil {
		device.RevokedAt = &now
	}
	return st.saveLocked()
}

// User-mode connect has no browser approval step. An admin can allow a new
// enrollment from the Devices page without ever reactivating the old key.
func (st *store) allowReenrollment(id string) error {
	st.mu.Lock()
	defer st.mu.Unlock()
	device := st.data.Devices[id]
	if device == nil || device.RevokedAt == nil {
		return errors.New("only a revoked device can be approved for re-enrollment")
	}
	previous := *device
	device.KeyHash, device.KeyPrefix, device.RevokedAt = "", "", nil
	if err := st.saveLocked(); err != nil {
		*device = previous
		return errors.New("could not save the approval")
	}
	return nil
}

func (st *store) devices() []Device {
	st.mu.Lock()
	defer st.mu.Unlock()
	out := make([]Device, 0, len(st.data.Devices))
	for _, device := range st.data.Devices {
		out = append(out, *device)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out
}

// --- credentials

func (st *store) mint(kind, prefix, name string, scopes []string, ttl time.Duration, clientID, grant string, now time.Time) (string, Credential, error) {
	secret := prefix + randomString(32)
	cred := &Credential{
		ID:        kind + "_" + randomString(9),
		Kind:      kind,
		Name:      clip(name, 100),
		Hash:      hashSecret(secret),
		Prefix:    secret[:len(prefix)+6],
		Scopes:    append([]string(nil), scopes...),
		ClientID:  clientID,
		Grant:     grant,
		CreatedAt: now,
	}
	if ttl > 0 {
		expires := now.Add(ttl)
		cred.ExpiresAt = &expires
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	st.data.Credentials[cred.ID] = cred
	st.byHash[cred.Hash] = cred.ID
	st.pruneCredentialsLocked(now)
	return secret, *cred, st.saveLocked()
}

// pruneCredentialsLocked forgets credentials that stopped working a month ago.
func (st *store) pruneCredentialsLocked(now time.Time) {
	cutoff := now.Add(-30 * 24 * time.Hour)
	for id, cred := range st.data.Credentials {
		gone := cred.RevokedAt != nil && cred.RevokedAt.Before(cutoff) || cred.ExpiresAt != nil && cred.ExpiresAt.Before(cutoff)
		if gone {
			delete(st.data.Credentials, id)
			delete(st.byHash, cred.Hash)
		}
	}
}

// credential resolves a bearer secret of one of kinds to a credential that still works.
func (st *store) credential(secret string, now time.Time, kinds ...string) (Credential, bool) {
	secret = strings.TrimSpace(secret)
	if secret == "" {
		return Credential{}, false
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	cred := st.data.Credentials[st.byHash[hashSecret(secret)]]
	if cred == nil || !cred.active(now) {
		return Credential{}, false
	}
	for _, kind := range kinds {
		if cred.Kind == kind {
			if now.Sub(cred.LastUsedAt) > time.Minute {
				cred.LastUsedAt = now
				st.dirty = true
			}
			return *cred, true
		}
	}
	return Credential{}, false
}

func (st *store) revokeCredential(id string, now time.Time) error {
	st.mu.Lock()
	defer st.mu.Unlock()
	cred := st.data.Credentials[id]
	if cred == nil {
		return fmt.Errorf("no credential %s", id)
	}
	st.revokeLocked(cred, now)
	return st.saveLocked()
}

// revokeLocked revokes cred and, for an OAuth token, the rest of its grant.
func (st *store) revokeLocked(cred *Credential, now time.Time) {
	if cred.RevokedAt == nil {
		cred.RevokedAt = &now
	}
	if cred.Grant == "" {
		return
	}
	for _, other := range st.data.Credentials {
		if other.Grant == cred.Grant && other.RevokedAt == nil {
			other.RevokedAt = &now
		}
	}
}

// retire revokes one credential and leaves the rest of its grant alone: a refresh replaces a
// grant's tokens, it does not end the grant.
func (st *store) retire(id string, now time.Time) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if cred := st.data.Credentials[id]; cred != nil && cred.RevokedAt == nil {
		cred.RevokedAt = &now
		st.dirty = true
	}
}

func (st *store) credentials(now time.Time, kinds ...string) []Credential {
	st.mu.Lock()
	defer st.mu.Unlock()
	var out []Credential
	for _, cred := range st.data.Credentials {
		if !cred.active(now) {
			continue
		}
		for _, kind := range kinds {
			if cred.Kind == kind {
				out = append(out, *cred)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out
}

// --- OAuth clients

var errRegistrationLimit = errors.New("too many recent client registrations, try again later")

func (st *store) registerClient(name string, redirects []string, addr string, now time.Time) (OAuthClient, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	recent := 0
	for _, client := range st.data.OAuthClients {
		if client.registeredBy == addr && now.Sub(client.CreatedAt) <= flowTTL {
			recent++
		}
	}
	if recent >= maxRegistrationsPerClient {
		return OAuthClient{}, errRegistrationLimit
	}
	// A client awaiting browser approval has no grant yet. Protect new registrations
	// and clients in use for a full approval window before reclaiming idle slots.
	if len(st.data.OAuthClients) >= maxOAuthClients {
		live := map[string]bool{}
		for _, cred := range st.data.Credentials {
			if cred.active(now) {
				live[cred.ClientID] = true
			}
		}
		var idle []*OAuthClient
		for _, client := range st.data.OAuthClients {
			if !live[client.ID] && now.Sub(client.CreatedAt) > flowTTL && now.Sub(client.lastUsed) > flowTTL {
				idle = append(idle, client)
			}
		}
		sort.Slice(idle, func(i, j int) bool { return idle[i].CreatedAt.Before(idle[j].CreatedAt) })
		for i := 0; i < len(idle) && len(st.data.OAuthClients) >= maxOAuthClients; i++ {
			delete(st.data.OAuthClients, idle[i].ID)
		}
		if len(st.data.OAuthClients) >= maxOAuthClients {
			return OAuthClient{}, errors.New("too many registered clients")
		}
	}
	client := &OAuthClient{ID: "client_" + randomString(16), Name: clip(name, 100), RedirectURIs: redirects, CreatedAt: now, registeredBy: addr}
	st.data.OAuthClients[client.ID] = client
	return *client, st.saveLocked()
}

func (st *store) client(id string, now time.Time) (OAuthClient, bool) {
	st.mu.Lock()
	defer st.mu.Unlock()
	client := st.data.OAuthClients[id]
	if client == nil {
		return OAuthClient{}, false
	}
	client.lastUsed = now
	return *client, true
}

// --- shared traces

func (st *store) trace(externalID string) (SharedTrace, bool) {
	st.mu.Lock()
	defer st.mu.Unlock()
	trace := st.data.Traces[externalID]
	if trace == nil {
		return SharedTrace{}, false
	}
	return *trace, true
}

func (st *store) traceBySlug(slug string) (SharedTrace, bool) {
	st.mu.Lock()
	defer st.mu.Unlock()
	for _, trace := range st.data.Traces {
		if subtle.ConstantTimeCompare([]byte(trace.ID), []byte(slug)) == 1 {
			return *trace, true
		}
	}
	return SharedTrace{}, false
}

// upsertTrace applies change to the trace with externalID, creating it first when there is none.
func (st *store) upsertTrace(externalID string, now time.Time, change func(trace *SharedTrace, created bool)) (SharedTrace, bool, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	trace, created := st.data.Traces[externalID], false
	if trace == nil {
		trace = &SharedTrace{ID: randomString(16), ExternalID: externalID, CreatedAt: now}
		st.data.Traces[externalID] = trace
		created = true
	}
	change(trace, created)
	trace.UpdatedAt = now
	return *trace, created, st.saveLocked()
}

func (st *store) deleteTrace(externalID string) error {
	st.mu.Lock()
	defer st.mu.Unlock()
	delete(st.data.Traces, externalID)
	return st.saveLocked()
}

func (st *store) countView(externalID string) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if trace := st.data.Traces[externalID]; trace != nil {
		trace.Views++
		st.dirty = true
	}
}

func (st *store) traces() []SharedTrace {
	st.mu.Lock()
	defer st.mu.Unlock()
	out := make([]SharedTrace, 0, len(st.data.Traces))
	for _, trace := range st.data.Traces {
		out = append(out, *trace)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].UpdatedAt.Equal(out[j].UpdatedAt) {
			return out[i].ID < out[j].ID
		}
		return out[i].UpdatedAt.After(out[j].UpdatedAt)
	})
	return out
}

// --- findings

func (st *store) findingReview(id string) (FindingReview, bool) {
	st.mu.Lock()
	defer st.mu.Unlock()
	review := st.data.FindingReviews[id]
	if review == nil {
		return FindingReview{}, false
	}
	return *review, true
}

// updateFindingReviews merges a review into the latest state for every selected
// finding in one atomic write. A status-only change preserves notes and feedback.
func (st *store) updateFindingReviews(ids []string, edit FindingReview) error {
	st.mu.Lock()
	defer st.mu.Unlock()
	previous, dirty := st.data.FindingReviews, st.dirty
	st.data.FindingReviews = maps.Clone(previous)
	for _, id := range ids {
		var review FindingReview
		if existing := previous[id]; existing != nil {
			review = *existing
		}
		if edit.Status != "" {
			review.Status = edit.Status
		}
		if edit.Helpful != nil {
			review.Helpful = edit.Helpful
		}
		if edit.Note != "" {
			review.Note = clip(edit.Note, 2000)
		}
		review.UpdatedAt = edit.UpdatedAt
		st.data.FindingReviews[id] = &review
	}
	if err := st.saveLocked(); err != nil {
		st.data.FindingReviews, st.dirty = previous, dirty
		return err
	}
	return nil
}

// --- helpers

func hashSecret(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

func randomString(bytes int) string {
	buf := make([]byte, bytes)
	if _, err := rand.Read(buf); err != nil {
		panic("selfhost: no randomness: " + err.Error())
	}
	return base64.RawURLEncoding.EncodeToString(buf)
}

func clip(value string, max int) string {
	value = strings.TrimSpace(value)
	if len(value) <= max {
		return value
	}
	for max > 0 && value[max]&0xC0 == 0x80 {
		max--
	}
	return value[:max]
}

func writeFileAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
