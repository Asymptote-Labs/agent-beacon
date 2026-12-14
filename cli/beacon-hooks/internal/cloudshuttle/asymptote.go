package cloudshuttle

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// Asymptote managed ingest as a cloud upload target.
//
// A cloud sandbox cannot enroll interactively, so it is configured with a per-device key an
// organization admin minted for it (BEACON_CLOUD_DEVICE_KEY) and the ingest URL
// (BEACON_CLOUD_INGEST_URL), the same wire contract the laptops' Vector forwarders use:
// gzip NDJSON POSTed to /v1/ingest/runtime with the key as a bearer token. Unlike the bucket
// targets, which re-upload the whole log under one object name per run, this target sends
// only the lines appended since the last successful upload, in batches under the ingest
// limits, and remembers the offset in the shuttle state. A revoked key (401) or a rejected
// batch leaves the offset where it was, so the next hook retries the same lines.
const (
	uploadAsymptote     = "asymptote"
	ingestRuntimePath   = "/v1/ingest/runtime"
	deviceKeyPrefix     = "bcn_device_"
	asymptoteUserAgent  = "beacon-hooks-cloud"
	maxIngestBatchLines = 5000
	maxIngestBatchBytes = 4 << 20 // uncompressed; the service caps compressed bodies at 8 MiB
)

// A Daytona v2 sandbox holds an opaque dtns_… placeholder in place of an attached Daytona Secret,
// and Daytona's egress proxy puts the real value into HTTPS requests to the hosts the Secret
// allows. With the device key as a Secret the key itself never enters the sandbox the agent runs
// in. Beacon cannot tell what the placeholder stands for, so the Secret's allowed domains, not this
// package, are what keep the key from going anywhere but managed ingest. The proxy replaces
// placeholders in uncompressed request bodies too: a session log in which the agent printed its
// environment holds the placeholder, and it stays one only because the upload body is gzip.
const (
	daytonaProvider     = "daytona"
	daytonaSecretPrefix = "dtns_"
)

// daytonaSecretPlaceholder reports whether the configured device key is a Daytona Secret
// placeholder, which is accepted only from the Daytona hooks.
func daytonaSecretPlaceholder(cfg Config) bool {
	key := strings.TrimSpace(cfg.DeviceKey)
	return cfg.Provider == daytonaProvider && len(key) > len(daytonaSecretPrefix) && strings.HasPrefix(key, daytonaSecretPrefix)
}

// An E2B sandbox holds nothing for a stored E2B secret. A network rule on the sandbox names the
// secret, and E2B's egress proxy sets the header the rule names on HTTPS requests to the rule's
// host, replacing the header the sandbox sent. With the device key as an E2B secret injected into
// the Authorization header of requests to the ingest host, the sandbox sets BEACON_CLOUD_DEVICE_KEY
// to e2bSecretDeviceKey, which only says so: Beacon sends it as the bearer token, and the proxy
// replaces the whole header. The sandbox's network rules, which whoever creates the sandbox writes,
// not this package, decide where E2B sends the key. When E2B cannot resolve the secret it drops the
// header, and ingest answers 401.
const (
	e2bProvider        = "e2b"
	e2bSecretDeviceKey = "e2b-secret"
)

// e2bSecretInjected reports whether the sandbox says E2B injects the device key, which is accepted
// only from the E2B hooks.
func e2bSecretInjected(cfg Config) bool {
	return cfg.Provider == e2bProvider && strings.TrimSpace(cfg.DeviceKey) == e2bSecretDeviceKey
}

// asymptoteBatchLines is a variable so tests can force several batches from a small log.
var asymptoteBatchLines = maxIngestBatchLines

// IsSecureIngestURL mirrors the CLI's rule for where a device key may be sent: https
// anywhere, plain http only to loopback for local development.
func IsSecureIngestURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return false
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return true
	case "http":
		host := u.Hostname()
		return host == "127.0.0.1" || host == "localhost" || host == "::1"
	}
	return false
}

func asymptoteConfigured(cfg Config) bool {
	return IsSecureIngestURL(cfg.IngestURL) && (strings.HasPrefix(strings.TrimSpace(cfg.DeviceKey), deviceKeyPrefix) || daytonaSecretPlaceholder(cfg) || e2bSecretInjected(cfg))
}

// uploadAsymptoteIncremental sends the log's new lines to managed ingest and updates the
// shuttle state. `snapshot` is a consistent copy of the log; `size` its length.
func uploadAsymptoteIncremental(ctx context.Context, cfg Config, snapshot string, size int64) error {
	offset := int64(0)
	// The position belongs to the log, not the run id, for the reason stateObjectMatchesConfig gives:
	// keyed by run id, every switch between a Cursor agent and its subagent resent the whole log.
	if st, err := readState(cfg.StatePath); err == nil && st.Provider == cfg.Provider && st.LastSize > 0 && st.LastSize <= size {
		offset = st.LastSize
	}
	if offset >= size {
		return nil
	}
	file, err := os.Open(snapshot)
	if err != nil {
		return err
	}
	defer file.Close()
	if _, err := file.Seek(offset, io.SeekStart); err != nil {
		return err
	}

	reader := bufio.NewReaderSize(file, 1<<20)
	sent := offset
	var batch bytes.Buffer
	lines := 0
	flush := func() error {
		if lines == 0 {
			return nil
		}
		if err := postIngestBatch(ctx, cfg, batch.Bytes()); err != nil {
			return err
		}
		sent += int64(batch.Len())
		batch.Reset()
		lines = 0
		return writeState(cfg.StatePath, state{
			LastUpload: time.Now().UTC().Format(time.RFC3339),
			LastSize:   sent,
			LastObject: cfg.IngestURL + ingestRuntimePath,
			Provider:   cfg.Provider,
			RunID:      cfg.RunID,
		})
	}
	for {
		line, err := reader.ReadBytes('\n')
		if len(line) > 0 && line[len(line)-1] == '\n' {
			// Only complete lines are shipped; a partial trailing line waits for the next hook.
			batch.Write(line)
			lines++
			if lines >= asymptoteBatchLines || batch.Len() >= maxIngestBatchBytes {
				if err := flush(); err != nil {
					return err
				}
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return err
		}
	}
	return flush()
}

func postIngestBatch(ctx context.Context, cfg Config, ndjson []byte) error {
	var body bytes.Buffer
	gz := gzip.NewWriter(&body)
	if _, err := gz.Write(ndjson); err != nil {
		return err
	}
	if err := gz.Close(); err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(cfg.IngestURL, "/")+ingestRuntimePath, &body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(cfg.DeviceKey))
	req.Header.Set("Content-Type", contentTypeJSONL)
	req.Header.Set("Content-Encoding", contentEncoding)
	req.Header.Set("User-Agent", asymptoteUserAgent)
	resp, err := httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return nil
	case resp.StatusCode == http.StatusUnauthorized && daytonaSecretPlaceholder(cfg):
		return fmt.Errorf("managed ingest rejected the request (HTTP 401): the Daytona Secret behind BEACON_CLOUD_DEVICE_KEY does not allow the ingest host, so its placeholder was sent as is, or the device key is revoked or expired")
	case resp.StatusCode == http.StatusUnauthorized && e2bSecretInjected(cfg):
		return fmt.Errorf("managed ingest rejected the request (HTTP 401): BEACON_CLOUD_DEVICE_KEY is %s, but E2B did not put the device key in: the sandbox needs a network rule for the ingest host that sets Authorization from the secret, and the secret must exist in the sandbox's project; or the device key is revoked or expired", e2bSecretDeviceKey)
	case resp.StatusCode == http.StatusUnauthorized:
		return fmt.Errorf("managed ingest rejected the device key (HTTP 401): revoked, expired, or its approver left the organization")
	default:
		return fmt.Errorf("managed ingest upload failed: %s: %s", resp.Status, strings.TrimSpace(string(respBody)))
	}
}
