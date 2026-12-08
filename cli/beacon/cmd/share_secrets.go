package cmd

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// Before an upload sends session content to beacon.sh, it is run through TruffleHog's detectors
// when a `trufflehog` is installed, as a second net under Beacon's own redaction: a share is the
// one place content Beacon kept leaves the machine on request, possibly in public, so a secret
// the redactor missed is refused there rather than published. Only what the upload is about to
// send is scanned (the trace body and the events beacon.sh lacks), on local disk, with
// TruffleHog's verification and self-update off so it contacts nothing.
//
// The scanner is TruffleHog the person installed, run as a separate program: TruffleHog is AGPL,
// so Beacon never links its detectors. Without one the upload goes ahead as it always has.
// BEACON_SHARE_SECRET_SCAN=0 turns the scan off (for a finding that is not a secret, or a secret
// already rotated); any other value names the scanner executable, which must then exist.

const shareSecretScanEnv = "BEACON_SHARE_SECRET_SCAN"

var (
	// shareSecretScanner scans what an upload is about to send; tests replace it.
	shareSecretScanner = scanShareForSecrets
	// shareSecretScanTimeout bounds one scan. A pre-push share has a tighter deadline of its own,
	// which its context carries.
	shareSecretScanTimeout = 60 * time.Second
	// shareSecretScannerLookPath finds the default scanner; tests replace it.
	shareSecretScannerLookPath = exec.LookPath
)

// shareSecretFinding is one detector's match, named by where it is in the upload, never by the
// matched text.
type shareSecretFinding struct {
	Detector string
	Where    string
}

// shareSecretsError refuses an upload whose content holds likely secrets.
type shareSecretsError struct {
	externalID string
	findings   []shareSecretFinding
}

func (e *shareSecretsError) Error() string {
	var b strings.Builder
	noun := "likely secret"
	if len(e.findings) != 1 {
		noun += "s"
	}
	fmt.Fprintf(&b, "not sharing %s: TruffleHog found %d %s that Beacon's redaction left in:", e.externalID, len(e.findings), noun)
	for _, f := range e.findings {
		fmt.Fprintf(&b, "\n  %s in %s", f.Detector, f.Where)
	}
	fmt.Fprintf(&b, "\nNothing was uploaded. `beacon share --print` shows the payload. Rotate any credential that is real; to share anyway, set %s=0.", shareSecretScanEnv)
	return b.String()
}

func isShareSecretsError(err error) bool {
	var secrets *shareSecretsError
	return errors.As(err, &secrets)
}

// checkShareSecrets refuses to send trace and events when the scanner finds a likely secret in
// them. It is called just before every upload's first request.
func checkShareSecrets(ctx context.Context, externalID string, trace asymptoteobserve.ShareTraceV1, events []asymptoteobserve.TraceEventV1) error {
	scanner, err := shareSecretScannerPath()
	if err != nil || scanner == "" {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, shareSecretScanTimeout)
	defer cancel()
	findings, err := shareSecretScanner(ctx, scanner, trace, events)
	if err != nil {
		return fmt.Errorf("scan %s for secrets before sharing (nothing was uploaded; set %s=0 to share without the scan): %w", externalID, shareSecretScanEnv, err)
	}
	if len(findings) > 0 {
		return &shareSecretsError{externalID: externalID, findings: findings}
	}
	return nil
}

// shareSecretScannerPath is the scanner to run: "" when the scan is off or no TruffleHog is
// installed.
func shareSecretScannerPath() (string, error) {
	value := strings.TrimSpace(shareGetenv(shareSecretScanEnv))
	switch strings.ToLower(value) {
	case "0", "false", "off", "no":
		return "", nil
	case "", "1", "true", "on", "yes":
		path, err := shareSecretScannerLookPath("trufflehog")
		if err != nil {
			return "", nil
		}
		return path, nil
	}
	path, err := shareSecretScannerLookPath(value)
	if err != nil {
		return "", fmt.Errorf("%s names %q, which is not an executable: %w", shareSecretScanEnv, value, err)
	}
	return path, nil
}

// scanShareForSecrets writes what the upload sends to a private directory, one file for the trace
// body and one per event, and runs `trufflehog filesystem` over it. Each file holds the text of
// every string the JSON carries, unescaped and named by its path ("command.command: ..."), so a
// detector sees a private key's line breaks and a keyword beside its value as the session had them.
func scanShareForSecrets(ctx context.Context, scanner string, trace asymptoteobserve.ShareTraceV1, events []asymptoteobserve.TraceEventV1) ([]shareSecretFinding, error) {
	dir, err := os.MkdirTemp("", "beacon-share-scan-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	where := map[string]string{}
	write := func(name, label string, value interface{}) error {
		text, err := shareScanText(value)
		if err != nil {
			return err
		}
		where[name] = label
		return os.WriteFile(filepath.Join(dir, name), text, 0o600)
	}
	if err := write("trace.txt", "the trace summary", trace); err != nil {
		return nil, err
	}
	for i, event := range events {
		label := "event " + strconv.Itoa(i+1)
		if event.Action != "" {
			label += " (" + event.Action
			if event.ID != "" {
				label += " " + event.ID
			}
			label += ")"
		}
		if err := write(fmt.Sprintf("event-%06d.txt", i+1), label, event); err != nil {
			return nil, err
		}
	}
	cmd := exec.CommandContext(ctx, scanner, "filesystem", dir, "--json", "--no-verification", "--no-update")
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	// TruffleHog's stderr (its progress log) is discarded, since a log line may quote the
	// content it read.
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("trufflehog did not finish: %w", ctx.Err())
		}
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return nil, fmt.Errorf("trufflehog exited with status %d", exit.ExitCode())
		}
		return nil, err
	}
	return parseTruffleHogFindings(stdout.Bytes(), where)
}

// truffleHogResult is the part of one line of `trufflehog --json` Beacon reads. The matched text
// (Raw, RawV2, Redacted) is deliberately not decoded, so it can never reach an error or a log.
type truffleHogResult struct {
	SourceMetadata struct {
		Data struct {
			Filesystem struct {
				File string `json:"file"`
			} `json:"Filesystem"`
		} `json:"Data"`
	} `json:"SourceMetadata"`
	DetectorName string `json:"DetectorName"`
}

// parseTruffleHogFindings reads `trufflehog --json` output, one result per line, naming each
// finding by the upload part where maps a scanned file's base name to. Lines that are not results
// (TruffleHog's own log lines, should any reach stdout) are skipped.
func parseTruffleHogFindings(output []byte, where map[string]string) ([]shareSecretFinding, error) {
	seen := map[shareSecretFinding]bool{}
	var findings []shareSecretFinding
	scanner := bufio.NewScanner(bytes.NewReader(output))
	scanner.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 || line[0] != '{' {
			continue
		}
		var result truffleHogResult
		if err := json.Unmarshal(line, &result); err != nil || result.DetectorName == "" {
			continue
		}
		label, ok := where[filepath.Base(result.SourceMetadata.Data.Filesystem.File)]
		if !ok {
			label = "the upload"
		}
		finding := shareSecretFinding{Detector: termLine(result.DetectorName, 64), Where: label}
		if !seen[finding] {
			seen[finding] = true
			findings = append(findings, finding)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read trufflehog output: %w", err)
	}
	return findings, nil
}

// shareScanText is every string value marshals to, one "path: value" per value, in key order.
func shareScanText(value interface{}) ([]byte, error) {
	data, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	var tree interface{}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if err := decoder.Decode(&tree); err != nil {
		return nil, err
	}
	var b bytes.Buffer
	var walk func(path string, node interface{})
	walk = func(path string, node interface{}) {
		switch v := node.(type) {
		case map[string]interface{}:
			keys := make([]string, 0, len(v))
			for k := range v {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				next := k
				if path != "" {
					next = path + "." + k
				}
				walk(next, v[k])
			}
		case []interface{}:
			for i, item := range v {
				walk(path+"["+strconv.Itoa(i)+"]", item)
			}
		case string:
			if v != "" {
				b.WriteString(path)
				b.WriteString(": ")
				b.WriteString(v)
				b.WriteByte('\n')
			}
		}
	}
	walk("", tree)
	return b.Bytes(), nil
}
