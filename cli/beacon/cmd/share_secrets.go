package cmd

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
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
//
// Starting TruffleHog costs about a second, so a caller that uploads several sessions on a budget
// (the pre-push share) scans them all in one run first (prescanShareSubjects) under a
// shareScanCache, and each upload then finds its text already scanned.

const shareSecretScanEnv = "BEACON_SHARE_SECRET_SCAN"

var (
	// shareSecretScanner runs the scanner over parts; tests replace it.
	shareSecretScanner = scanShareParts
	// shareSecretScanTimeout bounds one scan. A pre-push share has a tighter deadline of its own,
	// which its context carries.
	shareSecretScanTimeout = 60 * time.Second
	// shareSecretScannerLookPath finds the default scanner; tests replace it.
	shareSecretScannerLookPath = exec.LookPath
)

const (
	// shareScanDirPrefix names the private directories a scan writes its copy of the upload to.
	shareScanDirPrefix = "beacon-share-scan-"
	// shareScanStaleAge is how old a scan directory must be before a later scan removes it: one a
	// killed process could not remove, never one a scan running now is using.
	shareScanStaleAge = 15 * time.Minute
	// shareScanWaitDelay is how long a cancelled scan waits for the scanner's output to close.
	shareScanWaitDelay = 2 * time.Second
)

// shareScanPart is one file of a scan: the trace body or one event, as "path: value" lines.
type shareScanPart struct {
	label  string
	leaves []string
}

func (p shareScanPart) text() []byte { return []byte(strings.Join(p.leaves, "")) }

// shareScanHit is one detector's match in the part at index part, never the matched text.
type shareScanHit struct {
	part     int
	detector string
}

// shareSecretFinding is one detector's match, named by where it is in the upload.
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

// shareScanCache remembers the "path: value" lines of parts a scan found nothing in, for the
// uploads of one command. A part made only of remembered lines is not scanned again: it is that
// text or a subset of it (an upload sends the events after the last one beacon.sh holds, and may
// clear the trace's title and visibility). A part with a finding is never remembered.
type shareScanCache struct {
	mu    sync.Mutex
	clean map[[sha256.Size]byte]bool
}

type shareScanCacheKey struct{}

// withShareScanCache gives the uploads made under ctx one shareScanCache.
func withShareScanCache(ctx context.Context) context.Context {
	return context.WithValue(ctx, shareScanCacheKey{}, &shareScanCache{clean: map[[sha256.Size]byte]bool{}})
}

func shareScanCacheFrom(ctx context.Context) *shareScanCache {
	cache, _ := ctx.Value(shareScanCacheKey{}).(*shareScanCache)
	return cache
}

func (c *shareScanCache) covers(p shareScanPart) bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, leaf := range p.leaves {
		if !c.clean[sha256.Sum256([]byte(leaf))] {
			return false
		}
	}
	return true
}

func (c *shareScanCache) remember(p shareScanPart) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, leaf := range p.leaves {
		c.clean[sha256.Sum256([]byte(leaf))] = true
	}
}

// checkShareSecrets refuses to send trace and events when the scanner finds a likely secret in
// them. It is called just before every upload's first request.
func checkShareSecrets(ctx context.Context, externalID string, trace asymptoteobserve.ShareTraceV1, events []asymptoteobserve.TraceEventV1) error {
	parts, err := shareScanParts(trace, events)
	if err != nil {
		return err
	}
	hits, err := scanShareSecrets(ctx, parts)
	if err != nil {
		return fmt.Errorf("scan %s for secrets before sharing (nothing was uploaded; set %s=0 to share without the scan): %w", externalID, shareSecretScanEnv, err)
	}
	if findings := shareFindings(parts, hits); len(findings) > 0 {
		return &shareSecretsError{externalID: externalID, findings: findings}
	}
	return nil
}

// prescanShareSubjects scans every subject's whole payload in one scanner run, so the uploads that
// follow under the same ctx (which must carry a shareScanCache) find their text already scanned.
// It returns the refusal of each subject the scan flags, by index. It does nothing when the scan is
// off or no scanner is installed, and a subject whose payload cannot be built is left to its
// upload, which reports the same error.
func prescanShareSubjects(ctx context.Context, subjects []shareSubject) (map[int]error, error) {
	if path, err := shareSecretScannerPath(); err != nil || path == "" {
		return nil, err
	}
	var parts []shareScanPart
	type owned struct {
		externalID string
		first, end int
	}
	owners := map[int]owned{}
	for i, subject := range subjects {
		plan, err := prepareShare(subject)
		if err != nil {
			continue
		}
		payload, err := plan.payload()
		if err != nil {
			continue
		}
		own, err := shareScanParts(payload.Trace, payload.Events)
		if err != nil {
			return nil, err
		}
		owners[i] = owned{externalID: payload.ExternalID, first: len(parts), end: len(parts) + len(own)}
		parts = append(parts, own...)
	}
	hits, err := scanShareSecrets(ctx, parts)
	if err != nil {
		return nil, fmt.Errorf("scan the linked sessions for secrets before sharing (nothing was uploaded; set %s=0 to share without the scan): %w", shareSecretScanEnv, err)
	}
	refused := map[int]error{}
	for i, o := range owners {
		var own []shareScanHit
		for _, h := range hits {
			if h.part >= o.first && h.part < o.end {
				own = append(own, shareScanHit{part: h.part - o.first, detector: h.detector})
			}
		}
		if findings := shareFindings(parts[o.first:o.end], own); len(findings) > 0 {
			refused[i] = &shareSecretsError{externalID: o.externalID, findings: findings}
		}
	}
	return refused, nil
}

// scanShareSecrets runs the scanner over the parts ctx's cache does not cover, and returns its hits
// by index into parts. It returns nothing when the scan is off or no scanner is installed.
func scanShareSecrets(ctx context.Context, parts []shareScanPart) ([]shareScanHit, error) {
	scanner, err := shareSecretScannerPath()
	if err != nil || scanner == "" {
		return nil, err
	}
	cache := shareScanCacheFrom(ctx)
	var pending []int
	var send []shareScanPart
	for i, p := range parts {
		if !cache.covers(p) {
			pending = append(pending, i)
			send = append(send, p)
		}
	}
	if len(send) == 0 {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(ctx, shareSecretScanTimeout)
	defer cancel()
	// Ctrl+C or a TERM during the scan cancels it, so the scanner is stopped and its copy of the
	// upload removed before the command exits.
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	hits, err := shareSecretScanner(ctx, scanner, send)
	if err != nil {
		return nil, err
	}
	flagged := map[int]bool{}
	for i := range hits {
		flagged[hits[i].part] = true
		hits[i].part = pending[hits[i].part]
	}
	for i, p := range send {
		if !flagged[i] {
			cache.remember(p)
		}
	}
	return hits, nil
}

// shareFindings names each hit by its part's label, once per detector and part.
func shareFindings(parts []shareScanPart, hits []shareScanHit) []shareSecretFinding {
	seen := map[shareSecretFinding]bool{}
	var findings []shareSecretFinding
	for _, h := range hits {
		where := "the upload"
		if h.part >= 0 && h.part < len(parts) {
			where = parts[h.part].label
		}
		f := shareSecretFinding{Detector: h.detector, Where: where}
		if !seen[f] {
			seen[f] = true
			findings = append(findings, f)
		}
	}
	return findings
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

// shareScanParts is the trace body and each event as scan parts, labeled for a refusal.
func shareScanParts(trace asymptoteobserve.ShareTraceV1, events []asymptoteobserve.TraceEventV1) ([]shareScanPart, error) {
	all, err := shareScanLeaves(trace)
	if err != nil {
		return nil, err
	}
	// The time the payload was built (new on every build) and the visibility (set by each upload
	// from its options) are Beacon's own values and hold no secret. They are left out so an
	// upload's trace matches what a prescan of the same session already scanned.
	var leaves []string
	for _, leaf := range all {
		if !strings.HasPrefix(leaf, "provenance.generated_at: ") && !strings.HasPrefix(leaf, "visibility: ") {
			leaves = append(leaves, leaf)
		}
	}
	parts := []shareScanPart{{label: "the trace summary", leaves: leaves}}
	for i, event := range events {
		label := "event " + strconv.Itoa(i+1)
		if event.Action != "" {
			label += " (" + event.Action
			if event.ID != "" {
				label += " " + event.ID
			}
			label += ")"
		}
		leaves, err := shareScanLeaves(event)
		if err != nil {
			return nil, err
		}
		parts = append(parts, shareScanPart{label: label, leaves: leaves})
	}
	return parts, nil
}

// scanShareParts writes each part to its own file in a private directory and runs
// `trufflehog filesystem` over it. A file holds the text of every string the JSON carries,
// unescaped and named by its path ("command.command: ..."), so a detector sees a private key's line
// breaks and a keyword beside its value as the session had them. The directory is removed on
// every return; a scanner that outlives its context (a child holding its output) is killed with
// its process group and given shareScanWaitDelay, so a timeout returns and removes it too.
func scanShareParts(ctx context.Context, scanner string, parts []shareScanPart) ([]shareScanHit, error) {
	removeStaleShareScanDirs()
	dir, err := os.MkdirTemp("", shareScanDirPrefix)
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	index := map[string]int{}
	for i, p := range parts {
		name := fmt.Sprintf("part-%06d.txt", i)
		index[name] = i
		if err := os.WriteFile(filepath.Join(dir, name), p.text(), 0o600); err != nil {
			return nil, err
		}
	}
	cmd := exec.CommandContext(ctx, scanner, "filesystem", dir, "--json", "--no-verification", "--no-update")
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	// TruffleHog's stderr (its progress log) is discarded, since a log line may quote the
	// content it read.
	cmd.WaitDelay = shareScanWaitDelay
	killProcessGroupOnCancel(cmd)
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("trufflehog did not finish: %w", context.Cause(ctx))
		}
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return nil, fmt.Errorf("trufflehog exited with status %d", exit.ExitCode())
		}
		return nil, err
	}
	return parseTruffleHogHits(stdout.Bytes(), index)
}

// removeStaleShareScanDirs removes scan directories this account left behind more than
// shareScanStaleAge ago, which only a process killed mid-scan does. Errors are ignored: another
// account's directory, or one already gone, is not this scan's concern.
func removeStaleShareScanDirs() {
	entries, err := os.ReadDir(os.TempDir())
	if err != nil {
		return
	}
	for _, entry := range entries {
		if !entry.IsDir() || !strings.HasPrefix(entry.Name(), shareScanDirPrefix) {
			continue
		}
		info, err := entry.Info()
		if err != nil || time.Since(info.ModTime()) < shareScanStaleAge {
			continue
		}
		_ = os.RemoveAll(filepath.Join(os.TempDir(), entry.Name()))
	}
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

// parseTruffleHogHits reads `trufflehog --json` output, one result per line, naming each hit by
// the part index maps a scanned file's base name to (-1 for a file it does not name). Lines that
// are not results (TruffleHog's own log lines, should any reach stdout) are skipped.
func parseTruffleHogHits(output []byte, index map[string]int) ([]shareScanHit, error) {
	var hits []shareScanHit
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
		part, ok := index[filepath.Base(result.SourceMetadata.Data.Filesystem.File)]
		if !ok {
			part = -1
		}
		hits = append(hits, shareScanHit{part: part, detector: termLine(result.DetectorName, 64)})
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read trufflehog output: %w", err)
	}
	return hits, nil
}

// shareScanLeaves is every non-empty string value marshals to, one "path: value\n" per value, in
// key order.
func shareScanLeaves(value interface{}) ([]string, error) {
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
	var leaves []string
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
				leaves = append(leaves, path+": "+v+"\n")
			}
		}
	}
	walk("", tree)
	return leaves, nil
}
