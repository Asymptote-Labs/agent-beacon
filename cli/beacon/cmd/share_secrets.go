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
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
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
	// shareScanRoot is the directory scans write their copies under; tests replace it.
	shareScanRoot = defaultShareScanRoot
)

const (
	// shareScanDirPrefix names the directories a scan writes its copy of the upload to.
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

// shareScanCache remembers what scans found for the uploads of one command, so a caller that
// scanned its sessions up front (prescanShareSubjects) does not start the scanner again for each
// upload. It keeps the "path: value" lines of parts a scan found nothing in: a part made only of
// such lines is not scanned again, since it is that text or a subset of it (an upload sends the
// events after the last one beacon.sh holds, and may clear the trace's title). And it keeps the
// detectors that matched each flagged part, by the part's whole text, so an upload that sends that
// part is refused without another run; one that does not send it (beacon.sh already has it) is not.
type shareScanCache struct {
	mu      sync.Mutex
	clean   map[[sha256.Size]byte]bool
	flagged map[[sha256.Size]byte][]string
}

type shareScanCacheKey struct{}

// withShareScanCache gives the uploads made under ctx one shareScanCache.
func withShareScanCache(ctx context.Context) context.Context {
	return context.WithValue(ctx, shareScanCacheKey{}, &shareScanCache{
		clean:   map[[sha256.Size]byte]bool{},
		flagged: map[[sha256.Size]byte][]string{},
	})
}

func shareScanCacheFrom(ctx context.Context) *shareScanCache {
	cache, _ := ctx.Value(shareScanCacheKey{}).(*shareScanCache)
	return cache
}

// known reports what an earlier scan found in p: its detectors when it was flagged, or clean.
func (c *shareScanCache) known(p shareScanPart) (detectors []string, clean bool) {
	if c == nil {
		return nil, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if d, ok := c.flagged[sha256.Sum256(p.text())]; ok {
		return d, false
	}
	for _, leaf := range p.leaves {
		if !c.clean[sha256.Sum256([]byte(leaf))] {
			return nil, false
		}
	}
	return nil, true
}

func (c *shareScanCache) record(p shareScanPart, detectors []string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(detectors) > 0 {
		c.flagged[sha256.Sum256(p.text())] = detectors
		return
	}
	for _, leaf := range p.leaves {
		c.clean[sha256.Sum256([]byte(leaf))] = true
	}
}

// checkShareSecrets refuses to send trace and events when the scanner finds a likely secret in
// them. It is called just before every upload's first request, with exactly what that upload
// sends.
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

// prescanShareSubjects scans every subject's whole payload in one scanner run and records what it
// found in ctx's shareScanCache, which the uploads that follow under ctx consult. It refuses
// nothing itself: each upload decides from the events it sends, so content beacon.sh already
// holds never stops an upload. It does nothing when the scan is off or no scanner is installed,
// and a subject whose payload cannot be built is left to its upload, which reports the same error.
func prescanShareSubjects(ctx context.Context, subjects []shareSubject) error {
	if path, err := shareSecretScannerPath(); err != nil || path == "" {
		return err
	}
	var parts []shareScanPart
	for _, subject := range subjects {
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
			return err
		}
		parts = append(parts, own...)
	}
	if _, err := scanShareSecrets(ctx, parts); err != nil {
		return fmt.Errorf("scan the linked sessions for secrets before sharing (nothing was uploaded; set %s=0 to share without the scan): %w", shareSecretScanEnv, err)
	}
	return nil
}

// scanShareSecrets returns the hits in parts, by index into parts: from ctx's cache for a part an
// earlier scan settled, and from one scanner run over the rest. A hit the scanner could not place
// in a part has index -1, and then no part of that run is recorded as clean. It returns nothing
// when the scan is off or no scanner is installed.
func scanShareSecrets(ctx context.Context, parts []shareScanPart) ([]shareScanHit, error) {
	scanner, err := shareSecretScannerPath()
	if err != nil || scanner == "" {
		return nil, err
	}
	cache := shareScanCacheFrom(ctx)
	var hits []shareScanHit
	var pending []int
	var send []shareScanPart
	for i, p := range parts {
		detectors, clean := cache.known(p)
		switch {
		case len(detectors) > 0:
			for _, d := range detectors {
				hits = append(hits, shareScanHit{part: i, detector: d})
			}
		case !clean:
			pending = append(pending, i)
			send = append(send, p)
		}
	}
	if len(send) == 0 {
		return hits, nil
	}
	ctx, cancel := context.WithTimeout(ctx, shareSecretScanTimeout)
	defer cancel()
	found, err := shareSecretScanner(ctx, scanner, send)
	if err != nil {
		return nil, err
	}
	detectors := map[int][]string{}
	unplaced := false
	for _, h := range found {
		if h.part < 0 || h.part >= len(send) {
			unplaced = true
			hits = append(hits, shareScanHit{part: -1, detector: h.detector})
			continue
		}
		detectors[h.part] = append(detectors[h.part], h.detector)
		hits = append(hits, shareScanHit{part: pending[h.part], detector: h.detector})
	}
	for i, p := range send {
		if d := detectors[i]; len(d) > 0 {
			cache.record(p, d)
		} else if !unplaced {
			cache.record(p, nil)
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

// defaultShareScanRoot is ~/.beacon/endpoint/share-scan, beside the runtime log and session
// state that already hold everything a share sends (a share is a redacted projection of them), so
// a copy a killed process could not remove exposes nothing the account's Beacon data does not.
// Without a home directory it is the system temporary directory.
func defaultShareScanRoot() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return os.TempDir()
	}
	return filepath.Join(home, ".beacon", "endpoint", "share-scan")
}

// scanShareParts writes each part to its own file in a private directory and runs
// `trufflehog filesystem` over it. A file holds the text of every string the JSON carries,
// unescaped and named by its path ("command.command: ..."), so a detector sees a private key's line
// breaks and a keyword beside its value as the session had them. The directory is removed on
// every return; a scanner that outlives its context (a child holding its output) is killed with
// its process group and given shareScanWaitDelay, so a timeout returns and removes it too. A
// signal is left to its default handling (Ctrl+C ends the command, as it did before the scan);
// the next scan removes a directory that left behind.
func scanShareParts(ctx context.Context, scanner string, parts []shareScanPart) ([]shareScanHit, error) {
	root := shareScanRoot()
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, err
	}
	removeStaleShareScanDirs(root)
	dir, err := os.MkdirTemp(root, shareScanDirPrefix)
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

// removeStaleShareScanDirs removes scan directories under root left behind more than
// shareScanStaleAge ago, which only a process killed mid-scan does. Errors are ignored: another
// account's directory, or one already gone, is not this scan's concern.
func removeStaleShareScanDirs(root string) {
	entries, err := os.ReadDir(root)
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
		_ = os.RemoveAll(filepath.Join(root, entry.Name()))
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
