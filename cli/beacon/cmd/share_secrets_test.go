package cmd

import (
	"context"
	"crypto/rand"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/account"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/handoff"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// scanFunc is shareSecretScanner's type.
type scanFunc = func(context.Context, string, []shareScanPart) ([]shareScanHit, error)

// useShareSecretScanner makes trufflehog "installed" and scan, for the rest of the test, with scan.
func useShareSecretScanner(t *testing.T, scan scanFunc) {
	t.Helper()
	prevScan, prevLook := shareSecretScanner, shareSecretScannerLookPath
	shareSecretScanner = scan
	shareSecretScannerLookPath = func(name string) (string, error) { return "/opt/bin/" + name, nil }
	t.Cleanup(func() { shareSecretScanner, shareSecretScannerLookPath = prevScan, prevLook })
}

// flagPartsWith is a scanner that flags every part whose text contains marker, and counts its runs.
func flagPartsWith(marker string, runs *int, scanned *int) scanFunc {
	return func(_ context.Context, _ string, parts []shareScanPart) ([]shareScanHit, error) {
		*runs++
		var hits []shareScanHit
		for i, p := range parts {
			*scanned++
			if marker != "" && strings.Contains(string(p.text()), marker) {
				hits = append(hits, shareScanHit{part: i, detector: "AWS"})
			}
		}
		return hits, nil
	}
}

func TestShareRefusesWhatTheScannerFlags(t *testing.T) {
	env := newShareEnv(t)
	srv := newFakeShareServer(t)
	srv.signIn(account.ScopeTracesWrite)
	var scanned int
	useShareSecretScanner(t, func(_ context.Context, scanner string, parts []shareScanPart) ([]shareScanHit, error) {
		if scanner != "/opt/bin/trufflehog" {
			t.Errorf("scanner = %q", scanner)
		}
		scanned = len(parts)
		return []shareScanHit{{part: 3, detector: "AWS"}}, nil
	})

	_, _, err := runShareCommand(t, "--cwd", env.projectDir, "--log-path", env.logPath)
	if !isShareSecretsError(err) {
		t.Fatalf("share err = %v, want a refusal", err)
	}
	for _, want := range []string{"AWS in event 3 (command.executed ", "Nothing was uploaded", shareSecretScanEnv + "=0"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q lacks %q", err, want)
		}
	}
	if scanned != 5 {
		t.Fatalf("scanned %d parts, want the trace and the 4 events the upload sends", scanned)
	}
	srv.mu.Lock()
	requests := append([]string(nil), srv.requests...)
	srv.mu.Unlock()
	for _, r := range requests {
		if !strings.HasPrefix(r, "GET ") {
			t.Fatalf("a refused share still sent %s", r)
		}
	}
	if _, err := os.Stat(env.logPath); !os.IsNotExist(err) {
		t.Fatalf("a refused share recorded session.shared (stat err %v)", err)
	}

	// Turned off, the same share goes ahead.
	shareGetenv = func(name string) string {
		if name == shareSecretScanEnv {
			return "0"
		}
		return ""
	}
	if _, stderr, err := runShareCommand(t, "--cwd", env.projectDir, "--log-path", env.logPath); err != nil {
		t.Fatalf("share with the scan off: %v\n%s", err, stderr)
	}
	if len(srv.events) != 4 {
		t.Fatalf("uploaded %d events", len(srv.events))
	}
}

func TestShareScansOnlyWhatARefreshSends(t *testing.T) {
	env := newShareEnv(t)
	srv := newFakeShareServer(t)
	srv.signIn(account.ScopeTracesWrite)
	if _, _, err := runShareCommand(t, "--cwd", env.projectDir, "--log-path", env.logPath); err != nil {
		t.Fatal(err)
	}
	srv.mu.Lock()
	srv.events = srv.events[:2]
	srv.mu.Unlock()
	var runs, scanned int
	useShareSecretScanner(t, flagPartsWith("", &runs, &scanned))
	if _, _, err := runShareCommand(t, "refresh", "claude_code:"+shareTestSession, "--log-path", env.logPath); err != nil {
		t.Fatal(err)
	}
	if scanned != 4 {
		t.Fatalf("refresh scanned %d parts, want the trace and the 3 events it sends", scanned)
	}
}

func TestShareUploadRefusesWhenTheScanFails(t *testing.T) {
	newShareEnv(t)
	srv := newFakeShareServer(t)
	srv.signIn(account.ScopeTracesWrite)
	useShareSecretScanner(t, func(context.Context, string, []shareScanPart) ([]shareScanHit, error) {
		return nil, errors.New("trufflehog exited with status 2")
	})
	subject, err := resolveShareSubject(handoff.HarnessClaude, shareTestSession)
	if err != nil {
		t.Fatal(err)
	}
	client, err := newShareClient()
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = shareUpload(context.Background(), client, subject, shareUploadOptions{Record: true})
	if err == nil || !strings.Contains(err.Error(), "nothing was uploaded") || !strings.Contains(err.Error(), "status 2") {
		t.Fatalf("shareUpload err = %v", err)
	}
	if srv.trace != nil || len(srv.events) != 0 {
		t.Fatal("the upload went ahead after a failed scan")
	}
}

func TestShareScanCacheSkipsWhatAScanPassed(t *testing.T) {
	newShareEnv(t)
	var runs, scanned int
	useShareSecretScanner(t, flagPartsWith("PLANTED", &runs, &scanned))
	ctx := withShareScanCache(context.Background())
	clean := asymptoteobserve.TraceEventV1{ID: "e1", Action: "prompt.submitted", Title: "fix the build"}
	dirty := asymptoteobserve.TraceEventV1{ID: "e2", Action: "command.executed", Command: &asymptoteobserve.TraceCommandV1{Command: "env", Output: &asymptoteobserve.TraceContentV1{Text: "TOKEN=PLANTED"}}}
	trace := asymptoteobserve.ShareTraceV1{Title: "a title", Visibility: "direct"}

	if err := checkShareSecrets(ctx, "x:1", trace, []asymptoteobserve.TraceEventV1{clean, dirty}); !isShareSecretsError(err) {
		t.Fatalf("err = %v, want a refusal", err)
	}
	// The clean event, and the trace with its title and visibility cleared (a subset of the lines
	// scanned), are covered; the flagged event is refused from the cache, without another run.
	trace.Title, trace.Visibility = "", ""
	if err := checkShareSecrets(ctx, "x:1", trace, []asymptoteobserve.TraceEventV1{clean}); err != nil || runs != 1 {
		t.Fatalf("covered parts: err %v, %d runs", err, runs)
	}
	if err := checkShareSecrets(ctx, "x:1", trace, []asymptoteobserve.TraceEventV1{dirty}); !isShareSecretsError(err) || runs != 1 {
		t.Fatalf("flagged part: err %v, %d runs", err, runs)
	}
	// Without a cache every check scans.
	if err := checkShareSecrets(context.Background(), "x:1", trace, []asymptoteobserve.TraceEventV1{clean}); err != nil || runs != 2 {
		t.Fatalf("no cache: err %v, %d runs", err, runs)
	}
}

func TestPrescanShareSubjectsScansEverySessionInOneRun(t *testing.T) {
	newShareEnv(t)
	other := handoff.Session{Harness: handoff.HarnessClaude, ID: "other-session", Directory: t.TempDir(), UpdatedAt: time.Now()}
	events := shareFixtureEvents(other.Directory)
	for i := range events {
		events[i].Session.ID = other.ID
	}
	events[2].Command.Output = "build output with a PLANTED marker"
	subjects := []shareSubject{
		{session: handoff.Session{Harness: handoff.HarnessClaude, ID: shareTestSession}},
		{session: other, fromLog: true, logEvents: events},
	}
	resolved, err := resolveShareSubject(handoff.HarnessClaude, shareTestSession)
	if err != nil {
		t.Fatal(err)
	}
	subjects[0] = resolved
	var runs, scanned int
	useShareSecretScanner(t, flagPartsWith("PLANTED", &runs, &scanned))
	ctx := withShareScanCache(context.Background())
	if err := prescanShareSubjects(ctx, subjects); err != nil {
		t.Fatal(err)
	}
	if runs != 1 || scanned != 10 {
		t.Fatalf("%d runs over %d parts, want one run over both payloads", runs, scanned)
	}
	// Each upload is then decided from the cache, without another run: the clean session passes,
	// and the flagged one is refused when its upload sends the flagged event.
	for i, wantRefused := range []bool{false, true} {
		plan, err := prepareShare(subjects[i])
		if err != nil {
			t.Fatal(err)
		}
		payload, err := plan.payload()
		if err != nil {
			t.Fatal(err)
		}
		err = checkShareSecrets(ctx, payload.ExternalID, payload.Trace, payload.Events)
		if isShareSecretsError(err) != wantRefused || (!wantRefused && err != nil) || runs != 1 {
			t.Fatalf("upload of subject %d after the prescan: err %v, %d runs", i, err, runs)
		}
		// Without the flagged event (beacon.sh already holds it), the same session is not refused.
		var rest []asymptoteobserve.TraceEventV1
		for _, e := range payload.Events {
			if e.Action != "command.executed" {
				rest = append(rest, e)
			}
		}
		if err := checkShareSecrets(ctx, payload.ExternalID, payload.Trace, rest); err != nil || runs != 1 {
			t.Fatalf("subject %d without the flagged event: err %v, %d runs", i, err, runs)
		}
	}
}

func TestShareScanRefusesAHitItCannotPlace(t *testing.T) {
	newShareEnv(t)
	var runs int
	useShareSecretScanner(t, func(_ context.Context, _ string, parts []shareScanPart) ([]shareScanHit, error) {
		runs++
		return []shareScanHit{{part: -1, detector: "AWS"}, {part: len(parts) + 5, detector: "Github"}}, nil
	})
	ctx := withShareScanCache(context.Background())
	events := []asymptoteobserve.TraceEventV1{{ID: "e1", Action: "prompt.submitted", Title: "hello"}}
	err := checkShareSecrets(ctx, "x:1", asymptoteobserve.ShareTraceV1{}, events)
	if !isShareSecretsError(err) || !strings.Contains(err.Error(), "AWS in the upload") || !strings.Contains(err.Error(), "Github in the upload") {
		t.Fatalf("err = %v, want a refusal naming the upload", err)
	}
	// Nothing from that run is taken as clean.
	if err := checkShareSecrets(ctx, "x:1", asymptoteobserve.ShareTraceV1{}, events); !isShareSecretsError(err) || runs != 2 {
		t.Fatalf("second check: err %v, %d runs", err, runs)
	}
}

// A trace beacon.sh already holds with a flagged event (shared before TruffleHog was installed, or
// with the scan off) is still refreshed with new events that are clean.
func TestShareUploadIsNotRefusedForWhatBeaconHoldsAlready(t *testing.T) {
	env := newShareEnv(t)
	srv := newFakeShareServer(t)
	srv.signIn(account.ScopeTracesWrite)
	if _, _, err := runShareCommand(t, "--cwd", env.projectDir, "--log-path", env.logPath); err != nil {
		t.Fatal(err)
	}
	var runs, scanned int
	useShareSecretScanner(t, func(_ context.Context, _ string, parts []shareScanPart) ([]shareScanHit, error) {
		runs++
		var hits []shareScanHit
		for i, p := range parts {
			scanned++
			if strings.Contains(string(p.text()), "action: command.executed") {
				hits = append(hits, shareScanHit{part: i, detector: "AWS"})
			}
		}
		return hits, nil
	})
	subject, err := resolveShareSubject(handoff.HarnessClaude, shareTestSession)
	if err != nil {
		t.Fatal(err)
	}
	ctx := withShareScanCache(context.Background())
	if err := prescanShareSubjects(ctx, []shareSubject{subject}); err != nil {
		t.Fatal(err)
	}
	client, err := newShareClient()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := shareUpload(ctx, client, subject, shareUploadOptions{Record: true}); err != nil {
		t.Fatalf("an upload of events after the flagged one was refused: %v", err)
	}
	if runs != 1 {
		t.Fatalf("%d scanner runs, want only the prescan", runs)
	}
}

func TestShareSecretScannerPath(t *testing.T) {
	newShareEnv(t)
	prevLook := shareSecretScannerLookPath
	t.Cleanup(func() { shareSecretScannerLookPath = prevLook })
	installed := map[string]string{"trufflehog": "/usr/local/bin/trufflehog", "/opt/th": "/opt/th"}
	shareSecretScannerLookPath = func(name string) (string, error) {
		if path, ok := installed[name]; ok {
			return path, nil
		}
		return "", exec.ErrNotFound
	}
	for _, tc := range []struct {
		env, want string
		err       bool
	}{
		{env: "", want: "/usr/local/bin/trufflehog"},
		{env: "1", want: "/usr/local/bin/trufflehog"},
		{env: "0", want: ""},
		{env: "off", want: ""},
		{env: "/opt/th", want: "/opt/th"},
		{env: "/missing/trufflehog", err: true},
	} {
		value := tc.env
		shareGetenv = func(name string) string {
			if name == shareSecretScanEnv {
				return value
			}
			return ""
		}
		got, err := shareSecretScannerPath()
		if (err != nil) != tc.err || got != tc.want {
			t.Errorf("%s=%q: got %q, %v", shareSecretScanEnv, tc.env, got, err)
		}
	}
	// Not installed: the scan is skipped, as before the scan existed.
	delete(installed, "trufflehog")
	shareGetenv = func(string) string { return "" }
	if got, err := shareSecretScannerPath(); got != "" || err != nil {
		t.Fatalf("without trufflehog: %q, %v", got, err)
	}
}

func TestParseTruffleHogHitsNeverKeepsTheMatch(t *testing.T) {
	index := map[string]int{"part-000000.txt": 0, "part-000002.txt": 2}
	output := strings.Join([]string{
		`{"level":"info","msg":"running source"}`,
		`{"SourceMetadata":{"Data":{"Filesystem":{"file":"/tmp/beacon-share-scan-1/part-000002.txt","line":3}}},"DetectorType":2,"DetectorName":"AWS","Verified":false,"Raw":"AKIAMATCHEDTEXT0000","Redacted":"AKIAMATCHED"}`,
		`{"SourceMetadata":{"Data":{"Filesystem":{"file":"/tmp/beacon-share-scan-1/part-000002.txt","line":9}}},"DetectorName":"AWS","Raw":"AKIAMATCHEDTEXT0000"}`,
		`{"SourceMetadata":{"Data":{"Filesystem":{"file":"/tmp/beacon-share-scan-1/part-000000.txt","line":1}}},"DetectorName":"Github\u001b[31m","Raw":"ghp_matched"}`,
		`not json`,
		``,
	}, "\n")
	hits, err := parseTruffleHogHits([]byte(output), index)
	if err != nil {
		t.Fatal(err)
	}
	parts := []shareScanPart{{label: "the trace summary"}, {label: "event 1"}, {label: "event 2 (prompt.submitted e2)"}}
	findings := shareFindings(parts, hits)
	want := []shareSecretFinding{{Detector: "AWS", Where: "event 2 (prompt.submitted e2)"}, {Detector: "Github [31m", Where: "the trace summary"}}
	if len(findings) != len(want) {
		t.Fatalf("findings = %+v", findings)
	}
	for i := range want {
		if findings[i] != want[i] {
			t.Fatalf("findings = %+v, want %+v", findings, want)
		}
	}
	message := (&shareSecretsError{externalID: "claude_code:s1", findings: findings}).Error()
	if strings.Contains(message, "MATCHED") || strings.Contains(message, "ghp_matched") || strings.Contains(message, "\x1b") {
		t.Fatalf("the refusal quotes what matched: %q", message)
	}
}

func TestShareScanLeavesUnescapeEveryString(t *testing.T) {
	event := asymptoteobserve.TraceEventV1{ID: "e1", Action: "command.executed", Command: &asymptoteobserve.TraceCommandV1{Command: "cat key.pem", Output: &asymptoteobserve.TraceContentV1{Text: "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----"}}}
	leaves, err := shareScanLeaves(event)
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(leaves, "")
	for _, want := range []string{"action: command.executed\n", "command.command: cat key.pem\n", "command.output.text: -----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("scan text lacks %q:\n%s", want, got)
		}
	}
}

// writeScannerScript writes an executable stand-in for trufflehog.
func writeScannerScript(t *testing.T, body string) string {
	t.Helper()
	testenv.RequirePOSIXExecutableFixtures(t)
	script := filepath.Join(t.TempDir(), "trufflehog")
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	return script
}

// useScanRoot points scans at a fresh directory for the rest of the test.
func useScanRoot(t *testing.T) string {
	t.Helper()
	root := filepath.Join(t.TempDir(), "share-scan")
	prev := shareScanRoot
	shareScanRoot = func() string { return root }
	t.Cleanup(func() { shareScanRoot = prev })
	return root
}

// scanDirsIn lists the scan directories left in dir.
func scanDirsIn(t *testing.T, dir string) []string {
	t.Helper()
	matches, err := filepath.Glob(filepath.Join(dir, shareScanDirPrefix+"*"))
	if err != nil {
		t.Fatal(err)
	}
	return matches
}

// TestShareScanRunsTheScanner runs a stand-in trufflehog: the scan hands it a directory of the
// upload's text with verification and self-update off, and names its findings by event.
func TestShareScanRunsTheScanner(t *testing.T) {
	tmp := useScanRoot(t)
	argsFile := filepath.Join(t.TempDir(), "args")
	script := writeScannerScript(t, `#!/bin/sh
printf '%s\n' "$@" > '`+argsFile+`'
echo 'progress log on stderr' >&2
for f in "$2"/*; do
  if /usr/bin/grep -q PLANTED_MARKER "$f"; then
    printf '{"SourceMetadata":{"Data":{"Filesystem":{"file":"%s","line":1}}},"DetectorName":"FakeDetector","Raw":"PLANTED_MARKER"}\n' "$f"
  fi
done
`)
	events := []asymptoteobserve.TraceEventV1{
		{ID: "e1", Action: "prompt.submitted"},
		{ID: "e2", Action: "command.executed", Command: &asymptoteobserve.TraceCommandV1{Command: "env", Output: &asymptoteobserve.TraceContentV1{Text: "TOKEN=PLANTED_MARKER"}}},
	}
	parts, err := shareScanParts(asymptoteobserve.ShareTraceV1{}, events)
	if err != nil {
		t.Fatal(err)
	}
	hits, err := scanShareParts(context.Background(), script, parts)
	if err != nil {
		t.Fatal(err)
	}
	findings := shareFindings(parts, hits)
	if len(findings) != 1 || findings[0] != (shareSecretFinding{Detector: "FakeDetector", Where: "event 2 (command.executed e2)"}) {
		t.Fatalf("findings = %+v", findings)
	}
	args, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatal(err)
	}
	fields := strings.Split(strings.TrimSpace(string(args)), "\n")
	if len(fields) != 5 || fields[0] != "filesystem" || fields[2] != "--json" || fields[3] != "--no-verification" || fields[4] != "--no-update" {
		t.Fatalf("scanner args = %q", fields)
	}
	if left := scanDirsIn(t, tmp); len(left) != 0 {
		t.Fatalf("the scanned copy of the upload was left behind: %v", left)
	}

	// A scanner that fails is an error, not a clean result.
	script = writeScannerScript(t, "#!/bin/sh\nexit 3\n")
	if _, err := scanShareParts(context.Background(), script, parts); err == nil || !strings.Contains(err.Error(), "status 3") {
		t.Fatalf("failing scanner err = %v", err)
	}
}

// TestShareScanStopsAScannerWhoseChildHoldsItsOutput: at the deadline the scan returns and removes
// its copy, even though the scanner left a child holding its stdout open.
func TestShareScanStopsAScannerWhoseChildHoldsItsOutput(t *testing.T) {
	tmp := useScanRoot(t)
	script := writeScannerScript(t, "#!/bin/sh\n/bin/sleep 30 &\n/bin/sleep 30\n")
	parts := []shareScanPart{{label: "the trace summary", leaves: []string{"title: x\n"}}}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := scanShareParts(ctx, script, parts)
	if err == nil || !strings.Contains(err.Error(), "did not finish") {
		t.Fatalf("err = %v", err)
	}
	if elapsed := time.Since(start); elapsed > shareScanWaitDelay+3*time.Second {
		t.Fatalf("the scan took %s to give up", elapsed)
	}
	if left := scanDirsIn(t, tmp); len(left) != 0 {
		t.Fatalf("a timed-out scan left its copy: %v", left)
	}
}

func TestShareScanRemovesStaleScanDirectories(t *testing.T) {
	tmp := useScanRoot(t)
	stale := filepath.Join(tmp, shareScanDirPrefix+"stale")
	fresh := filepath.Join(tmp, shareScanDirPrefix+"fresh")
	other := filepath.Join(tmp, "unrelated-old")
	for _, dir := range []string{stale, fresh, other} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	old := time.Now().Add(-2 * shareScanStaleAge)
	for _, dir := range []string{stale, other} {
		if err := os.Chtimes(dir, old, old); err != nil {
			t.Fatal(err)
		}
	}
	removeStaleShareScanDirs(tmp)
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatal("a stale scan directory was kept")
	}
	for _, dir := range []string{fresh, other} {
		if _, err := os.Stat(dir); err != nil {
			t.Fatalf("%s was removed: %v", dir, err)
		}
	}
}

// TestShareScanFindsASecretWithRealTruffleHog runs the TruffleHog named by
// BEACON_TEST_TRUFFLEHOG_BIN over a share payload holding a GitHub token shape, built at run time
// so no token-shaped literal is committed.
func TestShareScanFindsASecretWithRealTruffleHog(t *testing.T) {
	bin := os.Getenv("BEACON_TEST_TRUFFLEHOG_BIN")
	if bin == "" {
		t.Skip("BEACON_TEST_TRUFFLEHOG_BIN is not set")
	}
	token := "gh" + "p_" + randomAlnum(t, 36)
	events := shareFixtureEvents(t.TempDir())
	events[2].Command.Output = "GITHUB_TOKEN=" + token
	var trace []asymptoteobserve.TraceEventV1
	for i, e := range events {
		trace = append(trace, asymptoteobserve.TraceEventV1{ID: e.Event.ID, Number: i + 1, Action: e.Event.Action, Command: traceCommandOf(e)})
	}
	parts, err := shareScanParts(asymptoteobserve.ShareTraceV1{}, trace)
	if err != nil {
		t.Fatal(err)
	}
	hits, err := scanShareParts(context.Background(), bin, parts)
	if err != nil {
		t.Fatal(err)
	}
	findings := shareFindings(parts, hits)
	if len(findings) == 0 || !strings.HasPrefix(findings[0].Where, "event 3 ") {
		t.Fatalf("findings = %+v, want the token in event 3", findings)
	}
}

func traceCommandOf(e schema.Event) *asymptoteobserve.TraceCommandV1 {
	if e.Command == nil {
		return nil
	}
	return &asymptoteobserve.TraceCommandV1{Command: e.Command.Command, Output: &asymptoteobserve.TraceContentV1{Text: e.Command.Output}}
}

func randomAlnum(t *testing.T, n int) string {
	t.Helper()
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		t.Fatal(err)
	}
	for i := range buf {
		buf[i] = alphabet[int(buf[i])%len(alphabet)]
	}
	return string(buf)
}
