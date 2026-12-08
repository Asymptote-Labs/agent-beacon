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

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/account"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/handoff"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// useShareSecretScanner makes trufflehog "installed" and scan, for the rest of the test, with scan.
func useShareSecretScanner(t *testing.T, scan func(context.Context, string, asymptoteobserve.ShareTraceV1, []asymptoteobserve.TraceEventV1) ([]shareSecretFinding, error)) {
	t.Helper()
	prevScan, prevLook := shareSecretScanner, shareSecretScannerLookPath
	shareSecretScanner = scan
	shareSecretScannerLookPath = func(name string) (string, error) { return "/opt/bin/" + name, nil }
	t.Cleanup(func() { shareSecretScanner, shareSecretScannerLookPath = prevScan, prevLook })
}

func TestShareRefusesWhatTheScannerFlags(t *testing.T) {
	env := newShareEnv(t)
	srv := newFakeShareServer(t)
	srv.signIn(account.ScopeTracesWrite)
	var scanned int
	useShareSecretScanner(t, func(_ context.Context, scanner string, _ asymptoteobserve.ShareTraceV1, events []asymptoteobserve.TraceEventV1) ([]shareSecretFinding, error) {
		if scanner != "/opt/bin/trufflehog" {
			t.Errorf("scanner = %q", scanner)
		}
		scanned = len(events)
		return []shareSecretFinding{{Detector: "AWS", Where: "event 3 (command.executed)"}}, nil
	})

	_, _, err := runShareCommand(t, "--cwd", env.projectDir, "--log-path", env.logPath)
	if !isShareSecretsError(err) {
		t.Fatalf("share err = %v, want a refusal", err)
	}
	for _, want := range []string{"AWS in event 3 (command.executed)", "Nothing was uploaded", shareSecretScanEnv + "=0"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q lacks %q", err, want)
		}
	}
	if scanned != 4 {
		t.Fatalf("scanned %d events, want the 4 the upload sends", scanned)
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
	var scanned []string
	useShareSecretScanner(t, func(_ context.Context, _ string, _ asymptoteobserve.ShareTraceV1, events []asymptoteobserve.TraceEventV1) ([]shareSecretFinding, error) {
		for _, e := range events {
			scanned = append(scanned, e.Action)
		}
		return nil, nil
	})
	if _, _, err := runShareCommand(t, "refresh", "claude_code:"+shareTestSession, "--log-path", env.logPath); err != nil {
		t.Fatal(err)
	}
	if len(scanned) != 3 {
		t.Fatalf("refresh scanned %v, want the 3 events it sends", scanned)
	}
}

func TestShareUploadRefusesWhenTheScanFails(t *testing.T) {
	newShareEnv(t)
	srv := newFakeShareServer(t)
	srv.signIn(account.ScopeTracesWrite)
	useShareSecretScanner(t, func(context.Context, string, asymptoteobserve.ShareTraceV1, []asymptoteobserve.TraceEventV1) ([]shareSecretFinding, error) {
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

func TestParseTruffleHogFindingsNeverKeepsTheMatch(t *testing.T) {
	where := map[string]string{"trace.txt": "the trace summary", "event-000002.txt": "event 2 (prompt.submitted e2)"}
	output := strings.Join([]string{
		`{"level":"info","msg":"running source"}`,
		`{"SourceMetadata":{"Data":{"Filesystem":{"file":"/tmp/beacon-share-scan-1/event-000002.txt","line":3}}},"DetectorType":2,"DetectorName":"AWS","Verified":false,"Raw":"AKIAMATCHEDTEXT0000","Redacted":"AKIAMATCHED"}`,
		`{"SourceMetadata":{"Data":{"Filesystem":{"file":"/tmp/beacon-share-scan-1/event-000002.txt","line":9}}},"DetectorName":"AWS","Raw":"AKIAMATCHEDTEXT0000"}`,
		`{"SourceMetadata":{"Data":{"Filesystem":{"file":"/tmp/beacon-share-scan-1/trace.txt","line":1}}},"DetectorName":"Github\u001b[31m","Raw":"ghp_matched"}`,
		`not json`,
		``,
	}, "\n")
	findings, err := parseTruffleHogFindings([]byte(output), where)
	if err != nil {
		t.Fatal(err)
	}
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

func TestShareScanTextUnescapesEveryString(t *testing.T) {
	event := asymptoteobserve.TraceEventV1{ID: "e1", Action: "command.executed", Command: &asymptoteobserve.TraceCommandV1{Command: "cat key.pem", Output: &asymptoteobserve.TraceContentV1{Text: "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----"}}}
	text, err := shareScanText(event)
	if err != nil {
		t.Fatal(err)
	}
	got := string(text)
	for _, want := range []string{"action: command.executed\n", "command.command: cat key.pem\n", "command.output.text: -----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("scan text lacks %q:\n%s", want, got)
		}
	}
}

// TestShareScanRunsTheScanner runs a stand-in trufflehog: the scan hands it a directory of the
// upload's text with verification and self-update off, and names its findings by event.
func TestShareScanRunsTheScanner(t *testing.T) {
	testenv.RequirePOSIXExecutableFixtures(t)
	dir := t.TempDir()
	argsFile := filepath.Join(dir, "args")
	script := filepath.Join(dir, "trufflehog")
	body := `#!/bin/sh
printf '%s\n' "$@" > '` + argsFile + `'
echo 'progress log on stderr' >&2
for f in "$2"/*; do
  if /usr/bin/grep -q PLANTED_MARKER "$f"; then
    printf '{"SourceMetadata":{"Data":{"Filesystem":{"file":"%s","line":1}}},"DetectorName":"FakeDetector","Raw":"PLANTED_MARKER"}\n' "$f"
  fi
done
`
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	events := []asymptoteobserve.TraceEventV1{
		{ID: "e1", Action: "prompt.submitted"},
		{ID: "e2", Action: "command.executed", Command: &asymptoteobserve.TraceCommandV1{Command: "env", Output: &asymptoteobserve.TraceContentV1{Text: "TOKEN=PLANTED_MARKER"}}},
	}
	findings, err := scanShareForSecrets(context.Background(), script, asymptoteobserve.ShareTraceV1{}, events)
	if err != nil {
		t.Fatal(err)
	}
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
	if _, err := os.Stat(fields[1]); !os.IsNotExist(err) {
		t.Fatalf("the scanned copy of the upload was left behind (stat err %v)", err)
	}

	// A scanner that fails is an error, not a clean result.
	if err := os.WriteFile(script, []byte("#!/bin/sh\nexit 3\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := scanShareForSecrets(context.Background(), script, asymptoteobserve.ShareTraceV1{}, events); err == nil || !strings.Contains(err.Error(), "status 3") {
		t.Fatalf("failing scanner err = %v", err)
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
	findings, err := scanShareForSecrets(context.Background(), bin, asymptoteobserve.ShareTraceV1{}, trace)
	if err != nil {
		t.Fatal(err)
	}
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
