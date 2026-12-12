package cmd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/dashboard"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/detect"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/threatrules"
)

const scanTestRule = `
id: scan-test-secret-read
version: 1
title: Secret file read
severity: high
status: stable
posture: detect
match: 'e.event.action == "file.read" && e.file.path.matches("\\.env")'
emit:
  reason: Secret file was read
tests:
  - name: pos
    verdict: match
    events:
      - event: { action: file.read }
        file: { path: ".env" }
  - name: neg
    verdict: no_match
    events:
      - event: { action: file.read }
        file: { path: "README.md" }
`

// scanFixture writes a temp rules dir + a temp runtime log, and points scanOpts at them.
func scanFixture(t *testing.T, logLines []string) {
	t.Helper()
	rulesDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(rulesDir, "secret.rule.yaml"), []byte(scanTestRule), 0o644); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	if err := os.WriteFile(logPath, []byte(strings.Join(logLines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// reset and set scan options for this test
	scanOpts.userMode = true
	scanOpts.systemMode = false
	scanOpts.rulesDir = rulesDir
	scanOpts.logPath = logPath
	scanOpts.jsonOutput = false
	scanOpts.minSeverity = ""
	scanOpts.session = ""
	scanOpts.failOn = ""
}

const evSecretRead = `{"timestamp":"2026-06-13T10:00:00Z","event":{"action":"file.read"},"file":{"path":".env"},"session":{"id":"s1"}}`

func TestScanJSON(t *testing.T) {
	scanFixture(t, []string{evSecretRead})
	scanOpts.jsonOutput = true
	cmd, buf := newCmd()
	if err := runScan(cmd, nil); err != nil {
		t.Fatalf("scan: %v", err)
	}
	var findings []threatrules.Finding
	if err := json.Unmarshal(buf.Bytes(), &findings); err != nil {
		t.Fatalf("scan --json did not emit valid JSON: %v\n%s", err, buf.String())
	}
	if len(findings) != 1 || findings[0].RuleID != "scan-test-secret-read" {
		t.Fatalf("unexpected json findings: %+v", findings)
	}
	if len(findings[0].Events) != 1 || findings[0].Events[0].File == nil {
		t.Fatalf("expected evidence event with file info: %+v", findings[0])
	}
}

func TestScanSessionFilterMatchesDashboardQuery(t *testing.T) {
	secretReadMixedCaseSession := `{"timestamp":"2026-06-13T10:00:00Z","event":{"action":"file.read"},"file":{"path":".env"},"session":{"id":"Session-ABC-123"}}`
	secretReadOtherSession := `{"timestamp":"2026-06-13T10:00:01Z","event":{"action":"file.read"},"file":{"path":".env"},"session":{"id":"session-other"}}`
	scanFixture(t, []string{secretReadMixedCaseSession, secretReadOtherSession})
	scanOpts.session = "abc"
	cmd, buf := newCmd()
	if err := runScan(cmd, nil); err != nil {
		t.Fatalf("scan: %v", err)
	}
	out := buf.String()
	if !strings.Contains(out, "1 finding(s) across 1 events") {
		t.Fatalf("expected partial case-insensitive session filter to scan exactly one event, got:\n%s", out)
	}
	if !strings.Contains(out, "session=Session-ABC-123") {
		t.Fatalf("expected finding from the matching session, got:\n%s", out)
	}
	if strings.Contains(out, "session=session-other") {
		t.Fatalf("did not expect finding from the non-matching session, got:\n%s", out)
	}
}

func TestScanFailOn(t *testing.T) {
	scanFixture(t, []string{evSecretRead})
	scanOpts.failOn = "high"
	cmd, _ := newCmd()
	if err := runScan(cmd, nil); err == nil {
		t.Fatalf("expected non-zero exit (error) with --fail-on high and a high finding")
	}

	// Below threshold: critical is higher than the high finding -> no failure.
	scanFixture(t, []string{evSecretRead})
	scanOpts.failOn = "critical"
	cmd, _ = newCmd()
	if err := runScan(cmd, nil); err != nil {
		t.Fatalf("did not expect failure when no finding reaches --fail-on critical: %v", err)
	}
}

// TestScanFailOnIgnoresMinSeverityFilter guards the CI gate: --min-severity is a
// display-only filter, so a detection at or above --fail-on must still fail the
// scan even when --min-severity hides it from the printed output.
func TestScanFailOnIgnoresMinSeverityFilter(t *testing.T) {
	scanFixture(t, []string{evSecretRead})
	scanOpts.minSeverity = "critical" // high finding filtered out of output
	scanOpts.failOn = "high"          // ...but still meets the fail gate
	cmd, buf := newCmd()
	err := runScan(cmd, nil)
	if err == nil {
		t.Fatalf("expected non-zero exit: a high finding meets --fail-on high even when --min-severity critical hides it; output:\n%s", buf.String())
	}
	if !strings.Contains(err.Error(), "1 finding") {
		t.Fatalf("expected fail gate to count the filtered finding, got: %v", err)
	}
	if !strings.Contains(buf.String(), "No findings") {
		t.Fatalf("expected the high finding hidden from output by --min-severity critical, got:\n%s", buf.String())
	}
}

func TestScanSkipsNewerSpecRuleWithWarning(t *testing.T) {
	scanFixture(t, []string{evSecretRead})
	future := strings.Replace(strings.Replace(scanTestRule, "id: scan-test-secret-read\n", "id: scan-future-rule\nspec: threat-rules/v3\n", 1),
		"emit:", "future_field: true\nemit:", 1)
	if err := os.WriteFile(filepath.Join(scanOpts.rulesDir, "future.rule.yaml"), []byte(future), 0o644); err != nil {
		t.Fatal(err)
	}
	scanOpts.jsonOutput = true
	stdout, stderr := &strings.Builder{}, &strings.Builder{}
	cmd, _ := newCmd()
	cmd.SetOut(stdout)
	cmd.SetErr(stderr)
	if err := runScan(cmd, nil); err != nil {
		t.Fatalf("scan: %v", err)
	}
	var findings []threatrules.Finding
	if err := json.Unmarshal([]byte(stdout.String()), &findings); err != nil {
		t.Fatalf("stdout must stay valid JSON: %v\n%s", err, stdout.String())
	}
	if len(findings) != 1 || findings[0].RuleID != "scan-test-secret-read" {
		t.Fatalf("the current rule should still run: %+v", findings)
	}
	want := `rule "scan-future-rule" requires threat-rules/v3, but this Beacon supports up to ` + threatrules.SupportedSpec + `; upgrade Beacon to load it`
	if !strings.Contains(stderr.String(), "warning: skipped ") || !strings.Contains(stderr.String(), want) {
		t.Fatalf("want the skip warning on stderr, got %q", stderr.String())
	}
}

// Events whose writer searched what it cut with another excerpt plan than the scan's rules get
// one warning on stderr, however many there are; events searched with the rules' own plan get
// none.
func TestScanWarnsOnceAboutAnotherExcerptPlan(t *testing.T) {
	searched := func(plan string) string {
		return `{"timestamp":"2026-06-13T10:00:00Z","event":{"action":"prompt.submitted"},"prompt":{"text":"notes"},"content":{"retention":"full","included":true,"excerpt_scan":{"plan":"` + plan + `","scanned":9000,"complete":true}},"session":{"id":"s1"}}`
	}
	run := func() string {
		t.Helper()
		stderr := &strings.Builder{}
		cmd, _ := newCmd()
		cmd.SetOut(&strings.Builder{})
		cmd.SetErr(stderr)
		if err := runScan(cmd, nil); err != nil {
			t.Fatalf("scan: %v", err)
		}
		return stderr.String()
	}
	scanFixture(t, []string{evSecretRead, searched("000000000000"), searched("000000000000")})
	report, err := detect.Scan(scanOpts.userMode, scanOpts.rulesDir, func() ([]asymptoteobserve.Event, error) {
		return dashboard.ReadScanEvents(scanOpts.logPath, "")
	})
	if err != nil || report.ExcerptPlan == "" || report.OtherPlans != 2 {
		t.Fatalf("report plan %q, other %d, err %v", report.ExcerptPlan, report.OtherPlans, err)
	}
	if stderr := run(); strings.Count(stderr, "excerpt plan") != 1 || !strings.Contains(stderr, "2 event(s)") || !strings.Contains(stderr, report.ExcerptPlan) {
		t.Fatalf("want one warning naming 2 events and the rules' plan, got %q", stderr)
	}
	scanFixture(t, []string{evSecretRead, searched(report.ExcerptPlan)})
	if stderr := run(); strings.Contains(stderr, "excerpt plan") {
		t.Fatalf("warned about the rules' own plan: %q", stderr)
	}
}

// A store rule that no longer loads does not stop the store's other rules: the scan reports what
// they found, names the broken file on stderr, and exits non-zero, since what it ran is not the
// whole store. A directory given with --rules stays strict.
func TestScanOfAStoreWithABrokenRuleRunsTheRest(t *testing.T) {
	testenv.SetHome(t, t.TempDir())
	scanFixture(t, []string{evSecretRead})
	store := detect.StoreDir(true)
	if err := os.MkdirAll(store, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(store, "secret.rule.yaml"), []byte(scanTestRule), 0o644); err != nil {
		t.Fatal(err)
	}
	broken := filepath.Join(store, "broken.rule.yaml")
	if err := os.WriteFile(broken, []byte("id: broken\nversion: 1\nmatch: 'e.no_such_field == 1'\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rulesDir := scanOpts.rulesDir
	scanOpts.rulesDir = ""
	stdout, stderr := &strings.Builder{}, &strings.Builder{}
	cmd, _ := newCmd()
	cmd.SetOut(stdout)
	cmd.SetErr(stderr)
	err := runScan(cmd, nil)
	if err == nil || !strings.Contains(err.Error(), "scan incomplete") || !strings.Contains(err.Error(), "1 rule file(s) in the store do not load") {
		t.Fatalf("scan = %v, want a non-zero exit for the broken rule", err)
	}
	if !strings.Contains(stdout.String(), "scan-test-secret-read") {
		t.Fatalf("the store's other rule found nothing:\n%s", stdout.String())
	}
	if !strings.Contains(stderr.String(), "warning: left out a rule that does not load: "+broken) || strings.Contains(stderr.String(), "newer Beacon") {
		t.Fatalf("stderr does not name the broken rule: %q", stderr.String())
	}

	// The same broken file in a directory given with --rules fails the scan before it runs.
	if err := os.WriteFile(filepath.Join(rulesDir, "broken.rule.yaml"), []byte("id: broken\nversion: 1\nmatch: 'e.no_such_field == 1'\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	scanOpts.rulesDir = rulesDir
	cmd, out := newCmd()
	if err := runScan(cmd, nil); err == nil || strings.Contains(out.String(), "scan-test-secret-read") {
		t.Fatalf("--rules with a broken rule = %v, output %q; want the load to fail", err, out.String())
	}
}

// runawayRule is a rule whose match passes the engine's cost limit on every file.read event:
// ten million comprehension steps.
func runawayRule(id string) string {
	expr := `e.event.action != "x"`
	for _, v := range []string{"a", "b", "c", "d", "e2", "f", "g"} {
		expr = "[0,1,2,3,4,5,6,7,8,9].all(" + v + ", " + expr + ")"
	}
	return "id: " + id + `
version: 1
title: Runaway
severity: high
status: experimental
posture: detect
match: 'e.event.action == "file.read" && ` + expr + `'
emit:
  reason: never
tests:
  - name: other
    verdict: no_match
    events:
      - event: { action: other }
`
}

// A rule that cannot be evaluated on an event does not take the other rules' findings with it:
// they are printed, the rule is named on stderr, and the scan exits non-zero.
func TestScanReportsARuleItCouldNotEvaluate(t *testing.T) {
	scanFixture(t, []string{evSecretRead})
	if err := os.WriteFile(filepath.Join(scanOpts.rulesDir, "runaway.rule.yaml"), []byte(runawayRule("scan-runaway")), 0o644); err != nil {
		t.Fatal(err)
	}
	scanOpts.jsonOutput = true
	stdout, stderr := &strings.Builder{}, &strings.Builder{}
	cmd, _ := newCmd()
	cmd.SetOut(stdout)
	cmd.SetErr(stderr)
	err := runScan(cmd, nil)
	if err == nil || !strings.Contains(err.Error(), "scan incomplete: 1 rule(s)") {
		t.Fatalf("scan error = %v, want it to say the scan is incomplete", err)
	}
	var findings []threatrules.Finding
	if err := json.Unmarshal([]byte(stdout.String()), &findings); err != nil {
		t.Fatalf("stdout must stay valid JSON: %v\n%s", err, stdout.String())
	}
	if len(findings) != 1 || findings[0].RuleID != "scan-test-secret-read" {
		t.Fatalf("the other rule's finding must still be reported: %+v", findings)
	}
	if w := stderr.String(); !strings.Contains(w, `warning: rule "scan-runaway" could not be evaluated on 1 event(s)`) ||
		!strings.Contains(w, "session s1") || !strings.Contains(w, "cost limit exceeded") {
		t.Fatalf("want the rule, the session and the reason on stderr, got %q", w)
	}
}

func TestScanAllRulesSkippedNamesThem(t *testing.T) {
	scanFixture(t, []string{evSecretRead})
	// Replace the fixture's only rule with one that needs a newer spec.
	future := strings.Replace(scanTestRule, "id: scan-test-secret-read\n", "id: scan-future-rule\nspec: "+testenv.FutureSpec()+"\n", 1)
	if err := os.WriteFile(filepath.Join(scanOpts.rulesDir, "secret.rule.yaml"), []byte(future), 0o644); err != nil {
		t.Fatal(err)
	}
	stdout, stderr := &strings.Builder{}, &strings.Builder{}
	cmd, _ := newCmd()
	cmd.SetOut(stdout)
	cmd.SetErr(stderr)
	err := runScan(cmd, nil)
	if err == nil {
		t.Fatal("want an error when every rule is skipped")
	}
	msg := err.Error()
	if strings.Contains(msg, "store is empty") {
		t.Fatalf("error must not claim the store is empty: %s", msg)
	}
	for _, want := range []string{`rule "scan-future-rule" requires ` + testenv.FutureSpec(), "secret.rule.yaml", "supports up to " + threatrules.SupportedSpec, "upgrade Beacon"} {
		if !strings.Contains(msg, want) {
			t.Errorf("error %q missing %q", msg, want)
		}
	}
	if stderr.Len() != 0 {
		t.Errorf("the error names the skipped rules; no separate warning expected, got %q", stderr.String())
	}
}

func TestScanEmptyRulesDirKeepsMessage(t *testing.T) {
	scanFixture(t, []string{evSecretRead})
	if err := os.Remove(filepath.Join(scanOpts.rulesDir, "secret.rule.yaml")); err != nil {
		t.Fatal(err)
	}
	cmd, _ := newCmd()
	err := runScan(cmd, nil)
	if err == nil || err.Error() != "no rules to run (store is empty and baseline missing)" {
		t.Fatalf("want the unchanged empty-store message, got %v", err)
	}
}

// A finding's prompt or command is cut to fit one line. The cut must land between characters:
// a prompt in Japanese or with accents is mostly multibyte, and a byte cut prints a broken rune.
func TestSummarizeEventTruncatesWholeCharacters(t *testing.T) {
	prompt := strings.Repeat("é", 150)
	got := summarizeEvent(asymptoteobserve.Event{
		Event:  asymptoteobserve.EventInfo{Action: "prompt.submitted"},
		Prompt: &asymptoteobserve.PromptInfo{Text: prompt},
	})
	if !utf8.ValidString(got) {
		t.Fatalf("summary is not valid UTF-8: %q", got)
	}
	want := "prompt.submitted: " + strings.Repeat("é", 99) + "…"
	if got != want {
		t.Fatalf("summary = %q, want %q", got, want)
	}
}
