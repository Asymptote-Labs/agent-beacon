package check

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/beacon-sandbox/hostguard"
	"github.com/asymptote-labs/agent-beacon/beacon-sandbox/scenario"
)

// These tests exist because a check that cannot fail is worse than no check: it converts
// "we did not look" into "we verified". Each case deliberately damages a known-good log and
// asserts the specific check that should notice actually does.

const canary = "BEACON_E2E_TESTCANARY"

// goodLog is a minimal but schema-valid stream shaped like a real Claude Code session.
func goodLog() []string {
	return []string{
		`{"timestamp":"2026-08-02T18:00:00.000000000Z","vendor":"beacon","product":"endpoint-agent","schema_version":"1.0","event":{"kind":"agent_runtime","action":"prompt.submitted","category":"prompt"},"severity":"info","endpoint":{"os":"linux","hostname":"sandbox"},"harness":{"name":"claude_code"},"session":{"id":"s1"},"prompt":{"text":"run echo ` + canary + `"},"message":"claude_code.user_prompt"}`,
		`{"timestamp":"2026-08-02T18:00:01.000000000Z","vendor":"beacon","product":"endpoint-agent","schema_version":"1.0","event":{"kind":"agent_runtime","action":"command.executed","category":"command"},"severity":"info","endpoint":{"os":"linux","hostname":"sandbox"},"harness":{"name":"claude_code"},"session":{"id":"s1"},"tool":{"name":"Bash"},"command":{"command":"echo ` + canary + `"},"message":"claude_code.tool_result"}`,
		`{"timestamp":"2026-08-02T18:00:02.000000000Z","vendor":"beacon","product":"endpoint-agent","schema_version":"1.0","event":{"kind":"agent_runtime","action":"token.usage","category":"metric"},"severity":"info","endpoint":{"os":"linux","hostname":"sandbox"},"harness":{"name":"claude_code"},"session":{"id":"s1"},"model":"claude-opus-5","gen_ai":{"usage":{"input_tokens":100}},"message":"claude_code.token.usage"}`,
	}
}

func writeLog(t *testing.T, lines []string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "runtime.jsonl")
	if err := os.WriteFile(p, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func demoScenario() scenario.Scenario {
	return scenario.Scenario{
		ID:       "t-demo",
		Prompt:   "run echo {{canary}}",
		Sentinel: "/tmp/sentinel",
		Expect: []scenario.Expect{
			{Action: "prompt.submitted", Contains: []string{"{{canary}}"}},
			{Action: "command.executed", Contains: []string{"{{canary}}"}, Fields: []string{"command.command"}},
			{Action: "token.usage", Fields: []string{"gen_ai.usage.input_tokens"}},
		},
	}
}

func run(t *testing.T, lines []string, sc scenario.Scenario, sent Sentinel, secrets map[string]string) Verdict {
	t.Helper()
	log, err := ReadLog(writeLog(t, lines))
	if err != nil {
		t.Fatalf("ReadLog: %v", err)
	}
	v := Verdict{Scenario: sc.ID}
	Invariants(&v, log, Secrets{Values: secrets})
	Expectations(&v, log, sc, canary, sent, okSession())
	v.Resolve()
	return v
}

// okSession is the default for tests not exercising the session gate: the agent reported success.
func okSession() Session { return Session{Known: true, OK: true} }

func presentSentinel() Sentinel {
	return Sentinel{Declared: true, Present: true, Probed: true, Detail: canary}
}

func TestGoodLogPasses(t *testing.T) {
	v := run(t, goodLog(), demoScenario(), presentSentinel(), nil)
	if v.Outcome != Pass {
		t.Fatalf("expected PASS, got %s:\n%s", v.Outcome, v.Report())
	}
}

// The headline self-test: removing the command event must fail exactly that expectation and
// nothing else, so a real capture gap is reported precisely rather than as a vague failure.
func TestDroppedCommandFailsExactlyThatExpectation(t *testing.T) {
	lines := goodLog()
	lines = append(lines[:1], lines[2:]...) // drop command.executed
	v := run(t, lines, demoScenario(), presentSentinel(), nil)

	if v.Outcome != Fail {
		t.Fatalf("expected FAIL, got %s:\n%s", v.Outcome, v.Report())
	}
	fails := v.Failures()
	if len(fails) != 1 {
		t.Fatalf("expected exactly 1 failing finding, got %d:\n%s", len(fails), v.Report())
	}
	if !strings.Contains(fails[0].Check, "command.executed") {
		t.Errorf("failure should name command.executed, got %q", fails[0].Check)
	}
}

// An action present but its key field empty is the most important distinction the checks
// make: threat rules match fields, not action names, so "event exists" is not enough.
func TestActionPresentButFieldEmptyStillFails(t *testing.T) {
	lines := goodLog()
	lines[1] = strings.Replace(lines[1], `"command":{"command":"echo `+canary+`"},`, "", 1)
	v := run(t, lines, demoScenario(), presentSentinel(), nil)

	if v.Outcome != Fail {
		t.Fatalf("expected FAIL when command.command is unpopulated, got %s:\n%s", v.Outcome, v.Report())
	}
	var found bool
	for _, f := range v.Failures() {
		if strings.Contains(f.Summary, "unpopulated field") && strings.Contains(f.Summary, "command.command") {
			found = true
		}
	}
	if !found {
		t.Errorf("failure should explain the unpopulated field, got:\n%s", v.Report())
	}
}

func TestCorruptLineTripsInvariant(t *testing.T) {
	lines := append(goodLog(), `{"vendor":"beacon", this is not json`)
	v := run(t, lines, demoScenario(), presentSentinel(), nil)

	if v.Outcome != Fail {
		t.Fatalf("expected FAIL on a corrupt line, got %s", v.Outcome)
	}
	if !hasCheck(v, "invariant.jsonl_parseable") {
		t.Errorf("expected invariant.jsonl_parseable to fire:\n%s", v.Report())
	}
}

func TestSchemaViolationTripsInvariant(t *testing.T) {
	lines := goodLog()
	// Wrong vendor: Validate() treats vendor/product as a release contract.
	lines[0] = strings.Replace(lines[0], `"vendor":"beacon"`, `"vendor":"asymptote"`, 1)
	v := run(t, lines, demoScenario(), presentSentinel(), nil)

	if !hasCheck(v, "invariant.schema_valid") {
		t.Errorf("expected invariant.schema_valid to fire:\n%s", v.Report())
	}
	if v.Outcome != Fail {
		t.Errorf("expected FAIL, got %s", v.Outcome)
	}
}

func TestPlantedSecretIsDetected(t *testing.T) {
	secret := "sk-ant-thisisnotarealkey-000111222"
	lines := goodLog()
	lines[0] = strings.Replace(lines[0], `"message":`, `"leaked":"`+secret+`","message":`, 1)
	v := run(t, lines, demoScenario(), presentSentinel(),
		map[string]string{"ANTHROPIC_API_KEY": secret})

	if !hasCheck(v, "invariant.no_secret_leak") {
		t.Errorf("expected the secret leak check to fire:\n%s", v.Report())
	}
	if v.Outcome != Fail {
		t.Errorf("expected FAIL, got %s", v.Outcome)
	}
}

// An empty secret must not be reported as clean. A naive substring search for "" matches
// every line; during M0 that produced a false "LEAKED" verdict, and the inverse mistake
// would produce false assurance.
func TestEmptySecretIsReportedAsUnverifiedNotClean(t *testing.T) {
	v := run(t, goodLog(), demoScenario(), presentSentinel(),
		map[string]string{"ANTHROPIC_API_KEY": ""})

	if !hasCheck(v, "invariant.no_secret_leak") {
		t.Fatalf("expected a warning that the check could not run:\n%s", v.Report())
	}
	for _, f := range v.Findings {
		if f.Check == "invariant.no_secret_leak" {
			if f.Severity != SevWarn {
				t.Errorf("expected warn severity for an unverifiable check, got %s", f.Severity)
			}
			if !strings.Contains(f.Summary, "vacuous") {
				t.Errorf("summary should say the check was vacuous, got %q", f.Summary)
			}
		}
	}
	// It must not fail the run either: nothing was proven wrong, just unproven.
	if v.Outcome == Fail {
		t.Errorf("an unverifiable secret check should not fail the run")
	}
}

// A provider-stored secret is the most secure credential path precisely because its value never
// reaches this process, which also means the leak check has nothing to search for. The resulting
// warning must name that cause: "value was empty" reads as a defect and would send someone
// looking for a bug that isn't there.
func TestWithheldSecretWarnsWithTheReasonAndDoesNotFail(t *testing.T) {
	log, err := ReadLog(writeLog(t, goodLog()))
	if err != nil {
		t.Fatalf("ReadLog: %v", err)
	}
	sc := demoScenario()
	v := Verdict{Scenario: sc.ID}
	Invariants(&v, log, Secrets{Withheld: map[string]string{
		"ANTHROPIC_API_KEY": `it is stored as provider secret "team-key" and never enters this process`,
	}})
	Expectations(&v, log, sc, canary, presentSentinel(), okSession())
	v.Resolve()

	if !hasCheck(v, "invariant.no_secret_leak") {
		t.Fatalf("a withheld credential must still produce a finding:\n%s", v.Report())
	}
	for _, f := range v.Findings {
		if f.Check != "invariant.no_secret_leak" {
			continue
		}
		if f.Severity != SevWarn {
			t.Errorf("severity = %s, want warn: nothing was proven wrong, just unproven", f.Severity)
		}
		if !strings.Contains(f.Summary, "team-key") {
			t.Errorf("summary should carry the supplied reason, got %q", f.Summary)
		}
		if strings.Contains(f.Summary, "was empty") {
			t.Errorf("a deliberately withheld value must not be described as empty: %q", f.Summary)
		}
	}
	// Choosing the most secure credential path must not fail the run.
	if v.Outcome != Pass {
		t.Errorf("outcome = %s, want pass:\n%s", v.Outcome, v.Report())
	}
}

// The sentinel gate is what separates a capture bug from a model that declined the task.
func TestAbsentSentinelIsInconclusiveNotFail(t *testing.T) {
	lines := goodLog()[:1] // only the prompt: no command was ever run
	v := run(t, lines, demoScenario(), Sentinel{Declared: true, Present: false, Probed: true, Detail: "__MISSING__"}, nil)

	if v.Outcome != Inconclusive {
		t.Fatalf("expected INCONCLUSIVE when the agent never acted, got %s:\n%s", v.Outcome, v.Report())
	}
	if len(v.Failures()) != 0 {
		t.Errorf("an inconclusive run must not report capture failures:\n%s", v.Report())
	}
	if !strings.Contains(v.Reason, "sentinel") {
		t.Errorf("reason should explain the sentinel gate, got %q", v.Reason)
	}
}

// Without a sentinel there is nothing to disambiguate with, so a missing event has to fail.
// Otherwise a scenario could silently never assert anything.
func TestMissingEventWithoutSentinelFails(t *testing.T) {
	sc := demoScenario()
	sc.Sentinel = ""
	lines := goodLog()[:1]
	v := run(t, lines, sc, Sentinel{}, nil)

	if v.Outcome != Fail {
		t.Fatalf("expected FAIL without a sentinel to excuse the absence, got %s", v.Outcome)
	}
}

// The matcher must model the writer's duplicate check (asymptoteobserve.ScreenEndpointLine), not an
// approximation of it.
//
// This test previously asserted the approximation: that any two identical events inside the 2s
// window collapse. That is wrong for the case every sandbox run actually produces. All events
// carry harness claude_code, and the real writer preserves same-harness repeats unless both
// share an equal non-empty tool call ID -- two adjacent calls can legitimately touch the same
// file or command. The old model under-counted legitimate repeats and could fail a min_count the
// writer would never have collapsed. Cursor Bugbot caught it; the test was wrong, not the fix.
func TestSameHarnessRepeatsSurviveWithoutMatchingCallIDs(t *testing.T) {
	base := goodLog()
	dup := strings.Replace(base[1], "18:00:01.000000000Z", "18:00:02.000000000Z", 1) // 1s apart, no call IDs

	sc := demoScenario()
	sc.Expect = []scenario.Expect{{
		Action: "command.executed", Fields: []string{"command.command"}, MinCount: 2,
		Why: "two adjacent Bash calls can legitimately run the same command",
	}}

	v := run(t, []string{base[0], base[1], dup}, sc, presentSentinel(), nil)
	if v.Outcome != Pass {
		t.Errorf("same-harness repeats without call IDs are preserved by the writer, so "+
			"min_count 2 must pass:\n%s", v.Report())
	}
}

// An equal, non-empty call ID reported by two capture paths is the one case one runtime's reports
// are one call: the writer keeps both lines, and the reader counts the first, so requiring two
// would be a guaranteed false failure. Each line's own event.id does not enter into it.
//
// No window applies to it, which is the whole point: a hook writes when the tool runs and the
// collector writes when its batch flushes, so the two reports of one call land further apart than
// any window worth having. Both distances are pinned here because the near one used to be the only
// one that collapsed.
func TestMatchingCallIDsCollapseAtAnyDistance(t *testing.T) {
	base := goodLog()
	withID := func(line, ts, method, id string) string {
		line = strings.Replace(line, "18:00:01.000000000Z", ts, 1)
		line = strings.Replace(line, `"event":{`, `"event":{"id":"evt-`+method+`-`+id+`",`, 1)
		line = strings.Replace(line, `"harness":{"name":"claude_code"}`, `"harness":{"name":"claude_code","collection_method":"`+method+`"}`, 1)
		return strings.Replace(line, `"tool":{"name":"Bash"}`,
			`"tool":{"name":"Bash"},"gen_ai":{"tool":{"call":{"id":"`+id+`"}}}`, 1)
	}
	first := withID(base[1], "18:00:01.000000000Z", "hook", "call-1")
	same := withID(base[1], "18:00:02.000000000Z", "otlp", "call-1")  // 1s apart, identical call id
	later := withID(base[1], "18:00:11.000000000Z", "otlp", "call-1") // 10s apart, outside the 2s window

	sc := demoScenario()
	sc.Expect = []scenario.Expect{{
		Action: "command.executed", Fields: []string{"command.command"}, MinCount: 2,
		Why: "pins the one case the reader really folds",
	}}

	within := run(t, []string{base[0], first, same}, sc, presentSentinel(), nil)
	if within.Outcome != Fail {
		t.Errorf("equal call IDs from two capture paths 1s apart are one call, so min_count 2 must "+
			"fail:\n%s", within.Report())
	}

	outside := run(t, []string{base[0], first, later}, sc, presentSentinel(), nil)
	if outside.Outcome != Fail {
		t.Errorf("equal call IDs are collapsed however far apart they are, so min_count 2 must "+
			"fail at 10s too:\n%s", outside.Report())
	}
}

// The hook and the collector describe one call in different words. The hook writes
// "Shell command executed"; the collector writes "Tool execution observed". The repeat key does
// not include the message, so the reader counts one -- and the verifier has to agree, or it counts
// two events for one call. It did not agree while it kept its own copy of the rule and keyed that
// copy on the message. Reported by Cursor Bugbot.
func TestOneCallDescribedInDifferentWordsCollapses(t *testing.T) {
	base := goodLog()
	withIDAndMessage := func(line, ts, method, message string) string {
		line = strings.Replace(line, "18:00:01.000000000Z", ts, 1)
		line = strings.Replace(line, `"event":{`, `"event":{"id":"evt-toolu_1",`, 1)
		line = strings.Replace(line, `"harness":{"name":"claude_code"}`, `"harness":{"name":"claude_code","collection_method":"`+method+`"}`, 1)
		line = strings.Replace(line, `"message":"claude_code.tool_result"`, `"message":"`+message+`"`, 1)
		return strings.Replace(line, `"tool":{"name":"Bash"}`,
			`"tool":{"name":"Bash"},"gen_ai":{"tool":{"call":{"id":"toolu_1"}}}`, 1)
	}
	hook := withIDAndMessage(base[1], "18:00:01.000000000Z", "hook", "Shell command executed")
	collector := withIDAndMessage(base[1], "18:00:07.000000000Z", "otlp", "Tool execution observed")

	sc := demoScenario()
	sc.Expect = []scenario.Expect{{
		Action: "command.executed", Fields: []string{"command.command"}, MinCount: 2,
		Why: "one call cannot be counted twice just because the two paths word it differently",
	}}

	v := run(t, []string{base[0], hook, collector}, sc, presentSentinel(), nil)
	if v.Outcome != Fail {
		t.Errorf("the two reports of one call share a call ID and must collapse to one, so "+
			"min_count 2 has to fail:\n%s", v.Report())
	}
}

// One MultiEdit touching two files is two edits under one call ID, and the verifier has to keep
// both: the writer's key includes the target, so different paths are different events however
// equal the call ID is.
//
// This is the guard on the previous test. Making an equal call ID sufficient on its own is the
// obvious way to fix a message-driven under-collapse, and it silently trades it for an
// over-collapse -- which is worse, because it fails a min_count the writer would have satisfied.
// Asking the writer instead of reordering a copy of its rules is what keeps both true at once.
func TestMultiEditToTwoFilesUnderOneCallIDKeepsBoth(t *testing.T) {
	base := goodLog()
	edit := func(path string) string {
		return `{"timestamp":"2026-08-02T18:00:01.000000000Z","vendor":"beacon","product":"endpoint-agent",` +
			`"schema_version":"1.0","event":{"kind":"agent_runtime","action":"file.modified",` +
			`"category":"file"},"severity":"info","endpoint":{"os":"linux","hostname":"sandbox"},` +
			`"harness":{"name":"claude_code"},"session":{"id":"s1"},"file":{"path":"` + path +
			`","operation":"modify"},"gen_ai":{"tool":{"call":{"id":"toolu_multi"}}},` +
			`"message":"File edit observed"}`
	}

	sc := demoScenario()
	sc.Expect = []scenario.Expect{{
		Action: "file.modified", Fields: []string{"file.path"}, MinCount: 2,
		Why: "one MultiEdit editing two files is two edits, not one",
	}}

	v := run(t, []string{base[0], edit("/repo/a.go"), edit("/repo/b.go")}, sc, presentSentinel(), nil)
	if v.Outcome != Pass {
		t.Errorf("two files edited under one call ID are two events and the writer keeps both, "+
			"so min_count 2 must pass:\n%s", v.Report())
	}
}

// Only a fixed set of actions is eligible for suppression at all. Treating others as
// collapsible would invent suppression the writer never performs.
func TestNonCandidateActionsAreNeverCollapsed(t *testing.T) {
	base := goodLog()
	// token.usage is not in the writer's dedupe set, so two 1s apart both count.
	dup := strings.Replace(base[2], "18:00:02.000000000Z", "18:00:03.000000000Z", 1)

	sc := demoScenario()
	sc.Expect = []scenario.Expect{{
		Action: "token.usage", MinCount: 2,
		Why: "token.usage is outside the writer's dedupe set",
	}}

	v := run(t, []string{base[0], base[2], dup}, sc, presentSentinel(), nil)
	if v.Outcome != Pass {
		t.Errorf("token.usage is not a dedupe candidate, so both must count:\n%s", v.Report())
	}
}

func TestOptionalExpectationWarnsButDoesNotFail(t *testing.T) {
	sc := demoScenario()
	sc.Expect = append(sc.Expect, scenario.Expect{
		Action: "approval.denied", Optional: true, Why: "known gap",
	})
	v := run(t, goodLog(), sc, presentSentinel(), nil)

	if v.Outcome != Pass {
		t.Fatalf("an optional expectation must not fail the run, got %s:\n%s", v.Outcome, v.Report())
	}
	var warned bool
	for _, f := range v.Findings {
		if f.Severity == SevWarn && strings.Contains(f.Check, "approval.denied") {
			warned = true
		}
	}
	if !warned {
		t.Errorf("optional expectation should still be recorded as a warning:\n%s", v.Report())
	}
}

func TestUnknownActionIsSurfaced(t *testing.T) {
	lines := goodLog()
	lines[2] = strings.Replace(lines[2], `"action":"token.usage"`, `"action":"token.usaeg"`, 1)
	v := run(t, lines, demoScenario(), presentSentinel(), nil)

	if !hasCheck(v, "invariant.known_actions") {
		t.Errorf("a typo'd action should be surfaced, since there is no enum to catch it:\n%s", v.Report())
	}
}

func TestOversizedEventFails(t *testing.T) {
	lines := goodLog()
	huge := strings.Repeat("x", MaxEventBytes+10)
	lines = append(lines, strings.Replace(lines[0], "sandbox", huge, 1))
	v := run(t, lines, demoScenario(), presentSentinel(), nil)

	if !hasCheck(v, "invariant.event_size") {
		t.Errorf("expected the size cap check to fire:\n%s", v.Report())
	}
}

func hasCheck(v Verdict, name string) bool {
	for _, f := range v.Findings {
		if f.Check == name {
			return true
		}
	}
	return false
}

// CompareFingerprints classifies PASS <-> FAIL directionally. The INCONCLUSIVE transitions, which
// must never read as directional, are pinned in fingerprint_inconclusive_test.go.
func TestOutcomeTransitionsBetweenPassAndFailAreDirectional(t *testing.T) {
	cases := []struct {
		before, after Outcome
		bucket        string
	}{
		{Pass, Fail, "regression"},
		{Fail, Pass, "improvement"},
	}
	for _, c := range cases {
		d := CompareFingerprints(
			Fingerprint{Outcome: c.before}, Fingerprint{Outcome: c.after})
		got := "none"
		switch {
		case len(d.Regressions) > 0:
			got = "regression"
		case len(d.Improvements) > 0:
			got = "improvement"
		case len(d.Neutral) > 0:
			got = "neutral"
		}
		if got != c.bucket {
			t.Errorf("%s -> %s classified as %s, want %s", c.before, c.after, got, c.bucket)
		}
	}
}

// Resolve used to return early on INCONCLUSIVE, so an inactive agent suppressed every hard
// failure reported alongside it -- a leaked credential, a corrupt line, a host escape, an argv
// disclosure. Those are invariants and safety properties: they do not depend on the agent having
// done the work, so an idle agent is no reason to stop reporting them. Cursor Bugbot flagged this
// as High, and it is the worst class of bug this tool can have: a suppressed security finding.
func TestInconclusiveDoesNotMaskHardFailures(t *testing.T) {
	for _, name := range []string{
		"invariant.no_secret_leak",
		"invariant.jsonl_parseable",
		"safety.host_untouched",
		"safety.secret_not_in_argv",
	} {
		v := Verdict{Outcome: Inconclusive}
		v.Add(Finding{Check: name, Severity: SevFail, Summary: "something is genuinely wrong"})
		v.Resolve()

		if v.Outcome != Fail {
			t.Errorf("%s at fail severity must produce FAIL even when inconclusive, got %s",
				name, v.Outcome)
		}
	}
}

// A bare INCONCLUSIVE with nothing actually wrong must stay inconclusive and keep its reason, or
// the fix above would have turned every idle-agent run into a false Beacon bug report; the retry
// advice is correct there.
func TestInconclusiveSurvivesWhenNothingFailed(t *testing.T) {
	const reason = "sentinel absent: the agent did not perform the requested work"
	v := Verdict{Outcome: Inconclusive, Reason: reason}
	v.Add(Finding{Check: "sentinel.agent_acted", Severity: SevInfo, Summary: "not found"})
	v.Add(Finding{Check: "invariant.timestamp_order", Severity: SevWarn, Summary: "some drift"})
	v.Resolve()

	if v.Outcome != Inconclusive || v.Reason != reason {
		t.Errorf("got %s / %q, want inconclusive with its reason: info and warn findings are not failures",
			v.Outcome, v.Reason)
	}
}

// hostguard.Diff.Describe always returns a non-empty string, so an empty HostChanged can only
// mean the comparison never ran. Safety previously said nothing in that case, reporting an unrun
// check as a passing one -- the same mistake the argv branch already avoided, which is the
// inconsistency Cursor Bugbot spotted.
func TestUnrecordedHostComparisonWarnsRatherThanReadingClean(t *testing.T) {
	var v Verdict
	Safety(&v, HostSafety{HostChanged: "", ArgvCheckRan: true})

	var found *Finding
	for i := range v.Findings {
		if v.Findings[i].Check == "safety.host_untouched" {
			found = &v.Findings[i]
		}
	}
	if found == nil {
		t.Fatalf("an unrecorded host comparison must produce a finding:\n%s", v.Report())
	}
	if found.Severity != SevWarn {
		t.Errorf("severity = %s, want warn: unproven, not failed", found.Severity)
	}
	if !strings.Contains(found.Summary, "unverified") {
		t.Errorf("summary should say unverified, got %q", found.Summary)
	}
}

// strings.Contains(x, "") is true for every x, so an empty canary would make every marker
// expectation pass vacuously. Offline verify reads the canary from meta.json where it can be
// missing or cleared, so this is reachable in practice -- and it is the exact inverse of the
// empty-secret case this tool already refuses to call clean. Cursor Bugbot flagged it as High.
func TestEmptyCanaryCannotSatisfyAMarkerExpectation(t *testing.T) {
	sc := demoScenario()
	sc.Expect = []scenario.Expect{{
		Action: "command.executed", Contains: []string{"{{canary}}"},
		Why: "the marker is the whole point of the check",
	}}

	log, err := ReadLog(writeLog(t, goodLog()))
	if err != nil {
		t.Fatal(err)
	}
	v := Verdict{Scenario: sc.ID}
	Expectations(&v, log, sc, "", presentSentinel(), okSession()) // empty canary
	v.Resolve()

	if v.Outcome != Fail {
		t.Fatalf("an unmatchable marker must fail, not pass vacuously:\n%s", v.Report())
	}
	if !strings.Contains(v.Report(), "empty marker") {
		t.Errorf("the finding should name the cause, got:\n%s", v.Report())
	}
}

// Host escape and credential-in-argv come from run metadata, not from the log, so they must be
// reported even when the log cannot be read. A collection problem is the weakest reason imaginable
// to stop reporting the strongest findings. Cursor Bugbot flagged the masking as High.
func TestSafetyFindingsAreIndependentOfTheLog(t *testing.T) {
	// A leaked credential and a clobbered host, with no log at all.
	var v Verdict
	Safety(&v, HostSafety{
		HostChanged:  "modified: /Users/dev/.beacon/endpoint",
		SecretInArgv: true,
		ArgvCheckRan: true,
	})
	v.Resolve()

	if v.Outcome != Fail {
		t.Fatalf("host escape plus argv disclosure must fail, got %s", v.Outcome)
	}
	for _, want := range []string{"safety.host_untouched", "safety.secret_not_in_argv"} {
		if !hasCheck(v, want) {
			t.Errorf("%s must be reported without any log:\n%s", want, v.Report())
		}
	}
}

// Overriding INCONCLUSIVE to FAIL has to take its reason with it. Leaving "the agent did not
// perform the requested work" on a FAIL misattributes the failure to an idle model when something
// independent actually broke, sending a reader off to retry instead of to the finding.
func TestOverriddenInconclusiveDoesNotKeepItsReason(t *testing.T) {
	v := Verdict{
		Outcome: Inconclusive,
		Reason:  "sentinel absent: the agent did not perform the requested work, so capture cannot be judged",
	}
	v.Add(Finding{Check: "invariant.jsonl_parseable", Severity: SevFail, Summary: "corrupt line"})
	v.Resolve()

	if v.Outcome != Fail {
		t.Fatalf("outcome = %s, want fail", v.Outcome)
	}
	if strings.Contains(v.Reason, "capture cannot be judged") {
		t.Errorf("the inconclusive reason must not survive onto a FAIL: %q", v.Reason)
	}
	if !strings.Contains(v.Reason, "do not") {
		t.Errorf("the reason should warn against dismissing this as a retry, got %q", v.Reason)
	}
}

// An unreadable sentinel is not evidence the agent was idle. The probe used to discard its exec
// error, so a failed guest exec produced empty stdout, "__MISSING__" never appeared, and the run
// was reported INCONCLUSIVE -- telling the reader to retry when the real problem was
// infrastructure, and quietly excusing any missing event. Cursor Bugbot flagged it as High, noting
// the argv path in the same function already required a successful exec.
func TestUnreadableSentinelIsNotTreatedAsAnIdleAgent(t *testing.T) {
	sc := demoScenario()
	// The log is missing the command event the scenario requires.
	v := run(t, goodLog()[:1], sc, Sentinel{Declared: true, Probed: false}, nil)

	if v.Outcome == Inconclusive {
		t.Errorf("a failed probe must not claim the agent was idle:\n%s", v.Report())
	}
	if v.Outcome != Fail {
		t.Fatalf("without sentinel evidence a missing event cannot be excused, got %s:\n%s",
			v.Outcome, v.Report())
	}
	report := v.Report()
	if !strings.Contains(report, "could not be read") {
		t.Errorf("the verdict should say the probe failed:\n%s", report)
	}
	if !strings.Contains(report, "unverified") {
		t.Errorf("the finding should read as unverified rather than absent:\n%s", report)
	}
}

// SessionOK is collected specifically to separate an agent/auth failure from a capture gap, and the
// claude-out.json path fix exists to keep that signal accurate -- but judge never read it. On the
// sentinel-less scenarios (s01-hello, s07-denied-tool) a dead session therefore produced expectation
// failures that read as Beacon capture bugs, which is the exact ambiguity the sentinel removes
// elsewhere. Cursor Bugbot flagged it.
func TestFailedSessionWithoutASentinelIsInconclusiveNotFail(t *testing.T) {
	sc := demoScenario()
	sc.Sentinel = "" // s01/s07 shape: nothing left behind to check
	log, err := ReadLog(writeLog(t, goodLog()[:1]))
	if err != nil {
		t.Fatal(err)
	}
	v := Verdict{Scenario: sc.ID}
	Expectations(&v, log, sc, canary, Sentinel{}, Session{Known: true, OK: false})
	v.Resolve()

	if v.Outcome != Inconclusive {
		t.Fatalf("a dead session with no sentinel must be inconclusive, got %s:\n%s",
			v.Outcome, v.Report())
	}
	if !strings.Contains(v.Reason, "agent session itself failed") {
		t.Errorf("the reason should blame the session, not capture: %q", v.Reason)
	}
}

// An unreadable session result says nothing, so it must warn rather than excuse or blame.
func TestUnknownSessionResultWarnsWithoutExcusing(t *testing.T) {
	sc := demoScenario()
	sc.Sentinel = ""
	log, err := ReadLog(writeLog(t, goodLog()[:1]))
	if err != nil {
		t.Fatal(err)
	}
	v := Verdict{Scenario: sc.ID}
	Expectations(&v, log, sc, canary, Sentinel{}, Session{Known: false})
	v.Resolve()

	if v.Outcome != Fail {
		t.Errorf("an unknown session result must not excuse a missing event, got %s", v.Outcome)
	}
	if !strings.Contains(v.Report(), "unverified") {
		t.Errorf("the verdict should record that the session result was unreadable:\n%s", v.Report())
	}
}

// The timestamp bookkeeping tracks the latest timestamp per session and reports only large
// backwards jumps. A reviewer read the original `else if` as a compile error, so the restructured
// form is pinned by behavior rather than by shape: the first event of a session must be recorded,
// ordinary forward progress must not warn, and only a jump beyond the tolerance must.
func TestTimestampOrderOnlyWarnsOnLargeRegressions(t *testing.T) {
	at := func(ts string) string {
		return `{"timestamp":"` + ts + `","vendor":"beacon","product":"endpoint-agent",` +
			`"schema_version":"1.0","event":{"kind":"agent_runtime","action":"session.activity",` +
			`"category":"session"},"severity":"info","endpoint":{"os":"linux","hostname":"s"},` +
			`"harness":{"name":"claude_code"},"session":{"id":"s1"},"message":"m"}`
	}
	sc := demoScenario()
	sc.Sentinel = ""
	sc.Expect = []scenario.Expect{{Action: "session.activity", Why: "baseline"}}

	// Forward progress, plus a 1s hiccup well inside the 5s tolerance.
	fine := run(t, []string{at("2026-08-02T18:00:00.000000000Z"), at("2026-08-02T18:00:10.000000000Z"),
		at("2026-08-02T18:00:09.000000000Z")}, sc, Sentinel{}, nil)
	if hasCheck(fine, "invariant.timestamp_order") {
		t.Errorf("a 1s hiccup is inside the tolerance and must not warn:\n%s", fine.Report())
	}

	// A 30s backwards jump is outside it.
	regressed := run(t, []string{at("2026-08-02T18:00:00.000000000Z"), at("2026-08-02T18:01:00.000000000Z"),
		at("2026-08-02T18:00:30.000000000Z")}, sc, Sentinel{}, nil)
	if !hasCheck(regressed, "invariant.timestamp_order") {
		t.Errorf("a 30s backwards jump must warn:\n%s", regressed.Report())
	}
	// A warning only, never a failure: batching makes modest disorder normal.
	if regressed.Outcome == Fail {
		t.Errorf("timestamp disorder is a warning, not a failure:\n%s", regressed.Report())
	}
}

// A flaky service probe must warn, not fail. Treating it as a host escape would manufacture the
// most serious finding this tool has out of a tooling hiccup; staying silent would claim a clean
// bill of health the guard did not earn.
func TestPartiallyVerifiedHostWarnsRatherThanFailing(t *testing.T) {
	var v Verdict
	Safety(&v, HostSafety{HostChanged: hostguard.PartialDescription, ArgvCheckRan: true})
	v.Resolve()

	if v.Outcome == Fail {
		t.Errorf("an unavailable service probe is not a host escape:\n%s", v.Report())
	}
	if !hasCheck(v, "safety.host_untouched") {
		t.Errorf("the partial verification must still be reported:\n%s", v.Report())
	}
	if !strings.Contains(v.Report(), "unverified") {
		t.Errorf("the finding should read as unverified:\n%s", v.Report())
	}
}

// One runtime's two capture paths -- the hook and the OTLP export -- both report the same Bash
// call, each line with an event.id of its own. Writers keep both lines; the verifier must still
// count the call once, as it did when the writer dropped the second, and still check the second
// line as written: a secret in it is a leak whatever it repeats.
func TestCapturePathRepeatCountsOnceAndIsStillChecked(t *testing.T) {
	const secret = "sk-ant-repeat-secret"
	call := func(id, method, ts, message string) string {
		return `{"timestamp":"` + ts + `","vendor":"beacon","product":"endpoint-agent","schema_version":"1.0","event":{"id":"` + id + `","kind":"agent_runtime","action":"command.executed","category":"command"},"severity":"info","endpoint":{"os":"linux","hostname":"sandbox"},"harness":{"name":"claude_code","collection_method":"` + method + `"},"session":{"id":"s1"},"tool":{"name":"Bash"},"gen_ai":{"tool":{"call":{"id":"toolu_1"}}},"command":{"command":"echo ` + canary + `"},"message":"` + message + `"}`
	}
	lines := []string{
		goodLog()[0],
		call("evt-hook-1", "hook", "2026-08-02T18:00:01.000000000Z", "claude_code.hook.PostToolUse"),
		call("evt-otlp-1", "otlp", "2026-08-02T18:00:01.500000000Z", "claude_code.tool_result "+secret),
		goodLog()[2],
	}
	log, err := ReadLog(writeLog(t, lines))
	if err != nil {
		t.Fatalf("ReadLog: %v", err)
	}
	if len(log.Events) != len(lines) || !log.Events[2].Repeat {
		t.Fatalf("every line must be read and the OTLP line marked a repeat: %+v", log.Events)
	}
	if got := log.ActionHistogram()["command.executed"]; got != 1 {
		t.Fatalf("command.executed counted %d times, want 1", got)
	}
	if got := log.EventCount(); got != 3 {
		t.Errorf("EventCount = %d, want 3", got)
	}
	if got := log.HarnessNames()["claude_code"]; got != 3 {
		t.Errorf("claude_code reports = %d, want 3", got)
	}
	if v := run(t, lines, demoScenario(), presentSentinel(), nil); v.Outcome != Pass {
		t.Errorf("expected PASS, got %s:\n%s", v.Outcome, v.Report())
	}
	if v := run(t, lines, demoScenario(), presentSentinel(), map[string]string{"ANTHROPIC_API_KEY": secret}); !hasCheck(v, "invariant.no_secret_leak") || v.Outcome != Fail {
		t.Errorf("a secret in a repeat line must fail the leak check, got %s:\n%s", v.Outcome, v.Report())
	}
}

// methods asks what the writer kept and max_count what readers count, so each must fail on its
// own damage: a path's report missing from the log, and another path's report counted again.
func TestCapturePathExpectationsFailOnTheirOwnDamage(t *testing.T) {
	call := func(id, method, session string) string {
		return `{"timestamp":"2026-08-02T18:00:01.000000000Z","vendor":"beacon","product":"endpoint-agent","schema_version":"1.0","event":{"id":"` + id + `","kind":"agent_runtime","action":"command.executed","category":"command"},"severity":"info","endpoint":{"os":"linux","hostname":"sandbox"},"harness":{"name":"claude_code","collection_method":"` + method + `"},"session":{"id":"` + session + `"},"tool":{"name":"Bash"},"gen_ai":{"tool":{"call":{"id":"toolu_1"}}},"command":{"command":"echo ` + canary + `"}}`
	}
	sc := demoScenario()
	sc.Install = &scenario.Install{SyncSessions: true}
	sc.Expect = []scenario.Expect{
		{Action: "command.executed", Contains: []string{"{{canary}}"}, Methods: []string{"hook", "otlp", "poll"}},
		{Action: "command.executed", Contains: []string{"{{canary}}"}, MaxCount: 1},
	}
	whole := []string{call("e-hook", "hook", "s1"), call("e-otlp", "otlp", "s1"), call("e-sync", "poll", "s1")}
	if v := run(t, whole, sc, presentSentinel(), nil); v.Outcome != Pass {
		t.Fatalf("every path's report, counted once: expected PASS, got %s:\n%s", v.Outcome, v.Report())
	}
	if v := run(t, whole[:2], sc, presentSentinel(), nil); v.Outcome != Fail || !hasCheck(v, "expect[0].command.executed.methods") {
		t.Errorf("a missing transcript report must fail methods, got %s:\n%s", v.Outcome, v.Report())
	}
	apart := []string{whole[0], call("e-otlp", "otlp", "s2"), whole[2]}
	if v := run(t, apart, sc, presentSentinel(), nil); v.Outcome != Fail || !hasCheck(v, "expect[1].command.executed.max_count") {
		t.Errorf("a report counted twice must fail max_count, got %s:\n%s", v.Outcome, v.Report())
	}
}
