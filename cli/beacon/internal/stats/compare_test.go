package stats

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
)

func TestCompareThreeHarnessesRepositoryWindowAndMissingData(t *testing.T) {
	period := Period{Start: time.Date(2026, 11, 12, 0, 0, 0, 0, time.UTC), End: time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC)}
	exit0, exit2 := 0, 2
	var events []schema.Event
	// Five Claude sessions make the column the one non-low-confidence sample. The working
	// directory, rather than repository, proves subdirectory matching.
	for i := 0; i < 5; i++ {
		id := string(rune('a' + i))
		prompt := fixtureEvent("2026-12-01T01:00:00Z", id, "claude", "/unrelated", "prompt.submitted", "prompt", nil, nil)
		prompt.Session.WorkingDirectory = "/work/repo/subdir"
		events = append(events, prompt)
	}
	events = append(events,
		// Later events may omit both path fields; the earlier session match still scopes them in.
		usageEvent("2026-12-01T02:00:00Z", "a", "claude_code", "", 100, 20, 80, 20),
		fixtureEvent("2026-12-01T03:00:00Z", "a", "claude_code", "", "command.executed", "command", &exit0, nil),
		commitEvent("2026-12-01T04:00:00Z", "a", "claude_code", "/work/repo", "sha-a"),
		fixtureEvent("2026-12-02T01:00:00Z", "codex", "codex", "/work/repo", "prompt.submitted", "prompt", nil, nil),
		usageEvent("2026-12-02T02:00:00Z", "codex", "codex_cli", "/work/repo", 50, 10, 0, 0),
		fixtureEvent("2026-12-02T03:00:00Z", "codex", "codex_cli", "/work/repo", "command.executed", "command", &exit2, nil),
		fixtureEvent("2026-12-03T01:00:00Z", "cursor", "cursor", "/work/repo", "prompt.submitted", "prompt", nil, nil),
		// Cursor has no token usage and no terminal tool result: both rates must be null, not zero.
		fixtureEvent("2026-12-03T02:00:00Z", "cursor", "cursor", "/work/repo", "tool.invoked", "tool", nil, nil),
		// Sibling-prefix, other-repository, outside-window, and invalid-timestamp events are excluded.
		fixtureEvent("2026-12-04T01:00:00Z", "sibling", "cursor", "/work/repo2", "prompt.submitted", "prompt", nil, nil),
		fixtureEvent("2026-12-04T01:00:00Z", "other", "cursor", "/work/other", "prompt.submitted", "prompt", nil, nil),
		usageEvent("2026-10-01T01:00:00Z", "old", "cursor", "/work/repo", 10, 1, 0, 0),
		fixtureEvent("", "missing-time", "cursor", "/work/repo", "prompt.submitted", "prompt", nil, nil),
	)

	report := Compare(events, CompareOptions{Repository: "/work/repo/", Period: period, GeneratedAt: period.End})
	if len(report.Harnesses) != 3 {
		t.Fatalf("harnesses = %#v", report.Harnesses)
	}
	rows := map[string]HarnessCompare{}
	for _, row := range report.Harnesses {
		rows[row.Harness] = row
	}
	claude := rows["claude_code"]
	if claude.Sessions != 5 || claude.LowConfidence || claude.MedianTurnsPerSession == nil || *claude.MedianTurnsPerSession != 1 {
		t.Fatalf("claude = %#v", claude)
	}
	if claude.ToolFailureRate == nil || *claude.ToolFailureRate != 0 || claude.CacheHitRate == nil || math.Abs(*claude.CacheHitRate-.4) > 1e-9 {
		t.Fatalf("claude reliability/cache = %#v", claude)
	}
	if claude.CommitsLinkedPerSession == nil || math.Abs(*claude.CommitsLinkedPerSession-.2) > 1e-9 {
		t.Fatalf("claude commits/session = %v", claude.CommitsLinkedPerSession)
	}
	if codex := rows["codex_cli"]; codex.Sessions != 1 || !codex.LowConfidence || codex.ToolFailureRate == nil || *codex.ToolFailureRate != 1 {
		t.Fatalf("codex = %#v", codex)
	}
	cursor := rows["cursor"]
	if cursor.Sessions != 1 || cursor.ToolFailureRate != nil || cursor.CacheHitRate != nil || cursor.MedianSpendPerSessionUSD != nil || cursor.P90SpendPerSessionUSD != nil {
		t.Fatalf("cursor missing data was turned into a number: %#v", cursor)
	}
	if !strings.Contains(cursor.ToolResultsUnavailableReason, "no terminal tool results") || !strings.Contains(cursor.SpendUnavailableReason, "does not expose token usage") {
		t.Fatalf("cursor reasons = %#v", cursor)
	}

	data, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"tool_failure_rate":null`) || !strings.Contains(string(data), `"cache_hit_rate":null`) {
		t.Fatalf("JSON missing nulls: %s", data)
	}
}

func TestCompareTestsPassedAfterLastEdit(t *testing.T) {
	period := Period{Start: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), End: time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)}
	repo := t.TempDir()
	exit0, exit1 := 0, 1
	write := func(at, session, harness string) schema.Event {
		event := fixtureEvent(at, session, harness, "", "file.modified", "file", nil, nil)
		event.Session.WorkingDirectory = repo
		event.File = &schema.FileInfo{Path: filepath.Join(repo, "main.go"), Operation: "modify"}
		return event
	}
	test := func(at, session, harness, line string, exit *int) schema.Event {
		event := fixtureEvent(at, session, harness, "", "command.executed", "command", nil, nil)
		event.Session.WorkingDirectory = repo
		event.Command = &schema.CommandInfo{Command: line, ExitCode: exit}
		return event
	}
	claudeFailure := test("2026-12-01T08:01:00Z", "claude-fail", "claude_code", "go test ./...", &exit1)
	claudeFailure.Event.Action = "tool.failed"
	events := []schema.Event{
		write("2026-12-01T01:00:00Z", "pass", "codex_cli"),
		test("2026-12-01T01:01:00Z", "pass", "codex_cli", "go test ./...", &exit0),
		// The last test after the last edit decides; an earlier pass does not.
		test("2026-12-01T02:00:00Z", "fail", "codex_cli", "go test ./...", &exit0),
		write("2026-12-01T02:01:00Z", "fail", "codex_cli"),
		test("2026-12-01T02:02:00Z", "fail", "codex_cli", "go test ./...", &exit1),
		// An edit with no later test is not judged, so it does not count as a failure.
		test("2026-12-01T03:00:00Z", "no-test", "codex_cli", "go test ./...", &exit0),
		write("2026-12-01T03:01:00Z", "no-test", "codex_cli"),
		write("2026-12-01T04:00:00Z", "opencode", "opencode"),
		test("2026-12-01T03:59:00Z", "opencode", "opencode", "git status", &exit0),
		test("2026-12-01T04:01:00Z", "opencode", "opencode", "just verify", &exit1),
		// Cursor reports no exit code, so its test run cannot be judged: n/a, not 0%.
		write("2026-12-01T05:00:00Z", "cursor", "cursor"),
		test("2026-12-01T05:01:00Z", "cursor", "cursor", "go test ./...", nil),
		write("2026-12-01T06:00:00Z", "gemini", "gemini_cli"),
		// Claude Code reports an exit code only for a failed command.
		write("2026-12-01T07:00:00Z", "claude-pass", "claude_code"),
		test("2026-12-01T07:01:00Z", "claude-pass", "claude_code", "go test ./...", nil),
		write("2026-12-01T08:00:00Z", "claude-fail", "claude_code"),
		claudeFailure,
	}

	report := Compare(events, CompareOptions{Repository: repo, Period: period, TestCommands: []string{"just verify"}})
	rows := map[string]HarnessCompare{}
	for _, row := range report.Harnesses {
		rows[row.Harness] = row
	}
	codex := rows["codex_cli"]
	if codex.TestsPassedAfterLastEditRate == nil || *codex.TestsPassedAfterLastEditRate != .5 || codex.TestsSamples != 2 || !codex.TestsLowConfidence || codex.TestsUnavailableReason != "" {
		t.Fatalf("codex tests passed = %#v", codex)
	}
	if opencode := rows["opencode"]; opencode.TestsPassedAfterLastEditRate == nil || *opencode.TestsPassedAfterLastEditRate != 0 || opencode.TestsSamples != 1 {
		t.Fatalf("opencode custom test command failure = %#v", opencode)
	}
	claude := rows["claude_code"]
	if claude.TestsPassedAfterLastEditRate != nil || claude.TestsSamples != 0 || claude.TestsUnavailableReason != "runtime recorded no exit code 0, so passing tests cannot be counted" {
		t.Fatalf("claude with failure-only exit codes = %#v", claude)
	}
	cursor := rows["cursor"]
	if cursor.TestsPassedAfterLastEditRate != nil || cursor.TestsSamples != 0 || !strings.Contains(cursor.TestsUnavailableReason, "no exit code") {
		t.Fatalf("cursor without exit codes = %#v", cursor)
	}
	if gemini := rows["gemini_cli"]; gemini.TestsPassedAfterLastEditRate != nil || gemini.TestsUnavailableReason != "no test command ran after the last edit" {
		t.Fatalf("gemini without tests = %#v", gemini)
	}

	var text strings.Builder
	RenderCompareText(&text, report)
	if !strings.Contains(text.String(), "50.0%*") || !strings.Contains(text.String(), "cursor tests passed after last edit: n/a, runtime recorded no exit code") {
		t.Fatalf("text tests row:\n%s", text.String())
	}
	var markdown strings.Builder
	RenderCompareMarkdown(&markdown, report)
	if !strings.Contains(markdown.String(), "| Tests passed after last edit | n/a | 50.0%\\* | n/a | n/a | 0.0%\\* |") {
		t.Fatalf("Markdown tests row:\n%s", markdown.String())
	}
}

func TestCompareTestOutputRedirectIsNotAnEdit(t *testing.T) {
	period := Period{Start: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), End: time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)}
	repo := t.TempDir()
	exit0 := 0
	write := fixtureEvent("2026-12-01T01:00:00Z", "s", "codex_cli", "", "file.modified", "file", nil, nil)
	write.Session.WorkingDirectory = repo
	write.File = &schema.FileInfo{Path: filepath.Join(repo, "main.go"), Operation: "modify"}
	test := fixtureEvent("2026-12-01T01:01:00Z", "s", "codex_cli", "", "command.executed", "command", nil, nil)
	test.Session.WorkingDirectory = repo
	test.Command = &schema.CommandInfo{Command: "go test ./... > test.log", ExitCode: &exit0}

	report := Compare([]schema.Event{write, test}, CompareOptions{Repository: repo, Period: period})
	if len(report.Harnesses) != 1 {
		t.Fatalf("harnesses = %#v", report.Harnesses)
	}
	if row := report.Harnesses[0]; row.TestsPassedAfterLastEditRate == nil || *row.TestsPassedAfterLastEditRate != 1 || row.TestsSamples != 1 {
		t.Fatalf("test output redirect counted as an edit = %#v", row)
	}
}

func TestCompareSessionIdentityIncludesHarness(t *testing.T) {
	period := Period{Start: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), End: time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)}
	events := []schema.Event{
		fixtureEvent("2026-12-01T01:00:00Z", "same", "claude_code", "/repo", "prompt.submitted", "prompt", nil, nil),
		fixtureEvent("2026-12-01T01:00:00Z", "same", "cursor", "/repo", "prompt.submitted", "prompt", nil, nil),
	}
	report := Compare(events, CompareOptions{Repository: "/repo", Period: period})
	if len(report.Harnesses) != 2 || report.Harnesses[0].Sessions != 1 || report.Harnesses[1].Sessions != 1 {
		t.Fatalf("same id across harnesses merged: %#v", report.Harnesses)
	}
}

func TestCompareSessionIdentityMatchesTokenCaseInsensitively(t *testing.T) {
	period := Period{Start: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), End: time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)}
	events := []schema.Event{
		fixtureEvent("2026-12-01T01:00:00Z", "ABC", "claude_code", "/repo", "prompt.submitted", "prompt", nil, nil),
		usageEvent("2026-12-01T01:01:00Z", "abc", "claude_code", "/repo", 100, 10, 0, 0),
	}
	report := Compare(events, CompareOptions{Repository: "/repo", Period: period})
	if len(report.Harnesses) != 1 || report.Harnesses[0].Sessions != 1 || report.Harnesses[0].SpendSamples != 1 {
		t.Fatalf("case-insensitive session join = %#v", report.Harnesses)
	}
}

func TestCompareCountsTerminalToolResultsOnceAndErrorsFail(t *testing.T) {
	period := Period{Start: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), End: time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)}
	invoked := fixtureEvent("2026-12-01T01:00:00Z", "s1", "claude_code", "/repo", "tool.invoked", "tool", nil, nil)
	setToolCallID(&invoked, "call-1")
	result := fixtureEvent("2026-12-01T01:00:01Z", "s1", "claude_code", "", "tool.completed", "tool", nil, nil)
	setToolCallID(&result, "call-1")
	result.Error = &schema.ErrorInfo{Type: "tool_execution_failed"}
	report := Compare([]schema.Event{invoked, result}, CompareOptions{Repository: "/repo", Period: period})
	if len(report.Harnesses) != 1 || report.Harnesses[0].ToolFailureRate == nil || *report.Harnesses[0].ToolFailureRate != 1 {
		t.Fatalf("invocation and errored terminal result = %#v", report.Harnesses)
	}
}

func TestCompareCountsOneTurnAcrossCapturePaths(t *testing.T) {
	period := Period{Start: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), End: time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)}
	var events []schema.Event
	for i := 0; i < 5; i++ {
		id := string(rune('a' + i))
		for _, method := range []string{schema.CollectionMethodHook, schema.CollectionMethodPoll} {
			event := fixtureEvent("2026-12-01T01:00:00Z", "s1", "claude_code", "/repo", "prompt.submitted", "prompt", nil, nil)
			event.Harness.CollectionMethod = method
			event.Prompt = &schema.PromptInfo{ID: id, Text: "prompt " + id}
			events = append(events, event)
		}
	}
	repeated := fixtureEvent("2026-12-01T02:00:00Z", "s1", "claude_code", "/repo", "prompt.submitted", "prompt", nil, nil)
	repeated.Event.Repeat = true
	events = append(events, repeated)

	report := Compare(events, CompareOptions{Repository: "/repo", Period: period})
	if got := report.Harnesses[0].MedianTurnsPerSession; got == nil || *got != 5 {
		t.Fatalf("turns = %v, want 5", got)
	}
}

func TestCompareSpendMarksPartialAndNamesUnpricedOnlyUsage(t *testing.T) {
	period := Period{Start: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), End: time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)}
	priced := usageEvent("2026-12-01T01:00:00Z", "mixed", "claude_code", "/repo", 100, 10, 0, 0)
	unpricedMixed := usageEvent("2026-12-01T01:01:00Z", "mixed", "claude_code", "/repo", 100, 10, 0, 0)
	unpricedMixed.Model = "model-without-a-price"
	unpricedOnly := usageEvent("2026-12-01T02:00:00Z", "unknown", "cursor", "/repo", 100, 10, 0, 0)
	unpricedOnly.Model = "another-model-without-a-price"
	report := Compare([]schema.Event{
		fixtureEvent("2026-12-01T00:59:00Z", "mixed", "claude_code", "/repo", "prompt.submitted", "prompt", nil, nil),
		priced,
		unpricedMixed,
		fixtureEvent("2026-12-01T01:59:00Z", "unknown", "cursor", "/repo", "prompt.submitted", "prompt", nil, nil),
		unpricedOnly,
	}, CompareOptions{Repository: "/repo", Period: period})
	rows := map[string]HarnessCompare{}
	for _, row := range report.Harnesses {
		rows[row.Harness] = row
	}
	if row := rows["claude_code"]; row.MedianSpendPerSessionUSD == nil || !row.SpendPartial || row.SpendSamples != 1 || !row.SpendLowConfidence {
		t.Fatalf("mixed spend = %#v", row)
	}
	if row := rows["cursor"]; row.MedianSpendPerSessionUSD != nil || row.SpendUnavailableReason != "unpriced model" {
		t.Fatalf("unpriced spend = %#v", row)
	}
	var text strings.Builder
	RenderCompareText(&text, report)
	if !strings.Contains(text.String(), "‡") || !strings.Contains(text.String(), "includes unpriced usage") {
		t.Fatalf("partial spend was not explained:\n%s", text.String())
	}
}

func TestCompareDeduplicatesFamilySessionTokenCopies(t *testing.T) {
	period := Period{Start: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), End: time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)}
	live := usageEvent("2026-12-01T01:00:00Z", "shared", "codex_cli", "/repo", 100, 10, 0, 0)
	live.Harness.CollectionMethod = schema.CollectionMethodHook
	pollCopy := usageEvent("2026-12-01T01:00:00Z", "shared", "codex_desktop", "", 100, 10, 0, 0)
	pollCopy.Harness.CollectionMethod = schema.CollectionMethodPoll
	unrelated := usageEvent("2026-12-01T02:00:00Z", "desktop-only", "codex_desktop", "/repo", 100, 10, 0, 0)
	unrelated.Harness.CollectionMethod = schema.CollectionMethodPoll
	events := []schema.Event{
		fixtureEvent("2026-12-01T00:59:00Z", "shared", "codex_cli", "/repo", "prompt.submitted", "prompt", nil, nil),
		live,
		pollCopy,
		unrelated,
	}

	report := Compare(events, CompareOptions{Repository: "/repo", Period: period})
	statsReport := Aggregate([]schema.Event{live, pollCopy}, Options{Period: period})
	rows := map[string]HarnessCompare{}
	for _, row := range report.Harnesses {
		rows[row.Harness] = row
	}
	cli := rows["codex_cli"]
	if cli.SpendSamples != 1 || cli.MedianSpendPerSessionUSD == nil {
		t.Fatalf("codex_cli spend = %#v", cli)
	}
	if len(report.Harnesses) != 1 {
		t.Fatalf("token-only usage created a harness column: %#v", report.Harnesses)
	}
	if math.Abs(*cli.MedianSpendPerSessionUSD-statsReport.Current.Tokens.EffectiveSpendUSD) > 1e-12 {
		t.Fatalf("compare spend = %v, beacon stats spend = %v", *cli.MedianSpendPerSessionUSD, statsReport.Current.Tokens.EffectiveSpendUSD)
	}
	if _, err := json.Marshal(report); err != nil {
		t.Fatalf("marshal report with family poll copy: %v", err)
	}
}

func TestCompareDoesNotMarkPricedSamplesPartialForSeparateUnpricedSession(t *testing.T) {
	period := Period{Start: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), End: time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)}
	priced := usageEvent("2026-12-01T01:00:00Z", "priced", "claude_code", "/repo", 100, 10, 0, 0)
	unpriced := usageEvent("2026-12-01T02:00:00Z", "unpriced", "claude_code", "/repo", 100, 10, 0, 0)
	unpriced.Model = "model-without-a-price"

	report := Compare([]schema.Event{
		fixtureEvent("2026-12-01T00:59:00Z", "priced", "claude_code", "/repo", "prompt.submitted", "prompt", nil, nil),
		priced,
		fixtureEvent("2026-12-01T01:59:00Z", "unpriced", "claude_code", "/repo", "prompt.submitted", "prompt", nil, nil),
		unpriced,
	}, CompareOptions{Repository: "/repo", Period: period})
	if len(report.Harnesses) != 1 {
		t.Fatalf("harnesses = %#v", report.Harnesses)
	}
	row := report.Harnesses[0]
	if row.SpendSamples != 1 || row.MedianSpendPerSessionUSD == nil || row.SpendPartial {
		t.Fatalf("priced sample plus separate unpriced session = %#v", row)
	}
}

func TestMedianAveragesEvenMiddleValuesAndP90UsesNearestRank(t *testing.T) {
	if got := median([]float64{1, 3}); got == nil || *got != 2 {
		t.Fatalf("median = %v, want 2", got)
	}
	if got := nearestRank([]float64{1, 2, 3, 4}, .9); got == nil || *got != 4 {
		t.Fatalf("p90 = %v, want 4", got)
	}
}

func TestCompareRenderersEscapeAndKeepCellsSingleLine(t *testing.T) {
	zero := 0.0
	huge := math.MaxFloat64
	report := CompareReport{
		Repository: "/repo|line\nbreak",
		Period:     Period{Start: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), End: time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)},
		Harnesses: []HarnessCompare{{
			Harness: "odd|agent\nname", Sessions: 1, LowConfidence: true, MedianSpendPerSessionUSD: &huge, CommitsLinkedPerSession: &zero,
			ToolResultsUnavailableReason: "reason | <unsafe> & `quoted`",
		}},
	}
	var markdown strings.Builder
	RenderCompareMarkdown(&markdown, report)
	got := markdown.String()
	if !strings.Contains(got, `odd\|agent name\*`) || !strings.Contains(got, `/repo\|line break`) {
		t.Fatalf("unsafe Markdown:\n%s", got)
	}
	if strings.Contains(got, "\n* Fewer") || !strings.Contains(got, "\n\\* Fewer") {
		t.Fatalf("low-confidence footnote is a Markdown bullet:\n%s", got)
	}
	if strings.Contains(got, "agent\nname") {
		t.Fatalf("cell contains newline:\n%s", got)
	}
	if !strings.Contains(got, "reason \\| &lt;unsafe&gt; &amp; \\`quoted\\`") {
		t.Fatalf("Markdown reason was not escaped:\n%s", got)
	}
	if !strings.Contains(got, "reason \\| &lt;unsafe&gt; &amp; \\`quoted\\`.\n\n\\* Fewer") {
		t.Fatalf("Markdown footer does not start after a blank line:\n%s", got)
	}
	for _, tc := range []struct {
		input string
		want  string
	}{
		{`trailing\`, `trailing\\`},
		{`<img src=x>`, `&lt;img src=x&gt;`},
		{"use `code`", "use \\`code\\`"},
		{`a&b`, `a&amp;b`},
	} {
		if got := compareMarkdownCell(tc.input); got != tc.want {
			t.Errorf("compareMarkdownCell(%q) = %q, want %q", tc.input, got, tc.want)
		}
	}
	report.Harnesses[0].Harness = "plain\t<&>text"
	var text strings.Builder
	RenderCompareText(&text, report)
	if !strings.Contains(text.String(), "plain <&>text") || strings.Contains(text.String(), "&lt;") || strings.Contains(text.String(), "\t") {
		t.Fatalf("text renderer escaped plain text:\n%s", text.String())
	}
}

func TestCompareRenderersPrintOneLineWhenEmpty(t *testing.T) {
	report := CompareReport{
		Repository: "/work/repo",
		Period:     Period{Start: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), End: time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)},
		Harnesses:  []HarnessCompare{},
	}
	var text strings.Builder
	RenderCompareText(&text, report)
	if got, want := text.String(), "No agent sessions found for repo in Dec 1–1.\n"; got != want {
		t.Fatalf("empty text = %q, want %q", got, want)
	}
	var markdown strings.Builder
	RenderCompareMarkdown(&markdown, report)
	if got, want := markdown.String(), "No agent sessions found for /work/repo in Dec 1–1.\n"; got != want {
		t.Fatalf("empty Markdown = %q, want %q", got, want)
	}
}

func TestPathWithinRepositoryBoundariesAndWindowsSpelling(t *testing.T) {
	for _, tc := range []struct {
		candidate, root string
		want            bool
	}{
		{"/a/repo", "/a/repo/", true},
		{"/a/repo/sub", "/a/repo", true},
		{"/a/repo2", "/a/repo", false},
		{"", "/a/repo", false},
	} {
		if got := PathWithinRepository(tc.candidate, tc.root); got != tc.want {
			t.Errorf("PathWithinRepository(%q, %q) = %v, want %v", tc.candidate, tc.root, got, tc.want)
		}
	}
}

func TestRepositoryPathCaseFoldingByOS(t *testing.T) {
	eval := func(value string) (string, error) { return value, nil }
	base := t.TempDir()
	root := filepath.Join(base, "Work", "Repo")
	candidate := filepath.Join(base, "work", "repo", "sub")
	for _, tc := range []struct {
		goos string
		want bool
	}{
		{"darwin", true},
		{"windows", true},
		{"linux", false},
	} {
		if got := newRepositoryMatcher(root, tc.goos, eval).matches(candidate); got != tc.want {
			t.Errorf("%s case-fold match = %v, want %v", tc.goos, got, tc.want)
		}
	}
}

func TestRepositoryMatcherCachesDistinctPathResolution(t *testing.T) {
	calls := 0
	eval := func(value string) (string, error) {
		calls++
		return value, nil
	}
	root := filepath.Join(t.TempDir(), "repo")
	child := filepath.Join(root, "sub")
	matcher := newRepositoryMatcher(root, "linux", eval)
	if !matcher.matches(child) || !matcher.matches(child) {
		t.Fatal("cached matcher did not match child")
	}
	if calls != 2 {
		t.Fatalf("EvalSymlinks calls = %d, want one each for root and distinct candidate", calls)
	}
}

func TestPathWithinRepositoryResolvesSymlinkedRoot(t *testing.T) {
	base := t.TempDir()
	realRoot := filepath.Join(base, "real")
	if err := os.MkdirAll(filepath.Join(realRoot, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(realRoot, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if !PathWithinRepository(filepath.Join(realRoot, "sub"), link) {
		t.Fatalf("real child %q did not match symlink root %q", filepath.Join(realRoot, "sub"), link)
	}
}

func TestPathWithinRepositoryDoesNotResolveRelativeRecordedPath(t *testing.T) {
	base := t.TempDir()
	realRoot := filepath.Join(base, "real")
	if err := os.Mkdir(realRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "repo")
	if err := os.Symlink(realRoot, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	t.Chdir(base)

	for _, recorded := range []string{"repo", "./repo"} {
		if PathWithinRepository(recorded, realRoot) {
			t.Errorf("relative recorded path %q matched repository %q through cwd", recorded, realRoot)
		}
	}
}
