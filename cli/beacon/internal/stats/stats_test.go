package stats

import (
	"encoding/json"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
)

func TestCalendarWeekUsesInjectedLocalTimeZone(t *testing.T) {
	location := time.FixedZone("test", -8*60*60)
	now := time.Date(2026, 12, 10, 15, 30, 0, 0, location)
	current, previous := CalendarWeek(now)
	if got, want := current.Start, time.Date(2026, 12, 7, 0, 0, 0, 0, location); !got.Equal(want) || got.Location() != location {
		t.Fatalf("current start = %v (%v), want %v (%v)", got, got.Location(), want, location)
	}
	if got, want := current.End, time.Date(2026, 12, 14, 0, 0, 0, 0, location); !got.Equal(want) {
		t.Fatalf("current end = %v, want %v", got, want)
	}
	if got, want := previous.Start, time.Date(2026, 11, 30, 0, 0, 0, 0, location); !got.Equal(want) {
		t.Fatalf("previous start = %v, want %v", got, want)
	}
}

func TestCalendarBoundariesDoNotCarrySkippedMidnightForward(t *testing.T) {
	location, err := time.LoadLocation("America/Santiago")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2019, 9, 8, 12, 0, 0, 0, location)
	day, priorDay := CalendarDay(now)
	if want := time.Date(2019, 9, 9, 0, 0, 0, 0, location); !day.End.Equal(want) {
		t.Fatalf("day end = %v, want %v", day.End, want)
	}
	if want := time.Date(2019, 9, 7, 0, 0, 0, 0, location); !priorDay.Start.Equal(want) {
		t.Fatalf("prior day start = %v, want %v", priorDay.Start, want)
	}
	week, priorWeek := CalendarWeek(now)
	for label, tc := range map[string]struct{ got, want time.Time }{
		"week start":       {week.Start, time.Date(2019, 9, 2, 0, 0, 0, 0, location)},
		"week end":         {week.End, time.Date(2019, 9, 9, 0, 0, 0, 0, location)},
		"prior week start": {priorWeek.Start, time.Date(2019, 8, 26, 0, 0, 0, 0, location)},
	} {
		if !tc.got.Equal(tc.want) {
			t.Fatalf("%s = %v, want %v", label, tc.got, tc.want)
		}
	}
}

func TestRollingLargeDurationKeepsAdjacentPeriods(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	duration := time.Duration(math.MaxInt64)
	current, previous := Rolling(now, duration)
	if !previous.End.Equal(current.Start) || !previous.Start.Add(duration).Equal(current.Start) {
		t.Fatalf("periods are not adjacent: current=%#v previous=%#v", current, previous)
	}
}

func TestAggregateCoversCurrentAndPreviousMetrics(t *testing.T) {
	location := time.FixedZone("test", -8*60*60)
	now := time.Date(2026, 12, 10, 15, 30, 0, 0, location)
	current, previous := CalendarWeek(now)
	exit0, exit2 := 0, 2
	events := []schema.Event{
		fixtureEvent("2026-12-01T18:00:00Z", "shared", "claude_code", "/repo/old", "tool.completed", "tool", nil, nil),
		commitEvent("2026-12-06T18:00:00Z", "previous-only", "cursor", "/repo/old", "old-sha"),
		// The shared session has activity on both sides of the boundary and counts in each period.
		fixtureEvent("2026-12-08T17:00:00Z", "shared", "claude_code", "/repo/agent-beacon", "tool.completed", "tool", nil, nil),
		fixtureEvent("2026-12-08T18:00:00Z", "s2", "codex_cli", `C:\work\web-app`, "tool.failed", "tool", nil, nil),
		fixtureEvent("2026-12-08T19:00:00Z", "s2", "codex_cli", `C:\work\web-app`, "command.executed", "command", &exit2, nil),
		fixtureEvent("2026-12-09T18:00:00Z", "s3", "cursor", "/repo/agent-beacon", "command.executed", "command", &exit0, nil),
		commitEvent("2026-12-09T19:00:00Z", "s3", "cursor", "/repo/agent-beacon", "new-sha"),
		fixtureEvent("2026-12-09T20:00:00Z", "s3", "cursor", "/repo/agent-beacon", "approval.requested", "approval", nil, nil),
		fixtureEvent("2026-12-09T21:00:00Z", "s3", "cursor", "/repo/agent-beacon", "approval.denied", "approval", nil, nil),
		usageEvent("2026-12-09T22:00:00Z", "s3", "cursor", "/repo/agent-beacon", 100, 50, 200, 50),
	}
	report := Aggregate(events, Options{Period: current, PreviousPeriod: previous, GeneratedAt: now})
	if report.SchemaVersion != SchemaVersion {
		t.Fatalf("schema version = %q", report.SchemaVersion)
	}
	if report.Current.Sessions != 3 || report.Previous.Sessions != 1 {
		t.Fatalf("sessions current=%d previous=%d, want 3 and 1", report.Current.Sessions, report.Previous.Sessions)
	}
	if report.Current.ToolEvents != 4 || report.Current.ToolFailures != 2 || report.Current.ToolFailureRate == nil || math.Abs(*report.Current.ToolFailureRate-.5) > 1e-9 {
		t.Fatalf("tool reliability = %#v", report.Current)
	}
	if report.Current.CacheHitRate == nil || math.Abs(*report.Current.CacheHitRate-(200.0/350.0)) > 1e-9 {
		t.Fatalf("cache hit rate = %v, want 200/350", report.Current.CacheHitRate)
	}
	if report.Current.Tokens.TotalTokens != 400 || report.Current.Tokens.EffectiveSpendUSD <= 0 || report.Current.Tokens.EstimatedSpendShare != 1 {
		t.Fatalf("tokens = %#v", report.Current.Tokens)
	}
	if report.Current.CommitsLinked != 1 || report.Current.ApprovalsRequested != 1 || report.Current.ApprovalsDenied != 1 {
		t.Fatalf("activity counts = %#v", report.Current)
	}
	if report.Current.BusiestDay == nil || report.Current.BusiestDay.Date != "2026-12-08" || report.Current.BusiestDay.Sessions != 2 {
		t.Fatalf("busiest day = %#v", report.Current.BusiestDay)
	}
	if len(report.Current.ByHarness) != 3 || len(report.Current.ByRepository) != 2 {
		t.Fatalf("groups: harness=%#v repository=%#v", report.Current.ByHarness, report.Current.ByRepository)
	}
	if report.Comparison.Sessions != 2 || report.Comparison.ToolFailureRatePoints == nil {
		t.Fatalf("comparison = %#v", report.Comparison)
	}
}

func TestAggregateCountsOneTerminalResultPerToolCall(t *testing.T) {
	current, previous := CalendarDay(time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC))
	events := make([]schema.Event, 0, 22)
	for i := 0; i < 10; i++ {
		id := string(rune('a' + i))
		invoked := fixtureEvent("2026-12-10T01:00:00Z", "s1", "cursor", "/repo", "tool.invoked", "tool", nil, nil)
		setToolCallID(&invoked, id)
		events = append(events, invoked)
		action := "tool.completed"
		if i < 2 {
			action = "tool.failed"
		}
		result := fixtureEvent("2026-12-10T01:01:00Z", "s1", "cursor", "/repo", action, "tool", nil, nil)
		setToolCallID(&result, id)
		events = append(events, result)
	}
	duplicate := fixtureEvent("2026-12-10T01:02:00Z", "s1", "cursor", "/repo", "tool.completed", "tool", nil, nil)
	setToolCallID(&duplicate, "c")
	events = append(events, duplicate)

	report := Aggregate(events, Options{Period: current, PreviousPeriod: previous})
	if report.Current.ToolEvents != 10 || report.Current.ToolFailures != 2 || report.Current.ToolFailureRate == nil || math.Abs(*report.Current.ToolFailureRate-.2) > 1e-9 {
		t.Fatalf("tool reliability = events %d, failures %d, rate %v", report.Current.ToolEvents, report.Current.ToolFailures, report.Current.ToolFailureRate)
	}
}

func TestAggregateCountsApprovalPhaseOnceAcrossCapturePaths(t *testing.T) {
	current, previous := CalendarDay(time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC))
	approval := func(timestamp, method, action, id string) schema.Event {
		event := fixtureEvent(timestamp, "s1", "codex_cli", "/repo", action, "approval", nil, nil)
		event.Harness.CollectionMethod = method
		setToolCallID(&event, id)
		return event
	}
	events := []schema.Event{
		approval("2026-12-10T01:00:00Z", schema.CollectionMethodHook, "approval.requested", "call_1"),
		approval("2026-12-10T01:00:01Z", schema.CollectionMethodOTLP, "approval.requested", "call_1"),
		approval("2026-12-10T01:00:02Z", schema.CollectionMethodHook, "approval.denied", "call_1"),
		approval("2026-12-10T01:00:03Z", schema.CollectionMethodOTLP, "approval.denied", "call_1"),
	}

	report := Aggregate(events, Options{Period: current, PreviousPeriod: previous})
	if report.Current.ApprovalsRequested != 1 || report.Current.ApprovalsDenied != 1 {
		t.Fatalf("approval counts = requested %d, denied %d; want 1 and 1", report.Current.ApprovalsRequested, report.Current.ApprovalsDenied)
	}
}

func TestAggregateGroupsLegacyDevinCloudEventsTogether(t *testing.T) {
	current, previous := CalendarDay(time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC))
	legacy := func(event schema.Event) schema.Event {
		event.Run = &schema.RunInfo{Provider: "devin_cloud"}
		return event
	}
	exit2 := 2
	events := []schema.Event{
		legacy(fixtureEvent("2026-12-10T01:00:00Z", "s1", "devin", "/repo", "agent.message", "agent", nil, nil)),
		legacy(fixtureEvent("2026-12-10T01:00:01Z", "s1", "devin", "/repo", "command.executed", "command", &exit2, nil)),
		legacy(usageEvent("2026-12-10T01:00:02Z", "s1", "devin", "/repo", 10, 5, 0, 0)),
	}

	report := Aggregate(events, Options{Period: current, PreviousPeriod: previous})
	if len(report.Current.ByHarness) != 1 {
		t.Fatalf("harness groups = %#v, want one devin_cloud group", report.Current.ByHarness)
	}
	group := report.Current.ByHarness[0]
	if group.Name != "devin_cloud" || group.Sessions != 1 || group.ToolEvents != 1 || group.ToolFailures != 1 || group.Tokens != 15 {
		t.Fatalf("legacy Devin Cloud group = %#v", group)
	}
}

func TestAggregateUsesTerminalToolResultsAndFailureOutcome(t *testing.T) {
	current, previous := CalendarDay(time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC))
	result := func(id, action string) schema.Event {
		event := fixtureEvent("2026-12-10T01:00:00Z", "s1", "cursor", "/repo", action, "tool", nil, nil)
		setToolCallID(&event, id)
		event.GenAI.Tool.Call.Result = "ok"
		return event
	}
	read := result("read", "file.read")
	read.File = &schema.FileInfo{Path: "/repo/a.go", Operation: "read"}
	failed := result("read", "tool.failed")
	failed.Error = &schema.ErrorInfo{Type: "tool_execution_failed"}
	modified := result("modified", "file.modified")
	modified.File = &schema.FileInfo{Path: "/repo/b.go", Operation: "modify"}
	mcp := result("mcp", "mcp.tool_invoked")
	mcp.MCP = &schema.MCPInfo{Server: "github", Tool: "get_issue"}
	postTool := result("post-tool", "tool.invoked")
	command := result("command", "command.executed")
	exit0 := 0
	command.Command = &schema.CommandInfo{Command: "true", ExitCode: &exit0}

	report := Aggregate([]schema.Event{read, failed, modified, mcp, postTool, command}, Options{Period: current, PreviousPeriod: previous})
	if report.Current.ToolEvents != 5 || report.Current.ToolFailures != 1 || report.Current.ToolFailureRate == nil || math.Abs(*report.Current.ToolFailureRate-.2) > 1e-9 {
		t.Fatalf("tool reliability = events %d, failures %d, rate %v", report.Current.ToolEvents, report.Current.ToolFailures, report.Current.ToolFailureRate)
	}
}

func TestAggregateExcludesPayloadlessStopHookFromToolResults(t *testing.T) {
	current, previous := CalendarDay(time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC))
	stop := fixtureEvent("2026-12-10T01:00:00Z", "s1", "claude_code", "/repo", "tool.completed", "tool", nil, nil)
	stop.Tool = nil
	stop.Message = "Agent response completed"
	report := Aggregate([]schema.Event{stop}, Options{Period: current, PreviousPeriod: previous})
	if report.Current.ToolEvents != 0 || report.Current.ToolFailures != 0 || report.Current.ToolFailureRate != nil {
		t.Fatalf("Stop-hook turn end counted as a tool result: %#v", report.Current)
	}
}

func TestAggregateExcludesBookkeepingFromSessionsAndDeduplicatesCommits(t *testing.T) {
	current, previous := CalendarDay(time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC))
	events := []schema.Event{
		fixtureEvent("2026-12-10T01:00:00Z", "active", "cursor", "/active", "agent.message", "agent", nil, nil),
		fixtureEvent("2026-12-10T02:00:00Z", "old", "claude_code", "/old", "session.shared", "session", nil, nil),
		fixtureEvent("2026-12-10T03:00:00Z", "old", "claude_code", "/old", "session.share_requested", "session", nil, nil),
		commitEvent("2026-12-10T04:00:00Z", "old", "claude_code", "/old", "same-sha"),
		commitEvent("2026-12-10T05:00:00Z", "another-old", "codex_cli", "/another", "same-sha"),
	}
	report := Aggregate(events, Options{Period: current, PreviousPeriod: previous})
	if report.Current.Sessions != 1 || len(report.Current.ByHarness) != 1 || report.Current.ByHarness[0].Name != "cursor" || len(report.Current.ByRepository) != 1 || report.Current.ByRepository[0].Name != "/active" {
		t.Fatalf("bookkeeping affected session groups: %#v", report.Current)
	}
	if report.Current.BusiestDay == nil || report.Current.BusiestDay.Sessions != 1 {
		t.Fatalf("busiest day = %#v", report.Current.BusiestDay)
	}
	if report.Current.CommitsLinked != 1 {
		t.Fatalf("commits linked = %d, want 1", report.Current.CommitsLinked)
	}
}

func TestAggregateTreatsResultErrorAsToolFailure(t *testing.T) {
	current, previous := CalendarDay(time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC))
	event := fixtureEvent("2026-12-10T01:00:00Z", "s1", "cursor", "/repo", "command.executed", "command", nil, nil)
	event.Error = &schema.ErrorInfo{Type: "tool_execution_failed"}
	report := Aggregate([]schema.Event{event}, Options{Period: current, PreviousPeriod: previous})
	if report.Current.ToolEvents != 1 || report.Current.ToolFailures != 1 {
		t.Fatalf("tool reliability = events %d, failures %d", report.Current.ToolEvents, report.Current.ToolFailures)
	}
}

func TestTokenTotalsAndRenderersFlagUnpricedSpend(t *testing.T) {
	current, previous := CalendarDay(time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC))
	event := usageEvent("2026-12-10T01:00:00Z", "s1", "cursor", "/repo", 100, 20, 0, 0)
	event.Model = "model-with-no-price"
	report := Aggregate([]schema.Event{event}, Options{Period: current, PreviousPeriod: previous})
	if report.Current.Tokens.UnpricedEvents != 1 || report.Current.Tokens.UnpricedTokens != 120 {
		t.Fatalf("unpriced totals = %#v", report.Current.Tokens)
	}
	data, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"unpriced_events":1`) || !strings.Contains(string(data), `"unpriced_tokens":120`) {
		t.Fatalf("JSON omitted unpriced totals: %s", data)
	}
	for name, render := range map[string]func(*strings.Builder, Report){
		"text":     func(w *strings.Builder, r Report) { RenderText(w, r) },
		"markdown": func(w *strings.Builder, r Report) { RenderMarkdown(w, r) },
	} {
		t.Run(name, func(t *testing.T) {
			var output strings.Builder
			render(&output, report)
			if !strings.Contains(output.String(), "unknown (120 tokens unpriced)") {
				t.Fatalf("renderer did not flag unknown spend:\n%s", output.String())
			}
		})
	}
	partial := TokenTotals{EffectiveSpendUSD: 1.25, UnpricedEvents: 1, UnpricedTokens: 20}
	if got := spend(partial); got != "$1.25 (partial; 20 tokens unpriced)" {
		t.Fatalf("partial spend = %q", got)
	}
}

func TestAggregateEmptyPeriodUsesNullRatesAndEmptyArrays(t *testing.T) {
	location := time.UTC
	current, previous := CalendarDay(time.Date(2026, 12, 10, 12, 0, 0, 0, location))
	report := Aggregate(nil, Options{Period: current, PreviousPeriod: previous})
	if report.Current.Sessions != 0 || report.Current.CacheHitRate != nil || report.Current.ToolFailureRate != nil || report.Current.BusiestDay != nil {
		t.Fatalf("empty current = %#v", report.Current)
	}
	data, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"by_harness":[]`, `"by_repository":[]`, `"cache_hit_rate":null`, `"busiest_day":null`} {
		if !strings.Contains(string(data), want) {
			t.Fatalf("JSON missing %s: %s", want, data)
		}
	}
}

func TestRenderersHandleWindowsPathsAndMarkdownMetacharacters(t *testing.T) {
	if got := repositoryLabel(`C:\work\agent-beacon`); got != "agent-beacon" {
		t.Fatalf("repository label = %q", got)
	}
	report := Report{SchemaVersion: SchemaVersion, Period: Period{Start: time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC), End: time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC)}, GeneratedAt: time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)}
	report.Current.ByHarness = []Group{{Name: "tool|agent"}}
	report.Current.TopRepositories = []Group{{Name: `C:\work\agent-beacon`}}
	var markdown strings.Builder
	RenderMarkdown(&markdown, report)
	if !strings.Contains(markdown.String(), `tool\|agent`) || !strings.Contains(markdown.String(), `C:\work\agent-beacon`) {
		t.Fatalf("markdown did not preserve/escape names:\n%s", markdown.String())
	}
}

func TestPeriodRangeRequiresExactMidnight(t *testing.T) {
	period := Period{
		Start: time.Date(2026, 12, 7, 0, 0, 1, 0, time.UTC),
		End:   time.Date(2026, 12, 8, 0, 0, 0, 1, time.UTC),
	}
	if got := periodRange(period); !strings.Contains(got, "12:00 AM") {
		t.Fatalf("period range %q treated non-midnight boundary as day-aligned", got)
	}
}

func fixtureEvent(timestamp, session, harness, repository, action, category string, exit *int, usage *schema.GenAIUsageInfo) schema.Event {
	event := schema.Event{
		Timestamp: timestamp,
		Event:     schema.EventInfo{Action: action, Category: category},
		Harness:   schema.HarnessInfo{Name: harness},
		Session:   &schema.SessionInfo{ID: session}, Repository: repository,
	}
	if exit != nil {
		event.Command = &schema.CommandInfo{ExitCode: exit}
	}
	if category == "tool" {
		event.Tool = &schema.ToolInfo{Name: "test-tool"}
	}
	if usage != nil {
		event.GenAI = &schema.GenAIInfo{Usage: usage}
	}
	return event
}

func setToolCallID(event *schema.Event, id string) {
	event.GenAI = &schema.GenAIInfo{Tool: &schema.GenAIToolInfo{Call: &schema.GenAIToolCallInfo{ID: id}}}
}

func commitEvent(timestamp, session, harness, repository, revision string) schema.Event {
	event := fixtureEvent(timestamp, session, harness, repository, "session.commit_linked", "session", nil, nil)
	event.VCS = &schema.VCSInfo{Ref: &schema.VCSRefInfo{Head: &schema.VCSRefHeadInfo{Revision: revision}}}
	return event
}

func usageEvent(timestamp, session, harness, repository string, input, output, cacheRead, cacheCreation int64) schema.Event {
	event := fixtureEvent(timestamp, session, harness, repository, "token.usage", "metric", nil, &schema.GenAIUsageInfo{
		InputTokens: &input, OutputTokens: &output,
		CacheRead:     &schema.GenAIUsageCacheReadInfo{InputTokens: &cacheRead},
		CacheCreation: &schema.GenAIUsageCacheCreationInfo{InputTokens: &cacheCreation},
	})
	event.Model = "claude-sonnet-4-5"
	return event
}
