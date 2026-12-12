package activity

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/writer"
)

func TestSearchReturnsTruncationSummary(t *testing.T) {
	path := filepath.Join(t.TempDir(), "runtime.jsonl")
	event := testEvent("2026-05-13T01:00:00Z", "claude", "prompt.submitted", "prompt")
	event.Prompt = &schema.PromptInfo{Text: "summarize local MCP use"}
	event.Truncated = true
	writeLog(t, path, event)

	result, err := Search(Query{LogPath: path, Harness: "claude", Limit: 10})
	if err != nil {
		t.Fatalf("Search returned error: %v", err)
	}
	if result.Meta.TotalMatched != 1 || len(result.Events) != 1 {
		t.Fatalf("matched events = total %d len %d, want 1/1", result.Meta.TotalMatched, len(result.Events))
	}
	got := result.Events[0]
	if got.ID == "" || got.Action != "prompt.submitted" || got.Harness != "claude_code" {
		t.Fatalf("unexpected event summary: %#v", got)
	}
	if got.Content == nil || !got.Content.FieldTruncated {
		t.Fatalf("content summary = %#v, want field truncation marker", got.Content)
	}
	if len(got.Caveats) != 1 || got.Caveats[0] != "content was truncated" {
		t.Fatalf("truncation caveat = %#v, want content was truncated", got.Caveats)
	}
}

func TestSearchReturnsHistoricalContentSummary(t *testing.T) {
	path := filepath.Join(t.TempDir(), "runtime.jsonl")
	event := testEvent("2026-05-13T01:00:00Z", "claude", "prompt.submitted", "prompt")
	event.Prompt = &schema.PromptInfo{Text: "summarize local MCP use"}
	event.Content = &schema.ContentInfo{Retention: schema.ContentRetentionMetadata, Included: false}
	writeLog(t, path, event)

	result, err := Search(Query{LogPath: path, Harness: "claude", Limit: 10})
	if err != nil {
		t.Fatalf("Search returned error: %v", err)
	}
	if result.Meta.TotalMatched != 1 || len(result.Events) != 1 {
		t.Fatalf("matched events = total %d len %d, want 1/1", result.Meta.TotalMatched, len(result.Events))
	}
	got := result.Events[0]
	if got.Content == nil || got.Content.Retention != schema.ContentRetentionMetadata {
		t.Fatalf("content summary = %#v, want historical content metadata", got.Content)
	}
	if len(got.Caveats) != 0 {
		t.Fatalf("unexpected retention caveat for historical content metadata: %#v", got.Caveats)
	}
}

func TestListFiltersIncludesRotatedArchives(t *testing.T) {
	path := filepath.Join(t.TempDir(), "runtime.jsonl")
	active := testEvent("2026-05-13T01:02:00Z", "cursor", "prompt.submitted", "prompt")
	active.Repository = "repo-active"
	archive := testEvent("2026-05-13T01:00:00Z", "claude", "mcp.tool_invoked", "mcp")
	archive.MCP = &schema.MCPInfo{Server: "github", Tool: "get_issue"}
	writeLog(t, path, active)
	writeLog(t, path+".1", archive)

	result, err := ListFilters(Query{LogPath: path, Limit: 10})
	if err != nil {
		t.Fatalf("ListFilters returned error: %v", err)
	}
	if !hasValue(result.Filters["harnesses"], "claude_code") || !hasValue(result.Filters["mcp_servers"], "github") {
		t.Fatalf("filters missing archive values: %#v", result.Filters)
	}
}

func TestGetEventReturnsNotFound(t *testing.T) {
	result, err := GetEvent(filepath.Join(t.TempDir(), "runtime.jsonl"), "line-1")
	if err != nil {
		t.Fatalf("GetEvent returned error: %v", err)
	}
	if result.Found {
		t.Fatal("Found = true, want false")
	}
}

func TestGetEventRequiresLogPath(t *testing.T) {
	if _, err := GetEvent("", "line-1"); err == nil {
		t.Fatal("GetEvent accepted empty log path")
	}
}

// The limit pages a search; a summary or the filter values describe every matching event, so their
// breakdowns add up to their totals.
func TestSummariesCountEveryMatchingEventNotTheLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "runtime.jsonl")
	var events []schema.Event
	for i := range 150 {
		harness := "cursor"
		if i%3 == 0 {
			harness = "claude"
		}
		events = append(events, testEvent(fmt.Sprintf("2026-05-13T01:%02d:%02dZ", i/60, i%60), harness, "prompt.submitted", "prompt"))
	}
	writeLog(t, path, events...)

	summary, err := Summarize(Query{LogPath: path})
	if err != nil {
		t.Fatal(err)
	}
	byAction := 0
	for _, n := range summary.Summary.CountsByAction {
		byAction += n
	}
	if summary.Meta.TotalMatched != 150 || byAction != 150 {
		t.Fatalf("total %d, counted by action %d, want 150 and 150", summary.Meta.TotalMatched, byAction)
	}
	filters, err := ListFilters(Query{LogPath: path, Limit: 1})
	if err != nil {
		t.Fatal(err)
	}
	if !hasValue(filters.Filters["harnesses"], "claude_code") || !hasValue(filters.Filters["harnesses"], "cursor") || filters.Meta.Truncated {
		t.Fatalf("filters = %#v meta %#v, want both harnesses from every event", filters.Filters["harnesses"], filters.Meta)
	}
}

// The runtime log's lock sits beside it under the same prefix and is not an archive.
func TestInspectLogListsOnlyNumberedArchives(t *testing.T) {
	path := filepath.Join(t.TempDir(), "runtime.jsonl")
	writeLog(t, path, testEvent("2026-05-13T01:00:00Z", "cursor", "prompt.submitted", "prompt"))
	writeLog(t, path+".1", testEvent("2026-05-13T00:00:00Z", "cursor", "prompt.submitted", "prompt"))
	if err := os.WriteFile(path+".lock", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, archives, err := InspectLog(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(archives) != 1 || archives[0] != path+".1" {
		t.Fatalf("archives = %q, want only %s.1", archives, path)
	}
}

func TestSearchReportsMalformedLines(t *testing.T) {
	path := filepath.Join(t.TempDir(), "runtime.jsonl")
	event := testEvent("2026-05-13T01:00:00Z", "cursor", "command.executed", "command")
	data, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(append(data, '\n'), []byte("{not json\n")...), 0644); err != nil {
		t.Fatal(err)
	}
	result, err := Search(Query{LogPath: path, Limit: 10})
	if err != nil {
		t.Fatalf("Search returned error: %v", err)
	}
	if result.Meta.MalformedLines != 1 || len(result.Meta.Caveats) == 0 {
		t.Fatalf("malformed meta = %#v, want malformed caveat", result.Meta)
	}
}

// Claude Code's export of a prompt is written before the hook's copy, which alone holds the text
// and the high severity a rule gave it, and a Bash call's exit code and duration come from two
// paths. Each is one row with what every path saw, under the line every reader lists.
func TestActivityListsEachPhaseOnceWithWhatEveryPathSaw(t *testing.T) {
	path := filepath.Join(t.TempDir(), "runtime.jsonl")
	report := func(ts, id, method, action, category string) schema.Event {
		e := testEvent(ts, "claude_code", action, category)
		e.Event.ID = id
		e.Harness.CollectionMethod = method
		e.Session = &schema.SessionInfo{ID: "s1"}
		return e
	}
	const promptID = "9b2c1d7e-0000-4000-8000-000000000001"
	exported := report("2026-05-13T01:00:00Z", "prompt-otlp", "otlp", "prompt.submitted", "prompt")
	exported.Prompt = &schema.PromptInfo{ID: promptID}
	hooked := report("2026-05-13T01:00:01Z", "prompt-hook", "hook", "prompt.submitted", "prompt")
	hooked.Prompt = &schema.PromptInfo{ID: promptID, Text: "deploy the zebra service"}
	hooked.Severity = schema.SeverityHigh
	zero := 0
	bash := report("2026-05-13T01:00:02Z", "bash-hook", "hook", "command.executed", "command")
	bash.Command = &schema.CommandInfo{Command: "make deploy", ExitCode: &zero}
	bash.GenAI = &schema.GenAIInfo{Tool: &schema.GenAIToolInfo{Call: &schema.GenAIToolCallInfo{ID: "toolu_1"}}}
	timed := report("2026-05-13T01:00:05Z", "bash-otlp", "otlp", "command.executed", "command")
	timed.Command = &schema.CommandInfo{Command: "make deploy", DurationMS: 812}
	timed.GenAI = bash.GenAI
	writeLog(t, path, exported, hooked, bash, timed)

	found, err := Search(Query{LogPath: path, Q: "zebra"})
	if err != nil {
		t.Fatal(err)
	}
	if found.Meta.TotalMatched != 1 {
		t.Fatalf("q matched %d rows, want the prompt once", found.Meta.TotalMatched)
	}
	row := found.Events[0]
	if row.ID != "line-1" || row.EventID != "prompt-otlp" || row.Reports != 2 || row.Severity != "high" || len(row.CollectionMethods) != 2 || row.ActionID == "" {
		t.Fatalf("row = %+v, want the export's line with the hook's severity, from both paths", row)
	}
	if review, _ := Search(Query{LogPath: path, Review: "true"}); review.Meta.TotalMatched != 1 {
		t.Fatalf("review matched %d, want the high-severity prompt", review.Meta.TotalMatched)
	}
	commands, _ := Search(Query{LogPath: path, Action: "command.executed"})
	if commands.Meta.TotalMatched != 1 {
		t.Fatalf("command rows = %d, want 1", commands.Meta.TotalMatched)
	}
	if c := commands.Events[0].Command; c == nil || c.ExitCode == nil || *c.ExitCode != 0 || c.DurationMS != 812 || commands.Events[0].Outcome != "succeeded" {
		t.Fatalf("command row = %+v %+v, want the hook's exit code with the export's duration, succeeded", commands.Events[0], c)
	}
	if summary, _ := Summarize(Query{LogPath: path}); summary.Summary.TotalEvents != 2 {
		t.Fatalf("summary counts %d events, want the prompt and the command", summary.Summary.TotalEvents)
	}
	for _, id := range []string{"line-2", "prompt-hook"} {
		got, err := GetEvent(path, id)
		if err != nil {
			t.Fatal(err)
		}
		if !got.Found || got.Event.ID != "line-1" || len(got.Reports) != 2 || got.Reports[1].ID != "line-2" || got.Reports[1].CollectionMethod != "hook" {
			t.Fatalf("get %s = %+v, want the prompt row and both its reports", id, got)
		}
	}
}

func hasValue(values []ValueCount, want string) bool {
	for _, value := range values {
		if value.Value == want {
			return true
		}
	}
	return false
}

// The activity tools answer from the local view of the runtime log, so the doctor counts only its
// archives, however many more forwarding keeps beside it.
func TestInspectLogCountsTheArchivesOfTheLocalView(t *testing.T) {
	path := filepath.Join(t.TempDir(), "runtime.jsonl")
	for _, p := range writer.RetainedLogPaths(path) {
		writeLog(t, p, testEvent("2026-05-13T01:00:00Z", "claude", "prompt.submitted", "prompt"))
	}
	if err := os.WriteFile(path+".lock", nil, 0o600); err != nil {
		t.Fatal(err)
	}

	sampled, malformed, archives, err := InspectLog(path)
	if err != nil {
		t.Fatal(err)
	}
	view := writer.LocalViewLogPaths(path)
	if sampled != len(view) || malformed != 0 || !slices.Equal(archives, view[1:]) {
		t.Fatalf("sampled %d malformed %d archives %v, want %d events and the archives %v", sampled, malformed, archives, len(view), view[1:])
	}
}

func writeLog(t *testing.T, path string, events ...schema.Event) {
	t.Helper()
	var data []byte
	for _, event := range events {
		line, err := json.Marshal(event)
		if err != nil {
			t.Fatalf("marshal event: %v", err)
		}
		data = append(data, line...)
		data = append(data, '\n')
	}
	if err := os.WriteFile(path, data, 0644); err != nil {
		t.Fatalf("write log: %v", err)
	}
}

func testEvent(ts, harness, action, category string) schema.Event {
	return schema.Event{
		Timestamp:     ts,
		Vendor:        schema.Vendor,
		Product:       schema.Product,
		SchemaVersion: schema.SchemaVersion,
		Event:         schema.EventInfo{Kind: "agent_runtime", Action: action, Category: category},
		Severity:      schema.SeverityInfo,
		Endpoint:      schema.EndpointInfo{OS: "darwin"},
		Harness:       schema.HarnessInfo{Name: harness},
		Message:       action,
	}
}
