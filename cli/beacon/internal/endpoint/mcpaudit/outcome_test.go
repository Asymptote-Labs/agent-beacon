package mcpaudit

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
)

func TestAuditClaudeHookOutcomeEvidence(t *testing.T) {
	hook := func(action, id, tool string, offset time.Duration) schema.Event {
		e := event("claude_code", action, id, "notes", tool, offset)
		e.Harness.CollectionMethod = "hook"
		return e
	}
	start := hook("tool.invoked", "1", "paired", 0)
	post := hook("mcp.tool_invoked", "1", "paired", time.Second)
	invokeOnly := hook("mcp.tool_invoked", "2", "unknown", 0)
	typedFailure := hook("tool.failed", "3", "typed_failure", 0)
	resultFailure := hook("mcp.tool_invoked", "4", "result_failure", 0)
	resultSuccess := hook("mcp.tool_invoked", "5", "result_success", 0)
	pollStart := hook("tool.invoked", "6", "mixed_sources", 0)
	pollResult := hook("mcp.tool_invoked", "6", "mixed_sources", time.Second)
	pollResult.Harness.CollectionMethod = "poll"
	for _, result := range []struct {
		e    *schema.Event
		json string
	}{
		{&resultFailure, `{"isError":true,"content":[{"type":"text","text":"private fixture result"}]}`},
		{&resultSuccess, `{"isError":false,"content":[{"type":"text","text":"private fixture result"}]}`},
	} {
		if err := json.Unmarshal([]byte(result.json), &result.e.GenAI.Tool.Call.Result); err != nil {
			t.Fatal(err)
		}
	}
	data := []schema.Event{post, typedFailure, resultSuccess, invokeOnly, pollStart, start, resultFailure, pollResult}
	assertReport := func(t *testing.T) string {
		t.Helper()
		r, err := Scan(nil, "", cutoff, cutoff.Add(time.Minute), stream(data...), false)
		if err != nil || len(r.OutsideConfig) != 1 {
			t.Fatalf("report: %+v, %v", r, err)
		}
		row := r.OutsideConfig[0]
		if row.Calls != 6 || row.KnownOutcomes != 4 || row.Failures != 2 || row.FailureRate == nil || *row.FailureRate != .5 {
			t.Fatalf("notes stats: %+v", row.Stats)
		}
		type counts struct {
			tool          string
			known, failed int
		}
		var got []counts
		for _, tool := range row.Tools {
			got = append(got, counts{tool.Name, tool.KnownOutcomes, tool.Failures})
		}
		want := []counts{{"mixed_sources", 0, 0}, {"paired", 1, 0}, {"result_failure", 1, 1}, {"result_success", 1, 0}, {"typed_failure", 1, 1}, {"unknown", 0, 0}}
		if !slices.Equal(got, want) {
			t.Fatalf("outcome counts = %v; want %v", got, want)
		}
		encoded, err := json.Marshal(r)
		if err != nil || strings.Contains(string(encoded), "private fixture result") {
			t.Fatalf("report leaked a result or could not be marshaled: %v", err)
		}
		return string(encoded)
	}
	first := assertReport(t)
	slices.Reverse(data)
	if assertReport(t) != first {
		t.Fatal("changing record order changed the outcome report")
	}
}
