package mcpaudit

import (
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/claudesession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
)

func TestAuditClaudeTranscriptResults(t *testing.T) {
	lines := []string{
		`{"type":"assistant","timestamp":"2026-06-15T00:01:00Z","sessionId":"session","uuid":"request","message":{"content":[{"type":"tool_use","id":"a","name":"mcp__notes__read","input":{}},{"type":"tool_use","id":"b","name":"mcp__notes__write","input":{}},{"type":"tool_use","id":"file","name":"Read","input":{"file_path":"notes.txt"}}]}}`,
		`{"type":"user","timestamp":"2026-06-15T00:01:02Z","sessionId":"session","uuid":"response","parentUuid":"request","message":{"content":[{"type":"tool_result","tool_use_id":"a","content":"ok"},{"type":"tool_result","tool_use_id":"b","is_error":true,"content":"failed"},{"type":"tool_result","tool_use_id":"file","is_error":true,"content":"missing"},{"type":"tool_result","tool_use_id":"unmatched","is_error":true,"content":"unknown origin"}]}}`,
	}
	records := make([]claudesession.Record, len(lines))
	for i, line := range lines {
		records[i].Line = i + 1
		if err := json.Unmarshal([]byte(line), &records[i].Entry); err != nil {
			t.Fatal(err)
		}
	}
	var events []schema.Event
	for _, mapped := range claudesession.MapSession(claudesession.SessionRef{ID: "session"}, records, claudesession.MapOptions{}) {
		events = append(events, mapped.Event)
	}
	for _, order := range []string{"append", "reverse"} {
		t.Run(order, func(t *testing.T) {
			if order == "reverse" {
				slices.Reverse(events)
			}
			r, err := Scan(nil, "", cutoff, cutoff.Add(time.Hour), stream(events...), false)
			if err != nil || len(r.OutsideConfig) != 1 || r.UnattributedActivity != 0 {
				t.Fatalf("report: %+v, %v", r, err)
			}
			row := r.OutsideConfig[0]
			if row.Name != "notes" || row.Calls != 2 || row.KnownOutcomes != 2 || row.Failures != 1 || len(row.Tools) != 2 {
				t.Fatalf("lost MCP results or counted non-MCP calls: %+v", row)
			}
			if row.Tools[0].Name != "read" || row.Tools[0].KnownOutcomes != 1 || row.Tools[0].Failures != 0 || row.Tools[1].Name != "write" || row.Tools[1].Failures != 1 {
				t.Fatalf("tool attribution: %+v", row.Tools)
			}
		})
	}
}

func TestAuditLinksUnnamedResultOnlyToMCPCall(t *testing.T) {
	invoked := event("claude_code", "mcp.tool_invoked", "linked", "notes", "read", 0)
	invoked.Harness.CollectionMethod = "poll"
	result := event("claude_code", "tool.failed", "linked", "", "", time.Second)
	result.Harness.CollectionMethod = "poll"
	orphan := event("claude_code", "tool.failed", "orphan", "", "", time.Second)
	orphan.Harness.CollectionMethod = "poll"
	resource := event("claude_code", "tool.failed", "linked", "notes", "read", time.Second)
	resource.MCP.Method = &schema.MCPMethodInfo{Name: "resources/read"}

	for _, tc := range []struct {
		name     string
		events   []schema.Event
		failures int
	}{
		{"linked out of order", []schema.Event{result, orphan, invoked}, 1},
		{"resource exclusion", []schema.Event{resource, orphan, invoked}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, err := Scan(nil, "", cutoff, cutoff.Add(time.Minute), stream(tc.events...), false)
			if err != nil || len(r.OutsideConfig) != 1 || r.UnattributedActivity != 0 {
				t.Fatalf("report: %+v, %v", r, err)
			}
			if row := r.OutsideConfig[0]; row.Calls != 1 || row.KnownOutcomes != tc.failures || row.Failures != tc.failures {
				t.Fatalf("call stats: %+v", row.Stats)
			}
		})
	}
}
