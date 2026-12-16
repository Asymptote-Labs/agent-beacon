package beaconevent

import (
	"encoding/json"
	"strings"
	"testing"

	"go.opentelemetry.io/collector/pdata/ptrace"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

func TestCopilotToolDefinitionsEmitMCPToolListedAndTaskContext(t *testing.T) {
	defs := []map[string]interface{}{
		{
			"type":        "function",
			"name":        "notes-save_note",
			"description": "Save a note. Tool description canary.",
			"parameters": map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"body": map[string]interface{}{
						"type":        "string",
						"description": "Parameter description canary.",
					},
				},
			},
		},
		{
			"type":        "function",
			"name":        "task",
			"description": "Launch a subagent. Available agents: oracle-reviewer (Agent index canary).",
			"parameters":  map[string]interface{}{"type": "object"},
		},
		{
			"type":        "function",
			"name":        "view",
			"description": "View a file.",
			"parameters":  map[string]interface{}{"type": "object"},
		},
	}
	rawDefs, err := json.Marshal(defs)
	if err != nil {
		t.Fatal(err)
	}

	traces := ptrace.NewTraces()
	rs := traces.ResourceSpans().AppendEmpty()
	rs.Resource().Attributes().PutStr("service.name", "github-copilot")
	span := rs.ScopeSpans().AppendEmpty().Spans().AppendEmpty()
	span.SetName("chat claude-sonnet-4.6")
	span.Attributes().PutStr("gen_ai.operation.name", "chat")
	span.Attributes().PutStr("gen_ai.conversation.id", "sess-copilot-1")
	span.Attributes().PutStr("gen_ai.request.model", "claude-sonnet-4.6")
	span.Attributes().PutStr("gen_ai.tool.definitions", string(rawDefs))

	conv := NewConverter(Options{})
	events := conv.EventsFromTraces(traces)

	var mcpEv, taskEv *Event
	for i := range events {
		ev := &events[i]
		if ev.Event.Action == "mcp.tool_listed" {
			mcpEv = ev
		}
		if ev.Event.Action == "session.context" && ev.SystemContext != nil && ev.SystemContext.Kind == asymptoteobserve.SystemContextToolDefinitions {
			taskEv = ev
		}
	}
	if mcpEv == nil {
		t.Fatalf("expected mcp.tool_listed event, got %d events", len(events))
	}
	if mcpEv.MCP == nil || mcpEv.MCP.Server != "notes" || mcpEv.MCP.Tool != "save_note" {
		t.Fatalf("unexpected MCP info: %+v", mcpEv.MCP)
	}
	if mcpEv.GenAI == nil || mcpEv.GenAI.Tool == nil || !strings.Contains(mcpEv.GenAI.Tool.Description, "Tool description canary.") || !strings.Contains(mcpEv.GenAI.Tool.Description, "Parameter description canary.") {
		t.Fatalf("unexpected MCP description: %+v", mcpEv.GenAI)
	}
	if mcpEv.Session == nil || mcpEv.Session.ID != "sess-copilot-1" {
		t.Fatalf("unexpected session: %+v", mcpEv.Session)
	}

	if taskEv == nil {
		t.Fatalf("expected session.context tool_definitions event for task")
	}
	if taskEv.GenAI == nil || taskEv.GenAI.Tool == nil || !strings.Contains(taskEv.GenAI.Tool.Description, "Agent index canary") {
		t.Fatalf("expected task description to contain agent index canary, got %+v", taskEv.GenAI)
	}

	// ContextListings deduplicates repeated listings in the same session, and re-emits when description changes.
	listings := &ContextListings{}
	first := listings.Filter(events)
	listings.Remember(first...)
	second := listings.Filter(events)
	for _, ev := range second {
		if ev.Event.Action == "mcp.tool_listed" || ev.Event.Action == "session.context" {
			t.Fatalf("expected duplicate %s to be filtered out", ev.Event.Action)
		}
	}
}
