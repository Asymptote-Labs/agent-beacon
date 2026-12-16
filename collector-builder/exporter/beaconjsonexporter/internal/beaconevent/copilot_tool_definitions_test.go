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

func TestSplitCopilotMCPToolName(t *testing.T) {
	cases := []struct {
		name       string
		wantServer string
		wantTool   string
		wantOK     bool
	}{
		{"mcp__github-mcp-server__get_me", "github-mcp-server", "get_me", true},
		{"github-mcp-server-get_me", "github-mcp-server", "get_me", true},
		{"github-mcp-server-get_file_contents", "github-mcp-server", "get_file_contents", true},
		{"beacon-managed-beacon_lookup", "beacon-managed", "beacon_lookup", true},
		{"notes-save_note", "notes", "save_note", true},
		{"my-custom-server-get_item", "", "my-custom-server-get_item", true},
		{"github-mcp-server-", "", "", false},
		{"-leading", "", "", false},
		{"trailing-", "", "", false},
		{"view", "", "", false},
		{"read_bash", "", "", false},
		{"task", "", "", false},
	}
	for _, tc := range cases {
		s, tool, ok := splitCopilotMCPToolName(tc.name)
		if s != tc.wantServer || tool != tc.wantTool || ok != tc.wantOK {
			t.Errorf("splitCopilotMCPToolName(%q) = (%q, %q, %v), want (%q, %q, %v)", tc.name, s, tool, ok, tc.wantServer, tc.wantTool, tc.wantOK)
		}
	}
}

func TestCopilotToolDefinitionsCopyCommonAndPeerUser(t *testing.T) {
	defs := []map[string]interface{}{
		{
			"type":        "function",
			"name":        "github-mcp-server-get_me",
			"description": "Get the authenticated GitHub user.",
			"parameters":  map[string]interface{}{"type": "object"},
		},
		{
			"type":        "function",
			"name":        "task",
			"description": "Delegate to a subagent.",
			"parameters":  map[string]interface{}{"type": "object"},
		},
	}
	rawDefs, err := json.Marshal(defs)
	if err != nil {
		t.Fatal(err)
	}

	makeTraces := func(withPeer bool) ptrace.Traces {
		traces := ptrace.NewTraces()
		rs := traces.ResourceSpans().AppendEmpty()
		resAttrs := rs.Resource().Attributes()
		resAttrs.PutStr("service.name", "github-copilot")
		resAttrs.PutStr("service.version", "1.2.3")
		resAttrs.PutStr(asymptoteobserve.AttributeOrigin, string(asymptoteobserve.OriginCI))
		resAttrs.PutStr(asymptoteobserve.AttributeRunProvider, "github")
		resAttrs.PutStr(asymptoteobserve.AttributeRunID, "run-42")
		resAttrs.PutStr("vcs.repository.url", "https://github.com/org/repo")
		resAttrs.PutStr("vcs.branch.name", "main")
		resAttrs.PutStr("user_agent.name", "copilot-cli")
		resAttrs.PutStr("user_agent.version", "1.2.3")
		if withPeer {
			resAttrs.PutStr(PeerUIDAttribute, "501")
			resAttrs.PutStr(PeerUserAttribute, "alice")
		}
		span := rs.ScopeSpans().AppendEmpty().Spans().AppendEmpty()
		span.SetName("chat claude-sonnet-4.6")
		span.Attributes().PutStr("gen_ai.operation.name", "chat")
		span.Attributes().PutStr("gen_ai.conversation.id", "sess-peer-1")
		span.Attributes().PutStr("gen_ai.request.model", "claude-sonnet-4.6")
		span.Attributes().PutStr("gen_ai.tool.definitions", string(rawDefs))
		return traces
	}

	conv := NewConverter(Options{PeerUser: true})

	// With peer resolved: derived events carry the peer user and all common fields from base.
	events := conv.EventsFromTraces(makeTraces(true))
	derivedCount := 0
	for _, ev := range events {
		if ev.Event.Action != "mcp.tool_listed" && ev.Event.Action != "session.context" {
			continue
		}
		derivedCount++
		if ev.User.UID != "501" || ev.User.Name != "alice" {
			t.Fatalf("%s user = %+v, want {UID:501 Name:alice}", ev.Event.Action, ev.User)
		}
		if ev.Harness.Version != "1.2.3" {
			t.Fatalf("%s harness.version = %q, want 1.2.3", ev.Event.Action, ev.Harness.Version)
		}
		if ev.Origin != asymptoteobserve.OriginCI {
			t.Fatalf("%s origin = %q, want ci", ev.Event.Action, ev.Origin)
		}
		if ev.Run == nil || ev.Run.Provider != "github" || ev.Run.RunID != "run-42" {
			t.Fatalf("%s run = %+v, want github/run-42", ev.Event.Action, ev.Run)
		}
		if ev.Repository != "https://github.com/org/repo" || ev.Branch != "main" {
			t.Fatalf("%s repo/branch = %q/%q", ev.Event.Action, ev.Repository, ev.Branch)
		}
		if ev.UserAgent == nil || ev.UserAgent.Name != "copilot-cli" {
			t.Fatalf("%s user_agent = %+v", ev.Event.Action, ev.UserAgent)
		}
		if ev.Event.Action == "mcp.tool_listed" {
			if ev.MCP == nil || ev.MCP.Server != "github-mcp-server" || ev.MCP.Tool != "get_me" {
				t.Fatalf("unexpected MCP info for github-mcp-server-get_me: %+v", ev.MCP)
			}
		}
	}
	if derivedCount != 2 {
		t.Fatalf("expected 2 derived events, got %d", derivedCount)
	}

	// With PeerUser on and no peer uid: derived events carry empty User (never ProcessUser).
	eventsNoPeer := conv.EventsFromTraces(makeTraces(false))
	for _, ev := range eventsNoPeer {
		if ev.Event.Action != "mcp.tool_listed" && ev.Event.Action != "session.context" {
			continue
		}
		if ev.User.UID != "" || ev.User.Name != "" {
			t.Fatalf("%s with PeerUser=true and no peer uid got user = %+v, want empty", ev.Event.Action, ev.User)
		}
	}
}
