package policyevent

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"testing"

	obs "github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

var update = flag.Bool("update", false, "rewrite the event of each golden pair from its request")

// golden is one pair: an edge decide request and the Event the telemetry hooks write for the same
// hook input. kind and live_visible are what KindOf and LiveVisible say of the event. The files
// are fixtures for the Python services too.
type golden struct {
	Description string          `json:"description"`
	Request     EnforceRequest  `json:"request"`
	Event       json.RawMessage `json:"event"`
	Kind        Kind            `json:"kind"`
	LiveVisible bool            `json:"live_visible"`
}

func TestGoldenPairs(t *testing.T) {
	paths, err := filepath.Glob(filepath.Join("testdata", "golden", "*.json"))
	if err != nil || len(paths) == 0 {
		t.Fatalf("no golden pairs: %v", err)
	}
	for _, path := range paths {
		t.Run(filepath.Base(path), func(t *testing.T) {
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var g golden
			if err := json.Unmarshal(data, &g); err != nil {
				t.Fatal(err)
			}
			got, err := FromEnforceRequest(g.Request)
			if err != nil {
				t.Fatal(err)
			}
			if *update {
				g.Event, _ = json.Marshal(got)
				g.Kind, g.LiveVisible = KindOf(got), LiveVisible(got)
				var buf bytes.Buffer
				enc := json.NewEncoder(&buf)
				enc.SetIndent("", "  ")
				enc.SetEscapeHTML(false)
				if err := enc.Encode(g); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
					t.Fatal(err)
				}
				return
			}
			var want obs.Event
			if err := json.Unmarshal(g.Event, &want); err != nil {
				t.Fatal(err)
			}
			// Compared as written JSON: the event a hook writes is its JSON.
			gotJSON, _ := json.Marshal(got)
			wantJSON, _ := json.Marshal(want)
			if !bytes.Equal(gotJSON, wantJSON) {
				t.Fatalf("FromEnforceRequest:\n got %s\nwant %s", gotJSON, wantJSON)
			}
			if k := KindOf(want); k != g.Kind {
				t.Errorf("KindOf = %q, want %q", k, g.Kind)
			}
			if v := LiveVisible(want); v != g.LiveVisible {
				t.Errorf("LiveVisible = %v, want %v", v, g.LiveVisible)
			}
			// The decision's view of the event a decision built is that event: requestOf reads
			// back what FromEnforceRequest wrote.
			view, ok := DecisionView(want)
			if !ok {
				t.Fatal("DecisionView: not a prompt or tool call")
			}
			if viewJSON, _ := json.Marshal(view); !bytes.Equal(viewJSON, wantJSON) {
				t.Errorf("DecisionView:\n got %s\nwant %s", viewJSON, wantJSON)
			}
		})
	}
}

func TestFromEnforceRequestRejects(t *testing.T) {
	for name, r := range map[string]EnforceRequest{
		"local block":   {Phase: PhasePrompt, Harness: "claude", LocalBlock: &LocalBlock{Detector: "aws_key"}},
		"unknown phase": {Phase: "sessions", Harness: "claude"},
		"empty phase":   {Harness: "claude"},
	} {
		if _, err := FromEnforceRequest(r); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func event(harness, method, action string) obs.Event {
	return obs.Event{Event: obs.EventInfo{Action: action}, Harness: obs.HarnessInfo{Name: harness, CollectionMethod: method}}
}

func TestKindOfTellsCallsFromResults(t *testing.T) {
	for action, want := range map[string]Kind{
		"prompt.submitted":   KindPrompt,
		"tool.invoked":       KindToolCall,
		"command.executed":   KindToolCall,
		"file.read":          KindToolCall,
		"file.modified":      KindToolCall,
		"mcp.tool_invoked":   KindToolCall,
		"tool.completed":     "",
		"tool.failed":        "",
		"tool.result":        "",
		"approval.requested": "",
		"agent.message":      "",

		"network.connection":    KindNetwork,
		"network.name_mismatch": "", // about a connection that has an event of its own
	} {
		if got := KindOf(event("claude_code", obs.CollectionMethodHook, action)); got != want {
			t.Errorf("KindOf(%s) = %q, want %q", action, got, want)
		}
	}

	// A gateway's record of a result carried back: the result without the call's target.
	result := event("claude_code", obs.CollectionMethodGateway, "mcp.tool_invoked")
	result.GenAI = &obs.GenAIInfo{Tool: &obs.GenAIToolInfo{Call: &obs.GenAIToolCallInfo{Result: "rows"}}}
	if got := KindOf(result); got != "" {
		t.Errorf("gateway MCP result: KindOf = %q", got)
	}
	result.MCP = &obs.MCPInfo{Server: "db", Tool: "query"}
	if got := KindOf(result); got != KindToolCall {
		t.Errorf("MCP call with result: KindOf = %q", got)
	}
	read := event("claude_code", obs.CollectionMethodGateway, "file.read")
	read.GenAI = result.GenAI
	if got := KindOf(read); got != "" {
		t.Errorf("gateway read result: KindOf = %q", got)
	}

	// Metadata-only forwarding drops the result text; the record is still a result, not a call.
	stripped := event("claude_code", obs.CollectionMethodGateway, "mcp.tool_invoked")
	stripped.GenAI = &obs.GenAIInfo{Tool: &obs.GenAIToolInfo{Name: "query", Call: &obs.GenAIToolCallInfo{Result: "rows"}}}
	obs.StripToMetadata(&stripped, nil)
	if got := KindOf(stripped); got != "" {
		t.Errorf("metadata-only gateway MCP result: KindOf = %q", got)
	}
	strippedRead := event("claude_code", obs.CollectionMethodGateway, "file.read")
	if got := KindOf(strippedRead); got != "" {
		t.Errorf("metadata-only gateway read result: KindOf = %q", got)
	}
	// A hook's call keeps its kind without a target.
	if got := KindOf(event("claude_code", obs.CollectionMethodHook, "file.read")); got != KindToolCall {
		t.Errorf("hook read without a path: KindOf = %q", got)
	}
}

// Cursor's telemetry hooks record an MCP call as MCP:<tool> with only mcp.tool, as its postToolUse
// payload names no server (cli/beacon-hooks TestRunPostToolEmitsCursorMCPGenAIFields), and Cursor's
// beforeMCPExecution enforcement hook acts on every such call.
func TestLiveVisibleCursorMCPWithoutServer(t *testing.T) {
	var e obs.Event
	if err := json.Unmarshal([]byte(`{
		"event": {"action": "mcp.tool_invoked"},
		"harness": {"name": "cursor", "collection_method": "hook"},
		"session": {"id": "conv-mcp", "working_directory": "/repo"},
		"tool": {"name": "MCP:get_organizations"},
		"mcp": {"tool": "get_organizations", "method": {"name": "tools/call"}},
		"gen_ai": {"operation": {"name": "execute_tool"}, "tool": {"name": "get_organizations",
			"call": {"arguments": {"jsonrpc_request_id": "req-1"}, "result": {"organizations": ["meulo"]}}}}
	}`), &e); err != nil {
		t.Fatal(err)
	}
	if !LiveVisible(e) {
		t.Fatal("Cursor MCP call without a server: LiveVisible = false")
	}
	view, ok := DecisionView(e)
	if !ok {
		t.Fatal("DecisionView: not a tool call")
	}
	if view.Tool == nil || view.Tool.Name != "MCP:get_organizations" || view.MCP == nil || view.MCP.Tool != "get_organizations" {
		t.Errorf("view names the call %+v %+v, want Cursor's MCP:get_organizations", view.Tool, view.MCP)
	}
	if view.GenAI == nil || view.GenAI.Tool == nil || view.GenAI.Tool.Call == nil || view.GenAI.Tool.Call.Result != nil {
		t.Errorf("view keeps the result, which a decision before the call never sees: %+v", view.GenAI)
	}
}

func TestApplies(t *testing.T) {
	prompt := event("claude_code", obs.CollectionMethodHook, "prompt.submitted")
	call := event("claude_code", obs.CollectionMethodHook, "command.executed")
	reply := event("claude_code", obs.CollectionMethodHook, "agent.message")
	start := event("claude_code", obs.CollectionMethodHook, "session.started")
	cases := []struct {
		kind string
		e    obs.Event
		want bool
	}{
		{"prompt", prompt, true}, {"prompt", call, false}, {"prompt", start, false}, {"prompt", reply, false},
		{"tool_call", call, true}, {"tool_call", prompt, false}, {"tool_call", start, false},
		// A session rule looks at the whole session: every event of it.
		{"session", start, true}, {"session", prompt, true}, {"session", call, true}, {"session", reply, true},
		{"session", event("claude_code", obs.CollectionMethodHook, "session.ended"), true},
		{"any", prompt, false}, {"", prompt, false}, {"bogus", call, false},
	}
	for _, c := range cases {
		if got := Applies(c.kind, c.e); got != c.want {
			t.Errorf("Applies(%q, %s) = %v", c.kind, c.e.Event.Action, got)
		}
	}
}

func TestLiveVisible(t *testing.T) {
	mcp := func(e obs.Event) obs.Event { e.MCP = &obs.MCPInfo{Server: "db", Tool: "query"}; return e }
	skill := func(e obs.Event) obs.Event {
		e.Tool, e.Skill = &obs.ToolInfo{Name: "Skill"}, &obs.SkillInfo{Name: "deploy"}
		return e
	}
	tool := func(name string, e obs.Event) obs.Event { e.Tool = &obs.ToolInfo{Name: name}; return e }
	cases := []struct {
		name string
		e    obs.Event
		want bool
	}{
		{"claude prompt", event("claude_code", obs.CollectionMethodHook, "prompt.submitted"), true},
		{"codex prompt", event("codex_cli", obs.CollectionMethodHook, "prompt.submitted"), true},
		{"cursor mcp", mcp(event("cursor", obs.CollectionMethodHook, "mcp.tool_invoked")), true},
		{"claude bash", tool("Bash", event("claude_code", obs.CollectionMethodHook, "command.executed")), true},
		{"claude read", tool("Read", event("claude_code", obs.CollectionMethodHook, "file.read")), true},
		{"claude tool the matcher takes by a part of its name", tool("TodoWrite", event("claude_code", obs.CollectionMethodHook, "tool.invoked")), true},
		{"claude tool its hook does not match", tool("ExitPlanMode", event("claude_code", obs.CollectionMethodHook, "tool.invoked")), false},
		{"claude tool in another case", tool("bash", event("claude_code", obs.CollectionMethodHook, "command.executed")), false},
		{"codex bash", tool("Bash", event("codex_cli", obs.CollectionMethodHook, "command.executed")), true},
		{"codex patch", tool("apply_patch", event("codex_cli", obs.CollectionMethodHook, "file.modified")), true},
		{"cursor shell", tool("Shell", event("cursor", obs.CollectionMethodHook, "command.executed")), true},
		{"cursor edit's second record", tool("afterFileEdit", event("cursor", obs.CollectionMethodHook, "file.modified")), false},
		{"otlp prompt", event("claude_code", obs.CollectionMethodOTLP, "prompt.submitted"), false},
		{"gateway mcp", mcp(event("claude_code", obs.CollectionMethodGateway, "mcp.tool_invoked")), false},
		{"other harness", event("gemini_cli", obs.CollectionMethodHook, "prompt.submitted"), false},
		{"mcp result", mcp(event("claude_code", obs.CollectionMethodHook, "tool.completed")), false},
		{"claude session", event("claude_code", obs.CollectionMethodHook, "session.started"), true},
		{"cursor session", event("cursor", obs.CollectionMethodHook, "session.started"), true},
		{"otlp session", event("claude_code", obs.CollectionMethodOTLP, "session.started"), false},
		{"claude skill", skill(event("claude_code", obs.CollectionMethodHook, "tool.invoked")), true},
		{"codex skill-shaped call", skill(event("codex_cli", obs.CollectionMethodHook, "tool.invoked")), false},
	}
	compat := event("cursor", obs.CollectionMethodHook, "prompt.submitted")
	compat.Harness.CompatSource = "claude_code"
	cases = append(cases, struct {
		name string
		e    obs.Event
		want bool
	}{"cursor running claude hooks", compat, false})
	for _, c := range cases {
		if got := LiveVisible(c.e); got != c.want {
			t.Errorf("%s: LiveVisible = %v", c.name, got)
		}
	}
}

func TestACodexPatchPathIsJoinedByItsOwnConvention(t *testing.T) {
	// The same request reads alike on a Windows device and a Linux edge.
	e, err := FromEnforceRequest(EnforceRequest{
		Phase: PhaseTool, SessionID: "s", Harness: "codex", Cwd: `C:\work\repo`, ToolName: "apply_patch",
		ToolInput: map[string]interface{}{"command": "*** Begin Patch\n*** Update File: src\\main.rs\n@@\n-a\n+b\n*** End Patch"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if e.File == nil || e.File.Path != `C:\work\repo\src\main.rs` {
		t.Fatalf("file = %+v", e.File)
	}
}
