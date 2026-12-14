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
		})
	}
}

func TestFromEnforceRequestRejects(t *testing.T) {
	for name, r := range map[string]EnforceRequest{
		"local block":   {Phase: PhasePrompt, Harness: "claude", LocalBlock: &LocalBlock{Detector: "aws_key"}},
		"unknown phase": {Phase: "session", Harness: "claude"},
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
}

func TestApplies(t *testing.T) {
	prompt := event("claude_code", obs.CollectionMethodHook, "prompt.submitted")
	call := event("claude_code", obs.CollectionMethodHook, "command.executed")
	reply := event("claude_code", obs.CollectionMethodHook, "agent.message")
	cases := []struct {
		kind string
		e    obs.Event
		want bool
	}{
		{"any", prompt, true}, {"any", call, true}, {"any", reply, false},
		{"prompt", prompt, true}, {"prompt", call, false},
		{"tool_call", call, true}, {"tool_call", prompt, false},
		{"", prompt, false}, {"bogus", call, false},
	}
	for _, c := range cases {
		if got := Applies(c.kind, c.e); got != c.want {
			t.Errorf("Applies(%q, %s) = %v", c.kind, c.e.Event.Action, got)
		}
	}
}

func TestLiveVisible(t *testing.T) {
	mcp := func(e obs.Event) obs.Event { e.MCP = &obs.MCPInfo{Server: "db", Tool: "query"}; return e }
	cases := []struct {
		name string
		e    obs.Event
		want bool
	}{
		{"claude prompt", event("claude_code", obs.CollectionMethodHook, "prompt.submitted"), true},
		{"codex prompt", event("codex_cli", obs.CollectionMethodHook, "prompt.submitted"), true},
		{"cursor mcp", mcp(event("cursor", obs.CollectionMethodHook, "mcp.tool_invoked")), true},
		{"claude bash", event("claude_code", obs.CollectionMethodHook, "command.executed"), false},
		{"otlp prompt", event("claude_code", obs.CollectionMethodOTLP, "prompt.submitted"), false},
		{"gateway mcp", mcp(event("claude_code", obs.CollectionMethodGateway, "mcp.tool_invoked")), false},
		{"other harness", event("gemini_cli", obs.CollectionMethodHook, "prompt.submitted"), false},
		{"mcp result", mcp(event("claude_code", obs.CollectionMethodHook, "tool.completed")), false},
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
