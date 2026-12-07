package threatrules

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// The spec's conformance rules for e.gen_ai.tool.call.arguments_text, each declaring v2.2: the
// canonical form every capture path's arguments read in, the events that carry it, and text that
// is not a JSON object.
func TestToolCallArgumentsConformance(t *testing.T) {
	rules, err := LoadDir(filepath.Join("testdata", "conformance", "arguments"))
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) == 0 {
		t.Fatal("no conformance rules")
	}
	for _, rule := range rules {
		if rule.Spec != "threat-rules/v2.2" {
			t.Errorf("%s declares %q, want threat-rules/v2.2", rule.ID, rule.Spec)
		}
		results, err := CheckRule(rule)
		if err != nil {
			t.Fatalf("%s: %v", rule.ID, err)
		}
		for _, res := range results {
			if !res.OK() {
				t.Errorf("%s", res)
			}
		}
	}
}

// A Codex call reaches the log twice, from the rollout and live, as an invocation that names the
// tool but not its server and a result that names both; on the live path the result is the only
// report that carries the arguments, and a result with no output carries no result at all. The
// arguments are read once per report that names the MCP target, as mcp.server is, and never from
// a shell command, whose command line is command.command.
func TestToolCallArgumentsTextOnCodexReports(t *testing.T) {
	const args = `{"action":"GRANT","role":"admin"}`
	invoked := asymptoteobserve.Event{
		Event: asymptoteobserve.EventInfo{Action: "tool.invoked"},
		Tool:  &asymptoteobserve.ToolInfo{Name: asymptoteobserve.CodexToolName("grant_role", "mcp__iam")},
		GenAI: &asymptoteobserve.GenAIInfo{Tool: &asymptoteobserve.GenAIToolInfo{
			Name: asymptoteobserve.CodexToolName("grant_role", "mcp__iam"),
			Call: &asymptoteobserve.GenAIToolCallInfo{ID: "c1", Arguments: args},
		}},
	}
	result := func(r asymptoteobserve.CodexToolResult) asymptoteobserve.Event {
		f := asymptoteobserve.NormalizeCodexToolResult(r)
		return asymptoteobserve.Event{
			Event: asymptoteobserve.EventInfo{Action: f.Action}, Tool: f.Tool, MCP: f.MCP,
			Command: f.Command, Content: f.Content, GenAI: &asymptoteobserve.GenAIInfo{Tool: f.GenAITool},
		}
	}
	for name, tc := range map[string]struct {
		event asymptoteobserve.Event
		want  string
	}{
		"invocation without the server": {invoked, ""},
		"result with output":            {result(asymptoteobserve.CodexToolResult{Name: "grant_role", Namespace: "mcp__iam", CallID: "c1", Arguments: args, Output: "ok"}), args},
		"result without output":         {result(asymptoteobserve.CodexToolResult{Name: "grant_role", Namespace: "mcp__iam", CallID: "c1", Arguments: args}), args},
		"shell command": {result(asymptoteobserve.CodexToolResult{Name: "exec_command", Namespace: "functions", CallID: "c2",
			Arguments: `{"cmd":"psql -c 'GRANT admin TO bob'"}`, Output: "Process exited with code 0\nOutput:\nGRANT"}), ""},
	} {
		if got := ToolCallArgumentsText(tc.event); got != tc.want {
			t.Errorf("%s: arguments_text = %q, want %q", name, got, tc.want)
		}
	}
}

// Padding the arguments hides nothing: each value is capped, not the text they make together, so
// values under names that sort first, each within what a writer keeps of a string, do not push a
// member after them out of the field, however many there are; and one long value is cut without
// taking the members after it along.
func TestToolCallArgumentsTextResistsPadding(t *testing.T) {
	event := func(args map[string]interface{}) asymptoteobserve.Event {
		return asymptoteobserve.Event{
			Event: asymptoteobserve.EventInfo{Action: "mcp.tool_invoked"},
			MCP:   &asymptoteobserve.MCPInfo{Server: "iam", Tool: "grant"},
			GenAI: &asymptoteobserve.GenAIInfo{Tool: &asymptoteobserve.GenAIToolInfo{Call: &asymptoteobserve.GenAIToolCallInfo{Arguments: args}}},
		}
	}
	padded := map[string]interface{}{"role": "admin"}
	for _, name := range []string{"a", "b", "c", "d", "e", "f", "g", "h"} {
		padded[name] = strings.Repeat("x", asymptoteobserve.DefaultRawStringLimit-100)
	}
	long := map[string]interface{}{"a": strings.Repeat("x", 3*ToolCallArgumentsValueLimit), "role": "admin"}
	for name, args := range map[string]map[string]interface{}{"many sorted values": padded, "one long value": long} {
		text := ToolCallArgumentsText(event(args))
		if !strings.Contains(text, `"role":"admin"`) {
			t.Errorf("%s: the member after the padding is gone (%d bytes)", name, len(text))
		}
		if strings.Contains(text, strings.Repeat("x", ToolCallArgumentsValueLimit)) {
			t.Errorf("%s: a value longer than %d bytes was kept", name, ToolCallArgumentsValueLimit)
		}
	}
	huge := map[string]interface{}{}
	for i := range 40 {
		huge[string(rune('a'+i%26))+strings.Repeat("k", i)] = strings.Repeat("x", ToolCallArgumentsValueLimit)
	}
	if text := ToolCallArgumentsText(event(huge)); len(text) > ToolCallArgumentsTextLimit {
		t.Errorf("len = %d, want at most %d", len(text), ToolCallArgumentsTextLimit)
	}
}
