package cmd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/policyevent"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/threatrules"
)

// An agent control on skills or MCP servers is decided live on the event policyevent builds from
// the enforcement request, and backtested on the event this hook writes for the same call. The two
// must give a control's rule the same verdict, so a rule means the same live and in history.
func TestHookEventsDecideControlRulesAsTheEnforcementEventDoes(t *testing.T) {
	const skillDeny = `e.skill.name != "" && (e.skill.name in ["deploy"] || e.skill.name.startsWith("internal-"))`
	const mcpAllow = `e.mcp.server != "" && !(e.mcp.server in ["github"] || e.mcp.server.startsWith("linear-"))`
	cases := []struct {
		name      string
		tool      string
		input     map[string]interface{}
		expr      string
		eventKind string
		want      bool
	}{
		{"denied skill", "Skill", map[string]interface{}{"skill": "deploy"}, skillDeny, "any", true},
		{"prefix-denied skill", "Skill", map[string]interface{}{"skill": "internal-release"}, skillDeny, "any", true},
		{"other skill", "Skill", map[string]interface{}{"skill": "review"}, skillDeny, "any", false},
		{"unlisted MCP server", "mcp__slack__post", map[string]interface{}{"text": "hi"}, mcpAllow, "tool_call", true},
		{"prefix-listed MCP server", "mcp__linear-eu__list", map[string]interface{}{}, mcpAllow, "tool_call", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			setupHookConfigDirs(t)
			platformFlag = "claude"
			logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
			t.Setenv("BEACON_ENDPOINT_LOG", logPath)
			runHookWithInput(t, runPreTool, map[string]interface{}{
				"session_id": "claude-session", "transcript_path": "/tmp/claude-session.jsonl", "cwd": "/repo",
				"hook_event_name": "PreToolUse", "tool_name": c.tool, "tool_input": c.input, "tool_use_id": "toolu_1",
			})
			written := lastWrittenEvent(t, logPath)
			live, err := policyevent.FromEnforceRequest(policyevent.EnforceRequest{
				Phase: policyevent.PhaseTool, Harness: "claude", SessionID: "claude-session", Cwd: "/repo",
				ToolName: c.tool, ToolInput: c.input, ToolUseID: "toolu_1",
			})
			if err != nil {
				t.Fatal(err)
			}
			prog, err := threatrules.CompileMatch(c.expr)
			if err != nil {
				t.Fatal(err)
			}
			view, ok := policyevent.DecisionView(written)
			if !ok || !policyevent.LiveVisible(written) {
				t.Fatalf("the hook's record is not what the enforcement hook decides on (view %v)", ok)
			}
			for name, e := range map[string]asymptoteobserve.Event{"written": written, "decision view": view, "live": live} {
				got := false
				if policyevent.Applies(c.eventKind, e) {
					if got, err = threatrules.EvalMatch(prog, e); err != nil {
						t.Fatalf("%s: %v", name, err)
					}
				}
				if got != c.want {
					t.Errorf("%s event: verdict = %v, want %v", name, got, c.want)
				}
			}
		})
	}
}

// lastWrittenEvent is the last line of the runtime log at logPath, as the event it records.
func lastWrittenEvent(t *testing.T, logPath string) asymptoteobserve.Event {
	t.Helper()
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	var event asymptoteobserve.Event
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &event); err != nil {
		t.Fatal(err)
	}
	return event
}
