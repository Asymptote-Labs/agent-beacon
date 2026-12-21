package cmd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/controlset"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/policyevent"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/threatrules"
)

// An agent control is decided live by the hooks and the edge (controlset.Violation on the
// spellings of the value an enforcement request names), and backtested by its rule
// (controlset.Expression) on the event this hook writes for the same call or session start. The
// rule must give the hook's record, its decision view and the live request's event the verdict
// the list gives, so a control means the same live and in history.
func TestHookEventsDecideControlRulesAsTheEnforcementEventDoes(t *testing.T) {
	skillDeny := []string{"deploy", "internal-*"}
	mcpAllow := []string{"github", "linear-*"}
	modelDeny := []string{"gpt-4o", "o1"}
	modelAllow := []string{"claude-opus-4-6", "grok-4.7"}
	tool := func(name string, input map[string]interface{}) map[string]interface{} {
		return map[string]interface{}{
			"session_id": "s-1", "transcript_path": "/tmp/s-1.jsonl", "cwd": "/repo",
			"hook_event_name": "PreToolUse", "tool_name": name, "tool_input": input, "tool_use_id": "toolu_1",
		}
	}
	claudeStart := func(model string) map[string]interface{} {
		return map[string]interface{}{"session_id": "s-1", "transcript_path": "/tmp/s-1.jsonl", "cwd": "/repo", "hook_event_name": "SessionStart", "source": "startup", "model": model}
	}
	cursorStart := func(model string) map[string]interface{} {
		return map[string]interface{}{"conversation_id": "s-1", "hook_event_name": "sessionStart", "cursor_version": "3.33.23", "workspace_roots": []interface{}{"/repo"}, "model": model}
	}
	cases := []struct {
		name     string
		platform string
		run      func(*cobra.Command, []string)
		payload  map[string]interface{}
		live     policyevent.EnforceRequest
		target   string
		listMode string
		entries  []string
		want     bool
	}{
		{"denied skill", "claude", runPreTool, tool("Skill", map[string]interface{}{"skill": "deploy"}),
			policyevent.EnforceRequest{Phase: policyevent.PhaseTool, ToolName: "Skill", ToolInput: map[string]interface{}{"skill": "deploy"}},
			controlset.TargetSkill, controlset.ListDeny, skillDeny, true},
		{"prefix-denied skill", "claude", runPreTool, tool("Skill", map[string]interface{}{"skill": "internal-release"}),
			policyevent.EnforceRequest{Phase: policyevent.PhaseTool, ToolName: "Skill", ToolInput: map[string]interface{}{"skill": "internal-release"}},
			controlset.TargetSkill, controlset.ListDeny, skillDeny, true},
		{"a plugin's copy of a denied skill", "claude", runPreTool, tool("Skill", map[string]interface{}{"skill": "plugin:deploy"}),
			policyevent.EnforceRequest{Phase: policyevent.PhaseTool, ToolName: "Skill", ToolInput: map[string]interface{}{"skill": "plugin:deploy"}},
			controlset.TargetSkill, controlset.ListDeny, skillDeny, true},
		{"the part before a colon is not the skill", "claude", runPreTool, tool("Skill", map[string]interface{}{"skill": "deploy:notes"}),
			policyevent.EnforceRequest{Phase: policyevent.PhaseTool, ToolName: "Skill", ToolInput: map[string]interface{}{"skill": "deploy:notes"}},
			controlset.TargetSkill, controlset.ListDeny, skillDeny, false},
		{"other skill", "claude", runPreTool, tool("Skill", map[string]interface{}{"skill": "review"}),
			policyevent.EnforceRequest{Phase: policyevent.PhaseTool, ToolName: "Skill", ToolInput: map[string]interface{}{"skill": "review"}},
			controlset.TargetSkill, controlset.ListDeny, skillDeny, false},
		{"unlisted MCP server", "claude", runPreTool, tool("mcp__slack__post", map[string]interface{}{"text": "hi"}),
			policyevent.EnforceRequest{Phase: policyevent.PhaseTool, ToolName: "mcp__slack__post", ToolInput: map[string]interface{}{"text": "hi"}},
			controlset.TargetMCPServer, controlset.ListAllow, mcpAllow, true},
		{"prefix-listed MCP server", "claude", runPreTool, tool("mcp__linear-eu__list", map[string]interface{}{}),
			policyevent.EnforceRequest{Phase: policyevent.PhaseTool, ToolName: "mcp__linear-eu__list", ToolInput: map[string]interface{}{}},
			controlset.TargetMCPServer, controlset.ListAllow, mcpAllow, false},
		{"Claude Code's context marker on a denied model", "claude", runSessionStart, claudeStart("o1[1m]"),
			policyevent.EnforceRequest{Phase: policyevent.PhaseSession, Model: "o1[1m]"},
			controlset.TargetModel, controlset.ListDeny, modelDeny, true},
		{"Claude Code's context marker on an allowed model", "claude", runSessionStart, claudeStart("claude-opus-4-6[1m]"),
			policyevent.EnforceRequest{Phase: policyevent.PhaseSession, Model: "claude-opus-4-6[1m]"},
			controlset.TargetModel, controlset.ListAllow, modelAllow, false},
		{"Cursor's effort on an allowed model", "cursor", runSessionStart, cursorStart("grok-4.7-high"),
			policyevent.EnforceRequest{Phase: policyevent.PhaseSession, Model: "grok-4.7-high"},
			controlset.TargetModel, controlset.ListAllow, modelAllow, false},
		{"Cursor's effort on an unlisted model", "cursor", runSessionStart, cursorStart("grok-4.6-high"),
			policyevent.EnforceRequest{Phase: policyevent.PhaseSession, Model: "grok-4.6-high"},
			controlset.TargetModel, controlset.ListAllow, modelAllow, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			setupHookConfigDirs(t)
			platformFlag = c.platform
			logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
			t.Setenv("BEACON_ENDPOINT_LOG", logPath)
			runHookWithInput(t, c.run, c.payload)
			written := lastWrittenEvent(t, logPath)
			c.live.Harness, c.live.SessionID, c.live.Cwd = c.platform, "s-1", "/repo"
			if c.live.Phase == policyevent.PhaseTool {
				c.live.ToolUseID = "toolu_1"
			}
			live, err := policyevent.FromEnforceRequest(c.live)
			if err != nil {
				t.Fatal(err)
			}
			expr, err := controlset.Expression(c.target, c.listMode, c.entries)
			if err != nil {
				t.Fatal(err)
			}
			prog, err := threatrules.CompileMatch(expr)
			if err != nil {
				t.Fatal(err)
			}
			view, ok := policyevent.DecisionView(written)
			if !ok || !policyevent.LiveVisible(written) {
				t.Fatalf("the hook's record (%s) is not what the enforcement hook decides on (view %v)", written.Event.Action, ok)
			}
			for name, e := range map[string]asymptoteobserve.Event{"written": written, "decision view": view, "live": live} {
				got := false
				if policyevent.Applies(controlset.EventKind(c.target), e) {
					if got, err = threatrules.EvalMatch(prog, e); err != nil {
						t.Fatalf("%s: %v", name, err)
					}
				}
				if got != c.want {
					t.Errorf("%s event (%s, model %q, skill %v, harness %q): %s = %v, want %v", name, e.Event.Action, e.Model, e.Skill, e.Harness.Name, expr, got, c.want)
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
