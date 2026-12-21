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
// spellings of the value an enforcement request names), and backtested by its rules
// (controlset.Expression, on each of controlset.EventKinds) on the event this hook writes for the
// same call or prompt. The rule must give the hook's record, its decision view and the live
// request's event the verdict the list gives, so a control means the same live and in history.
// A model's rules look at prompts and tool calls; a session's start, where the hooks decide, is
// neither. Codex's and Cursor's prompt hooks name the model; Claude Code's records are read with
// their session's model (TestClaudeCodeRecordsDecideModelControlsWithTheSessionsModel).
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
	codexPrompt := func(model string) map[string]interface{} {
		return map[string]interface{}{"session_id": "s-1", "transcript_path": "/tmp/s-1.jsonl", "cwd": "/repo", "hook_event_name": "UserPromptSubmit", "prompt": "hi", "model": model, "turn_id": "t-1"}
	}
	cursorPrompt := func(model string) map[string]interface{} {
		return map[string]interface{}{"conversation_id": "s-1", "generation_id": "g-1", "hook_event_name": "beforeSubmitPrompt", "prompt": "hi", "cursor_version": "3.33.23", "workspace_roots": []interface{}{"/repo"}, "model": model}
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
		{"a context marker on a denied model", "codex", runPromptSubmit, codexPrompt("o1[1m]"),
			policyevent.EnforceRequest{Phase: policyevent.PhasePrompt, Prompt: "hi", Model: "o1[1m]"},
			controlset.TargetModel, controlset.ListDeny, modelDeny, true},
		{"a context marker on an allowed model", "codex", runPromptSubmit, codexPrompt("claude-opus-4-6[1m]"),
			policyevent.EnforceRequest{Phase: policyevent.PhasePrompt, Prompt: "hi", Model: "claude-opus-4-6[1m]"},
			controlset.TargetModel, controlset.ListAllow, modelAllow, false},
		{"Cursor's effort on an allowed model", "cursor", runPromptSubmit, cursorPrompt("grok-4.7-high"),
			policyevent.EnforceRequest{Phase: policyevent.PhasePrompt, Prompt: "hi", Model: "grok-4.7-high"},
			controlset.TargetModel, controlset.ListAllow, modelAllow, false},
		{"Cursor's effort on an unlisted model", "cursor", runPromptSubmit, cursorPrompt("grok-4.6-high"),
			policyevent.EnforceRequest{Phase: policyevent.PhasePrompt, Prompt: "hi", Model: "grok-4.6-high"},
			controlset.TargetModel, controlset.ListAllow, modelAllow, true},
		{"a session's start is not a model rule's event", "claude", runSessionStart, claudeStart("o1"),
			policyevent.EnforceRequest{Phase: policyevent.PhaseSession, Model: "o1"},
			controlset.TargetModel, controlset.ListDeny, modelDeny, false},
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
				for _, kind := range controlset.EventKinds(c.target) {
					if !policyevent.Applies(kind, e) {
						continue
					}
					if got, err = threatrules.EvalMatch(prog, e); err != nil {
						t.Fatalf("%s: %v", name, err)
					}
					break
				}
				if got != c.want {
					t.Errorf("%s event (%s, model %q, skill %v, harness %q): %s = %v, want %v", name, e.Event.Action, e.Model, e.Skill, e.Harness.Name, expr, got, c.want)
				}
			}
		})
	}
}

// Claude Code names the model only at SessionStart, and the enforcement hooks send the session's
// model on every prompt and tool call. Read in order (policyevent.SessionModels), the records of a
// Claude Code session decide a model control as the requests for them do.
func TestClaudeCodeRecordsDecideModelControlsWithTheSessionsModel(t *testing.T) {
	start := map[string]interface{}{"session_id": "s-1", "transcript_path": "/tmp/s-1.jsonl", "cwd": "/repo", "hook_event_name": "SessionStart", "source": "startup", "model": "o1[1m]"}
	expr, err := controlset.Expression(controlset.TargetModel, controlset.ListDeny, []string{"gpt-4o", "o1"})
	if err != nil {
		t.Fatal(err)
	}
	prog, err := threatrules.CompileMatch(expr)
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		run     func(*cobra.Command, []string)
		payload map[string]interface{}
		live    policyevent.EnforceRequest
	}{
		"prompt": {runPromptSubmit,
			map[string]interface{}{"session_id": "s-1", "transcript_path": "/tmp/s-1.jsonl", "cwd": "/repo", "hook_event_name": "UserPromptSubmit", "prompt": "hi"},
			policyevent.EnforceRequest{Phase: policyevent.PhasePrompt, Prompt: "hi"}},
		"MCP call": {runPreTool,
			map[string]interface{}{"session_id": "s-1", "transcript_path": "/tmp/s-1.jsonl", "cwd": "/repo", "hook_event_name": "PreToolUse", "tool_name": "mcp__linear__list", "tool_input": map[string]interface{}{}, "tool_use_id": "toolu_1"},
			policyevent.EnforceRequest{Phase: policyevent.PhaseTool, ToolName: "mcp__linear__list", ToolInput: map[string]interface{}{}, ToolUseID: "toolu_1"}},
	} {
		t.Run(name, func(t *testing.T) {
			setupHookConfigDirs(t)
			platformFlag = "claude"
			logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
			t.Setenv("BEACON_ENDPOINT_LOG", logPath)
			runHookWithInput(t, runSessionStart, start)
			runHookWithInput(t, c.run, c.payload)
			recorded := writtenEvents(t, logPath)
			if last := recorded[len(recorded)-1]; last.Model != "" {
				t.Fatalf("Claude Code's %s record names model %q; this test is for one that names none", name, last.Model)
			}
			var models policyevent.SessionModels
			var written asymptoteobserve.Event
			for _, e := range recorded {
				written = models.Read(e)
			}
			view, ok := policyevent.DecisionView(written)
			if !ok {
				t.Fatalf("no decision view of %s", written.Event.Action)
			}
			// What the enforcement hook sends: the session's model, as SessionStart reported it.
			c.live.Harness, c.live.SessionID, c.live.Cwd, c.live.Model = "claude", "s-1", "/repo", "o1[1m]"
			live, err := policyevent.FromEnforceRequest(c.live)
			if err != nil {
				t.Fatal(err)
			}
			for which, e := range map[string]asymptoteobserve.Event{"written": written, "decision view": view, "live": live} {
				got := false
				for _, kind := range controlset.EventKinds(controlset.TargetModel) {
					if policyevent.Applies(kind, e) {
						if got, err = threatrules.EvalMatch(prog, e); err != nil {
							t.Fatalf("%s: %v", which, err)
						}
						break
					}
				}
				if !got {
					t.Errorf("%s event (%s, model %q): %s did not match", which, e.Event.Action, e.Model, expr)
				}
			}
		})
	}
}

// writtenEvents is every line of the runtime log at logPath, in order, as the events they record.
func writtenEvents(t *testing.T, logPath string) []asymptoteobserve.Event {
	t.Helper()
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	var events []asymptoteobserve.Event
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var event asymptoteobserve.Event
		if err := json.Unmarshal([]byte(line), &event); err != nil {
			t.Fatal(err)
		}
		events = append(events, event)
	}
	return events
}

// lastWrittenEvent is the last line of the runtime log at logPath, as the event it records.
func lastWrittenEvent(t *testing.T, logPath string) asymptoteobserve.Event {
	t.Helper()
	events := writtenEvents(t, logPath)
	return events[len(events)-1]
}
