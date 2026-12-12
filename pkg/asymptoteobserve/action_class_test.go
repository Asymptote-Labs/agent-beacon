package asymptoteobserve

import (
	"strings"
	"testing"
)

// One action has one category, whichever writer left it empty, and the agent's own output is
// filed under agent, not under the session around it.
func TestPrepareEventForWriteFillsTheActionsCategory(t *testing.T) {
	for action, want := range map[string]string{
		"agent.message":    "agent",
		"agent.reasoning":  "agent",
		"session.started":  "session",
		"session.handoff":  "session",
		"token.usage":      "metric",
		"approval.denied":  "approval",
		"policy.blocked":   "approval",
		"mcp.tool_invoked": "mcp",
		"tool.failed":      "tool",
		"vendor.thing":     "",
	} {
		event := shareEventAt("2026-10-01T10:00:00Z", "claude_code", CollectionMethodHook, action, "")
		if got := PrepareEventForWrite(event, DefaultMaxEventBytes, EventSanitizeOptions{}).Event.Category; got != want {
			t.Errorf("%s: category = %q, want %q", action, got, want)
		}
	}
	kept := shareEventAt("2026-10-01T10:00:00Z", "claude_code", CollectionMethodHook, "vendor.thing", "inventory")
	if got := PrepareEventForWrite(kept, DefaultMaxEventBytes, EventSanitizeOptions{}).Event.Category; got != "inventory" {
		t.Errorf("a writer's own category for an action the table does not know = %q, want it kept", got)
	}
}

// A session lifecycle event with no category is a session event to every reader, not "other".
func TestEventKindReadsTheActionTable(t *testing.T) {
	started := shareEventAt("2026-10-01T10:00:00Z", "claude_code", CollectionMethodHook, "session.started", "")
	NormalizeTraceEvent(&started)
	if got := EventKind(started); got != EventKindSession {
		t.Errorf("session.started kind = %q, want %q", got, EventKindSession)
	}
	// An approval names the command it decides without becoming a command event.
	approval := shareEventAt("2026-10-01T10:00:00Z", "claude_code", CollectionMethodHook, "approval.requested", "")
	approval.Command = &CommandInfo{Command: "rm -rf build"}
	if got := EventKind(approval); got != EventKindApproval {
		t.Errorf("approval.requested with a command kind = %q, want %q", got, EventKindApproval)
	}
}

// A reply spelling no writer writes any more is the agent's reply to every reader, but is not
// named as a reply action: it keeps the model-request naming it was written under.
func TestReplyAliasesAreReaderSpellingsOnly(t *testing.T) {
	for _, action := range []string{"agent.response", "assistant.message", "agent.plan", "agent.response.completed"} {
		event := shareEventAt("2026-10-01T10:00:00Z", "opencode", CollectionMethodPlugin, action, "agent")
		if got := EventKind(event); got != EventKindAgentMessage {
			t.Errorf("%s kind = %q, want %q", action, got, EventKindAgentMessage)
		}
		if replyAction(action) {
			t.Errorf("%s names a reply action; only the spellings writers write do", action)
		}
	}
	if !replyAction("agent.message") || !replyAction("agent.reasoning") {
		t.Error("agent.message and agent.reasoning name the request's reply")
	}
}

// A post-tool hook writes tool.invoked for a tool it has no more specific action for: with a
// result it is the call's result, and every spelling of an invocation is a tool_call.
func TestTraceEventTypeFollowsToolReport(t *testing.T) {
	result := withCall(shareEventAt("2026-10-01T10:00:00Z", "claude_code", CollectionMethodHook, "tool.invoked", "tool"), "toolu_1", "WebFetch", nil, "page")
	if got := TraceEventType(result); got != "tool_result" {
		t.Errorf("tool.invoked with a result = %q, want tool_result", got)
	}
	for _, action := range []string{"tool.invoked", "tool.call", "tool.execute.before", "tool.execution_start", "tool.started"} {
		event := withCall(shareEventAt("2026-10-01T10:00:00Z", "opencode", CollectionMethodPlugin, action, "tool"), "c1", "bash", nil, nil)
		if got := TraceEventType(event); got != "tool_call" {
			t.Errorf("%s = %q, want tool_call", action, got)
		}
	}
}

// The turn-end marker is told from a tool's completion whichever way its writer attached a tool
// block, and the constructor builds one the predicate recognizes.
func TestTurnEndMarker(t *testing.T) {
	base := shareEventAt("2026-10-01T10:00:00Z", "claude_code", CollectionMethodHook, "prompt.submitted", "prompt")
	base.Prompt = &PromptInfo{Text: "hi"}
	base.Command = &CommandInfo{Command: "ls"}
	end := NewTurnEndEvent(base)
	if !IsPayloadlessTurnEnd(end) || end.Event.Category != "tool" || end.Message != TurnEndMessage {
		t.Fatalf("NewTurnEndEvent = %+v, want the payloadless marker", end)
	}
	emptyTool := end
	emptyTool.Tool = &ToolInfo{}
	if !IsPayloadlessTurnEnd(emptyTool) || !traceTurnEnd(TraceEventFromEvent(emptyTool, "e", 1)) {
		t.Error("a tool block that names nothing is still the turn end, to the event and the trace reader alike")
	}
	completed := withCall(end, "toolu_1", "Bash", nil, nil)
	if IsPayloadlessTurnEnd(completed) || traceTurnEnd(TraceEventFromEvent(completed, "e", 1)) {
		t.Error("a completion naming its call is a tool's, not the turn end")
	}
}

func TestApprovalOutcomeOf(t *testing.T) {
	approval := func(action, decision string) Event {
		e := shareEventAt("2026-10-01T10:00:00Z", "devin-cli", CollectionMethodHook, action, "approval")
		if decision != "" {
			e.Approval = &ApprovalInfo{Decision: decision}
		}
		return e
	}
	for _, tc := range []struct {
		event Event
		want  string
	}{
		{approval("approval.requested", "rejected"), ApprovalOutcomeDenied},
		// The word is outside the table; the action its writer derived says denied.
		{approval("approval.denied", "interrupted"), ApprovalOutcomeDenied},
		{approval("approval.requested", "interrupted"), ApprovalOutcomeRequested},
		{approval("approval.allowed", ""), ApprovalOutcomeAllowed},
		{approval("policy.blocked", ""), ApprovalOutcomeDenied},
		{shareEventAt("2026-10-01T10:00:00Z", "claude_code", CollectionMethodHook, "command.executed", "command"), ""},
	} {
		if got := ApprovalOutcomeOf(tc.event); got != tc.want {
			t.Errorf("%s %+v = %q, want %q", tc.event.Event.Action, tc.event.Approval, got, tc.want)
		}
	}
	enforced := shareEventAt("2026-10-01T10:00:00Z", "claude_code", CollectionMethodHook, "command.executed", "command")
	enforced.Policy = &PolicyInfo{Decision: "deny", Enforcement: "enforce"}
	if got := ApprovalOutcomeOf(enforced); got != ApprovalOutcomeDenied {
		t.Errorf("an enforcing policy's deny = %q, want denied", got)
	}
	enforced.Policy.Enforcement = "monitor"
	if got := ApprovalOutcomeOf(enforced); got != "" {
		t.Errorf("a monitoring policy's deny on a command = %q, want no approval", got)
	}
}

// A denial and the call it blocked share one call key even where the runtime gives the approval
// and the call uids of their own (Oh My Pi), which their action ids hold.
func TestPhaseCallKeyPairsADenialWithItsCall(t *testing.T) {
	denial := withCall(shareEventAt("2026-10-01T10:00:00Z", HarnessOMP, CollectionMethodPlugin, "approval.denied", "approval"), "call-7", "bash", nil, nil)
	denial.GenAI.Tool.Call.UID = "approval-1"
	denial.Approval = &ApprovalInfo{Decision: "deny"}
	call := withCall(shareEventAt("2026-10-01T10:00:01Z", HarnessOMP, CollectionMethodPlugin, "tool.invoked", "tool"), "call-7", "bash", nil, nil)
	call.GenAI.Tool.Call.UID = "beacon-1"
	phases := ProjectPhases([]Event{denial, call})
	if len(phases) != 2 {
		t.Fatalf("phases = %d, want the approval and the call", len(phases))
	}
	if phases[0].ActionID == phases[1].ActionID {
		t.Fatal("the approval and the call are two actions")
	}
	if phases[0].CallKey == "" || phases[0].CallKey != phases[1].CallKey {
		t.Fatalf("call keys = %q and %q, want one key naming call-7", phases[0].CallKey, phases[1].CallKey)
	}
	var te TraceEventV1
	te.SetPhaseOf(TracePhase{CallKey: phases[1].CallKey})
	if te.CallKey != phases[1].CallKey {
		t.Fatalf("trace event call_key = %q, want the phase's", te.CallKey)
	}
}

func TestCollectionMethods(t *testing.T) {
	if got := CanonicalMethods([]string{CollectionMethodPoll, CollectionMethodProxy, CollectionMethodHook}); len(got) != 3 || got[0] != CollectionMethodHook || got[1] != CollectionMethodProxy {
		t.Errorf("CanonicalMethods = %v, want hook, proxy, poll", got)
	}
	for platform, want := range map[string]string{
		"opencode": CollectionMethodPlugin, "pi": CollectionMethodPlugin, "omo": CollectionMethodPlugin,
		"openclaw": CollectionMethodPlugin, "amp": CollectionMethodPlugin,
		"claude": CollectionMethodHook, "vscode": CollectionMethodHook, "kimi": CollectionMethodHook, "": "",
	} {
		if got := CollectionMethodForPlatform(platform); got != want {
			t.Errorf("CollectionMethodForPlatform(%q) = %q, want %q", platform, got, want)
		}
	}
}

// A family is the surfaces of one runtime that share its session store: the Codex pair. Claude
// Cowork shares Claude Code's key contract, not its runtime, so it stays its own family -- every
// reader that folds a family (token usage, handoff, the OTLP forward) would otherwise take Cowork
// for Claude Code.
func TestHarnessFamilyAndChatApps(t *testing.T) {
	for name, want := range map[string]string{
		"Codex Desktop": HarnessCodexCLI, HarnessCodexDesktop: HarnessCodexCLI, HarnessCodexCLI: HarnessCodexCLI,
		HarnessClaudeCowork: HarnessClaudeCowork, "claude": HarnessClaudeCode, "gemini": HarnessGeminiCLI,
	} {
		if got := HarnessFamily(name); got != want {
			t.Errorf("HarnessFamily(%q) = %q, want %q", name, got, want)
		}
	}
	for name, want := range map[string]string{
		HarnessCodexDesktop: "codex_cli,codex_desktop",
		HarnessCodexCLI:     "codex_cli,codex_desktop",
		HarnessClaudeCode:   "claude_code",
		HarnessClaudeCowork: "claude_cowork",
		"":                  "",
	} {
		if got := strings.Join(HarnessFamilyMembers(name), ","); got != want {
			t.Errorf("HarnessFamilyMembers(%q) = %q, want %q", name, got, want)
		}
	}
	if NormalizeHarnessName("GitHubCopilotChat") != HarnessVSCodeCopilot {
		t.Error("Copilot Chat's product token names VS Code Copilot")
	}
	if !HarnessIsChatApp("claude.ai") || !HarnessIsChatApp(HarnessChatGPTDesktop) || HarnessIsChatApp(HarnessClaudeCode) {
		t.Error("the chat apps are the browser and desktop chats only")
	}
}

func TestShellToolsIncludePwshAndRunInTerminal(t *testing.T) {
	for _, name := range []string{"pwsh", "run_in_terminal", "PowerShell", "Bash"} {
		if !IsShellCommandTool(name) {
			t.Errorf("IsShellCommandTool(%q) = false", name)
		}
	}
}
