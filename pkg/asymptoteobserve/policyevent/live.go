package policyevent

import (
	"strings"

	obs "github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// liveHooks is what today's enforcement hooks decide on, per harness: whether the prompt hook
// runs, which tool calls the tool hook matches, and whether the session hook evaluates the
// session's start. It is the one place to change when a harness gains enforcement or the tool
// matcher is widened (policy v2 decision 4).
//
// Source: beacon-enterprise README.md, "Claude Code", "Codex" and "Cursor" sections:
//   - Claude Code: enforce-session (SessionStart), enforce-prompt (UserPromptSubmit),
//     enforce-tool (PreToolUse, on every tool the telemetry pre-tool hook records).
//   - Codex (CLI, IDE extension, desktop app; one ~/.codex/hooks.json): enforce-session
//     (SessionStart), enforce-prompt (UserPromptSubmit), enforce-tool (PreToolUse: its shell
//     tool, apply_patch and MCP tools).
//   - Cursor IDE: enforce-session (sessionStart), enforce-prompt (beforeSubmitPrompt),
//     enforce-tool (preToolUse, every tool, and beforeMCPExecution). The cursor-agent CLI is out
//     of scope, and Cursor's runs of the Claude Code hooks enforce nothing (an event relabeled
//     from another runtime's hooks, harness.compat_source, is not).
//
// The tool hook sees these calls; it asks the edge about one only when a prefilter of the
// organization holds for it (policyprefilter), and a rule's own expression is its prefilter, so
// a call a rule is true for is one the edge was asked about.
//
// A session reaches the edge when the hook's agent controls table finds its model or harness may
// break one (controlset); the edge decides it, so it is what a live policy acts on.
//
// Only hook-collected events count (harness.collection_method "hook"); a gateway, OTLP or
// session-sync record never reached /decide.
var liveHooks = map[string]liveHook{
	obs.HarnessClaudeCode:   {sessions: true, prompts: true, tools: claudeTool},
	obs.HarnessCodexCLI:     {sessions: true, prompts: true, tools: codexTool},
	obs.HarnessCodexDesktop: {sessions: true, prompts: true, tools: codexTool},
	obs.HarnessCursor:       {sessions: true, prompts: true, tools: cursorTool},
}

type liveHook struct {
	sessions bool
	prompts  bool
	// tools reports whether the tool hook's matcher selects the call; nil selects none.
	tools func(obs.Event) bool
}

// claudeTools are the built-in tools Claude Code's tool hook matches, lower-cased: those of the
// telemetry pre-tool hook's matcher (cli/beacon hooks.ClaudePreToolUseMatcher), which also
// matches every MCP tool.
var claudeTools = map[string]bool{
	"bash": true, "powershell": true, "edit": true, "write": true, "multiedit": true, "read": true,
	"glob": true, "grep": true, "webfetch": true, "websearch": true, "agent": true, "skill": true,
}

// claudeTool is Claude Code's tool hook matcher: an MCP tool, or one of claudeTools.
func claudeTool(e obs.Event) bool {
	return mcpTool(e) || e.Tool != nil && claudeTools[strings.ToLower(e.Tool.Name)]
}

// codexTool is Codex's tool hook matcher: an MCP tool, its shell tool (Bash) or apply_patch.
func codexTool(e obs.Event) bool {
	if mcpTool(e) || e.Tool == nil {
		return mcpTool(e)
	}
	name := strings.ToLower(e.Tool.Name)
	return name == "bash" || name == codexPatchTool
}

// cursorTool is Cursor's tool hook, which has no matcher: every tool call. Cursor's telemetry
// also records an edit a second time, from afterFileEdit, under that name and with no call id;
// that record repeats a call already counted, so it is not one.
func cursorTool(e obs.Event) bool {
	return e.Tool == nil || e.Tool.Name != "afterFileEdit"
}

// mcpTool reports a call to a tool reached over MCP. The telemetry hooks
// record one with an mcp block naming the tool, and the server where the runtime's name says it
// (Cursor's MCP:<tool> names none), under the runtime's own name, which IsMCPToolName reads in
// every spelling.
func mcpTool(e obs.Event) bool {
	if e.MCP != nil && (e.MCP.Server != "" || e.MCP.Tool != "") {
		return true
	}
	if e.Tool != nil && obs.IsMCPToolName(e.Tool.Name) {
		return true
	}
	return e.GenAI != nil && e.GenAI.Tool != nil && obs.IsMCPToolName(e.GenAI.Tool.Name)
}

// LiveVisible reports whether today's enforcement hooks would have sent e to the edge's
// /v1/enforce/decide, so a backtest can tell what a live policy could have acted on.
func LiveVisible(e obs.Event) bool {
	if e.Harness.CollectionMethod != obs.CollectionMethodHook || e.Harness.CompatSource != "" {
		return false
	}
	hook, ok := liveHooks[e.Harness.Name]
	if !ok {
		return false
	}
	switch KindOf(e) {
	case KindSession:
		return hook.sessions
	case KindPrompt:
		return hook.prompts
	case KindToolCall:
		return hook.tools != nil && hook.tools(e)
	}
	return false
}
