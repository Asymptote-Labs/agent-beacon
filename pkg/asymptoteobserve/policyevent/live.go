package policyevent

import (
	obs "github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// liveHooks is what today's enforcement hooks decide on, per harness: whether the prompt hook
// runs, which tool calls the tool hook matches, and whether the session hook evaluates the
// session's start. It is the one place to change when a harness gains enforcement or the tool
// matcher is widened (policy v2 decision 4).
//
// Source: beacon-enterprise README.md, "Claude Code", "Codex" and "Cursor" sections:
//   - Claude Code: enforce-session (SessionStart), enforce-prompt (UserPromptSubmit),
//     enforce-tool (PreToolUse, `mcp__.*|Skill`: MCP tools and skill loads).
//   - Codex (CLI, IDE extension, desktop app; one ~/.codex/hooks.json): enforce-session
//     (SessionStart), enforce-prompt (UserPromptSubmit), enforce-tool (PreToolUse, `^mcp__.*`).
//   - Cursor IDE: enforce-session (sessionStart), enforce-prompt (beforeSubmitPrompt),
//     enforce-tool (beforeMCPExecution). The cursor-agent CLI is out of scope, and Cursor's runs
//     of the Claude Code hooks enforce nothing (an event relabeled from another runtime's hooks,
//     harness.compat_source, is not).
//
// A session reaches the edge when the hook's agent controls table finds its model or harness may
// break one (controlset); the edge decides it, so it is what a live policy acts on.
//
// Only hook-collected events count (harness.collection_method "hook"); a gateway, OTLP or
// session-sync record never reached /decide.
var liveHooks = map[string]liveHook{
	obs.HarnessClaudeCode:   {sessions: true, prompts: true, tools: mcpOrSkillTool},
	obs.HarnessCodexCLI:     {sessions: true, prompts: true, tools: mcpTool},
	obs.HarnessCodexDesktop: {sessions: true, prompts: true, tools: mcpTool},
	obs.HarnessCursor:       {sessions: true, prompts: true, tools: mcpTool},
}

type liveHook struct {
	sessions bool
	prompts  bool
	// tools reports whether the tool hook's matcher selects the call; nil selects none.
	tools func(obs.Event) bool
}

// mcpOrSkillTool is Claude Code's tool hook matcher: an MCP tool, or the Skill tool, which the
// telemetry hooks record with the skill it loads (asymptoteobserve.SkillName).
func mcpOrSkillTool(e obs.Event) bool {
	if mcpTool(e) {
		return true
	}
	return e.Skill != nil && e.Skill.Name != "" && e.Tool != nil && e.Tool.Name == "Skill"
}

// mcpTool is the tool hook's matcher: a call to a tool reached over MCP. The telemetry hooks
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
