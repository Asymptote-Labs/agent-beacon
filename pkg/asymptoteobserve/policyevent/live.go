package policyevent

import (
	obs "github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// liveHooks is what today's enforcement hooks send to the edge's /v1/enforce/decide, per
// harness: whether the prompt hook runs, and which tool calls the tool hook matches. It is the
// one place to change when a harness gains enforcement or the tool matcher is widened beyond MCP
// (policy v2 decision 4).
//
// Source: beacon-enterprise README.md, "Claude Code", "Codex" and "Cursor" sections:
//   - Claude Code: enforce-prompt (UserPromptSubmit), enforce-tool (PreToolUse, MCP tools only).
//   - Codex (CLI, IDE extension, desktop app; one ~/.codex/hooks.json): enforce-prompt
//     (UserPromptSubmit), enforce-tool (PreToolUse, `^mcp__.*`).
//   - Cursor IDE: enforce-prompt (beforeSubmitPrompt), enforce-tool (beforeMCPExecution). The
//     cursor-agent CLI is out of scope, and Cursor's runs of the Claude Code hooks enforce
//     nothing (an event relabeled from another runtime's hooks, harness.compat_source, is not).
//
// Only hook-collected events count (harness.collection_method "hook"); a gateway, OTLP or
// session-sync record never reached /decide.
var liveHooks = map[string]liveHook{
	obs.HarnessClaudeCode:   {prompts: true, tools: mcpTool},
	obs.HarnessCodexCLI:     {prompts: true, tools: mcpTool},
	obs.HarnessCodexDesktop: {prompts: true, tools: mcpTool},
	obs.HarnessCursor:       {prompts: true, tools: mcpTool},
}

type liveHook struct {
	prompts bool
	// tools reports whether the tool hook's matcher selects the call; nil selects none.
	tools func(obs.Event) bool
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
	case KindPrompt:
		return hook.prompts
	case KindToolCall:
		return hook.tools != nil && hook.tools(e)
	}
	return false
}
