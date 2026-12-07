package threatrules

import "github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"

// ToolCallArgumentsTextPath is the CEL path of the derived tool-call arguments text, after the
// "e." prefix.
const ToolCallArgumentsTextPath = "gen_ai.tool.call.arguments_text"

// ToolCallArgumentsTextLimit bounds how much arguments text one event exposes to rules: the limit
// ToolResultTextLimit sets for a tool's result, so a rule over arguments costs what one over a
// result costs.
const ToolCallArgumentsTextLimit = asymptoteobserve.DefaultStringLimit

// ToolCallArgumentsText returns the text a rule sees as e.gen_ai.tool.call.arguments_text: what
// the agent asked an MCP tool to do, as retained in the log.
//
// It is empty unless all of these hold:
//
//   - The event carries gen_ai.tool.call.arguments.
//   - The event names the MCP tool it calls: mcp.server or mcp.tool is set. An MCP tool's
//     arguments are bound into no other field, while what rules read of every other tool is
//     (command.command, file.path, tool.path), so those are where a rule reads them. Naming the
//     target is also what makes this the call's own event on every capture path: a gateway's
//     result of an MCP call, Claude Code's transcript result, and an MCP call's earlier report
//     in a Codex rollout carry the arguments without the target, so a rule on the arguments
//     reads them on the same events, and as often, as a rule on mcp.server and mcp.tool. Whether
//     an event is the call or its result is not asked: no field of one event tells them apart on
//     every path (a Codex result without output carries no result at all).
//   - The event's content marker, if it has one, says content was retained (included, and
//     retention other than "metadata").
//
// The arguments are rendered by asymptoteobserve.CanonicalToolArguments, so the JSON text a
// gateway kept and the object a hook kept read alike, then capped at ToolCallArgumentsTextLimit
// and passed through the writers' secret redaction.
//
// It is exported so that another engine implementing the Threat Rules contract can derive the
// field the same way; fixtures that exercise it only conform if the derivation agrees.
func ToolCallArgumentsText(event asymptoteobserve.Event) string {
	if event.MCP == nil || event.MCP.Server == "" && event.MCP.Tool == "" {
		return ""
	}
	if event.GenAI == nil || event.GenAI.Tool == nil || event.GenAI.Tool.Call == nil {
		return ""
	}
	args := event.GenAI.Tool.Call.Arguments
	if args == nil || !contentRetained(event.Content) {
		return ""
	}
	text := asymptoteobserve.CanonicalToolArguments(args)
	if text == "" {
		return ""
	}
	return asymptoteobserve.CleanString(text, ToolCallArgumentsTextLimit, true)
}
