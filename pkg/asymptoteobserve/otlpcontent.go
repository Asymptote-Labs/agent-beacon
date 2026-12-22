package asymptoteobserve

import "strings"

// OTLPRedacted is what the OTLP forward's metadata mode writes in place of text it does not send,
// as Claude Code writes it for a prompt with OTEL_LOG_USER_PROMPTS off.
const OTLPRedacted = "<REDACTED>"

// maxOTLPLabel is the longest text OTLPLabel takes for a label. Names, ids and categories are
// short; a longer value under a listed key is something else.
const maxOTLPLabel = 200

// otlpLabels are the OTLP attributes whose text says what ran and never what was said: names, ids,
// categories and versions, the same keys for every runtime and every kind of record. Text under
// any other key is content as far as the forward knows, so a runtime's new attribute is redacted
// until it is added here, and never sent by being unknown. Add a key only when every runtime that
// writes it writes a name or one of a fixed set of values; an error message, a path, a command or
// a free-form reason does not belong. Ids and measurements need no entry (otlpIDs, otlpMeasures).
var otlpLabels = otlpKeySet(
	// The record.
	"event.name", "event.timestamp", "event.kind", "event_type",
	// The app and the account.
	"app.version", "app.entrypoint", "originator", "terminal.type", "client.platform", "auth_mode", "auth_method", "user.email",
	// The model and how it was asked.
	"model", "final_model", "slug", "provider_name", "speed", "effort", "reasoning_effort", "model_reasoning_effort", "service_tier",
	"gen_ai.system", "gen_ai.provider.name", "gen_ai.operation.name", "gen_ai.request.model", "gen_ai.response.model",
	"gen_ai.response.finish_reasons", "stop_reason", "query_source", "query_source_safe", "llm_request.context",
	// The tool, server, skill, agent, plugin, workflow or command, by name.
	"tool_name", "tool_name_safe", "tool_namespace", "tool_source", "tool_origin", "gen_ai.tool.name", "gen_ai.tool.type",
	"bash_command_class", "bash_argv0", "language",
	"mcp_server", "mcp_servers", "mcp_server.name", "mcp_server_scope", "mcp_tool.name", "server_name", "server_scope", "transport_type",
	"skill_name", "skill.name", "skill.source", "skill.kind", "skill.scope", "invocation_trigger",
	"agent_name", "agent.name", "agent_type", "agent.type", "agent.source", "subagent_type",
	"plugin.name", "plugin.version", "plugin.scope", "marketplace.name", "workflow.name", "command_name", "command_source",
	"hook_event", "hook_name", "hook_type", "hook_source",
	// What was decided and how it ended.
	"decision", "decision_type", "decision_source", "source", "approval_policy", "sandbox_policy", "permission_mode", "from_mode", "to_mode",
	"classifier_verdict", "network.policy.decision", "request_status", "startup.phase", "startup.status", "install.trigger", "enabled_via",
	"trigger", "start_type", "mention_type", "status", "outcome", "risk_level", "delivery.mode",
	// What went wrong, by category. The message itself ("error", "error.message") is content: it
	// repeats the command, path or prompt that failed.
	"error_type", "error.type", "error_class", "error_code", "error_name", "error_category", "exception.type", "category", "refusal_category",
	"http.request.method",
	// The repository.
	"vcs.repository.url.full", "vcs.repository.name", "vcs.owner.name", "vcs.provider.name",
	"vcs.ref.head.revision", "vcs.ref.head.name", "vcs.ref.head.type",
)

// otlpIDs and otlpMeasures are the last words of the keys that name an id ("session.id", "call_id")
// and a measurement ("duration_ms", "input_token_count"; "num_hooks" by its first word). They hold for a key no list has, but only
// when the value looks the part: Codex writes its token counts and durations as text.
var (
	otlpIDs      = otlpKeySet("id", "uuid", "hash")
	otlpMeasures = otlpKeySet("ms", "ns", "seconds", "count", "tokens", "bytes", "chars", "length", "size", "usd", "micros",
		"sequence", "seq", "attempt", "attempts", "uses", "code", "limit", "window")
)

func otlpKeySet(keys ...string) map[string]bool {
	set := make(map[string]bool, len(keys))
	for _, key := range keys {
		set[key] = true
	}
	return set
}

// OTLPLabel reports whether text, an OTLP attribute's value under key, may be sent by a forward
// that carries metadata only: it is empty, true or false, a label under a key known to hold one
// (otlpLabels), an id under a key that names an id, or a number under a key that names a
// measurement. Anything else may be content. Numbers and booleans OTLP itself types as such are
// not text and need no answer here.
func OTLPLabel(key, text string) bool {
	if text == "" || text == "true" || text == "false" {
		return true
	}
	if len(text) > maxOTLPLabel || strings.ContainsAny(text, "\r\n") {
		return false
	}
	key = strings.ToLower(key)
	if otlpLabels[key] {
		return true
	}
	last := key[strings.LastIndexAny(key, "._")+1:]
	return otlpIDs[last] && onlyBytes(text, isIDByte) ||
		(otlpMeasures[last] || strings.HasPrefix(key, "num_")) && onlyBytes(text, func(c byte) bool { return isDigit(c) || c == '.' || c == '-' })
}

// OTLPName reports whether text, a name a record carries outside its attributes (a span's, a span
// event's, a scope's), is written as one: short, and only of the bytes an identifier is written
// with. A tracing library or an app can put a message, a path or JSON there instead, in any
// language. Nothing vouches for these names the way otlpLabels does for a key, so this says what a
// name may hold, never what it may not.
func OTLPName(text string) bool {
	return len(text) <= maxOTLPLabel && onlyBytes(text, isIDByte)
}

func onlyBytes(text string, allowed func(byte) bool) bool {
	for i := range len(text) {
		if !allowed(text[i]) {
			return false
		}
	}
	return true
}

func isDigit(c byte) bool { return '0' <= c && c <= '9' }

// isIDByte is a byte an id or a name is written with: an ASCII letter, a digit or one of a few marks.
// White space, quotes, braces, slashes and every other script are not, so neither a sentence, a
// path nor JSON is one.
func isIDByte(c byte) bool {
	return isDigit(c) || 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || strings.IndexByte("-_.:@#=+", c) >= 0
}
