package asymptoteobserve

import "strings"

// OTLPContent is where one runtime's own OTLP export carries content: the text a person typed, a
// model wrote, or a tool was given or returned. It is read from the switches the runtime offers
// for leaving that content out of its export, and says what the runtime itself sends when they are
// off: an attribute it keeps with a placeholder (Redact, Marker), an attribute it leaves out
// (Remove), or a record it does not send at all (Drop). Applying it to records the runtime exported
// with content on gives what it would have exported with content off.
//
// The OTLP forward applies it when it sends metadata only (--otlp-forward-content metadata). A
// runtime OTLPContentOf does not know has no such statement, so the forward cannot send its logs
// and spans without risking its content, and install refuses the combination.
type OTLPContent struct {
	// Prefix is the namespace the runtime puts on its record names ("claude_code."), taken off a
	// name before Records is read.
	Prefix string
	// Marker is what the runtime writes in place of an attribute it redacts.
	Marker string
	// Records is what each record holds, by name without Prefix: a log record by its event.name
	// (or body), a span by its name, a span event by its name. A record not listed holds no
	// content.
	Records map[string]OTLPRecordContent
}

// OTLPRecordContent is the content of one kind of record.
type OTLPRecordContent struct {
	// Drop says the record is content as a whole: the runtime does not send it at all.
	Drop bool
	// Redact are the attributes the runtime keeps with Marker in place of their value.
	Redact []string
	// Remove are the attributes the runtime leaves out.
	Remove []string
}

// Record is what the record named name holds, its name compared without Prefix and case.
func (c OTLPContent) Record(name string) OTLPRecordContent {
	name = strings.ToLower(strings.TrimSpace(name))
	return c.Records[strings.TrimPrefix(name, c.Prefix)]
}

// OTLPContentOf is the content statement of the runtime harness names (any spelling, any surface of
// it), and false for a runtime that has none.
func OTLPContentOf(harness string) (OTLPContent, bool) {
	switch name := NormalizeHarnessName(harness); {
	case name == HarnessClaudeCode || name == HarnessClaudeCowork:
		// Cowork runs Claude Code's agent and exports its records under Claude Code's names.
		return claudeCodeOTLPContent, true
	case HarnessFamily(name) == HarnessCodexCLI:
		return codexOTLPContent, true
	}
	return OTLPContent{}, false
}

// claudeCodeOTLPContent is Claude Code's export with OTEL_LOG_USER_PROMPTS,
// OTEL_LOG_ASSISTANT_RESPONSES, OTEL_LOG_TOOL_DETAILS, OTEL_LOG_TOOL_CONTENT and
// OTEL_LOG_RAW_API_BODIES off, as its monitoring reference documents each gate
// (code.claude.com/docs/en/monitoring-usage). Names a gate also hides (skill, agent, workflow and
// MCP names, which become "custom") are kept: they say what ran, not what was said. Commands, file
// paths and tool arguments are content, and so is a tool's full error message, which repeats them;
// error_type and error_class carry the category.
var claudeCodeOTLPContent = OTLPContent{
	Prefix: "claude_code.",
	Marker: "<REDACTED>",
	Records: map[string]OTLPRecordContent{
		// Log records.
		"user_prompt":        {Redact: []string{"prompt", "prompt_text"}},
		"assistant_response": {Redact: []string{"response"}},
		"tool_result":        {Remove: []string{"tool_parameters", "tool_input", "error"}},
		"tool_decision":      {Remove: []string{"tool_parameters", "tool_input"}},
		"api_request_body":   {Drop: true},
		"api_response_body":  {Drop: true},
		"system_prompt":      {Drop: true},
		// Spans.
		"interaction":    {Redact: []string{"user_prompt"}, Remove: []string{"new_context"}},
		"llm_request":    {Remove: []string{"new_context", "system_reminders", "system_prompt_preview", "user_system_prompt", "response.model_output"}},
		"tool":           {Remove: []string{"file_path", "full_command", "tool_input", "new_context"}},
		"tool.execution": {Remove: []string{"error"}},
		"hook":           {Remove: []string{"hook_definitions"}},
		// Span events: what a tool read, ran or returned.
		"tool.output": {Drop: true},
	},
}

// codexOTLPContent is Codex's export with log_user_prompt off: codex.user_prompt keeps its prompt
// attribute as "[REDACTED]". Codex has no switch for a tool call's arguments and output, which
// codex.tool_result logs whole, and keeps them out of its spans (which carry only their lengths), so
// they are removed here as its spans leave them out (codex-rs/otel tool_result.rs).
var codexOTLPContent = OTLPContent{
	Prefix: "codex.",
	Marker: "[REDACTED]",
	Records: map[string]OTLPRecordContent{
		"user_prompt": {Redact: []string{"prompt"}},
		"tool_result": {Remove: []string{"arguments", "output"}},
	},
}
