package threatrules

import (
	"slices"
	"strings"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/textscan"
)

// ToolResultTextPath is the CEL path of the derived tool-result text, after the "e." prefix.
const ToolResultTextPath = "gen_ai.tool.call.result_text"

// ToolResultTextLimit bounds how much tool-result text one event exposes to rules. It is the
// limit the writers already apply to retained text such as prompt.text and command.output, so
// a rule over tool results costs what a rule over command output costs: CEL's matches() is RE2,
// which runs in time linear in its input, and this caps the input.
const ToolResultTextLimit = asymptoteobserve.DefaultStringLimit

// ToolResultText returns the text a rule sees as e.gen_ai.tool.call.result_text: what a tool
// that brings outside content into the agent's context returned, as retained in the log.
//
// It is empty unless all of these hold:
//
//   - The event carries gen_ai.tool.call.result.
//   - The event is a read-type tool result: file.read, mcp.tool_invoked, a tool named as an
//     MCP tool (mcp__server__tool, MCP:tool), a web fetch/search tool, an MCP resource tool
//     (read_mcp_resource, list_mcp_resources, list_mcp_resource_templates), a language-server
//     tool (LSP), a skill loader (skill, read_skill), or a tool whose tool.path is an http or https URL. These are the
//     results whose content came from somewhere other than the agent itself, which is where
//     indirect prompt injection arrives. A shell command's output already has its own field
//     (command.output), and a write or edit echoes what the agent produced.
//   - The event's content marker, if it has one, says content was retained (included, and
//     retention other than "metadata").
//
// A string result is used as is. An object or list result -- a hook's tool_response, an MCP
// content-block list -- contributes every string it contains, in key order, one per line,
// except that a content block in a list contributes its text without its metadata or encoded
// bytes (asymptoteobserve.ToolResultPlainText says exactly which fields).
// The text is then capped at ToolResultTextLimit and passed through the same secret redaction
// the writers apply, so a rule never sees more than was retained and never sees a credential
// the writer would have removed, whichever path produced the event.
//
// It is exported so that another engine implementing the Threat Rules contract can derive the
// field the same way; fixtures that exercise it only conform if the derivation agrees.
func ToolResultText(event asymptoteobserve.Event) string {
	if event.GenAI == nil || event.GenAI.Tool == nil || event.GenAI.Tool.Call == nil {
		return ""
	}
	result := event.GenAI.Tool.Call.Result
	if result == nil || !asymptoteobserve.IngestedToolResult(event) || !contentRetained(event.Content) {
		return ""
	}
	text := asymptoteobserve.ToolResultPlainText(result)
	if text == "" {
		return ""
	}
	return asymptoteobserve.CleanString(text, ToolResultTextLimit, true)
}

// deriveObserver, when set, is called once per withDerivedFields call. It is nil outside tests,
// which set it to count how often an event's fields are derived.
var deriveObserver func()

// withDerivedFields returns event with the engine-derived fields filled in. The sub-objects on
// the path are copied rather than written through, so the caller's event -- which is shared
// across rules and may be evidence in a Finding -- is never mutated.
func withDerivedFields(event asymptoteobserve.Event) asymptoteobserve.Event {
	if deriveObserver != nil {
		deriveObserver()
	}
	if event.Command != nil {
		// Derived, never asserted: an in-process caller's value is replaced, even by nothing.
		parsed, incomplete := ParsedCommandLine(event.Command.Command)
		if parsed != nil || incomplete || event.Command.ParsedCommands != nil || event.Command.ParsedIncomplete {
			command := *event.Command
			command.ParsedCommands, command.ParsedIncomplete = parsed, incomplete
			event.Command = &command
		}
	}
	if event.GenAI == nil {
		return event
	}
	resultText := ToolResultText(event)
	argumentsText := ToolCallArgumentsText(event)
	instructionsText := SystemInstructionsText(event)
	hasCall := event.GenAI.Tool != nil && event.GenAI.Tool.Call != nil
	callAsserted := hasCall && (event.GenAI.Tool.Call.ResultText != "" || event.GenAI.Tool.Call.ArgumentsText != "")
	if resultText == "" && argumentsText == "" && !callAsserted && instructionsText == "" && event.GenAI.SystemInstructionsText == "" {
		return event
	}
	// Either there is text to set or an in-process caller set a field itself; the fields are
	// derived, never asserted, so the second case is cleared.
	genAI := *event.GenAI
	genAI.SystemInstructionsText = instructionsText
	if resultText != "" || argumentsText != "" || callAsserted {
		tool := *genAI.Tool
		call := *tool.Call
		call.ResultText, call.ArgumentsText = resultText, argumentsText
		tool.Call = &call
		genAI.Tool = &tool
	}
	event.GenAI = &genAI
	return event
}

// withPresented returns event with its derived fields filled in and each presented field of
// fields followed by the excerpts its content marker keeps of it (PresentedText): the event as
// an expression that reads those fields with their excerpts (matcher.presents) reads it. fields
// are among those excerptFields reports of the event. It copies what it changes as
// withDerivedFields does.
func withPresented(event asymptoteobserve.Event, fields fieldSet) asymptoteobserve.Event {
	event = withDerivedFields(event)
	excerpts := event.Content.Excerpts
	if fields.has(textscan.FieldPromptText) && event.Prompt != nil && event.Prompt.Text != "" {
		prompt := *event.Prompt
		prompt.Text = PresentedText(prompt.Text, textscan.FieldPromptText, excerpts)
		event.Prompt = &prompt
	}
	if fields.has(textscan.FieldCommandOutput) && event.Command != nil && event.Command.Output != "" {
		command := *event.Command
		command.Output = PresentedText(command.Output, textscan.FieldCommandOutput, excerpts)
		event.Command = &command
	}
	if event.GenAI == nil || event.GenAI.Tool == nil {
		return event
	}
	tool := *event.GenAI.Tool
	if fields.has(textscan.FieldToolResultText) && tool.Call != nil && tool.Call.ResultText != "" {
		call := *tool.Call
		call.ResultText = PresentedText(call.ResultText, textscan.FieldToolResultText, excerpts)
		tool.Call = &call
	}
	if fields.has(textscan.FieldToolDescription) {
		tool.Description = PresentedText(tool.Description, textscan.FieldToolDescription, excerpts)
	}
	genAI := *event.GenAI
	genAI.Tool = &tool
	event.GenAI = &genAI
	return event
}

// excerptFields returns the presented fields an event's content marker keeps excerpts of, when it
// is retained (contentRetained): the fields an expression can read other than as written.
func excerptFields(content *asymptoteobserve.ContentInfo) fieldSet {
	var s fieldSet
	if content == nil || len(content.Excerpts) == 0 || !contentRetained(content) {
		return 0
	}
	for _, x := range content.Excerpts {
		if x.Text != "" && slices.Contains(textscan.Fields, x.Field) {
			s |= fieldBit(x.Field)
		}
	}
	return s
}

// ExcerptSeparator, between a presented field's text and each of its excerpts, is a newline,
// U+2026 and a newline: no pattern an excerpt plan holds can match across it
// (ExcerptPlanWarnings names a rule that has one).
//
// PresentedText returns a field's text as rules read it: the text, then each excerpt the content
// marker keeps of that field, in offset order, after the separator and redacted again (a writer
// that is not Beacon's may have written it). Excerpts past textscan.MaxExcerpts, or past
// textscan.MaxExcerptBytes as JSON escapes them, are dropped. A field with no text presents none:
// an excerpt only ever extends a text that was kept.
//
// It is exported so that another engine implementing the Threat Rules contract can present the
// fields the same way.
func PresentedText(text, field string, excerpts []asymptoteobserve.ContentExcerpt) string {
	if text == "" || len(excerpts) == 0 {
		return text
	}
	var mine []asymptoteobserve.ContentExcerpt
	for _, x := range excerpts {
		if x.Field == field && x.Text != "" {
			mine = append(mine, x)
		}
	}
	if len(mine) == 0 {
		return text
	}
	slices.SortStableFunc(mine, func(a, b asymptoteobserve.ContentExcerpt) int { return a.Offset - b.Offset })
	var b strings.Builder
	b.WriteString(text)
	size := 0
	for i, x := range mine {
		if size += textscan.EscapedLen(x.Text); i == textscan.MaxExcerpts || size > textscan.MaxExcerptBytes {
			break
		}
		b.WriteString(ExcerptSeparator)
		b.WriteString(asymptoteobserve.RedactString(x.Text))
	}
	return b.String()
}

func contentRetained(content *asymptoteobserve.ContentInfo) bool {
	if content == nil {
		// Most tool-result events carry no marker. What is in the log is what the writer
		// retained, after its redaction and truncation.
		return true
	}
	return content.Included && content.Retention != asymptoteobserve.ContentRetentionMetadata
}
