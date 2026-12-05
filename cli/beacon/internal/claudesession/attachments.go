package claudesession

import (
	"encoding/json"
	"sort"
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// consumeAttachment records an attachment entry. Claude Code writes the context it puts in front of
// the model on its own as attachment entries: the instruction files it loaded, what hooks returned,
// the agents and MCP servers it announced, the workspace state, a file the user @-mentioned. Each
// becomes a session.context event with the text in gen_ai.system_instructions, which rules read as
// e.gen_ai.system_instructions_text, and its source in raw.claude_attachment.
//
// The text is read from the attachment's own fields, not from the `rendered` copy newer releases
// add, so a transcript written by an older Claude Code reads the same. An attachment with no text
// records nothing, and a hook_success only for the events whose stdout reaches the model or a
// PostToolUse hook that replaced a tool's output.
// Attachment types that carry Claude Code's own boilerplate (date, environment, model, mode) are
// not recorded.
func (m *mapper) consumeAttachment(record Record, attachment map[string]interface{}) {
	kind := stringValue(attachment["type"])
	switch kind {
	case "skill_listing":
		m.emitSkillListing(record, attachment)
	case "instructions":
		// One event per file, so each file's path stays with its own text.
		files, _ := attachment["files"].([]interface{})
		for i, raw := range files {
			file := mapValue(raw)
			m.emitContext(record, kind+"."+itoa(i), asymptoteobserve.SystemContextInstructions,
				[]string{stringValue(file["content"])}, map[string]interface{}{
					"path": stringValue(file["path"]), "scope": stringValue(file["type"]),
					"reason": stringValue(attachment["reason"]),
				})
		}
	case "nested_memory":
		file := mapValue(attachment["content"])
		m.emitContext(record, kind, asymptoteobserve.SystemContextInstructions,
			[]string{stringValue(file["content"])}, map[string]interface{}{
				"path":  firstNonEmpty(stringValue(attachment["path"]), stringValue(file["path"])),
				"scope": stringValue(file["type"]), "is_rule": file["isRule"] == true,
			})
	case "hook_success", "hook_additional_context", "hook_blocking_error":
		if kind == "hook_success" && !hookStdoutReachesModel[stringValue(attachment["hookEvent"])] {
			m.emitReplacedToolOutput(record, attachment)
			return
		}
		texts := textList(attachment["content"])
		if kind == "hook_blocking_error" {
			texts = []string{stringValue(mapValue(attachment["blockingError"])["blockingError"])}
		}
		m.emitContext(record, kind, asymptoteobserve.SystemContextHookOutput, texts, map[string]interface{}{
			"hook_event": stringValue(attachment["hookEvent"]), "hook_name": stringValue(attachment["hookName"]),
		})
	case "agent_listing_delta":
		m.emitContext(record, kind, asymptoteobserve.SystemContextAgentListing,
			textList(attachment["addedLines"]), map[string]interface{}{"is_initial": attachment["isInitial"] == true})
	case "session_context":
		context := mapValue(attachment["context"])
		sections := make([]string, 0, len(context))
		for section := range context {
			sections = append(sections, section)
		}
		sort.Strings(sections)
		texts := make([]string, len(sections))
		for i, section := range sections {
			texts[i] = stringValue(context[section])
		}
		// "sections", not "keys": the writers redact the value of any field named like a secret.
		m.emitContext(record, kind, asymptoteobserve.SystemContextWorkspaceState, texts,
			map[string]interface{}{"sections": sections})
	case "mcp_instructions_delta":
		m.emitContext(record, kind, asymptoteobserve.SystemContextMCPInstructions,
			textList(attachment["addedBlocks"]), map[string]interface{}{"servers": textList(attachment["addedNames"])})
	case "file":
		file := mapValue(mapValue(attachment["content"])["file"])
		m.emitContext(record, kind, asymptoteobserve.SystemContextAttachedFile,
			[]string{stringValue(file["content"])}, map[string]interface{}{
				"path": firstNonEmpty(stringValue(file["filePath"]), stringValue(attachment["filename"])),
			})
	}
}

// hookStdoutReachesModel are the hook events whose plain stdout Claude Code adds to the model's
// context (hooks reference, "Exit code 0"). For any other event a hook_success holds output the
// model never saw; what such a hook hands the model arrives as hook_additional_context instead,
// or, for a PostToolUse hook that replaced the tool's output, as the call's tool_result.
var hookStdoutReachesModel = map[string]bool{
	"SessionStart": true, "UserPromptSubmit": true, "UserPromptExpansion": true, "PostModelSwitch": true,
}

// emitReplacedToolOutput records the tool output a PostToolUse hook handed the model in place of
// the tool's own: hookSpecificOutput.updatedToolOutput, or updatedMCPToolOutput for an MCP tool,
// in the hook's stdout. Beacon's own PostToolUse hook runs beside that hook and is given the
// tool's output from before the rewrite, so the text the model read is in no other event. The
// transcript's tool_result for the call is what the model was sent; the hook's replacement stands
// in when the transcript holds no result for the call. The event is hook output flagged
// replaced_tool_output, and gen_ai.tool names the call it replaced and holds the result as sent.
func (m *mapper) emitReplacedToolOutput(record Record, attachment map[string]interface{}) {
	if stringValue(attachment["hookEvent"]) != "PostToolUse" {
		return
	}
	var output struct {
		HookSpecificOutput map[string]interface{} `json:"hookSpecificOutput"`
	}
	if json.Unmarshal([]byte(stringValue(attachment["stdout"])), &output) != nil {
		return
	}
	call, found := m.tools[stringValue(attachment["toolUseID"])]
	replacement := output.HookSpecificOutput["updatedToolOutput"]
	if replacement == nil && found && strings.HasPrefix(call.Name, "mcp__") {
		// Claude Code honors updatedMCPToolOutput only for an MCP tool and ignores it otherwise.
		replacement = output.HookSpecificOutput["updatedMCPToolOutput"]
	}
	if replacement == nil {
		return
	}
	call.ID = stringValue(attachment["toolUseID"])
	text := toolResultText(m.results[call.ID])
	if text == "" {
		text = toolResultText(replacement)
	}
	ev, ok := m.contextEvent(record, asymptoteobserve.SystemContextHookOutput, []string{text}, "claude_attachment", map[string]interface{}{
		"type":       stringValue(record.Entry.Attachment["type"]),
		"hook_event": "PostToolUse", "hook_name": stringValue(attachment["hookName"]), "replaced_tool_output": true,
	})
	if !ok {
		return
	}
	ev.GenAI.Tool = toolResultGenAI(call, text).Tool
	m.append(record, "session.context:hook_success", ev)
}

// emitContext records an attachment's texts, with its source in raw.claude_attachment.
func (m *mapper) emitContext(record Record, suffix, kind string, texts []string, provenance map[string]interface{}) {
	provenance["type"] = stringValue(record.Entry.Attachment["type"])
	m.emitContextEvent(record, suffix, kind, texts, "claude_attachment", provenance)
}

// emitContextEvent writes one session.context event holding texts, as asymptoteobserve.ApplyContext
// records them, with where they came from in raw[rawKey]. No text writes nothing.
func (m *mapper) emitContextEvent(record Record, suffix, kind string, texts []string, rawKey string, provenance map[string]interface{}) {
	if ev, ok := m.contextEvent(record, kind, texts, rawKey, provenance); ok {
		m.append(record, "session.context:"+suffix, ev)
	}
}

// contextEvent is the session.context event emitContextEvent writes, or false when texts hold no
// text.
func (m *mapper) contextEvent(record Record, kind string, texts []string, rawKey string, provenance map[string]interface{}) (schema.Event, bool) {
	ev := m.base(record, "session.context", "session", schema.SeverityInfo, schema.FidelityObserved,
		"Claude Code context exposed to the model")
	if !asymptoteobserve.ApplyContext(&ev, kind, asymptoteobserve.SystemContextSourceTranscript, texts) {
		return ev, false
	}
	ev.Raw = map[string]interface{}{"claude_session": m.raw(record), rawKey: provenance}
	return ev, true
}

// textList reads a string or a list of strings, which is how attachments hold their text.
func textList(value interface{}) []string {
	switch v := value.(type) {
	case string:
		return []string{v}
	case []interface{}:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s := stringValue(item); s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}
