package claudesession

import (
	"encoding/json"
	"sort"
	"strconv"
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/jsonmap"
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
	kind := jsonmap.String(attachment["type"])
	switch kind {
	case "skill_listing":
		m.emitSkillListing(record, attachment)
	case "instructions":
		// One event per file, so each file's path stays with its own text.
		files, _ := attachment["files"].([]interface{})
		for i, raw := range files {
			file := jsonmap.Map(raw)
			m.emitContext(record, kind+"."+strconv.Itoa(i), asymptoteobserve.SystemContextInstructions,
				[]string{jsonmap.String(file["content"])}, map[string]interface{}{
					"path": jsonmap.String(file["path"]), "scope": jsonmap.String(file["type"]),
					"reason": jsonmap.String(attachment["reason"]),
				})
		}
	case "nested_memory":
		file := jsonmap.Map(attachment["content"])
		m.emitContext(record, kind, asymptoteobserve.SystemContextInstructions,
			[]string{jsonmap.String(file["content"])}, map[string]interface{}{
				"path":  asymptoteobserve.FirstNonEmpty(jsonmap.String(attachment["path"]), jsonmap.String(file["path"])),
				"scope": jsonmap.String(file["type"]), "is_rule": file["isRule"] == true,
			})
	case "hook_success", "hook_additional_context", "hook_blocking_error":
		if kind == "hook_success" && !hookStdoutReachesModel[jsonmap.String(attachment["hookEvent"])] {
			m.emitReplacedToolOutput(record, attachment)
			return
		}
		texts := textList(attachment["content"])
		if kind == "hook_blocking_error" {
			texts = []string{jsonmap.String(jsonmap.Map(attachment["blockingError"])["blockingError"])}
		}
		m.emitContext(record, kind, asymptoteobserve.SystemContextHookOutput, texts, map[string]interface{}{
			"hook_event": jsonmap.String(attachment["hookEvent"]), "hook_name": jsonmap.String(attachment["hookName"]),
		})
	case "agent_listing_delta":
		m.emitContext(record, kind, asymptoteobserve.SystemContextAgentListing,
			textList(attachment["addedLines"]), map[string]interface{}{"is_initial": attachment["isInitial"] == true})
	case "session_context":
		context := jsonmap.Map(attachment["context"])
		sections := make([]string, 0, len(context))
		for section := range context {
			sections = append(sections, section)
		}
		sort.Strings(sections)
		texts := make([]string, len(sections))
		for i, section := range sections {
			texts[i] = jsonmap.String(context[section])
		}
		// "sections", not "keys": the writers redact the value of any field named like a secret.
		m.emitContext(record, kind, asymptoteobserve.SystemContextWorkspaceState, texts,
			map[string]interface{}{"sections": sections})
	case "mcp_instructions_delta":
		m.emitContext(record, kind, asymptoteobserve.SystemContextMCPInstructions,
			textList(attachment["addedBlocks"]), map[string]interface{}{"servers": textList(attachment["addedNames"])})
	case "file":
		file := jsonmap.Map(jsonmap.Map(attachment["content"])["file"])
		m.emitContext(record, kind, asymptoteobserve.SystemContextAttachedFile,
			[]string{jsonmap.String(file["content"])}, map[string]interface{}{
				"path": asymptoteobserve.FirstNonEmpty(jsonmap.String(file["filePath"]), jsonmap.String(attachment["filename"])),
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
	if jsonmap.String(attachment["hookEvent"]) != "PostToolUse" {
		return
	}
	var output struct {
		HookSpecificOutput map[string]interface{} `json:"hookSpecificOutput"`
	}
	if json.Unmarshal([]byte(jsonmap.String(attachment["stdout"])), &output) != nil {
		return
	}
	call, found := m.tools[jsonmap.String(attachment["toolUseID"])]
	replacement := output.HookSpecificOutput["updatedToolOutput"]
	if replacement == nil && found && strings.HasPrefix(call.Name, "mcp__") {
		// Claude Code honors updatedMCPToolOutput only for an MCP tool and ignores it otherwise.
		replacement = output.HookSpecificOutput["updatedMCPToolOutput"]
	}
	if replacement == nil {
		return
	}
	call.ID = jsonmap.String(attachment["toolUseID"])
	text := toolResultText(m.results[call.ID])
	if text == "" {
		text = toolResultText(replacement)
	}
	ev, ok := m.contextEvent(record, asymptoteobserve.SystemContextHookOutput, []string{text}, "claude_attachment", map[string]interface{}{
		"type":       jsonmap.String(record.Entry.Attachment["type"]),
		"hook_event": "PostToolUse", "hook_name": jsonmap.String(attachment["hookName"]), "replaced_tool_output": true,
	})
	if !ok {
		return
	}
	ev.GenAI.Tool = toolResultGenAI(call, text).Tool
	m.append(record, "session.context:hook_success", ev)
}

// emitContext records an attachment's texts, with its source in raw.claude_attachment.
func (m *mapper) emitContext(record Record, suffix, kind string, texts []string, provenance map[string]interface{}) {
	provenance["type"] = jsonmap.String(record.Entry.Attachment["type"])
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
	ev := m.base(record, "session.context", schema.SeverityInfo, schema.FidelityObserved,
		"Claude Code context exposed to the model")
	if !asymptoteobserve.ApplyContext(&ev, kind, asymptoteobserve.SystemContextSourceTranscript, texts) {
		return ev, false
	}
	ev.Raw = map[string]interface{}{"claude_session": m.raw(record), rawKey: provenance}
	return ev, true
}

// emitAttachedMedia records an image or document block of a person's message: an image pasted or
// sent with the prompt (an Agent SDK program, a stream-json message), or a PDF or plain-text
// document attached the same way. It is not what they typed, so it is no part of
// prompt.submitted; it is attached_file context with the text the block carries, which is where an
// instruction hidden in an image's metadata, a PDF's text or a text document is, and the block's
// type, media type, size and digest in raw.claude_attachment. Encoded bytes are recorded as
// asymptoteobserve.ApplyAttachedMedia records them and are not kept; a text document's text as
// asymptoteobserve.ApplyContext records it, with its source_type. A block that holds no bytes or
// text (a URL or file reference) records nothing.
func (m *mapper) emitAttachedMedia(record Record, block int, content map[string]interface{}) {
	ev := m.base(record, "session.context", schema.SeverityInfo, schema.FidelityObserved,
		"Claude Code context exposed to the model")
	var provenance map[string]interface{}
	if texts, sourceType, ok := documentText(content); ok {
		if !asymptoteobserve.ApplyContext(&ev, asymptoteobserve.SystemContextAttachedFile,
			asymptoteobserve.SystemContextSourceTranscript, texts) {
			return
		}
		mediaType := jsonmap.String(jsonmap.Map(content["source"])["media_type"])
		provenance = asymptoteobserve.DecodeMedia([]byte(strings.Join(texts, "\n")), mediaType).Summary()
		provenance["source_type"] = sourceType
	} else {
		media, ok := blockMedia(content)
		if !ok {
			return
		}
		asymptoteobserve.ApplyAttachedMedia(&ev, asymptoteobserve.SystemContextSourceTranscript, media)
		provenance = media.Summary()
	}
	provenance["type"] = jsonmap.String(content["type"])
	ev.Raw = map[string]interface{}{"claude_session": m.raw(record), "claude_attachment": provenance}
	m.append(record, "session.context:media."+strconv.Itoa(block), ev)
}

// documentText reads the text of a document block whose source is plain text: a "text" source's
// data, or the text blocks of a "content" source. It returns the source's type, and reports false
// for any other block.
func documentText(content map[string]interface{}) ([]string, string, bool) {
	if jsonmap.String(content["type"]) != "document" {
		return nil, "", false
	}
	source := jsonmap.Map(content["source"])
	switch sourceType := jsonmap.String(source["type"]); sourceType {
	case "text":
		return []string{jsonmap.String(source["data"])}, sourceType, true
	case "content":
		var texts []string
		switch blocks := source["content"].(type) {
		case string:
			texts = []string{blocks}
		case []interface{}:
			for _, raw := range blocks {
				if block := jsonmap.Map(raw); jsonmap.String(block["type"]) == "text" {
					texts = append(texts, jsonmap.String(block["text"]))
				}
			}
		}
		return texts, sourceType, true
	}
	return nil, "", false
}

// blockMedia decodes the bytes of an image or document content block whose source is base64, and
// reports false for any other block.
func blockMedia(content map[string]interface{}) (asymptoteobserve.Media, bool) {
	source := jsonmap.Map(content["source"])
	if jsonmap.String(source["type"]) != "base64" {
		return asymptoteobserve.Media{}, false
	}
	switch jsonmap.String(content["type"]) {
	case "image", "document":
		return asymptoteobserve.DecodeBase64Media(jsonmap.String(source["data"]), jsonmap.String(source["media_type"]))
	}
	return asymptoteobserve.Media{}, false
}

// textList reads a string or a list of strings, which is how attachments hold their text.
func textList(value interface{}) []string {
	switch v := value.(type) {
	case string:
		return []string{v}
	case []interface{}:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s := jsonmap.String(item); s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}
