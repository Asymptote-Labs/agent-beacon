package claudesession

import (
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
// records nothing: Claude Code writes a hook_success for every hook that ran, Beacon's own included,
// and only one whose content is non-empty reached the model. Attachment types that carry Claude
// Code's own boilerplate (date, environment, model, mode) are not recorded.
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

// emitContext writes one session.context event holding texts, one gen_ai.system_instructions part
// each, as the skill listing does: the writer limits every string it stores, so a part per file or
// block keeps each one's start rather than only the first. Empty texts are skipped, and an attachment
// left with none writes nothing.
func (m *mapper) emitContext(record Record, suffix, kind string, texts []string, provenance map[string]interface{}) {
	parts := make([]interface{}, 0, len(texts))
	kept := make([]string, 0, len(texts))
	truncated := false
	for _, text := range texts {
		if strings.TrimSpace(text) == "" {
			continue
		}
		parts = append(parts, map[string]interface{}{"type": asymptoteobserve.GenAIPartTypeText, "content": text})
		kept = append(kept, text)
		truncated = truncated || len(text) > asymptoteobserve.DefaultRawStringLimit
	}
	if len(parts) == 0 {
		return
	}
	ev := m.base(record, "session.context", "session", schema.SeverityInfo, schema.FidelityObserved,
		"Claude Code context exposed to the model")
	// Set, not merged: on a subagent transcript ev.GenAI already holds the agent block, and
	// mergeGenAI does not carry system_instructions across.
	if ev.GenAI == nil {
		ev.GenAI = &schema.GenAIInfo{}
	}
	ev.GenAI.SystemInstructions = parts
	ev.SystemContext = &schema.SystemContextInfo{Kind: kind, Source: asymptoteobserve.SystemContextSourceTranscript}
	ev.Content = asymptoteobserve.RetainedContent(strings.Join(kept, "\n"), 0)
	ev.Content.Truncated = truncated
	provenance["type"] = stringValue(record.Entry.Attachment["type"])
	ev.Raw = map[string]interface{}{"claude_session": m.raw(record), "claude_attachment": provenance}
	m.append(record, "session.context:"+suffix, ev)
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
