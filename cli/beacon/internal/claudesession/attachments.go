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
// records nothing, and a hook_success only for the events whose stdout reaches the model.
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
// model never saw; what such a hook hands the model arrives as hook_additional_context instead.
var hookStdoutReachesModel = map[string]bool{
	"SessionStart": true, "UserPromptSubmit": true, "UserPromptExpansion": true, "PostModelSwitch": true,
}

// contextPartLimit is the most text one gen_ai.system_instructions part holds: half the writer's
// per-string limit, so redaction that lengthens a part cannot push its end past the cut.
const contextPartLimit = asymptoteobserve.DefaultRawStringLimit / 2

// contextBudget bounds the encoded size of the text one event carries, under the writer's event
// limit with room for the rest of the event.
const contextBudget = asymptoteobserve.DefaultMaxEventBytes - 16*1024

// emitContext writes one session.context event holding texts in gen_ai.system_instructions. The
// writer cuts every string it stores, so each text is split into parts no longer than
// contextPartLimit and a rule sees all of it, not only its start. Each text is redacted whole
// before the split: the writer redacts each part on its own, and a secret cut across two parts
// would match no pattern in either. Text past contextBudget is left out and content.truncated says
// so. Empty texts are skipped, and an attachment left with none writes nothing.
func (m *mapper) emitContext(record Record, suffix, kind string, texts []string, provenance map[string]interface{}) {
	var parts []interface{}
	kept := make([]string, 0, len(texts))
	truncated, budget := false, contextBudget
	for _, text := range texts {
		if strings.TrimSpace(text) == "" {
			continue
		}
		kept = append(kept, text)
		if truncated {
			continue
		}
		for _, part := range splitContext(asymptoteobserve.RedactString(text), contextPartLimit) {
			cost := encodedLen(part)
			if cost > budget {
				truncated = true
				break
			}
			budget -= cost
			parts = append(parts, map[string]interface{}{"type": asymptoteobserve.GenAIPartTypeText, "content": part})
		}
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

// encodedLen is part's size in the written line. The writer encodes with json.Marshal, which writes
// each <, > and & as a six-byte escape, so markup can take more than half again its own length.
func encodedLen(part string) int {
	data, _ := json.Marshal(part)
	return len(data)
}

// splitContext cuts text into parts of at most limit bytes at line ends, so the parts joined with
// "\n", as rules read them, are the text again. A line longer than limit is the exception: it is
// cut at character boundaries into pieces that each start halfway into the one before. Rules read
// a "\n" at every cut, so a match that crossed a cut would be lost; with the overlap, any span of
// the line up to about limit/2 bytes is whole in one piece, wherever padding puts the cut.
func splitContext(text string, limit int) []string {
	var parts []string
	var part strings.Builder
	open := false
	flush := func() {
		if part.Len() > 0 {
			parts = append(parts, part.String())
		}
		part.Reset()
		open = false
	}
	for _, line := range strings.Split(text, "\n") {
		if open && part.Len()+1+len(line) > limit {
			flush()
		}
		for len(line) > limit {
			flush()
			head := asymptoteobserve.TruncateUTF8(line, limit)
			parts = append(parts, head)
			line = line[len(asymptoteobserve.TruncateUTF8(head, len(head)/2)):]
		}
		if open {
			part.WriteByte('\n')
		}
		part.WriteString(line)
		open = true
	}
	flush()
	return parts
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
