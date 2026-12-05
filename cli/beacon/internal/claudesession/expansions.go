package claudesession

import (
	"strings"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// typedCommand is a slash command the person typed, as Claude Code records it: a user entry whose
// text is the command's tags, <command-name>/deploy</command-name><command-args>prod</command-args>.
// The entry is not a prompt (its text is markup, and recording it as one would make the tags the
// session's title); what the command put in front of the model is the isMeta entry that follows it.
type typedCommand struct {
	name string
	args string
}

// parseTypedCommand reads the command a user entry's content holds, and nil when it holds none.
func parseTypedCommand(content interface{}) *typedCommand {
	for _, text := range contentTexts(content) {
		if name, ok := tagText(text, "command-name"); ok && name != "" {
			args, _ := tagText(text, "command-args")
			return &typedCommand{name: strings.TrimPrefix(name, "/"), args: args}
		}
	}
	return nil
}

// consumeExpansion records an isMeta user entry that holds the body Claude Code expanded for a
// command or a skill: a custom command's file, an MCP server's prompt, a skill's SKILL.md. The model
// reads that text as part of the turn, but the person never typed it, so it is context (a
// session.context event, kind instructions, the text in gen_ai.system_instructions), never a prompt.
// raw.claude_command names where it came from:
//
//   - the command the person typed just before it (via "typed", with its args);
//   - the tool call that loaded it, such as the Skill tool (via "tool", the skill from the call);
//   - the command tags the entry opens with, which is how a skill preloaded into a subagent arrives
//     (via "preloaded").
//
// Claude Code also marks its own notes isMeta: the caveat before a local command's output, reminders,
// image paths, and the "Stop hook feedback" copy of a hook's block reason, which its
// hook_blocking_error attachment already records. An entry that none of the three names is one of
// those and is not recorded.
func (m *mapper) consumeExpansion(record Record) {
	entry := record.Entry
	var provenance map[string]interface{}
	var texts []string
	for _, text := range contentTexts(entry.Message["content"]) {
		if name, ok := tagText(text, "command-name"); ok {
			if provenance == nil && name != "" {
				provenance = map[string]interface{}{"command": strings.TrimPrefix(name, "/"), "via": "preloaded"}
				if args, ok := tagText(text, "command-args"); ok && args != "" {
					provenance["args"] = args
				}
			}
			continue
		}
		texts = append(texts, text)
	}
	switch {
	case provenance != nil:
	case entry.SourceToolUseID != "":
		call := m.tools[entry.SourceToolUseID]
		provenance = map[string]interface{}{"via": "tool", "tool_use_id": entry.SourceToolUseID}
		if call.Name != "" {
			provenance["tool"] = call.Name
		}
		if name := strings.TrimPrefix(firstString(call.Input, "skill", "command"), "/"); name != "" {
			provenance["command"] = name
		}
		if args := firstString(call.Input, "args"); args != "" {
			provenance["args"] = args
		}
	case m.command != nil:
		provenance = map[string]interface{}{"command": m.command.name, "via": "typed"}
		if m.command.args != "" {
			provenance["args"] = m.command.args
		}
	default:
		return
	}
	if server, prompt := mcpFromToolName(stringValue(provenance["command"])); server != "" {
		provenance["mcp_server"], provenance["mcp_prompt"] = server, prompt
	}
	m.emitContextEvent(record, "expansion", asymptoteobserve.SystemContextInstructions, texts, "claude_command", provenance)
}

// contentTexts is the text of a message's content: the string, or each text block.
func contentTexts(content interface{}) []string {
	if text, ok := content.(string); ok {
		return []string{text}
	}
	blocks, _ := content.([]interface{})
	var texts []string
	for _, raw := range blocks {
		block, ok := raw.(map[string]interface{})
		if ok && stringValue(block["type"]) == "text" {
			texts = append(texts, stringValue(block["text"]))
		}
	}
	return texts
}

// tagText is the trimmed text between <tag> and </tag>, and whether text holds the tag.
func tagText(text, tag string) (string, bool) {
	_, rest, ok := strings.Cut(text, "<"+tag+">")
	if !ok {
		return "", false
	}
	inner, _, _ := strings.Cut(rest, "</"+tag+">")
	return strings.TrimSpace(inner), true
}
