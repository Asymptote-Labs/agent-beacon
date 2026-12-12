package claudesession

import (
	"strings"
	"unicode"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/jsonmap"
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
//   - the tool call that loaded it, such as the Skill tool (via "tool", the skill from the call, or
//     the command and its args from a call that runs a command line such as "/review-pr 123");
//   - the command tags in the entry's first text block, ahead of the body's own blocks, which is
//     how a skill preloaded into a subagent arrives (via "preloaded"). A body that only quotes the
//     tags is still a body: tags count only as a leading block of their own.
//
// Claude Code also marks its own notes isMeta: the caveat before a local command's output, reminders,
// image paths, and the "Stop hook feedback" copy of a hook's block reason, which its
// hook_blocking_error attachment already records. An entry that none of the three names is one of
// those and is not recorded.
func (m *mapper) consumeExpansion(record Record) {
	entry := record.Entry
	var provenance map[string]interface{}
	texts := contentTexts(entry.Message["content"])
	if len(texts) > 1 && commandTagBlock(texts[0]) {
		if name, _ := tagText(texts[0], "command-name"); name != "" {
			provenance = map[string]interface{}{"command": strings.TrimPrefix(name, "/"), "via": "preloaded"}
			if args, ok := tagText(texts[0], "command-args"); ok && args != "" {
				provenance["args"] = args
			}
		}
		texts = texts[1:]
	}
	switch {
	case provenance != nil:
	case entry.SourceToolUseID != "":
		call := m.tools[entry.SourceToolUseID]
		provenance = map[string]interface{}{"via": "tool", "tool_use_id": entry.SourceToolUseID}
		if call.Name != "" {
			provenance["tool"] = call.Name
		}
		name := jsonmap.FirstString(call.Input, "skill")
		var lineArgs string
		if name == "" {
			// A command line such as SlashCommand's {"command": "/review-pr 123"}: the name is its
			// first word, the rest its args.
			line := strings.TrimSpace(jsonmap.FirstString(call.Input, "command"))
			if i := strings.IndexFunc(line, unicode.IsSpace); i >= 0 {
				name, lineArgs = line[:i], strings.TrimSpace(line[i:])
			} else {
				name = line
			}
		}
		if name = strings.TrimPrefix(name, "/"); name != "" {
			provenance["command"] = name
		}
		if args := jsonmap.FirstString(call.Input, "args"); args != "" {
			provenance["args"] = args
		} else if lineArgs != "" {
			provenance["args"] = lineArgs
		}
	case m.command != nil:
		provenance = map[string]interface{}{"command": m.command.name, "via": "typed"}
		if m.command.args != "" {
			provenance["args"] = m.command.args
		}
	default:
		return
	}
	if server, prompt, _ := asymptoteobserve.SplitMCPToolName(jsonmap.String(provenance["command"])); server != "" {
		provenance["mcp_server"], provenance["mcp_prompt"] = server, prompt
	}
	m.emitContextEvent(record, "expansion", asymptoteobserve.SystemContextInstructions, texts, "claude_command", provenance)
}

// commandTagBlock reports whether a text block is command tags rather than a body: it opens with
// <command-message> or <command-name>.
func commandTagBlock(text string) bool {
	text = strings.TrimSpace(text)
	return strings.HasPrefix(text, "<command-message>") || strings.HasPrefix(text, "<command-name>")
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
		if ok && jsonmap.String(block["type"]) == "text" {
			texts = append(texts, jsonmap.String(block["text"]))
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
