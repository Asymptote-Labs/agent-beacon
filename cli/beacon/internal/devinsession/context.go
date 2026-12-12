package devinsession

import (
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/jsonmap"
)

// builtinSystemPromptOps are Devin CLI's own built-in base prompt operations (not user- or
// repo-authored agent definitions). Recording them on every session would repeat Devin's static
// system boilerplate; custom agent profiles carry their own operation name (e.g. "oracle-reviewer").
var builtinSystemPromptOps = map[string]bool{
	"normal":           true,
	"subagent_explore": true,
	"subagent_general": true,
}

// mapSystemContext records a non-compaction system row when it holds runtime-injected context the
// model read: rules/AGENTS.md/memory, skill listings, hook additionalContext, MCP server
// instructions, subagent profile listings, or a custom subagent's system prompt. Devin's own static
// boilerplate (shared base prompt, built-in subagent prompts, environment <system_info>, model
// identity line) is skipped.
func (m *mapper) mapSystemContext(row Row, msg map[string]interface{}) {
	content := strings.TrimSpace(jsonmap.String(msg["content"]))
	if content == "" {
		return
	}
	meta := jsonmap.Map(msg["metadata"])
	ext := jsonmap.Map(meta["extensions"])
	tel := jsonmap.Map(meta["telemetry"])
	source := strings.ToLower(strings.TrimSpace(jsonmap.String(tel["source"])))
	op := strings.TrimSpace(jsonmap.String(tel["operation"]))
	ts := rowTimestampMS(row, meta)
	messageID := messageIDOf(msg)

	// Skip Devin's own static environment and base-prompt boilerplate.
	if ext["affogato/cog-context"] != nil || truthy(ext["barista/shared_base"]) {
		return
	}
	if source == "system" && strings.HasPrefix(content, "You are powered by ") {
		return
	}

	switch {
	case source == "rules" || ext["agent-ext/rules-loaded"] != nil:
		prov := map[string]interface{}{"source": "rules"}
		if rulesExt := jsonmap.Map(ext["agent-ext/rules-loaded"]); len(rulesExt) > 0 {
			if paths := stringSlice(rulesExt["rule_paths"]); len(paths) > 0 {
				prov["rule_paths"] = paths
			}
			if v, ok := rulesExt["is_always_on"].(bool); ok {
				prov["is_always_on"] = v
			}
		}
		m.emitContextEvent(row.RowID, ts, messageID, "context.rules",
			asymptoteobserve.SystemContextInstructions, []string{content}, "devin_context", prov)

	case source == "skills" || ext["agent-ext/skills-loaded"] != nil:
		skillsExt := jsonmap.Map(ext["agent-ext/skills-loaded"])
		prov := map[string]interface{}{"source": "skills"}
		if op != "" {
			prov["operation"] = op
		}
		if v, ok := skillsExt["is_initial_listing"].(bool); ok {
			prov["is_initial"] = v
		}
		m.emitSkillListing(row.RowID, ts, messageID, content, skillsExt, prov)

	case source == "hooks":
		prov := map[string]interface{}{"source": "hooks"}
		if op != "" {
			prov["operation"] = op
		}
		m.emitContextEvent(row.RowID, ts, messageID, "context.hook",
			asymptoteobserve.SystemContextHookOutput, []string{content}, "devin_context", prov)

	case strings.HasPrefix(content, "## Available MCP Servers"):
		m.emitContextEvent(row.RowID, ts, messageID, "context.mcp_instructions",
			asymptoteobserve.SystemContextMCPInstructions, []string{content}, "devin_context",
			map[string]interface{}{"source": "mcp_servers"})

	case (source == "sysprompt" && op == "subagent_profiles") || strings.HasPrefix(content, "Available subagent profiles"):
		m.emitContextEvent(row.RowID, ts, messageID, "context.agent_listing",
			asymptoteobserve.SystemContextAgentListing, []string{content}, "devin_context",
			map[string]interface{}{"source": "sysprompt", "operation": "subagent_profiles"})

	case source == "sysprompt" && !builtinSystemPromptOps[strings.ToLower(op)]:
		prov := map[string]interface{}{"source": "sysprompt"}
		if op != "" {
			prov["subagent_profile"] = op
		}
		m.emitContextEvent(row.RowID, ts, messageID, "context.sysprompt",
			asymptoteobserve.SystemContextSystemPrompt, []string{content}, "devin_context", prov)
	}
}

// mapNonInputUser handles user-role rows Devin wrote itself (is_user_input != true). Most are
// internal compactor prompts or keepalives that are ignored; hook feedback injected as a user note
// (such as a Stop hook block reason, telemetry source="system_note" operation="stop_prevention", or
// source="hooks") is context the model acted on and is recorded as session.context.
func (m *mapper) mapNonInputUser(row Row, msg map[string]interface{}) {
	meta := jsonmap.Map(msg["metadata"])
	tel := jsonmap.Map(meta["telemetry"])
	source := strings.ToLower(strings.TrimSpace(jsonmap.String(tel["source"])))
	op := strings.ToLower(strings.TrimSpace(jsonmap.String(tel["operation"])))
	if !(source == "system_note" && op == "stop_prevention") && source != "hooks" {
		return
	}
	content := strings.TrimSpace(jsonmap.String(msg["content"]))
	if content == "" {
		return
	}
	ts := rowTimestampMS(row, meta)
	m.emitContextEvent(row.RowID, ts, messageIDOf(msg), "context.hook",
		asymptoteobserve.SystemContextHookOutput, []string{content}, "devin_context",
		map[string]interface{}{"role": "user", "source": source, "operation": op})
}

// mapCommandExpansion records the expanded body of a slash command (/name ...) when Devin expanded
// the operator's typed text in place: content holds the expanded skill/command body while
// metadata.extensions["chisel/acp-content-blocks"] keeps what the operator actually typed. Only
// typed text opening with "/" qualifies, so an ordinary prompt with @-mentions, attachments or
// multiple text blocks is never misclassified as an expanded command. The live UserPromptSubmit
// hook only saw the typed "/name", and LiveCoverage suppresses poll prompt.submitted, so recording
// the expansion as session.context (kind instructions) makes the expanded body matchable by threat
// rules, matching Claude Code (#1434).
func (m *mapper) mapCommandExpansion(row Row, msg map[string]interface{}, ts int64, expanded string) {
	meta := jsonmap.Map(msg["metadata"])
	ext := jsonmap.Map(meta["extensions"])
	typed := strings.TrimSpace(acpContentBlockText(ext["chisel/acp-content-blocks"]))
	if !strings.HasPrefix(typed, "/") || typed == expanded {
		return
	}
	m.emitContextEvent(row.RowID, ts, messageIDOf(msg), "context.command_expansion",
		asymptoteobserve.SystemContextInstructions, []string{expanded}, "devin_command",
		map[string]interface{}{"typed": typed})
}

// devinExecOutputHeader is the prefix Devin CLI writes on every ordinary formatted shell result,
// including spilled overflow outputs ("Output from command in shell <id>. The full terminal output
// is being written live to /tmp/devin-overflows-..."). A PostToolUse hook returning
// updatedToolOutput replaces that wrapper with the hook's own output.
const devinExecOutputHeader = "Output from command in shell "

// mapReplacedToolOutput records a tool result a PostToolUse hook rewrote (updatedToolOutput).
// Beacon's own PostToolUse hook ran beside that hook and received the pre-rewrite output, while
// sessions.db holds the rewritten text in chat_message.content and still keeps the original shell
// output in metadata.extensions["chisel/terminal_output"].text. Ordinary shell outputs (including
// spilled/truncated overflow outputs) still carry Devin's "Output from command in shell " header
// and are skipped so normal commands never emit false hook-rewrite context events. Because
// LiveCoverage suppresses poll command.executed, emitting session.context (kind hook_output, with
// gen_ai.tool.call.result carrying the rewritten output) ensures rules see what the model actually
// read, matching Claude Code (#1432).
func (m *mapper) mapReplacedToolOutput(row Row, ts int64, messageID string, call PendingCall, callID, model, content string, terminal map[string]interface{}) {
	terminalText := strings.TrimSpace(strings.ReplaceAll(jsonmap.String(terminal["text"]), "\r\n", "\n"))
	normContent := strings.TrimSpace(strings.ReplaceAll(content, "\r\n", "\n"))
	if terminalText == "" || normContent == "" ||
		strings.HasPrefix(normContent, devinExecOutputHeader) ||
		strings.Contains(normContent, terminalText) {
		return
	}
	ev := m.base(ts, "session.context", schema.SeverityInfo, "Devin CLI context exposed to the model", model)
	if !asymptoteobserve.ApplyContext(&ev, asymptoteobserve.SystemContextHookOutput, asymptoteobserve.SystemContextSourceTranscript, []string{content}) {
		return
	}
	ev.GenAI = jsonmap.WithGenAI(ev.GenAI, func(genAI *schema.GenAIInfo) {
		genAI.Operation = &schema.GenAIOperationInfo{Name: "execute_tool"}
		genAI.Tool = &schema.GenAIToolInfo{
			Name: call.Name,
			Call: &schema.GenAIToolCallInfo{ID: callID, Result: content},
		}
	})
	ev.Raw = map[string]interface{}{
		"devin_hook": map[string]interface{}{
			"hook_event":           "PostToolUse",
			"replaced_tool_output": true,
		},
	}
	m.append(row.RowID, ts, messageID, "replaced_tool_output", ev)
}

func (m *mapper) emitContextEvent(rowID, ts int64, messageID, suffix, kind string, texts []string, rawKey string, provenance map[string]interface{}) {
	ev := m.base(ts, "session.context", schema.SeverityInfo, "Devin CLI context exposed to the model", m.fallbackModel())
	if !asymptoteobserve.ApplyContext(&ev, kind, asymptoteobserve.SystemContextSourceTranscript, texts) {
		return
	}
	if len(provenance) > 0 {
		ev.Raw = map[string]interface{}{rawKey: provenance}
	}
	m.append(rowID, ts, messageID, suffix, ev)
}

func (m *mapper) emitSkillListing(rowID, ts int64, messageID, content string, skillsExt, provenance map[string]interface{}) {
	ev := m.base(ts, "session.context", schema.SeverityInfo, "Devin CLI context exposed to the model", m.fallbackModel())
	listing := devinSkillListing(content, skillsExt)
	if len(listing.Entries) > 0 {
		listing.Apply(&ev, asymptoteobserve.DefaultRawStringLimit)
	} else if !asymptoteobserve.ApplyContext(&ev, asymptoteobserve.SystemContextSkillListing, asymptoteobserve.SystemContextSourceTranscript, []string{content}) {
		return
	}
	if len(provenance) > 0 {
		ev.Raw = map[string]interface{}{"devin_context": provenance}
	}
	m.append(rowID, ts, messageID, "context.skill_listing", ev)
}

// devinSkillListing splits Devin's <available_skills> block into one entry per skill so each skill
// gets its own gen_ai.system_instructions part and system_context.skills hash. Devin renders skill
// entries as "- **<name>**: <description> (source: ...)"; when agent-ext/skills-loaded lists the
// skill names, only those names open an entry so a description cannot spoof another skill.
func devinSkillListing(content string, skillsExt map[string]interface{}) asymptoteobserve.SkillListing {
	var names []string
	if rawSkills, ok := skillsExt["skills"].([]interface{}); ok {
		for _, item := range rawSkills {
			if name := strings.TrimSpace(jsonmap.String(jsonmap.Map(item)["name"])); name != "" {
				names = append(names, name)
			}
		}
	}
	remaining := make(map[string]bool, len(names))
	for _, n := range names {
		remaining[n] = true
	}
	listing := asymptoteobserve.SkillListing{Source: asymptoteobserve.SystemContextSourceTranscript}
	var currentName string
	var lines []string
	flush := func() {
		if entry := strings.TrimSpace(strings.Join(lines, "\n")); entry != "" {
			listing.Entries = append(listing.Entries, asymptoteobserve.SkillListingEntry{Name: currentName, Text: entry})
		}
		lines = nil
	}
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimRight(line, "\r")
		if next, ok := devinSkillEntryName(line, len(names) > 0, remaining); ok {
			flush()
			currentName = next
			delete(remaining, next)
		}
		lines = append(lines, line)
	}
	flush()
	return listing
}

func devinSkillEntryName(line string, named bool, remaining map[string]bool) (string, bool) {
	rest, ok := strings.CutPrefix(line, "- ")
	if !ok {
		return "", false
	}
	// Devin formats bullets as "- **name**: description"; support plain "- name: description" too.
	bold := strings.HasPrefix(rest, "**")
	if named {
		var longest string
		for name := range remaining {
			if (bold && strings.HasPrefix(rest, "**"+name+"**:")) || (!bold && strings.HasPrefix(rest, name+":")) {
				if len(name) > len(longest) {
					longest = name
				}
			}
		}
		return longest, longest != ""
	}
	if bold {
		afterOpen := strings.TrimPrefix(rest, "**")
		if name, _, found := strings.Cut(afterOpen, "**:"); found && name != "" && !strings.ContainsAny(name, " \t") {
			return name, true
		}
		return "", false
	}
	if name, _, found := strings.Cut(rest, ": "); found && name != "" && !strings.ContainsAny(name, " \t") {
		return name, true
	}
	return "", false
}

// acpContentBlockText joins the text blocks of a chisel/acp-content-blocks extension array.
func acpContentBlockText(value interface{}) string {
	blocks, ok := value.([]interface{})
	if !ok || len(blocks) == 0 {
		return ""
	}
	var parts []string
	for _, item := range blocks {
		block := jsonmap.Map(item)
		if jsonmap.String(block["type"]) != "text" {
			continue
		}
		if t := jsonmap.String(block["text"]); t != "" {
			parts = append(parts, t)
		}
	}
	return strings.Join(parts, "\n")
}

func stringSlice(value interface{}) []string {
	list, ok := value.([]interface{})
	if !ok || len(list) == 0 {
		return nil
	}
	out := make([]string, 0, len(list))
	for _, item := range list {
		if s := strings.TrimSpace(jsonmap.String(item)); s != "" {
			out = append(out, s)
		}
	}
	return out
}
