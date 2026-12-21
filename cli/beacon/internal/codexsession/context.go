package codexsession

import (
	"encoding/json"
	"strconv"
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/jsonmap"
)

// contextBlockKinds maps the kind Codex names a content block it wrote itself with (content_item_kinds
// in the message's passthrough metadata) to the system_context kind Beacon records it as. "" means
// the block is not recorded. A kind not listed here is read by the tag its text opens with
// (contextBlockPrefixes), and failing that recorded as instructions, so text Codex starts sending is
// not lost.
var contextBlockKinds = map[string]string{
	// Developer-role blocks. developer_instructions come from config or -c, or are a custom agent's
	// instructions.
	"generic.developer_instructions": asymptoteobserve.SystemContextInstructions,
	"host_skills.instructions":       asymptoteobserve.SystemContextSkillListing,
	"hooks.additional_context":       asymptoteobserve.SystemContextHookOutput,
	// The deferred tool namespaces, each MCP server with the instructions it sent.
	"tools.deferred_namespaces": asymptoteobserve.SystemContextMCPInstructions,
	// Codex's own text describing the sandbox and approval policy.
	"permissions.instructions": "",

	// User-role blocks Codex writes itself.
	"agents_md.instructions": asymptoteobserve.SystemContextInstructions,
	// The body of a skill the person selected, which Codex sends whole.
	"skills.selected_skill_instructions": asymptoteobserve.SystemContextInstructions,
	// The working directory, shell, date and sandbox Codex describes on its own.
	"environments.environment_context": "",
	// A subagent's final reply, already recorded as the subagent session's agent.message.
	"multi_agent.subagent_notification": "",
	// The summary a compaction puts in place of the conversation, which the model wrote itself.
	"compaction.summary": "",
}

// contextBlockPrefixes name a block by the tag it opens with, for a build that writes no kinds and
// for a kind Codex reports as "unknown", such as a hook's <hook_prompt>. None leaves a block out:
// only Codex's own name for a block does that (contextBlockKinds), since developer instructions or
// hook context can open with any tag, and would then reach no rule.
var contextBlockPrefixes = []struct{ prefix, kind string }{
	{"<skills_instructions>", asymptoteobserve.SystemContextSkillListing},
	{"<tools>", asymptoteobserve.SystemContextMCPInstructions},
	{"<hook_prompt", asymptoteobserve.SystemContextHookOutput},
}

// contextKind is the system_context kind a block Codex wrote itself is recorded as, and false for a
// block that is not recorded.
func contextKind(codexKind, text string) (string, bool) {
	if kind, ok := contextBlockKinds[codexKind]; ok {
		return kind, kind != ""
	}
	text = strings.TrimSpace(text)
	for _, block := range contextBlockPrefixes {
		if strings.HasPrefix(text, block.prefix) {
			return block.kind, true
		}
	}
	return asymptoteobserve.SystemContextInstructions, true
}

// contextBlock is one content block of a message, with the kind Codex named it with, if any.
type contextBlock struct {
	index     int
	codexKind string
	text      string
}

func messageBlocks(item *ResponseItem) []contextBlock {
	raw, ok := item.Content.([]interface{})
	if !ok {
		return []contextBlock{{text: textFromContent(item.Content)}}
	}
	kinds := item.contentItemKinds()
	blocks := make([]contextBlock, len(raw))
	for i, value := range raw {
		block, _ := value.(map[string]interface{})
		blocks[i] = contextBlock{index: i, text: jsonmap.FirstString(block, "text", "content")}
		if len(kinds) == len(raw) {
			blocks[i].codexKind = kinds[i]
		}
	}
	return blocks
}

// splitUserMessage divides a user-role message into what the person typed, as content for
// textFromContent, and the blocks Codex wrote itself. Recording Codex's blocks as a prompt titled
// every backfilled session after its environment or AGENTS.md. Newer builds name each block's kind:
// "user.text" is typed and any other kind is Codex's, whatever the block's text opens with, and a
// message whose kinds hold no "user.text" is all Codex's. Without kinds that line up with the
// blocks, a block is Codex's when it opens with one of the injectedContextPrefixes.
func splitUserMessage(item *ResponseItem) (typed interface{}, injected []contextBlock) {
	blocks := messageBlocks(item)
	if kinds := item.contentItemKinds(); len(kinds) > 0 && !containsString(kinds, "user.text") {
		return nil, blocks
	}
	raw, isList := item.Content.([]interface{})
	if !isList {
		if injectedContext(blocks[0].text) {
			return nil, blocks
		}
		return item.Content, nil
	}
	kept := make([]interface{}, 0, len(raw))
	for _, block := range blocks {
		if mediaLabel(raw, block.index) {
			continue
		}
		codex := injectedContext(block.text)
		if block.codexKind != "" {
			codex = block.codexKind != "user.text"
		}
		if codex {
			injected = append(injected, block)
		} else {
			kept = append(kept, raw[block.index])
		}
	}
	return kept, injected
}

// mediaLabel reports a text block Codex wrapped around an attached image or audio part: the
// `<image name=[Image #1] path="...">` (or `<image>`) just before the part and the `</image>` just
// after it, by Codex's own test (is_opening_media_label, is_closing_media_label in
// codex-rs/protocol/src/models.rs). Codex 0.172 kinds them user.text, so the kinds cannot say so,
// and they are neither typed nor context: its export's prompt leaves them out, and so does
// prompt.submitted, whose text is then the export's.
func mediaLabel(raw []interface{}, index int) bool {
	partType := func(i int) string {
		if i < 0 || i >= len(raw) {
			return ""
		}
		block, _ := raw[i].(map[string]interface{})
		return jsonmap.String(block["type"])
	}
	if partType(index) != "input_text" {
		return false
	}
	block, _ := raw[index].(map[string]interface{})
	text := jsonmap.String(block["text"])
	for _, media := range []struct{ part, open, prefix, close string }{
		{"input_image", "<image>", "<image name=", "</image>"},
		{"input_audio", "<audio>", "<audio name=", "</audio>"},
	} {
		if partType(index+1) == media.part && (text == media.open || strings.HasPrefix(text, media.prefix) && strings.HasSuffix(text, ">")) {
			return true
		}
		if partType(index-1) == media.part && text == media.close {
			return true
		}
	}
	return false
}

// emitContextBlocks records the blocks Codex wrote itself into a message, never anything the person
// typed: developer instructions, the skill index and a selected skill's body, the MCP server list,
// AGENTS.md, and what hooks returned. Each becomes a session.context event, which rules read as
// e.gen_ai.system_instructions_text, with the message's role and Codex's name for the block in
// raw.codex_context. Each block's text is remembered as sent whether or not this sync emits it, so
// a compaction's replacement history records only what it sends anew (consumeCompacted). suffix
// opens the dedup id of each block's event.
func (m *mapper) emitContextBlocks(record Record, role, suffix string, blocks []contextBlock, emit bool) {
	for _, block := range blocks {
		m.sent[block.text] = true
		if !emit {
			continue
		}
		kind, recorded := contextKind(block.codexKind, block.text)
		if !recorded {
			continue
		}
		ev := m.base(record, "session.context", schema.SeverityInfo, schema.FidelityObserved, "Codex context exposed to the model")
		if kind == asymptoteobserve.SystemContextSkillListing {
			listing := codexSkillListing(block.text)
			if len(listing.Entries) == 0 {
				continue
			}
			listing.Apply(&ev, asymptoteobserve.DefaultStringLimit)
		} else if !asymptoteobserve.ApplyContext(&ev, kind, asymptoteobserve.SystemContextSourceTranscript, []string{block.text}) {
			continue
		}
		provenance := map[string]interface{}{"role": role}
		if block.codexKind != "" {
			provenance["content_item_kind"] = block.codexKind
		}
		ev.Raw = map[string]interface{}{"codex_session": m.raw(record), "codex_context": provenance}
		m.append(record, suffix+strconv.Itoa(block.index), ev)
	}
}

// emitAttachedImages records each image of a user-role message: an image the person attached
// (`codex exec --image`, a pasted image), which Codex sends as an input_image part holding a
// base64 data URL. It is not what they typed, so it is no part of prompt.submitted; it is
// attached_file context (asymptoteobserve.ApplyAttachedMedia) with the text the image carries,
// where an instruction hidden in its metadata is, and the image's media type, size and digest in
// raw.codex_context beside the role and Codex's name for the part. The bytes are not kept. An
// image given by URL holds no bytes and records nothing.
func (m *mapper) emitAttachedImages(record Record, item *ResponseItem) {
	raw, ok := item.Content.([]interface{})
	if !ok {
		return
	}
	kinds := item.contentItemKinds()
	for i, value := range raw {
		block, _ := value.(map[string]interface{})
		if jsonmap.String(block["type"]) != "input_image" {
			continue
		}
		media, ok := asymptoteobserve.DecodeDataURLMedia(jsonmap.String(block["image_url"]))
		if !ok {
			continue
		}
		ev := m.base(record, "session.context", schema.SeverityInfo, schema.FidelityObserved, "Codex context exposed to the model")
		asymptoteobserve.ApplyAttachedMedia(&ev, asymptoteobserve.SystemContextSourceTranscript, media)
		provenance := media.Summary()
		provenance["role"] = "user"
		if len(kinds) == len(raw) && kinds[i] != "" {
			provenance["content_item_kind"] = kinds[i]
		}
		ev.Raw = map[string]interface{}{"codex_session": m.raw(record), "codex_context": provenance}
		m.append(record, "session.context."+strconv.Itoa(i), ev)
	}
}

// consumeCompacted records the context a compaction sends the model anew. Codex rebuilds the
// history a compacted thread continues from (replacement_history) and reads AGENTS.md and the rest
// again for it, so an instruction file that changed since the session last read it reaches the
// model only here. A block the session already sent unchanged is not recorded again. Nor is what
// the person typed, which is already a prompt and is not typed again, or the summary.
func (m *mapper) consumeCompacted(record Record, emit bool) {
	for i, raw := range record.Entry.Compacted.ReplacementHistory {
		var item ResponseItem
		if err := json.Unmarshal(raw, &item); err != nil || item.Type != "message" {
			continue
		}
		role := strings.ToLower(item.Role)
		var blocks []contextBlock
		switch role {
		case "user":
			_, blocks = splitUserMessage(&item)
		case "developer":
			blocks = messageBlocks(&item)
		}
		fresh := blocks[:0]
		for _, block := range blocks {
			if !m.sent[block.text] {
				m.sent[block.text] = true
				fresh = append(fresh, block)
			}
		}
		m.emitContextBlocks(record, role, "compacted."+strconv.Itoa(i)+".session.context.", fresh, emit)
	}
}

// emitBaseInstructions records base instructions someone configured in place of Codex's own system
// prompt (SessionMeta.customBaseInstructions) as a session.context event, with raw.codex_context
// naming the system role and the base_instructions they came from.
func (m *mapper) emitBaseInstructions(record Record, text string) {
	ev := m.base(record, "session.context", schema.SeverityInfo, schema.FidelityObserved, "Codex context exposed to the model")
	if !asymptoteobserve.ApplyContext(&ev, asymptoteobserve.SystemContextInstructions, asymptoteobserve.SystemContextSourceTranscript, []string{text}) {
		return
	}
	ev.Raw = map[string]interface{}{
		"codex_session": m.raw(record),
		"codex_context": map[string]interface{}{"role": "system", "base_instructions": "custom"},
	}
	m.append(record, "session.context.base_instructions", ev)
}

// codexSkillListing reads Codex's <skills_instructions> block. The skills are the
// "- <name>: <description>" lines under "### Available skills", and naming them keeps a bullet in
// the surrounding text from reading as a skill. What follows the next heading is Codex's own guide
// to using skills and is not recorded. A block without that heading is parsed whole.
func codexSkillListing(text string) asymptoteobserve.SkillListing {
	lines := strings.Split(text, "\n")
	var names []string
	listing, end := false, len(lines)
	for i, line := range lines {
		if strings.HasPrefix(line, "### ") {
			if listing {
				end = i
				break
			}
			listing = strings.TrimSpace(line) == "### Available skills"
			continue
		}
		if entry, ok := strings.CutPrefix(line, "- "); listing && ok {
			if name, _, ok := strings.Cut(entry, ": "); ok && name != "" {
				names = append(names, name)
			}
		}
	}
	return asymptoteobserve.ParseSkillListing(asymptoteobserve.SystemContextSourceTranscript, strings.Join(lines[:end], "\n"), names)
}
