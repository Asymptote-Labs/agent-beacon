package codexsession

import (
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// developerBlockKinds maps the kind Codex names a developer-role block with (content_item_kinds in
// the message's passthrough metadata) to the system_context kind Beacon records it as. A kind not
// listed here is recorded as instructions, so text Codex starts sending is not lost.
var developerBlockKinds = map[string]string{
	// developer_instructions from config or -c, and a custom agent's instructions.
	"generic.developer_instructions": asymptoteobserve.SystemContextInstructions,
	"host_skills.instructions":       asymptoteobserve.SystemContextSkillListing,
	"hooks.additional_context":       asymptoteobserve.SystemContextHookOutput,
	// The deferred tool namespaces, each MCP server with the instructions it sent.
	"tools.deferred_namespaces": asymptoteobserve.SystemContextMCPInstructions,
}

// permissionsBlockKind is Codex's own text describing the sandbox and approval policy. It holds
// nothing a person or project wrote, and is not recorded. Only Codex's name for a block says so,
// never the tag the block opens with: developer instructions or hook context can open with
// "<permissions instructions>" too, and would then reach no rule.
const permissionsBlockKind = "permissions.instructions"

// developerBlockPrefixes name a block by the tag it opens with, for a build that writes no kinds.
var developerBlockPrefixes = []struct{ prefix, kind string }{
	{"<skills_instructions>", "host_skills.instructions"},
	{"<tools>", "tools.deferred_namespaces"},
}

// consumeDeveloperMessage records a developer-role message. Codex sends the context it adds on its
// own in them, never anything the person typed: developer instructions, the skill index, the MCP
// server list and what hooks returned. Each block becomes a session.context event, which rules read
// as e.gen_ai.system_instructions_text, with Codex's name for the block in raw.codex_context.
func (m *mapper) consumeDeveloperMessage(record Record, item *ResponseItem) {
	blocks, ok := item.Content.([]interface{})
	if !ok {
		blocks = []interface{}{map[string]interface{}{"text": textFromContent(item.Content)}}
	}
	kinds := item.contentItemKinds()
	for i, raw := range blocks {
		block, _ := raw.(map[string]interface{})
		text := firstString(block, "text", "content")
		kind := developerBlockKind(text)
		if len(kinds) == len(blocks) {
			kind = kinds[i]
		}
		if kind == permissionsBlockKind {
			continue
		}
		m.emitDeveloperContext(record, i, kind, text)
	}
}

func developerBlockKind(text string) string {
	text = strings.TrimSpace(text)
	for _, block := range developerBlockPrefixes {
		if strings.HasPrefix(text, block.prefix) {
			return block.kind
		}
	}
	return ""
}

func (m *mapper) emitDeveloperContext(record Record, index int, codexKind, text string) {
	ev := m.base(record, "session.context", "session", schema.SeverityInfo, schema.FidelityObserved, "Codex context exposed to the model")
	kind, known := developerBlockKinds[codexKind]
	if !known {
		kind = asymptoteobserve.SystemContextInstructions
	}
	if kind == asymptoteobserve.SystemContextSkillListing {
		listing := codexSkillListing(text)
		if len(listing.Entries) == 0 {
			return
		}
		listing.Apply(&ev, asymptoteobserve.DefaultRawStringLimit)
	} else if !asymptoteobserve.ApplyContext(&ev, kind, asymptoteobserve.SystemContextSourceTranscript, []string{text}) {
		return
	}
	provenance := map[string]interface{}{"role": "developer"}
	if codexKind != "" {
		provenance["content_item_kind"] = codexKind
	}
	ev.Raw = map[string]interface{}{"codex_session": m.raw(record), "codex_context": provenance}
	m.append(record, "session.context."+itoa(index), ev)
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
