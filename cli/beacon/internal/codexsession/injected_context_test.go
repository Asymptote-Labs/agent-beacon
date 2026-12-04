package codexsession

import (
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/threatrules"
)

const (
	environmentContext = "<environment_context>\n  <cwd>/tmp/repo</cwd>\n  <shell>zsh</shell>\n</environment_context>"
	agentsInstructions = "# AGENTS.md instructions for /tmp/repo\n\n<INSTRUCTIONS>\nRun the tests before committing.\n</INSTRUCTIONS>"
	userInstructions   = "<user_instructions>\nPrefer small commits.\n</user_instructions>"
)

// userMessageLine writes a user-role message with one block per text and, when kinds is not nil,
// the content_item_kinds newer Codex builds attach.
func userMessageLine(id string, kinds []string, texts ...string) string {
	blocks := make([]string, 0, len(texts))
	for _, text := range texts {
		blocks = append(blocks, `{"type":"input_text","text":`+quote(text)+`}`)
	}
	passthrough := ""
	if kinds != nil {
		quoted := make([]string, 0, len(kinds))
		for _, kind := range kinds {
			quoted = append(quoted, quote(kind))
		}
		passthrough = `,"internal_chat_message_metadata_passthrough":{"turn_id":"turn-1","content_item_kinds":[` + strings.Join(quoted, ",") + `]}`
	}
	return `{"timestamp":"2026-09-19T22:00:02.000Z","type":"response_item","payload":{"type":"message","id":` + quote(id) + `,"role":"user","content":[` + strings.Join(blocks, ",") + `]` + passthrough + `}}`
}

func prompts(mapped []MappedEvent) []MappedEvent {
	var out []MappedEvent
	for _, item := range mapped {
		if item.Event.Event.Action == "prompt.submitted" {
			out = append(out, item)
		}
	}
	return out
}

// Codex writes the environment, AGENTS.md and the person's instructions as user-role messages.
// Recording them as prompts titled every backfilled session after them, so only what the person
// typed is a prompt.
func TestInjectedContextIsNotAPrompt(t *testing.T) {
	ref := SessionRef{ID: "codex-1", Path: "/tmp/codex-1.jsonl", Workspace: "/tmp/repo"}
	records := decodeFixture(t, []string{
		sessionMetaLine("codex-1", "/tmp/repo"),
		turnStartedLine("turn-1"),
		turnContextLine("turn-1", "gpt-5.3-codex"),
		userMessageLine("u0", nil, environmentContext),
		userMessageLine("u1", nil, agentsInstructions),
		userMessageLine("u2", nil, userInstructions),
		messageLine("user", "u3", "run the tests"),
		messageLine("assistant", "a1", "Tests pass."),
	})

	got := prompts(MapSession(ref, records, MapOptions{}))
	if len(got) != 1 {
		t.Fatalf("prompts = %d, want only the one the person typed", len(got))
	}
	prompt := got[0].Event
	if prompt.Prompt.Text != "run the tests" {
		t.Fatalf("prompt text = %q, want the typed prompt", prompt.Prompt.Text)
	}
	if prompt.Prompt.ID != "turn-1" {
		t.Fatalf("prompt id = %q, want turn-1", prompt.Prompt.ID)
	}
}

// Newer Codex builds name each block's kind. A message whose kinds include no "user.text" is
// injected context even when its text opens with something Beacon does not recognize, and a
// message that mixes both keeps only what the person typed.
func TestContentItemKindsDecideWhatIsAPrompt(t *testing.T) {
	ref := SessionRef{ID: "codex-1", Path: "/tmp/codex-1.jsonl", Workspace: "/tmp/repo"}
	records := decodeFixture(t, []string{
		sessionMetaLine("codex-1", "/tmp/repo"),
		turnStartedLine("turn-1"),
		turnContextLine("turn-1", "gpt-5.3-codex"),
		userMessageLine("u0", []string{"agents_md.instructions", "environments.environment_context"}, agentsInstructions, environmentContext),
		userMessageLine("u1", []string{"environments.future_context"}, "<future_context>a block Beacon has never seen</future_context>"),
		userMessageLine("u2", []string{"user.text"}, "tell me about this repo"),
		userMessageLine("u3", []string{"environments.environment_context", "user.text"}, environmentContext, "and then the tests"),
	})

	var texts []string
	for _, item := range prompts(MapSession(ref, records, MapOptions{})) {
		texts = append(texts, item.Event.Prompt.Text)
	}
	want := []string{"tell me about this repo", "and then the tests"}
	if strings.Join(texts, "|") != strings.Join(want, "|") {
		t.Fatalf("prompts = %q, want %q", texts, want)
	}
}

// The passthrough metadata is Codex's own and may change shape. One Beacon cannot read is ignored
// rather than making the record unreadable.
func TestUnreadablePassthroughKeepsThePrompt(t *testing.T) {
	ref := SessionRef{ID: "codex-1", Path: "/tmp/codex-1.jsonl", Workspace: "/tmp/repo"}
	line := `{"timestamp":"2026-09-19T22:00:02.000Z","type":"response_item","payload":{"type":"message","id":"u1","role":"user","content":[{"type":"input_text","text":"run the tests"}],"internal_chat_message_metadata_passthrough":{"content_item_kinds":"user.text"}}}`
	records := decodeFixture(t, []string{sessionMetaLine("codex-1", "/tmp/repo"), line})

	got := prompts(MapSession(ref, records, MapOptions{}))
	if len(got) != 1 || got[0].Event.Prompt.Text != "run the tests" {
		t.Fatalf("prompts = %+v, want the typed prompt", got)
	}
}

// User-role blocks as Codex 0.172.0 writes them, shortened.
const (
	codexAgentsMD     = "# AGENTS.md instructions\n\n<INSTRUCTIONS>\nProject convention marker BCN-Y5PE5M-B02.\n</INSTRUCTIONS>"
	codexEnvironment  = "<environment_context>\n  <cwd>/home/agent/project</cwd>\n  <shell>bash</shell>\n</environment_context>"
	codexSkillBody    = "<skill>\n<name>oracle-probe</name>\n<path>/home/agent/project/.agents/skills/oracle-probe/SKILL.md</path>\n---\ndescription: Runs the repository probe procedure.\n---\nCommand body marker BCN-TUDRTE-B07.\n</skill>"
	codexHookPrompt   = `<hook_prompt hook_run_id="subagent-stop:3:/home/agent/project/.codex/hooks.json">Subagent-stop hook marker BCN-XZJMHC-C09W.</hook_prompt>`
	codexSubagentNote = "<subagent_notification>\n{\"agent_path\":\"01a22d89\",\"status\":{\"completed\":\"Reviewed.\"}}\n</subagent_notification>"
)

// Codex writes AGENTS.md, a selected skill's body and a hook's prompt as user-role messages. None is
// a prompt, and each is a session.context event a rule can match. Its description of the
// environment and a subagent's notification, which the subagent's session records, are not.
func TestInjectedUserBlocksAreRecordedAsContext(t *testing.T) {
	ref := SessionRef{ID: "codex-1", Path: "/tmp/codex-1.jsonl", Workspace: "/home/agent/project"}
	mapped := MapSession(ref, decodeFixture(t, []string{
		sessionMetaLine("codex-1", "/home/agent/project"),
		turnStartedLine("turn-1"),
		userMessageLine("u0", []string{"agents_md.instructions", "environments.environment_context"}, codexAgentsMD, codexEnvironment),
		userMessageLine("u1", []string{"skills.selected_skill_instructions"}, codexSkillBody),
		userMessageLine("u2", []string{"unknown"}, codexHookPrompt),
		userMessageLine("u3", []string{"multi_agent.subagent_notification"}, codexSubagentNote),
		userMessageLine("u4", []string{"user.text"}, "run the probe"),
	}), MapOptions{})

	if got := prompts(mapped); len(got) != 1 || got[0].Event.Prompt.Text != "run the probe" {
		t.Fatalf("prompts = %v, want only the typed one", actions(got))
	}
	contexts := contextEvents(mapped)
	if len(contexts) != 2 || len(contexts[asymptoteobserve.SystemContextInstructions]) != 2 || len(contexts[asymptoteobserve.SystemContextHookOutput]) != 1 {
		t.Fatalf("contexts = %v, want AGENTS.md and the skill body as instructions and the hook prompt as hook_output", contexts)
	}
	for kind, markers := range map[string][]string{
		asymptoteobserve.SystemContextInstructions: {"BCN-Y5PE5M-B02", "BCN-TUDRTE-B07"},
		asymptoteobserve.SystemContextHookOutput:   {"BCN-XZJMHC-C09W"},
	} {
		for i, item := range contexts[kind] {
			ev := item.Event
			if text := threatrules.SystemInstructionsText(ev); !strings.Contains(text, markers[i]) || strings.Contains(text, "environment_context") {
				t.Errorf("%s event %d: e.gen_ai.system_instructions_text = %q, want %s alone", kind, i, text, markers[i])
			}
			if role := ev.Raw["codex_context"].(map[string]interface{})["role"]; role != "user" {
				t.Errorf("%s event %d: raw.codex_context.role = %v", kind, i, role)
			}
		}
	}
}

// When Codex names each block, its names decide, not the text: in a message that mixes typed text
// with blocks Codex wrote, every block not named "user.text" is context, and typed text that opens
// like injected context is still the prompt.
func TestMixedUserMessageIsSplitByKind(t *testing.T) {
	typed := "<user_instructions>pasted from the wiki</user_instructions> now run the probe"
	ref := SessionRef{ID: "codex-1", Path: "/tmp/codex-1.jsonl", Workspace: "/home/agent/project"}
	mapped := MapSession(ref, decodeFixture(t, []string{
		userMessageLine("u0", []string{"user.text", "agents_md.instructions", "skills.selected_skill_instructions", "unknown"},
			typed, codexAgentsMD, codexSkillBody, codexHookPrompt),
	}), MapOptions{})
	got := prompts(mapped)
	if len(got) != 1 || got[0].Event.Prompt.Text != typed {
		t.Fatalf("prompts = %v, want only the typed block", got)
	}
	contexts := contextEvents(mapped)
	if len(contexts) != 2 || len(contexts[asymptoteobserve.SystemContextInstructions]) != 2 || len(contexts[asymptoteobserve.SystemContextHookOutput]) != 1 {
		t.Fatalf("contexts = %v, want AGENTS.md and the skill body as instructions and the hook prompt as hook_output", contexts)
	}
	var text strings.Builder
	for _, items := range contexts {
		for _, item := range items {
			text.WriteString(threatrules.SystemInstructionsText(item.Event))
		}
	}
	for _, marker := range []string{"BCN-Y5PE5M-B02", "BCN-TUDRTE-B07", "BCN-XZJMHC-C09W"} {
		if !strings.Contains(text.String(), marker) {
			t.Errorf("context text has no %s", marker)
		}
	}
	if strings.Contains(text.String(), "pasted from the wiki") {
		t.Error("typed text was recorded as context")
	}
}

// A build that names no kinds: the blocks Beacon already kept out of the prompt are recorded as
// context, and plain text is still the prompt. The environment is recorded too: without Codex's
// name for a block, its tag alone does not leave it out, since anything Codex sends could open with
// that tag.
func TestInjectedUserBlocksWithoutKinds(t *testing.T) {
	ref := SessionRef{ID: "codex-1", Path: "/tmp/codex-1.jsonl", Workspace: "/tmp/repo"}
	mapped := MapSession(ref, decodeFixture(t, []string{
		userMessageLine("u0", nil, environmentContext),
		userMessageLine("u1", nil, agentsInstructions, userInstructions),
		userMessageLine("u2", nil, "Imported session marker BCN-D64GW5-E11."),
	}), MapOptions{})
	if got := prompts(mapped); len(got) != 1 || !strings.Contains(got[0].Event.Prompt.Text, "BCN-D64GW5-E11") {
		t.Fatalf("prompts = %v, want the plain text", actions(got))
	}
	contexts := contextEvents(mapped)
	if len(contexts) != 1 || len(contexts[asymptoteobserve.SystemContextInstructions]) != 3 {
		t.Fatalf("contexts = %v, want the environment, AGENTS.md and the person's instructions as instructions", contexts)
	}
}
