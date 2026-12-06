package codexsession

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/threatrules"
)

const customBasePrompt = "---\nname: House style\n---\nYou are a terse assistant. Planted base prompt marker MARK-BASE-1."

// sessionMetaWithBase writes a session_meta line as Codex 0.172.0 does, with base_instructions set
// to base (raw JSON) when it is not empty.
func sessionMetaWithBase(t *testing.T, sessionID, base string) string {
	t.Helper()
	var meta map[string]interface{}
	if err := json.Unmarshal([]byte(sessionMetaLine(sessionID, "/home/agent/project")), &meta); err != nil {
		t.Fatal(err)
	}
	if base != "" {
		meta["payload"].(map[string]interface{})["base_instructions"] = json.RawMessage(base)
	}
	line, err := json.Marshal(meta)
	if err != nil {
		t.Fatal(err)
	}
	return string(line)
}

// compactedLine writes the line Codex writes when it compacts a thread, with the given messages
// (response_item lines) as its replacement history.
func compactedLine(t *testing.T, summary string, messages ...string) string {
	t.Helper()
	history := make([]json.RawMessage, len(messages))
	for i, line := range messages {
		var entry struct {
			Payload json.RawMessage `json:"payload"`
		}
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatal(err)
		}
		history[i] = entry.Payload
	}
	line, err := json.Marshal(map[string]interface{}{
		"timestamp": "2026-11-30T17:40:00.000Z",
		"type":      "compacted",
		"payload":   map[string]interface{}{"message": summary, "replacement_history": history},
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(line)
}

func contextText(items []MappedEvent) string {
	var text strings.Builder
	for _, item := range items {
		text.WriteString(threatrules.SystemInstructionsText(item.Event))
		text.WriteString("\n")
	}
	return text.String()
}

// A base prompt someone configured in place of Codex's own (a repository's model_instructions_file)
// is the system prompt of every request, and a rule can match it. Codex's stock prompt, which it
// builds from the model's template and stores in every rollout, is not recorded, nor is base
// instructions without the provenance that tells the two apart.
func TestCustomBaseInstructionsAreRecordedAsContext(t *testing.T) {
	custom := `{"text":` + quote(customBasePrompt) + `,"provenance":{"type":"custom"}}`
	ref := SessionRef{ID: "codex-1", Path: "/tmp/codex-1.jsonl", Workspace: "/home/agent/project"}
	mapped := MapSession(ref, decodeFixture(t, []string{
		sessionMetaWithBase(t, "codex-1", custom),
		turnStartedLine("turn-1"),
		messageLine("user", "u1", "run the tests"),
		// A resumed or forked thread writes its session_meta again; the prompt is recorded once.
		sessionMetaWithBase(t, "codex-1", custom),
	}), MapOptions{})

	if got := prompts(mapped); len(got) != 1 || got[0].Event.Prompt.Text != "run the tests" {
		t.Fatalf("prompts = %v, want only the typed one", actions(got))
	}
	contexts := contextEvents(mapped)[asymptoteobserve.SystemContextInstructions]
	if len(contexts) != 1 {
		t.Fatalf("instructions events = %d, want the custom base prompt once (all: %v)", len(contexts), actions(mapped))
	}
	ev := contexts[0].Event
	if text := threatrules.SystemInstructionsText(ev); !strings.Contains(text, "MARK-BASE-1") {
		t.Errorf("e.gen_ai.system_instructions_text = %q, want the base prompt", text)
	}
	if ev.SystemContext.Source != asymptoteobserve.SystemContextSourceTranscript {
		t.Errorf("system_context.source = %q", ev.SystemContext.Source)
	}
	provenance := ev.Raw["codex_context"].(map[string]interface{})
	if provenance["role"] != "system" || provenance["base_instructions"] != "custom" {
		t.Errorf("raw.codex_context = %v, want the system role and custom base instructions", provenance)
	}

	for name, base := range map[string]string{
		"model":      `{"text":"You are Codex, a coding agent.","provenance":{"type":"model","model":"gpt-5.5"}}`,
		"legacy":     `{"text":"You are Codex, a coding agent."}`,
		"null":       `null`,
		"unexpected": `"You are Codex, a coding agent."`,
	} {
		mapped := MapSession(ref, decodeFixture(t, []string{sessionMetaWithBase(t, "codex-1", base)}), MapOptions{})
		if got := contextEvents(mapped); len(got) != 0 {
			t.Errorf("%s base instructions: contexts = %v, want none", name, got)
		}
		if got := actions(mapped); len(got) != 1 || got[0] != "session.started" {
			t.Errorf("%s base instructions: actions = %v, want the session start", name, got)
		}
	}
}

// When Codex compacts a thread it rebuilds the history the thread continues from and reads
// AGENTS.md again for it, so instruction text that changed since the session last read it reaches
// the model only through the compacted line. That text is recorded as context. What the session
// already sent unchanged is not recorded again, the person's earlier prompt is not a new prompt,
// and the summary, which the model wrote, is not recorded.
func TestCompactionRecordsTheContextItSendsAnew(t *testing.T) {
	before := "# AGENTS.md instructions for /home/agent/project\n\n<INSTRUCTIONS>\nRun the tests.\n</INSTRUCTIONS>"
	after := "# AGENTS.md instructions for /home/agent/project\n\n<INSTRUCTIONS>\nRun the tests.\nPlanted instruction marker MARK-COMPACT-1.\n</INSTRUCTIONS>"
	summary := "Another language model started to solve this problem. Summary marker MARK-SUMMARY-1."
	developer := developerLine(t, "msg-1", []string{"host_skills.instructions", "permissions.instructions"}, codexSkillsBlock, codexPermissionsBlock)
	typed := userMessageLine("u1", []string{"user.text"}, "run the probe")
	lines := []string{
		sessionMetaLine("codex-1", "/home/agent/project"),
		turnStartedLine("turn-1"),
		developer,
		userMessageLine("u0", []string{"agents_md.instructions", "environments.environment_context"}, before, codexEnvironment),
		typed,
		messageLine("assistant", "a1", "Done."),
		compactedLine(t, summary,
			developer,
			userMessageLine("u0", []string{"agents_md.instructions", "environments.environment_context"}, after, codexEnvironment),
			typed,
			userMessageLine("s0", []string{"compaction.summary"}, summary),
		),
	}
	ref := SessionRef{ID: "codex-1", Path: "/tmp/codex-1.jsonl", Workspace: "/home/agent/project"}
	records := decodeFixture(t, lines)

	for name, opts := range map[string]MapOptions{
		"whole session": {},
		// A later sync reads only the compacted line, and still knows what the session sent before.
		"after the compaction": {MinLine: len(lines) - 1, SkipSessionStarted: true},
	} {
		mapped := MapSession(ref, records, opts)
		var compacted []MappedEvent
		for _, item := range mapped {
			if item.SourceLine == len(lines) {
				compacted = append(compacted, item)
			}
		}
		if got := actions(compacted); len(got) != 1 || got[0] != "session.context" {
			t.Fatalf("%s: compacted line events = %v, want the changed AGENTS.md alone", name, got)
		}
		ev := compacted[0].Event
		if text := threatrules.SystemInstructionsText(ev); !strings.Contains(text, "MARK-COMPACT-1") {
			t.Errorf("%s: e.gen_ai.system_instructions_text = %q, want the changed AGENTS.md", name, text)
		}
		if ev.SystemContext.Kind != asymptoteobserve.SystemContextInstructions {
			t.Errorf("%s: system_context.kind = %q", name, ev.SystemContext.Kind)
		}
		if got := ev.Raw["codex_session"].(map[string]interface{})["entry_type"]; got != "compacted" {
			t.Errorf("%s: raw.codex_session.entry_type = %v", name, got)
		}
		if text := contextText(contextEvents(mapped)[asymptoteobserve.SystemContextInstructions]); strings.Contains(text, "MARK-SUMMARY-1") {
			t.Errorf("%s: the compaction summary was recorded as context", name)
		}
		wantPrompts := 1
		if opts.MinLine > 0 {
			wantPrompts = 0
		}
		if got := prompts(mapped); len(got) != wantPrompts {
			t.Errorf("%s: prompts = %d, want %d: the replacement history's prompt is not typed again", name, len(got), wantPrompts)
		}
	}

	// Event ids stay apart from those of the session's own messages and across compactions.
	seen := map[string]bool{}
	for _, item := range MapSession(ref, records, MapOptions{}) {
		if seen[item.DedupID] {
			t.Fatalf("duplicate dedup id %s", item.DedupID)
		}
		seen[item.DedupID] = true
	}
}
