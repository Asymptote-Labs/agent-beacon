package dashboard

import (
	"path/filepath"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// Every event of a turn carries prompt.id, so a prompt object is no longer the mark of a prompt.
// A session whose tool calls and responses name their prompt still has one prompt, and the prompt
// it shows is the prompt's text rather than whatever came first with an id.
func TestPromptIDOnEveryEventDoesNotMakeThemPrompts(t *testing.T) {
	agentMessage := testSchemaEvent("2026-05-13T01:00:00Z", "claude_code", "agent.message", "session", "repo-a")
	agentMessage.Prompt = &schema.PromptInfo{ID: "p-1"}
	if isPromptEvent(agentMessage) {
		t.Fatal("an agent message naming its prompt was classified as a prompt")
	}
	prompt := testSchemaEvent("2026-05-13T01:00:01Z", "claude_code", "prompt.submitted", "prompt", "repo-a")
	prompt.Prompt = &schema.PromptInfo{ID: "p-1", Text: "Investigate the dashboard"}
	if !isPromptEvent(prompt) {
		t.Fatal("the prompt itself was not classified as a prompt")
	}

	path := filepath.Join(t.TempDir(), "runtime.jsonl")
	events := []schema.Event{
		testSchemaEvent("2026-05-13T01:00:00Z", "claude_code", "session.activity", "session", "repo-a"),
		prompt,
		testSchemaEvent("2026-05-13T01:00:02Z", "claude_code", "command.executed", "command", "repo-a"),
		agentMessage,
	}
	events[0].Prompt = &schema.PromptInfo{ID: "p-0"}
	events[2].Command = &schema.CommandInfo{Command: "go test ./..."}
	events[2].Prompt = &schema.PromptInfo{ID: "p-1"}
	events[3].Timestamp = "2026-05-13T01:00:03Z"
	for i := range events {
		events[i].Session = &schema.SessionInfo{ID: "session-a"}
	}
	writeTestLog(t, path, marshalEvents(t, events...)...)

	result, err := ReadSessions(path, EventQuery{Limit: 10})
	if err != nil {
		t.Fatalf("ReadSessions returned error: %v", err)
	}
	if len(result.Sessions) != 1 {
		t.Fatalf("sessions = %d, want 1", len(result.Sessions))
	}
	session := result.Sessions[0]
	if session.OriginalPrompt != "Investigate the dashboard" || session.PromptCount != 1 {
		t.Fatalf("session prompt = %q count %d, want the prompt's text once", session.OriginalPrompt, session.PromptCount)
	}
}

// Claude Code reports each prompt and each tool call through its hooks and its OTLP export. A log
// written before the writer suppressed those copies holds both, under the ids the writers stamp:
// one event.id for the two copies of a call, and a prompt.id on the export's prompt alone (the
// hook's copy is from a release whose payload had no prompt_id). The session counts each once,
// and counts a call for review when its later copy is the flagged one.
func TestSessionCountsEachReportedActionOnce(t *testing.T) {
	hookPrompt := testSchemaEvent("2026-05-13T01:00:00Z", "claude_code", "prompt.submitted", "prompt", "repo-a")
	hookPrompt.Harness.CollectionMethod = schema.CollectionMethodHook
	hookPrompt.Prompt = &schema.PromptInfo{Text: "fix it"}
	otlpPrompt := testSchemaEvent("2026-05-13T01:00:00.4Z", "claude_code", "prompt.submitted", "prompt", "")
	otlpPrompt.Harness.CollectionMethod = schema.CollectionMethodOTLP
	otlpPrompt.Prompt = &schema.PromptInfo{ID: "p-1", Text: "fix it"}
	hookCall := testSchemaEvent("2026-05-13T01:00:02Z", "claude_code", "command.executed", "command", "repo-a")
	hookCall.Harness.CollectionMethod = schema.CollectionMethodHook
	hookCall.Command = &schema.CommandInfo{Command: "go test ./...", Output: "ok"}
	otlpCall := testSchemaEvent("2026-05-13T01:00:07Z", "claude_code", "command.executed", "command", "")
	otlpCall.Harness.CollectionMethod = schema.CollectionMethodOTLP
	otlpCall.Command = &schema.CommandInfo{Command: "go test ./..."}
	otlpCall.Severity = schema.SeverityHigh
	secondCall := testSchemaEvent("2026-05-13T01:00:08Z", "claude_code", "command.executed", "command", "repo-a")
	secondCall.Command = &schema.CommandInfo{Command: "go test ./..."}
	events := []schema.Event{hookPrompt, otlpPrompt, hookCall, otlpCall, secondCall}
	for i, callID := range []string{"", "", "toolu_1", "toolu_1", "toolu_2"} {
		events[i].Session = &schema.SessionInfo{ID: "session-a", WorkingDirectory: events[i].Repository}
		if callID != "" {
			events[i].GenAI = &schema.GenAIInfo{Tool: &schema.GenAIToolInfo{Call: &schema.GenAIToolCallInfo{ID: callID}}}
		}
		events[i].Event.ID = asymptoteobserve.EventID(events[i])
	}
	path := filepath.Join(t.TempDir(), "runtime.jsonl")
	writeTestLog(t, path, marshalEvents(t, events...)...)

	result, err := ReadSessions(path, EventQuery{Limit: 10})
	if err != nil {
		t.Fatalf("ReadSessions returned error: %v", err)
	}
	if len(result.Sessions) != 1 {
		t.Fatalf("sessions = %d, want 1", len(result.Sessions))
	}
	if s := result.Sessions[0]; s.PromptCount != 1 || s.CommandCount != 2 || s.EventCount != 3 || s.ReviewCount != 1 {
		t.Fatalf("prompts %d, commands %d, events %d, review %d; want 1 prompt, 2 commands, 3 events, 1 for review", s.PromptCount, s.CommandCount, s.EventCount, s.ReviewCount)
	}
}
