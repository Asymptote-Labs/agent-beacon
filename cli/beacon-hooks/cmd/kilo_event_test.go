package cmd

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestKiloEventRecordsPrompt(t *testing.T) {
	setupHookConfigDirs(t)
	platformFlag = "kilo"
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	t.Setenv("BEACON_ENDPOINT_MODE", "1")
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)
	t.Setenv("BEACON_CONTENT_RETENTION", "full")

	out := runHookWithInput(t, runKiloEvent, map[string]interface{}{
		"type":       "chat.message",
		"session_id": "session-1",
		"directory":  "/tmp/project",
		"model":      "anthropic/claude-sonnet-4",
		"output": map[string]interface{}{
			"parts": []interface{}{
				map[string]interface{}{"type": "text", "text": "summarize token=kilo-secret"},
			},
		},
	})
	if len(out) != 0 {
		t.Fatalf("response = %#v, want empty object", out)
	}
	event := lastEndpointEvent(t, logPath)
	if action := event["event"].(map[string]interface{})["action"]; action != "prompt.submitted" {
		t.Fatalf("event.action = %q, want prompt.submitted", action)
	}
	if harness := event["harness"].(map[string]interface{})["name"]; harness != "kilo_code" {
		t.Fatalf("harness.name = %q, want kilo_code", harness)
	}
	if got := event["prompt"].(map[string]interface{})["text"]; got != "summarize token=[REDACTED]" {
		t.Fatalf("prompt.text = %q, want redacted prompt", got)
	}
	// Kilo reports provider and model separately and the mapper joins them, as OpenCode does.
	if got := event["model"]; got != "claude-sonnet-4" {
		t.Fatalf("model = %q, want the bare kilo model id", got)
	}
	if got := nested(t, nested(t, event, "gen_ai"), "provider")["name"]; got != "anthropic" {
		t.Fatalf("gen_ai.provider.name = %q, want the provider kilo reported", got)
	}
}

// Kilo shares OpenCode's plugin payloads, so the OpenCode fixtures exercise the Kilo mapper too:
// same actions, with the raw payload under raw.kilo instead of raw.opencode.
func TestKiloFixtureContracts(t *testing.T) {
	tests := []struct {
		file   string
		action string
	}{
		{file: "tool_execute_after_bash.json", action: "command.executed"},
		{file: "chat_message.json", action: "prompt.submitted"},
		{file: "tool_part_error.json", action: "tool.failed"},
		{file: "assistant_completed.json", action: "agent.response.completed"},
		{file: "session_diff.json", action: "file.modified"},
		{file: "permission_replied.json", action: "approval.denied"},
	}
	for _, tt := range tests {
		t.Run(tt.file, func(t *testing.T) {
			platformFlag = "kilo"
			input := readHookFixture(t, "opencode", tt.file)
			sessionID := resolveSessionID(input, "kilo")
			events := kiloEndpointEvents(input, sessionID)
			if len(events) == 0 {
				t.Fatalf("no events for %s", tt.file)
			}
			if events[0].action != tt.action {
				t.Fatalf("event action = %s, want %s", events[0].action, tt.action)
			}
			if !strings.HasPrefix(events[0].message, "kilo ") && !strings.HasSuffix(events[0].message, "kilo") {
				t.Fatalf("event message = %q, want it worded for kilo", events[0].message)
			}
			raw, ok := encodedEvent(t, events[0].event)["raw"].(map[string]interface{})
			if !ok || raw["kilo"] == nil {
				t.Fatal("raw kilo payload missing")
			}
			if raw["opencode"] != nil {
				t.Fatal("raw payload filed under opencode, want kilo")
			}
		})
	}
}
