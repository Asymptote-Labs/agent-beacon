package cmd

import (
	"os"
	"strings"
	"testing"
)

// claudeFailedEditPayload is a PostToolUseFailure payload for a file tool, in the shape Claude Code
// sends one (claudeBashFailurePayload): the same tool_name and tool_input as a success, an `error`,
// `is_interrupt`, and no tool_response.
func claudeFailedEditPayload(toolName string, toolInput map[string]interface{}, errText string, interrupted bool) map[string]interface{} {
	return map[string]interface{}{
		"session_id":      "s-failed-edit",
		"cwd":             "/repo",
		"permission_mode": "default",
		"hook_event_name": "PostToolUseFailure",
		"tool_name":       toolName,
		"tool_input":      toolInput,
		"tool_use_id":     "toolu_failed_edit",
		"error":           errText,
		"is_interrupt":    interrupted,
	}
}

// A Claude Code Edit, Write or MultiEdit that failed changed no file: it is recorded as tool.failed,
// as a failed Read or Bash call is, with its target path and no diff. parseClaudeCopilotInput built a
// diff from the tool input and recorded file.modified, a change that never landed (#1379).
func TestPostToolRecordsAFailedClaudeEditAsAFailure(t *testing.T) {
	cases := map[string]map[string]interface{}{
		"Edit: file changed since it was read": claudeFailedEditPayload("Edit", map[string]interface{}{
			"file_path": "/repo/main.go", "old_string": "func old() {}", "new_string": "func replaced() {}",
		}, "File has been unexpectedly modified. Read it again before attempting to write it.", false),
		"Write: permission denied": claudeFailedEditPayload("Write", map[string]interface{}{
			"file_path": "/repo/config.go", "content": "package config\n\nconst Name = \"x\"\n",
		}, "EACCES: permission denied, open '/repo/config.go'", false),
		"MultiEdit: string not found": claudeFailedEditPayload("MultiEdit", map[string]interface{}{
			"file_path": "/repo/server.go",
			"edits":     []interface{}{map[string]interface{}{"old_string": "listen(80)", "new_string": "listen(8080)"}},
		}, "String to replace not found in file.", false),
		"Edit: interrupted": claudeFailedEditPayload("Edit", map[string]interface{}{
			"file_path": "/repo/main.go", "old_string": "a := 1", "new_string": "a := 2",
		}, "Interrupted by user", true),
	}
	for name, payload := range cases {
		t.Run(name, func(t *testing.T) {
			logPath, events := runClaudePostTool(t, payload)
			if len(events) != 1 {
				t.Fatalf("event count = %d, want 1: %#v", len(events), events)
			}
			event := events[0]
			if action := leaf(event, "event", "action"); action != "tool.failed" {
				t.Errorf("event.action = %q, want tool.failed", action)
			}
			if file, ok := event["file"].(map[string]interface{}); ok {
				if diff, _ := file["diff"].(string); diff != "" {
					t.Errorf("a failed %s was recorded with a diff:\n%s", payload["tool_name"], diff)
				}
			}
			raw, err := os.ReadFile(logPath)
			if err != nil {
				t.Fatal(err)
			}
			path := payload["tool_input"].(map[string]interface{})["file_path"].(string)
			if !strings.Contains(string(raw), path) {
				t.Errorf("the failure does not name its target %s", path)
			}
		})
	}
}

// The guard is for failures only: the same Edit, reported by PostToolUse, is still a modification
// with its diff.
func TestPostToolStillRecordsASuccessfulClaudeEditWithItsDiff(t *testing.T) {
	payload := map[string]interface{}{
		"session_id":      "s-edit",
		"cwd":             "/repo",
		"hook_event_name": "PostToolUse",
		"tool_name":       "Edit",
		"tool_input":      map[string]interface{}{"file_path": "/repo/main.go", "old_string": "func old() {}", "new_string": "func replaced() {}"},
		"tool_response":   map[string]interface{}{"filePath": "/repo/main.go", "oldString": "func old() {}", "newString": "func replaced() {}"},
		"tool_use_id":     "toolu_edit",
	}
	_, events := runClaudePostTool(t, payload)
	if len(events) != 1 {
		t.Fatalf("event count = %d, want 1: %#v", len(events), events)
	}
	if action := leaf(events[0], "event", "action"); action != "file.modified" {
		t.Errorf("event.action = %q, want file.modified", action)
	}
	file, _ := events[0]["file"].(map[string]interface{})
	if diff, _ := file["diff"].(string); !strings.Contains(diff, "replaced") {
		t.Errorf("file.diff = %q, want the edit's diff", diff)
	}
}
