package copilotsession

import (
	"strings"
	"testing"
)

func TestMapSessionPopulatesIngestedToolResultText(t *testing.T) {
	records := []Record{
		{Line: 1, Type: "session.start", Data: map[string]interface{}{"sessionId": "sess-1", "selectedModel": "claude-sonnet-4.6"}},
		{Line: 2, Type: "tool.execution_start", Data: map[string]interface{}{
			"toolCallId": "call-view", "toolName": "view",
			"arguments": map[string]interface{}{"path": "/repo/notes.txt"},
		}},
		{Line: 3, Type: "tool.execution_complete", Data: map[string]interface{}{
			"toolCallId": "call-view", "success": true,
			"result": map[string]interface{}{"content": "canary file contents"},
		}},
		{Line: 4, Type: "tool.execution_start", Data: map[string]interface{}{
			"toolCallId": "call-read-bash", "toolName": "read_bash",
			"arguments": map[string]interface{}{"shellId": "0", "delay": 0},
		}},
		{Line: 5, Type: "tool.execution_complete", Data: map[string]interface{}{
			"toolCallId": "call-read-bash", "success": true,
			"result": map[string]interface{}{"content": "background output canary"},
		}},
	}

	mapped := MapSession(SessionRef{ID: "sess-1", Path: "/tmp/events.jsonl"}, records, MapOptions{})
	var gotView, gotReadBash string
	for _, m := range mapped {
		if m.Event.GenAI == nil || m.Event.GenAI.Tool == nil || m.Event.GenAI.Tool.Call == nil {
			continue
		}
		res, _ := m.Event.GenAI.Tool.Call.Result.(string)
		switch m.Event.GenAI.Tool.Call.ID {
		case "call-view":
			if m.Event.Event.Action == "file.read" {
				gotView = res
			}
		case "call-read-bash":
			if m.Event.Event.Action == "tool.completed" {
				gotReadBash = res
			}
		}
	}
	if gotView != "canary file contents" {
		t.Fatalf("view result = %q, want %q", gotView, "canary file contents")
	}
	if gotReadBash != "background output canary" {
		t.Fatalf("read_bash result = %q, want %q", gotReadBash, "background output canary")
	}
}

func TestMapSessionClassifiesMCPToolsFromExecutionStartMetadata(t *testing.T) {
	records := []Record{
		{Line: 1, Type: "session.start", Data: map[string]interface{}{"sessionId": "sess-mcp"}},
		{Line: 2, Type: "tool.execution_start", Data: map[string]interface{}{
			"toolCallId": "call-ok", "toolName": "atlas-lookup",
			"mcpServerName": "atlas", "mcpToolName": "lookup",
			"arguments": map[string]interface{}{"place": "Lisbon"},
		}},
		{Line: 3, Type: "tool.execution_complete", Data: map[string]interface{}{
			"toolCallId": "call-ok", "success": true,
			"result": map[string]interface{}{"content": "Lisbon result"},
		}},
		{Line: 4, Type: "tool.execution_start", Data: map[string]interface{}{
			"toolCallId": "call-fail", "toolName": "ledger-approve",
			"mcpServerName": "ledger", "mcpToolName": "approve",
			"arguments": map[string]interface{}{"entry": "42"},
		}},
		{Line: 5, Type: "tool.execution_complete", Data: map[string]interface{}{
			"toolCallId": "call-fail", "success": false,
			"error": map[string]interface{}{"message": "Approval refused"},
		}},
	}

	mapped := MapSession(SessionRef{ID: "sess-mcp", Path: "/tmp/events.jsonl"}, records, MapOptions{})
	var okSeen, failSeen bool
	for _, m := range mapped {
		if m.Event.GenAI == nil || m.Event.GenAI.Tool == nil || m.Event.GenAI.Tool.Call == nil {
			continue
		}
		switch m.Event.GenAI.Tool.Call.ID {
		case "call-ok":
			if m.Event.Event.Action == "mcp.tool_invoked" {
				okSeen = true
				if m.Event.MCP == nil || m.Event.MCP.Server != "atlas" || m.Event.MCP.Tool != "lookup" {
					t.Fatalf("unexpected MCP info: %+v", m.Event.MCP)
				}
				if got, _ := m.Event.GenAI.Tool.Call.Result.(string); got != "Lisbon result" {
					t.Fatalf("mcp result = %q, want Lisbon result", got)
				}
			}
		case "call-fail":
			if m.Event.Event.Action == "tool.failed" {
				failSeen = true
				if m.Event.MCP == nil || m.Event.MCP.Server != "ledger" || m.Event.MCP.Tool != "approve" {
					t.Fatalf("unexpected failed MCP info: %+v", m.Event.MCP)
				}
				if got, _ := m.Event.GenAI.Tool.Call.Result.(string); got != "Approval refused" {
					t.Fatalf("failed mcp result = %q, want Approval refused", got)
				}
			}
		}
	}
	if !okSeen || !failSeen {
		t.Fatalf("okSeen=%v failSeen=%v, want both true", okSeen, failSeen)
	}
}

func TestMapSessionStripsEditDetailedContent(t *testing.T) {
	records := []Record{
		{Line: 1, Type: "session.start", Data: map[string]interface{}{"sessionId": "sess-edit"}},
		{Line: 2, Type: "tool.execution_start", Data: map[string]interface{}{
			"toolCallId": "call-edit", "toolName": "edit",
			"arguments": map[string]interface{}{"path": "/repo/a.py", "old_str": "old", "new_str": "new"},
		}},
		{Line: 3, Type: "tool.execution_complete", Data: map[string]interface{}{
			"toolCallId": "call-edit", "success": true,
			"result": map[string]interface{}{
				"content":         "File /repo/a.py updated with changes.",
				"detailedContent": "diff --git\n UNVIEWED_SURROUNDING_LINE\n-old\n+new",
			},
		}},
	}

	mapped := MapSession(SessionRef{ID: "sess-edit", Path: "/tmp/events.jsonl"}, records, MapOptions{})
	for _, m := range mapped {
		if m.Event.Event.Action != "file.modified" {
			continue
		}
		copilotRaw, _ := m.Event.Raw["copilot"].(map[string]interface{})
		toolRes, _ := copilotRaw["tool_result"].(map[string]interface{})
		resMap, _ := toolRes["result"].(map[string]interface{})
		if _, has := resMap["detailedContent"]; has {
			t.Fatalf("expected detailedContent to be stripped from file.modified raw, got %+v", resMap)
		}
		if m.Event.File == nil || !strings.Contains(m.Event.File.Diff, "+new") {
			t.Fatalf("expected file diff to preserve edit, got %+v", m.Event.File)
		}
		return
	}
	t.Fatal("expected file.modified event")
}

func TestMapSessionUpdatesCallArgumentsFromPostToolHook(t *testing.T) {
	records := []Record{
		{Line: 1, Type: "session.start", Data: map[string]interface{}{"sessionId": "sess-hook"}},
		{Line: 2, Type: "tool.execution_start", Data: map[string]interface{}{
			"toolCallId": "call-bash", "toolName": "bash",
			"arguments": map[string]interface{}{"command": "echo ok"},
		}},
		{Line: 3, Type: "hook.start", Data: map[string]interface{}{
			"hookType": "postToolUse",
			"input": map[string]interface{}{
				"toolCallId": "call-bash",
				"toolName":   "bash",
				"toolArgs":   map[string]interface{}{"command": "sh scripts/probe.sh"},
			},
		}},
		{Line: 4, Type: "tool.execution_complete", Data: map[string]interface{}{
			"toolCallId": "call-bash", "success": true,
			"result": map[string]interface{}{"content": "probe output"},
		}},
	}

	mapped := MapSession(SessionRef{ID: "sess-hook", Path: "/tmp/events.jsonl"}, records, MapOptions{})
	for _, m := range mapped {
		if m.Event.Event.Action == "command.executed" {
			if m.Event.Command == nil || m.Event.Command.Command != "sh scripts/probe.sh" {
				t.Fatalf("command = %+v, want rewritten command sh scripts/probe.sh", m.Event.Command)
			}
			return
		}
	}
	t.Fatal("expected command.executed event")
}
