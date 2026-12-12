package cmd

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// opencodeEndpointEvent is the first event an opencode payload maps to, unenriched.
func opencodeEndpointEvent(input map[string]interface{}, sessionID string) (string, string, string, string, *asymptoteobserve.Event) {
	events := opencodeEndpointEvents(input, sessionID)
	if len(events) == 0 {
		return "", "", "", "", nil
	}
	event := events[0]
	return event.action, asymptoteobserve.InferEventCategory(event.action), event.severity, event.message, event.event
}

func TestOpenCodeEventRecordsPrompt(t *testing.T) {
	setupHookConfigDirs(t)
	platformFlag = "opencode"
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	t.Setenv("BEACON_ENDPOINT_MODE", "1")
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)
	t.Setenv("BEACON_CONTENT_RETENTION", "full")

	out := runHookWithInput(t, runOpenCodeEvent, map[string]interface{}{
		"type":       "chat.message",
		"session_id": "session-1",
		"directory":  "/tmp/project",
		"model":      "anthropic/claude-sonnet-4",
		"output": map[string]interface{}{
			"message": map[string]interface{}{"id": "msg_user_1", "role": "user"},
			"parts": []interface{}{
				map[string]interface{}{"type": "text", "text": "summarize token=opencode-secret"},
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
	if harness := event["harness"].(map[string]interface{})["name"]; harness != "opencode" {
		t.Fatalf("harness.name = %q, want opencode", harness)
	}
	if got := event["prompt"].(map[string]interface{})["text"]; got != "summarize token=[REDACTED]" {
		t.Fatalf("prompt.text = %q, want redacted prompt", got)
	}
	// The user message's id names the prompt: the store records the same message under it.
	if got := event["prompt"].(map[string]interface{})["id"]; got != "msg_user_1" {
		t.Fatalf("prompt.id = %q, want the user message id", got)
	}
	// opencode reports provider and model separately and the mapper joins them; the logging
	// layer splits them back into `model` and gen_ai.provider.name so the bare id groups with
	// the same model seen on any other runtime.
	if got := event["model"]; got != "claude-sonnet-4" {
		t.Fatalf("model = %q, want the bare opencode model id", got)
	}
	if got := nested(t, nested(t, event, "gen_ai"), "provider")["name"]; got != "anthropic" {
		t.Fatalf("gen_ai.provider.name = %q, want the provider opencode reported", got)
	}
}

func TestOpenCodeFixtureContracts(t *testing.T) {
	tests := []struct {
		file     string
		action   string
		category string
	}{
		{file: "tool_execute_after_bash.json", action: "command.executed", category: "command"},
		{file: "chat_message.json", action: "prompt.submitted", category: "prompt"},
		{file: "tool_part_error.json", action: "tool.failed", category: "tool"},
		{file: "assistant_completed.json", action: "agent.response.completed", category: "session"},
		{file: "session_diff.json", action: "file.modified", category: "file"},
		{file: "permission_replied.json", action: "approval.denied", category: "approval"},
	}
	for _, tt := range tests {
		t.Run(tt.file, func(t *testing.T) {
			input := readHookFixture(t, "opencode", tt.file)
			sessionID := resolveSessionID(input, "opencode")
			action, category, _, _, event := opencodeEndpointEvent(input, sessionID)
			if action != tt.action || category != tt.category {
				t.Fatalf("event = %s/%s, want %s/%s", action, category, tt.action, tt.category)
			}
			if event.Raw == nil {
				t.Fatal("raw opencode payload missing")
			}
		})
	}
}

func TestOpenCodeEventAppliesContentMetadataDespiteLegacyRetentionEnv(t *testing.T) {
	setupHookConfigDirs(t)
	platformFlag = "opencode"
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	t.Setenv("BEACON_ENDPOINT_MODE", "1")
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)
	t.Setenv("BEACON_CONTENT_RETENTION", "metadata")

	runHookWithInput(t, runOpenCodeEvent, map[string]interface{}{
		"type":       "chat.message",
		"session_id": "session-1",
		"output": map[string]interface{}{
			"parts": []interface{}{
				map[string]interface{}{"type": "text", "text": "secret prompt"},
			},
		},
	})
	event := lastEndpointEvent(t, logPath)
	if got := event["prompt"].(map[string]interface{})["text"]; got != "secret prompt" {
		t.Fatalf("prompt.text = %q, want legacy retention env ignored", got)
	}
	raw := event["raw"].(map[string]interface{})
	if _, ok := raw["opencode"]; !ok {
		t.Fatalf("legacy retention env should not omit raw opencode payload: %#v", raw)
	}
	content := event["content"].(map[string]interface{})
	if content["retention"] != "full" || content["included"] != true {
		t.Fatalf("content metadata = %#v, want full/included", content)
	}
}

func TestOpenCodeEventMapsPermissionDecision(t *testing.T) {
	fields := map[string]interface{}{
		"type":       "permission.replied",
		"session_id": "session-1",
		"tool":       "bash",
		"decision":   "accepted",
	}
	action, category, _, _, event := opencodeEndpointEvent(fields, "session-1")
	if category != "approval" {
		t.Fatalf("category = %q, want approval", category)
	}
	if action != "approval.allowed" {
		t.Fatalf("action = %q, want approval.allowed", action)
	}
	if event.Approval.Decision != "accepted" {
		t.Fatalf("approval.decision = %q, want accepted", event.Approval.Decision)
	}
}

func TestOpenCodeEventIgnoresUnsupportedEvents(t *testing.T) {
	setupHookConfigDirs(t)
	platformFlag = "opencode"
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	t.Setenv("BEACON_ENDPOINT_MODE", "1")
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)

	out := runHookWithInput(t, runOpenCodeEvent, map[string]interface{}{
		"type":       "installation.updated",
		"session_id": "session-1",
	})
	if len(out) != 0 {
		t.Fatalf("response = %#v, want empty object", out)
	}
	assertNoEndpointLog(t, logPath)

	runHookWithInput(t, runOpenCodeEvent, map[string]interface{}{
		"type":       "tool.completed",
		"session_id": "session-1",
	})
	assertNoEndpointLog(t, logPath)

	runHookWithInput(t, runOpenCodeEvent, map[string]interface{}{
		"type":       "session.compacted",
		"session_id": "session-1",
	})
	assertNoEndpointLog(t, logPath)
}

func TestOpenCodeToolLifecycleNormalization(t *testing.T) {
	tests := []struct {
		name     string
		tool     string
		input    map[string]interface{}
		response map[string]interface{}
		action   string
		category string
	}{
		{
			name: "bash", tool: "bash",
			input:    map[string]interface{}{"command": "git status --short"},
			response: map[string]interface{}{"output": " M README.md", "metadata": map[string]interface{}{"exitCode": 0}},
			action:   "command.executed", category: "command",
		},
		{
			name: "read", tool: "read",
			input:    map[string]interface{}{"filePath": "/repo/README.md"},
			response: map[string]interface{}{"output": "Beacon"},
			action:   "file.read", category: "file",
		},
		{
			name: "write", tool: "write",
			input:    map[string]interface{}{"filePath": "/repo/test.txt", "content": "token=fixture-secret"},
			response: map[string]interface{}{"output": "ok"},
			action:   "file.created", category: "file",
		},
		{
			name: "webfetch", tool: "webfetch",
			input:    map[string]interface{}{"url": "https://example.com"},
			response: map[string]interface{}{"output": "Example Domain"},
			action:   "tool.completed", category: "tool",
		},
		{
			name: "mcp", tool: "mcp__github__get_issue",
			input:    map[string]interface{}{"owner": "asymptote-labs", "repo": "agent-beacon"},
			response: map[string]interface{}{"output": "issue"},
			action:   "mcp.tool_invoked", category: "mcp",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			input := map[string]interface{}{
				"type":          "tool.execute.after",
				"session_id":    "ses_test",
				"directory":     "/repo",
				"tool_name":     tt.tool,
				"call_id":       "call_" + tt.name,
				"duration_ms":   12,
				"tool_input":    tt.input,
				"tool_response": tt.response,
			}
			action, category, _, _, event := opencodeEndpointEvent(input, "ses_test")
			if action != tt.action || category != tt.category {
				t.Fatalf("event = %s/%s, want %s/%s", action, category, tt.action, tt.category)
			}
			if id := event.GenAI.Tool.Call.ID; id != "call_"+tt.name {
				t.Fatalf("call id = %#v", id)
			}
			if tt.category == "file" && event.File.Path == "" {
				t.Fatalf("file path missing: %#v", event.File)
			}
		})
	}
}

func TestOpenCodeToolClassificationUsesWholeNameTokens(t *testing.T) {
	for _, name := range []string{"thread", "credit_report"} {
		action, category, _, _, event := opencodeEndpointEvent(map[string]interface{}{
			"type":          "tool.execute.after",
			"session_id":    "ses_test",
			"tool_name":     name,
			"call_id":       "call_" + name,
			"tool_input":    map[string]interface{}{"filePath": "/repo/not-a-file-tool"},
			"tool_response": map[string]interface{}{"output": "ok"},
		}, "ses_test")
		if action != "tool.completed" || category != "tool" {
			t.Fatalf("%s classified as %s/%s", name, action, category)
		}
		if event.File != nil {
			t.Fatalf("%s produced file fields: %#v", name, event.File)
		}
	}
}

func TestOpenCodeCompletedAssistantNormalizesUsageOnce(t *testing.T) {
	input := map[string]interface{}{
		"type":       "message.updated",
		"session_id": "ses_test",
		"model":      "moonshotai/kimi-k3",
		"properties": map[string]interface{}{
			"info": map[string]interface{}{
				"id": "msg_1", "role": "assistant", "providerID": "moonshotai", "modelID": "kimi-k3",
				"finish": "stop", "cost": 0.42,
				"tokens": map[string]interface{}{
					"input": 10, "output": 5, "reasoning": 2,
					"cache": map[string]interface{}{"read": 7, "write": 1},
				},
			},
		},
	}
	action, _, _, _, event := opencodeEndpointEvent(input, "ses_test")
	if action != "agent.response.completed" {
		t.Fatalf("action = %q", action)
	}
	usage := event.GenAI.Usage
	// OpenCode stores output without its reasoning (5 + 2).
	if *usage.InputTokens != 10 || *usage.OutputTokens != 7 || *usage.CostUSD != 0.42 {
		t.Fatalf("usage = %#v", usage)
	}
}

func TestOpenCodeAssistantPreservesCostWithoutTokens(t *testing.T) {
	action, _, _, _, event := opencodeEndpointEvent(map[string]interface{}{
		"type":       "message.updated",
		"session_id": "ses_test",
		"properties": map[string]interface{}{
			"info": map[string]interface{}{
				"id": "msg_cost", "role": "assistant",
				"providerID": "moonshotai", "modelID": "kimi-k3",
				"finish": "stop", "cost": 0.25,
			},
		},
	}, "ses_test")
	if action != "agent.response.completed" {
		t.Fatalf("action = %q", action)
	}
	if usage := event.GenAI.Usage; usage == nil || usage.CostUSD == nil || *usage.CostUSD != 0.25 {
		t.Fatalf("usage = %#v", usage)
	}
}

func TestOpenCodePartNormalization(t *testing.T) {
	for _, tt := range []struct {
		partType string
		action   string
	}{
		{partType: "text", action: "agent.message"},
		{partType: "reasoning", action: "agent.reasoning"},
	} {
		t.Run(tt.partType, func(t *testing.T) {
			action, _, _, _, event := opencodeEndpointEvent(map[string]interface{}{
				"type":       "message.part.updated",
				"session_id": "ses_test",
				"part": map[string]interface{}{
					"type": tt.partType, "text": "token=part-secret",
				},
			}, "ses_test")
			if action != tt.action {
				t.Fatalf("action = %q, want %q", action, tt.action)
			}
			if event.Content == nil || event.GenAI == nil {
				t.Fatalf("missing content/gen_ai: %#v", event)
			}
		})
	}
}

func TestOpenCodeStructuredDiffSuppressesEmptyAndEmitsChangedFiles(t *testing.T) {
	base := map[string]interface{}{
		"type":       "session.diff",
		"session_id": "ses_test",
		"properties": map[string]interface{}{"diff": []interface{}{}},
	}
	if events := opencodeEndpointEvents(base, "ses_test"); len(events) != 0 {
		t.Fatalf("empty diff emitted events: %#v", events)
	}

	base["properties"] = map[string]interface{}{"diff": []interface{}{
		map[string]interface{}{"file": "/repo/a.go", "before": "old", "after": "new", "additions": 1, "deletions": 1},
		map[string]interface{}{"file": "/repo/unchanged.go", "before": "same", "after": "same", "additions": 0, "deletions": 0},
	}}
	events := opencodeEndpointEvents(base, "ses_test")
	if len(events) != 1 {
		t.Fatalf("events = %d, want 1", len(events))
	}
	file := events[0].event.File
	if file.Path != "/repo/a.go" || file.DiffHash == "" {
		t.Fatalf("file = %#v", file)
	}
}

func TestOpenCodeIdleIsStatusUntilSessionDeletion(t *testing.T) {
	action, _, _, _, _ := opencodeEndpointEvent(map[string]interface{}{
		"type":       "session.status",
		"session_id": "ses_test",
		"properties": map[string]interface{}{"status": map[string]interface{}{"type": "idle"}},
	}, "ses_test")
	if action != "session.status" {
		t.Fatalf("idle action = %q, want session.status", action)
	}
	action, _, _, _, _ = opencodeEndpointEvent(map[string]interface{}{
		"type":       "session.deleted",
		"session_id": "ses_test",
	}, "ses_test")
	if action != "session.ended" {
		t.Fatalf("deleted action = %q, want session.ended", action)
	}
}

func TestOpenCodeSuccessfulRMEmitsCorrelatedFileDeletion(t *testing.T) {
	input := map[string]interface{}{
		"type":       "tool.execute.after",
		"session_id": "ses_test",
		"tool_name":  "bash",
		"call_id":    "call_rm",
		"tool_input": map[string]interface{}{"command": `rm "/repo/.tmp/e2e.txt"`},
		"tool_response": map[string]interface{}{
			"output":   "",
			"metadata": map[string]interface{}{"exit": 0},
		},
		"file_mutations": []interface{}{
			map[string]interface{}{"path": "/repo/.tmp/e2e.txt", "operation": "delete"},
		},
	}
	events := opencodeEndpointEvents(input, "ses_test")
	if len(events) != 2 || events[0].action != "command.executed" || events[1].action != "file.modified" {
		t.Fatalf("events = %#v", events)
	}
	file := events[1].event.File
	if file.Operation != "delete" {
		t.Fatalf("file = %#v", file)
	}
	if call := events[1].event.GenAI.Tool.Call; call.ID != "call_rm" {
		t.Fatalf("call = %#v", call)
	}

	input["tool_response"] = map[string]interface{}{
		"output":   "failed",
		"metadata": map[string]interface{}{"exit": 1},
	}
	failed := opencodeEndpointEvents(input, "ses_test")
	if len(failed) != 1 {
		t.Fatalf("failed rm emitted %d events, want command only", len(failed))
	}
	if got := failed[0].event.Command.ExitCode; got == nil || *got != 1 {
		t.Fatalf("exit_code = %#v, want 1 from metadata.exit", got)
	}
	input["tool_response"] = map[string]interface{}{"output": "unknown", "metadata": map[string]interface{}{}}
	if unknown := opencodeEndpointEvents(input, "ses_test"); len(unknown) != 1 {
		t.Fatalf("rm without exit metadata emitted %d events, want command only", len(unknown))
	}
}

func TestOpenCodeSiblingEventsDoNotShareNestedFields(t *testing.T) {
	events := opencodeEndpointEvents(map[string]interface{}{
		"type":       "tool.execute.after",
		"session_id": "ses_test",
		"tool_name":  "bash",
		"call_id":    "call_rm",
		"tool_input": map[string]interface{}{"command": `rm "/repo/.tmp/e2e.txt"`},
		"tool_response": map[string]interface{}{
			"output":   "",
			"metadata": map[string]interface{}{"exit": 0},
		},
		"file_mutations": []interface{}{
			map[string]interface{}{"path": "/repo/.tmp/e2e.txt", "operation": "delete"},
		},
	}, "ses_test")
	if len(events) != 2 {
		t.Fatalf("events = %d", len(events))
	}
	events[0].event.GenAI.Tool.Call.Arguments = nil
	events[0].event.Content.Included = false

	if events[1].event.GenAI.Tool.Call.Arguments == nil {
		t.Fatal("mutating first event removed second event arguments")
	}
	if secondContent := events[1].event.Content; secondContent.Included != true {
		t.Fatalf("mutating first event changed second content: %#v", secondContent)
	}
}

func TestOpenCodePermissionRepliesMapAllowAndDeny(t *testing.T) {
	for _, tt := range []struct {
		reply  string
		action string
	}{
		{reply: "once", action: "approval.allowed"},
		{reply: "always", action: "approval.allowed"},
		{reply: "reject", action: "approval.denied"},
		{reply: "timeout", action: "approval.denied"},
		{reply: "unknown", action: "approval.requested"},
	} {
		action, _, _, _, _ := opencodeEndpointEvent(map[string]interface{}{
			"type":       "permission.replied",
			"session_id": "ses_test",
			"properties": map[string]interface{}{
				"reply": tt.reply, "permission": "bash",
				"tool": map[string]interface{}{"messageID": "msg_1", "callID": "call_permission"},
			},
		}, "ses_test")
		if action != tt.action {
			t.Fatalf("reply %q action = %q, want %q", tt.reply, action, tt.action)
		}
	}
}

func TestOpenCodeTidyPlanetTraceReplay(t *testing.T) {
	payloads := []map[string]interface{}{
		{"type": "chat.message", "session_id": "ses_tidy", "output": map[string]interface{}{"parts": []interface{}{map[string]interface{}{"type": "text", "text": "hi kimi"}}}},
		{"type": "chat.message", "session_id": "ses_tidy", "output": map[string]interface{}{"parts": []interface{}{map[string]interface{}{"type": "text", "text": "summarize this repo"}}}},
		{"type": "tool.execute.before", "session_id": "ses_tidy", "tool_name": "read", "call_id": "call_read", "tool_input": map[string]interface{}{"filePath": "/repo/README.md"}},
		{"type": "tool.execute.after", "session_id": "ses_tidy", "tool_name": "read", "call_id": "call_read", "tool_input": map[string]interface{}{"filePath": "/repo/README.md"}, "tool_response": map[string]interface{}{"output": "Beacon"}},
		{"type": "tool.execute.before", "session_id": "ses_tidy", "tool_name": "glob", "call_id": "call_glob", "tool_input": map[string]interface{}{"pattern": "**/README.md"}},
		{"type": "tool.execute.after", "session_id": "ses_tidy", "tool_name": "glob", "call_id": "call_glob", "tool_input": map[string]interface{}{"pattern": "**/README.md"}, "tool_response": map[string]interface{}{"output": "/repo/README.md"}},
		{"type": "chat.message", "session_id": "ses_tidy", "output": map[string]interface{}{"parts": []interface{}{map[string]interface{}{"type": "text", "text": "look up NYC weather"}}}},
		{"type": "tool.execute.before", "session_id": "ses_tidy", "tool_name": "webfetch", "call_id": "call_web", "tool_input": map[string]interface{}{"url": "https://example.com/weather"}},
		{"type": "tool.execute.after", "session_id": "ses_tidy", "tool_name": "webfetch", "call_id": "call_web", "tool_input": map[string]interface{}{"url": "https://example.com/weather"}, "tool_response": map[string]interface{}{"output": "sunny"}},
		{"type": "chat.message", "session_id": "ses_tidy", "output": map[string]interface{}{"parts": []interface{}{map[string]interface{}{"type": "text", "text": "persist this to a local file"}}}},
		{"type": "tool.execute.before", "session_id": "ses_tidy", "tool_name": "write", "call_id": "call_write", "tool_input": map[string]interface{}{"filePath": "/repo/weather.md", "content": "sunny"}},
		{"type": "tool.execute.after", "session_id": "ses_tidy", "tool_name": "write", "call_id": "call_write", "tool_input": map[string]interface{}{"filePath": "/repo/weather.md", "content": "sunny"}, "tool_response": map[string]interface{}{"output": "ok"}},
		{"type": "chat.message", "session_id": "ses_tidy", "output": map[string]interface{}{"parts": []interface{}{map[string]interface{}{"type": "text", "text": "now delete it"}}}},
		{"type": "tool.execute.before", "session_id": "ses_tidy", "tool_name": "bash", "call_id": "call_delete", "tool_input": map[string]interface{}{"command": "rm /repo/weather.md"}},
		{"type": "tool.execute.after", "session_id": "ses_tidy", "tool_name": "bash", "call_id": "call_delete", "tool_input": map[string]interface{}{"command": "rm /repo/weather.md"}, "tool_response": map[string]interface{}{"output": "", "metadata": map[string]interface{}{"exitCode": 0}}},
	}
	var actions []string
	var calls = map[string]int{}
	for _, payload := range payloads {
		for _, event := range opencodeEndpointEvents(payload, "ses_tidy") {
			actions = append(actions, event.action)
			if genAI := event.event.GenAI; genAI != nil && genAI.Tool != nil && genAI.Tool.Call != nil && genAI.Tool.Call.ID != "" {
				calls[genAI.Tool.Call.ID]++
			}
		}
	}
	want := []string{
		"prompt.submitted", "prompt.submitted",
		"tool.invoked", "file.read",
		"tool.invoked", "tool.completed",
		"prompt.submitted", "tool.invoked", "tool.completed",
		"prompt.submitted", "tool.invoked", "file.created",
		"prompt.submitted", "tool.invoked", "command.executed",
	}
	if strings.Join(actions, ",") != strings.Join(want, ",") {
		t.Fatalf("actions:\n got %v\nwant %v", actions, want)
	}
	for _, id := range []string{"call_read", "call_glob", "call_web", "call_write", "call_delete"} {
		if calls[id] != 2 {
			t.Fatalf("%s appears %d times, want invocation and terminal event", id, calls[id])
		}
	}
}

func TestOpenCodeForwardedEventsMatchGoIngestion(t *testing.T) {
	source, err := os.ReadFile(filepath.Join("..", "..", "beacon", "internal", "endpoint", "hooks", "assets", "opencode", "beacon.ts"))
	if err != nil {
		t.Fatalf("read embedded plugin source: %v", err)
	}
	got := forwardedEventsFromPluginSource(t, string(source))
	want := supportedOpenCodeEventTypes()
	sort.Strings(got)
	sort.Strings(want)
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("forwarded events do not match Go ingestion\nplugin=%#v\ngo=%#v", got, want)
	}
}

func assertNoEndpointLog(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Stat(path); err == nil {
		t.Fatalf("endpoint log should not exist for unsupported event: %s", path)
	} else if !os.IsNotExist(err) {
		t.Fatalf("unexpected endpoint log stat error: %v", err)
	}
}

func forwardedEventsFromPluginSource(t *testing.T, source string) []string {
	t.Helper()
	var events []string
	for _, setName := range []string{"directHookTypes", "forwardedEvents"} {
		re := regexp.MustCompile(`(?s)` + setName + ` = new Set\(\[(.*?)\]\)`)
		match := re.FindStringSubmatch(source)
		if len(match) != 2 {
			t.Fatalf("%s list not found in plugin source", setName)
		}
		itemRE := regexp.MustCompile(`"([^"]+)"`)
		matches := itemRE.FindAllStringSubmatch(match[1], -1)
		for _, match := range matches {
			events = append(events, match[1])
		}
	}
	return events
}

// OpenCode stores tokens.output with reasoning already subtracted (getUsage in
// packages/opencode/src/session/session.ts sets output to outputTokens minus
// reasoningTokens). Beacon's gen_ai.usage counts reasoning inside
// output_tokens, so the mapper adds it back and keeps reasoning as the subset.
func TestOpenCodeUsageCountsReasoningInsideOutput(t *testing.T) {
	for _, tt := range []struct {
		name          string
		tokens        map[string]interface{}
		wantOutput    interface{}
		wantReasoning interface{}
	}{
		{
			name:          "reasoning model",
			tokens:        map[string]interface{}{"total": 2462, "input": 1200, "output": 412, "reasoning": 850, "cache": map[string]interface{}{"read": 0, "write": 0}},
			wantOutput:    1262,
			wantReasoning: 850,
		},
		{
			// OpenCode 2.x step events (session.step.ended, relayed by the
			// plugin as message.updated) store visibleOutputTokens and no total.
			name:          "2.x step without total",
			tokens:        map[string]interface{}{"input": 1200, "output": 412, "reasoning": 850, "cache": map[string]interface{}{"read": 300, "write": 0}},
			wantOutput:    1262,
			wantReasoning: 850,
		},
		{
			// Before v1.3.16 output was the provider's outputTokens whole, and
			// total matches input + cache + output with reasoning already in it.
			name:          "pre-1.3.16 output already holds reasoning",
			tokens:        map[string]interface{}{"total": 2462, "input": 900, "output": 1262, "reasoning": 850, "cache": map[string]interface{}{"read": 300, "write": 0}},
			wantOutput:    1262,
			wantReasoning: 850,
		},
		{
			// A provider reporting more reasoning than output can only be the
			// subtracted shape (OpenCode clamps output at zero).
			name:          "reasoning above output",
			tokens:        map[string]interface{}{"total": 500, "input": 400, "output": 0, "reasoning": 120, "cache": map[string]interface{}{"read": 0, "write": 0}},
			wantOutput:    120,
			wantReasoning: 120,
		},
		{
			// A zero count is not recorded (OpenCodeUsage drops zero counts).
			name:       "no reasoning",
			tokens:     map[string]interface{}{"input": 1200, "output": 412, "reasoning": 0, "cache": map[string]interface{}{"read": 64, "write": 0}},
			wantOutput: 412,
		},
		{
			name:          "reasoning without output field",
			tokens:        map[string]interface{}{"input": 10, "reasoning": 6},
			wantOutput:    6,
			wantReasoning: 6,
		},
		{
			name:       "no reasoning field",
			tokens:     map[string]interface{}{"input": 10, "output": 4},
			wantOutput: 4,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			usage := opencodeUsage(map[string]interface{}{"tokens": tt.tokens})
			if usage.OutputTokens == nil || int(*usage.OutputTokens) != tt.wantOutput {
				t.Fatalf("output_tokens = %#v, want %#v (usage %#v)", usage.OutputTokens, tt.wantOutput, usage)
			}
			if tt.wantReasoning == nil {
				if usage.Reasoning != nil {
					t.Fatalf("reasoning = %#v, want none", usage.Reasoning)
				}
				return
			}
			if usage.Reasoning == nil || usage.Reasoning.OutputTokens == nil || int(*usage.Reasoning.OutputTokens) != tt.wantReasoning {
				t.Fatalf("reasoning = %#v, want %#v", usage.Reasoning, tt.wantReasoning)
			}
		})
	}
}
