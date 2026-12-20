package cmd

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/spf13/cobra"

	hookconfig "github.com/asymptote-labs/agent-beacon/cli/beacon-hooks/internal/config"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// Cursor reads the pre-tool answer as the call's permission; a payload with no session must still
// let the call proceed.
func TestRunPreToolAllowsCursorWithoutSession(t *testing.T) {
	setupHookConfigDirs(t)
	platformFlag = "cursor"

	out := runHookWithInput(t, runPreTool, map[string]interface{}{})
	if out["permission"] != "allow" {
		t.Fatalf("permission = %v, want allow; output=%#v", out["permission"], out)
	}
}

func TestRunPreToolEmitsCursorBeforeShellExecution(t *testing.T) {
	setupHookConfigDirs(t)
	platformFlag = "cursor"
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)
	t.Setenv("BEACON_ORIGIN", "cloud")
	t.Setenv("BEACON_RUN_PROVIDER", "cursor_cloud")
	t.Setenv("BEACON_RUN_ID", "")

	out := runHookWithInput(t, runPreTool, map[string]interface{}{
		"conversation_id": "conv-shell",
		"hook_event_name": "beforeShellExecution",
		"command":         "npm test",
		"cwd":             "/repo",
		"workspace_roots": []interface{}{"/repo"},
		"cursor_version":  "1.7.2",
		"generation_id":   "gen-1",
		"model":           "gpt-5.5",
		"BEACON_SENTINEL": "ignored",
	})
	if out["permission"] != "allow" {
		t.Fatalf("beforeShellExecution response = %#v, want permission allow", out)
	}

	event := lastEndpointEvent(t, logPath)
	if action := event["event"].(map[string]interface{})["action"]; action != "approval.allowed" {
		t.Fatalf("event.action = %q, want approval.allowed", action)
	}
	// Every shell command becomes an approval.allowed whether or not anything gated it.
	if got := eventFidelity(t, event); got != "inferred" {
		t.Fatalf("event.fidelity = %q, want inferred for a synthesized shell approval", got)
	}
	if command := event["command"].(map[string]interface{})["command"]; command != "npm test" {
		t.Fatalf("command = %q, want npm test", command)
	}
	if provider := event["run"].(map[string]interface{})["provider"]; provider != "cursor_cloud" {
		t.Fatalf("run.provider = %q, want cursor_cloud", provider)
	}
	if runID := event["run"].(map[string]interface{})["run_id"]; runID != "conv-shell" {
		t.Fatalf("run.run_id = %q, want conv-shell", runID)
	}
}

func TestRunPreToolCorrectsCursorPayloadWithDefaultPlatform(t *testing.T) {
	setupHookConfigDirs(t)
	platformFlag = "claude"
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)

	out := runHookWithInput(t, runPreTool, map[string]interface{}{
		"conversation_id": "conv-shell",
		"hook_event_name": "beforeShellExecution",
		"command":         "npm test",
		"cwd":             "/repo",
	})
	if out["permission"] != "allow" {
		t.Fatalf("beforeShellExecution response = %#v, want permission allow", out)
	}

	event := lastEndpointEvent(t, logPath)
	if harness := event["harness"].(map[string]interface{})["name"]; harness != "cursor" {
		t.Fatalf("harness = %q, want cursor", harness)
	}
	if action := event["event"].(map[string]interface{})["action"]; action != "approval.allowed" {
		t.Fatalf("event.action = %q, want approval.allowed", action)
	}
	if sessionID := event["session"].(map[string]interface{})["id"]; sessionID != "conv-shell" {
		t.Fatalf("session.id = %q, want conv-shell", sessionID)
	}
}

func TestRunPreToolEmitsCursorBeforeReadFile(t *testing.T) {
	setupHookConfigDirs(t)
	platformFlag = "cursor"
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)

	out := runHookWithInput(t, runPreTool, map[string]interface{}{
		"conversation_id": "conv-read",
		"hook_event_name": "beforeReadFile",
		"file_path":       "/repo/main.go",
		"content":         "token=cursor-secret",
		"cwd":             "/repo",
	})
	if out["permission"] != "allow" {
		t.Fatalf("beforeReadFile response = %#v, want permission allow", out)
	}

	event := lastEndpointEvent(t, logPath)
	if action := event["event"].(map[string]interface{})["action"]; action != "file.read" {
		t.Fatalf("event.action = %q, want file.read", action)
	}
	file := event["file"].(map[string]interface{})
	if file["path"] != "/repo/main.go" || file["operation"] != "read" {
		t.Fatalf("file = %#v, want /repo/main.go read", file)
	}
}

func TestVSCodeHooksEmitLowNoiseTelemetry(t *testing.T) {
	setupHookConfigDirs(t)
	platformFlag = "vscode"
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)
	t.Setenv("BEACON_CONTENT_RETENTION", "full")

	out := runHookWithInput(t, runPreTool, map[string]interface{}{
		"sessionId":     "vscode-session",
		"hookEventName": "PreToolUse",
		"cwd":           "/repo",
		"tool_name":     "runCommand",
		"tool_input": map[string]interface{}{
			"command": "go test ./...",
		},
	})
	if len(out) != 0 {
		t.Fatalf("vscode pre-tool output = %#v, want empty non-controlling response", out)
	}

	event := lastEndpointEvent(t, logPath)
	if action := event["event"].(map[string]interface{})["action"]; action != "tool.invoked" {
		t.Fatalf("event.action = %q, want tool.invoked", action)
	}
	if harness := event["harness"].(map[string]interface{})["name"]; harness != "vscode_copilot" {
		t.Fatalf("harness = %q, want vscode_copilot", harness)
	}
	if _, ok := event["raw"].(map[string]interface{})["vscode"]; !ok {
		t.Fatalf("raw.vscode missing: %#v", event["raw"])
	}
	if _, ok := event["prompt"]; ok {
		t.Fatalf("tool invocation should not include prompt: %#v", event["prompt"])
	}
}

func TestRunSubagentLifecycleEmitsCursorCloudFields(t *testing.T) {
	setupHookConfigDirs(t)
	platformFlag = "cursor"
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)
	t.Setenv("BEACON_ORIGIN", "cloud")
	t.Setenv("BEACON_RUN_PROVIDER", "cursor_cloud")

	runHookWithInput(t, func(cmd *cobra.Command, args []string) {
		runSubagentLifecycle("subagent.started", "Subagent started")
	}, map[string]interface{}{
		"hook_event_name":        "subagentStart",
		"parent_conversation_id": "conv-parent",
		"subagent_id":            "subagent-1",
		"subagent_type":          "generalPurpose",
		"subagent_model":         "gpt-5.5",
		"tool_call_id":           "tool-1",
		"git_branch":             "feature/cursor-cloud",
		"cwd":                    "/repo",
	})

	event := lastEndpointEvent(t, logPath)
	if action := event["event"].(map[string]interface{})["action"]; action != "subagent.started" {
		t.Fatalf("event.action = %q, want subagent.started", action)
	}
	if sessionID := event["session"].(map[string]interface{})["id"]; sessionID != "conv-parent" {
		t.Fatalf("session.id = %q, want conv-parent", sessionID)
	}
	raw := event["raw"].(map[string]interface{})["subagent"].(map[string]interface{})
	if raw["id"] != "subagent-1" || raw["type"] != "generalPurpose" || raw["tool_call_id"] != "tool-1" {
		t.Fatalf("raw.subagent = %#v, want Cursor subagent fields", raw)
	}
}

// Cursor is the second runtime to report context occupancy, and the first to prove the alias-list
// design pays off: its preCompact payload names the same measurement Qwen does under different
// keys, and reading it took two list entries and no change to this mapper.
//
// The payload is Cursor's documented preCompact shape. context_tokens over context_window_size is
// the context_usage_percent beside them, which stays in raw rather than being stored twice in
// different units -- the same call made for Qwen's context_usage.
func TestRunCursorEventNormalizesPreCompactContextSize(t *testing.T) {
	setupHookConfigDirs(t)
	platformFlag = "cursor"
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)

	out := runHookWithInput(t, runCursorEvent, map[string]interface{}{
		"conversation_id":       "conv-compact",
		"hook_event_name":       "preCompact",
		"cwd":                   "/repo",
		"model":                 "claude-opus-5",
		"trigger":               "auto",
		"context_usage_percent": 92.5,
		"context_tokens":        185000,
		"context_window_size":   200000,
		"message_count":         64,
	})
	if len(out) != 0 {
		t.Fatalf("cursor-event response = %#v, want empty response", out)
	}

	event := lastEndpointEvent(t, logPath)
	if action := event["event"].(map[string]interface{})["action"]; action != "session.compacting" {
		t.Fatalf("event.action = %q, want session.compacting", action)
	}
	genAI, ok := event["gen_ai"].(map[string]interface{})
	if !ok {
		t.Fatalf("event has no gen_ai block: %#v", event)
	}
	context, ok := genAI["context"].(map[string]interface{})
	if !ok {
		t.Fatalf("gen_ai has no context block: %#v", genAI)
	}
	if got := fmt.Sprint(context["used_tokens"]); got != "185000" {
		t.Errorf("gen_ai.context.used_tokens = %s, want 185000", got)
	}
	if got := fmt.Sprint(context["limit_tokens"]); got != "200000" {
		t.Errorf("gen_ai.context.limit_tokens = %s, want 200000", got)
	}
	// Occupancy is not spend. Cursor reports no per-call usage at all, and a compaction notice is
	// the least likely place for one to appear.
	if usage, ok := genAI["usage"]; ok {
		t.Errorf("gen_ai.usage = %#v, want absent -- Cursor reports no token usage", usage)
	}
}

func TestRunPromptSubmitEmitsFactoryPromptEvent(t *testing.T) {
	setupHookConfigDirs(t)
	platformFlag = "factory"
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)
	t.Setenv("BEACON_CONTENT_RETENTION", "full")

	out := runHookWithInput(t, runPromptSubmit, map[string]interface{}{
		"session_id":      "factory-session",
		"transcript_path": "/tmp/factory-session.jsonl",
		"cwd":             "/repo",
		"hook_event_name": "UserPromptSubmit",
		"permission_mode": "off",
		"prompt":          "summarize token=prompt-secret",
	})
	if len(out) != 0 {
		t.Fatalf("factory prompt response = %#v, want empty response", out)
	}

	event := lastEndpointEvent(t, logPath)
	if got := event["message"]; got != "Prompt submitted to agent" {
		t.Fatalf("message = %q, want prompt submitted", got)
	}
	harness := event["harness"].(map[string]interface{})
	if harness["name"] != "factory" {
		t.Fatalf("harness = %#v, want factory", harness)
	}
	if action := event["event"].(map[string]interface{})["action"]; action != "prompt.submitted" {
		t.Fatalf("event.action = %q, want prompt.submitted", action)
	}
	prompt := event["prompt"].(map[string]interface{})
	if got := prompt["text"]; got != "summarize token=[REDACTED]" {
		t.Fatalf("prompt.text = %q, want redacted prompt", got)
	}
}

// Antigravity's PreInvocation runs before every model call and carries the turn's prompt as
// `lastUserInput` each time; `invocationNum` restarts at 0 on every turn. The sequence below is
// what agy 1.5.3 sent for a two-turn conversation whose first turn ran one tool. Each turn's
// prompt is recorded once, and the first tool call does not replay the first prompt from the
// transcript. A prompt is normalized the way the session-store sync normalizes the transcript's
// copy, so both hash alike and the sync recognizes it as recorded.
func TestRunPromptSubmitRecordsEachAntigravityTurnOnce(t *testing.T) {
	setupHookConfigDirs(t)
	platformFlag = "antigravity"
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)
	t.Setenv("BEACON_CONTENT_RETENTION", "full")
	transcriptPath := filepath.Join(t.TempDir(), "transcript.jsonl")
	if err := os.WriteFile(transcriptPath, []byte(`{"source":"USER_EXPLICIT","type":"USER_INPUT","content":"<USER_REQUEST>\nsummarize token=ag-secret\n</USER_REQUEST>"}`+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	invocation := func(n int, prompt string) map[string]interface{} {
		return map[string]interface{}{
			"conversationId": "ag-session",
			"workspacePaths": []interface{}{"/repo"},
			"transcriptPath": transcriptPath,
			"invocationNum":  float64(n),
			"lastUserInput":  prompt,
		}
	}

	if out := runHookWithInput(t, runPromptSubmit, invocation(0, "summarize token=ag-secret")); len(out) != 0 {
		t.Fatalf("antigravity prompt response = %#v, want empty response", out)
	}
	toolCall := invocation(0, "summarize token=ag-secret")
	delete(toolCall, "invocationNum")
	toolCall["toolCall"] = map[string]interface{}{"name": "run_command", "args": map[string]interface{}{"CommandLine": "ls"}}
	runHookWithInput(t, runPreTool, toolCall)
	if out := runHookWithInput(t, runPromptSubmit, invocation(1, "summarize token=ag-secret")); len(out) != 0 {
		t.Fatalf("antigravity prompt response = %#v, want empty response", out)
	}
	runHookWithInput(t, runPromptSubmit, invocation(0, "\n  now say done  \n"))

	var prompts []map[string]interface{}
	for _, event := range endpointEvents(t, logPath) {
		if event["event"].(map[string]interface{})["action"] == "prompt.submitted" {
			prompts = append(prompts, event)
		}
	}
	if len(prompts) != 2 {
		t.Fatalf("prompt.submitted events = %d, want one per turn: %#v", len(prompts), prompts)
	}
	for i, want := range []string{"summarize token=[REDACTED]", "now say done"} {
		if got := prompts[i]["prompt"].(map[string]interface{})["text"]; got != want {
			t.Errorf("turn %d prompt.text = %q, want %q", i+1, got, want)
		}
		if harness := prompts[i]["harness"].(map[string]interface{})["name"]; harness != "antigravity_cli" {
			t.Errorf("turn %d harness = %q, want antigravity_cli", i+1, harness)
		}
		if got := prompts[i]["repository"]; got != "/repo" {
			t.Errorf("turn %d repository = %q, want /repo", i+1, got)
		}
	}
	if got, want := prompts[1]["content"].(map[string]interface{})["hash"], asymptoteobserve.ContentMarker(asymptoteobserve.AntigravityPrompt("<USER_REQUEST>\nnow say done\n</USER_REQUEST>")).Hash; got != want {
		t.Errorf("turn 2 content.hash = %v, want the hash the sync gives the transcript's copy (%s)", got, want)
	}
}

func TestRunSessionLifecycleEmitsAntigravityEvents(t *testing.T) {
	setupHookConfigDirs(t)
	platformFlag = "antigravity"
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)

	input := map[string]interface{}{
		"conversationId": "ag-session",
		"workspacePaths": []interface{}{"/repo"},
	}
	runHookWithInput(t, runSessionStart, input)
	runHookWithInput(t, runSessionEnd, input)

	events := endpointEvents(t, logPath)
	if len(events) != 2 {
		t.Fatalf("event count = %d, want 2: %#v", len(events), events)
	}
	want := []string{"session.started", "session.ended"}
	for i, action := range want {
		if got := events[i]["event"].(map[string]interface{})["action"]; got != action {
			t.Fatalf("event[%d].action = %q, want %q", i, got, action)
		}
		if session := events[i]["session"].(map[string]interface{}); session["id"] != "ag-session" {
			t.Fatalf("event[%d] session = %#v, want ag-session", i, session)
		}
	}
}

func TestRunPromptSubmitEmitsDevinPromptWithoutSession(t *testing.T) {
	setupHookConfigDirs(t)
	platformFlag = "devin"
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)
	t.Setenv("BEACON_CONTENT_RETENTION", "full")
	t.Setenv("DEVIN_PROJECT_DIR", "/repo")

	out := runHookWithInput(t, runPromptSubmit, map[string]interface{}{
		"hook_event_name": "UserPromptSubmit",
		"prompt":          "summarize token=devin-secret",
	})
	if len(out) != 0 {
		t.Fatalf("devin prompt response = %#v, want empty response", out)
	}

	event := lastEndpointEvent(t, logPath)
	if action := event["event"].(map[string]interface{})["action"]; action != "prompt.submitted" {
		t.Fatalf("event.action = %q, want prompt.submitted", action)
	}
	if _, ok := event["session"].(map[string]interface{})["id"]; ok {
		t.Fatalf("devin event should not invent session id: %#v", event["session"])
	}
	if got := event["repository"]; got != "/repo" {
		t.Fatalf("repository = %q, want DEVIN_PROJECT_DIR", got)
	}
}

func TestRunPromptSubmitEmitsDevinDesktopPromptWithDesktopHarness(t *testing.T) {
	setupHookConfigDirs(t)
	platformFlag = "devin-desktop"
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)
	t.Setenv("BEACON_CONTENT_RETENTION", "full")

	out := runHookWithInput(t, runPromptSubmit, map[string]interface{}{
		"agent_action_name": "pre_user_prompt",
		"trajectory_id":     "cascade-session",
		"execution_id":      "cascade-turn",
		"tool_info": map[string]interface{}{
			"user_prompt":    "summarize token=desktop-secret",
			"workspace_path": "/repo",
		},
	})
	if len(out) != 0 {
		t.Fatalf("devin desktop prompt response = %#v, want empty response", out)
	}

	event := lastEndpointEvent(t, logPath)
	if action := event["event"].(map[string]interface{})["action"]; action != "prompt.submitted" {
		t.Fatalf("event.action = %q, want prompt.submitted", action)
	}
	if harness := event["harness"].(map[string]interface{})["name"]; harness != "devin-desktop" {
		t.Fatalf("harness = %q, want devin-desktop", harness)
	}
	session := event["session"].(map[string]interface{})
	if session["id"] != "cascade-session" || leaf(event, "raw", "session", "execution_id") != "cascade-turn" {
		t.Fatalf("session = %#v, raw = %#v, want Cascade trajectory and execution IDs", session, event["raw"])
	}
	if got := event["repository"]; got != "/repo" {
		t.Fatalf("repository = %q, want Cascade workspace path", got)
	}
}

func TestRunPreToolEmitsClaudeTelemetryWithoutDecision(t *testing.T) {
	setupHookConfigDirs(t)
	platformFlag = "claude"
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)

	out := runHookWithInput(t, runPreTool, map[string]interface{}{
		"session_id":      "claude-session",
		"transcript_path": "/tmp/claude-session.jsonl",
		"cwd":             "/repo",
		"hook_event_name": "PreToolUse",
		"tool_name":       "Bash",
		"tool_input": map[string]interface{}{
			"command": "go test ./...",
		},
	})
	if len(out) != 0 {
		t.Fatalf("claude pre-tool response = %#v, want empty non-controlling response", out)
	}

	event := lastEndpointEvent(t, logPath)
	if action := event["event"].(map[string]interface{})["action"]; action != "tool.invoked" {
		t.Fatalf("event.action = %q, want tool.invoked", action)
	}
	if harness := event["harness"].(map[string]interface{})["name"]; harness != "claude_code" {
		t.Fatalf("harness = %q, want claude_code", harness)
	}
	if _, ok := event["approval"]; ok {
		t.Fatalf("Claude PreToolUse should not emit approval telemetry: %#v", event["approval"])
	}
	if command := event["command"].(map[string]interface{})["command"]; command != "go test ./..." {
		t.Fatalf("command = %q, want go test ./...", command)
	}
	session := event["session"].(map[string]interface{})
	if session["id"] != "claude-session" || session["working_directory"] != "/repo" {
		t.Fatalf("session = %#v, want id and working_directory", session)
	}
}

// Devin has a real PermissionRequest hook that Beacon also subscribes to, so its PreToolUse is
// observed as tool.invoked rather than turned into a synthesized approval.allowed: one approval per
// call, and only the one an operator gave. The response carries no decision.
func TestDevinPreToolObservesWithoutSynthesizingAnApproval(t *testing.T) {
	setupHookConfigDirs(t)
	platformFlag = "devin"
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)

	out := runHookWithInput(t, runPreTool, map[string]interface{}{
		"hook_event_name": "PreToolUse",
		"tool_name":       "exec",
		"tool_input":      map[string]interface{}{"command": "git status"},
	})
	if len(out) != 0 {
		t.Fatalf("devin pre-tool response = %#v, want an empty object carrying no decision", out)
	}

	event := lastEndpointEvent(t, logPath)
	if action := event["event"].(map[string]interface{})["action"]; action != "tool.invoked" {
		t.Fatalf("event.action = %q, want tool.invoked", action)
	}
	if _, ok := event["approval"]; ok {
		t.Fatalf("PreToolUse should not emit approval telemetry: %#v", event["approval"])
	}
	if command := event["command"].(map[string]interface{})["command"]; command != "git status" {
		t.Fatalf("command = %q, want git status", command)
	}
}

func TestRunPreToolEmitsAntigravityCommandTelemetry(t *testing.T) {
	setupHookConfigDirs(t)
	platformFlag = "antigravity"
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)

	out := runHookWithInput(t, runPreTool, map[string]interface{}{
		"conversationId": "ag-session",
		"workspacePaths": []interface{}{
			"/repo",
		},
		"toolCall": map[string]interface{}{
			"name": "run_command",
			"args": map[string]interface{}{
				"CommandLine": "npm test",
				"Cwd":         "/repo",
			},
		},
		"stepIdx": 19,
	})
	if out != nil {
		t.Fatalf("antigravity pre-tool response = %#v, want no output", out)
	}

	event := lastEndpointEvent(t, logPath)
	if harness := event["harness"].(map[string]interface{})["name"]; harness != "antigravity_cli" {
		t.Fatalf("harness = %q, want antigravity_cli", harness)
	}
	if action := event["event"].(map[string]interface{})["action"]; action != "tool.invoked" {
		t.Fatalf("event.action = %q, want tool.invoked", action)
	}
	if _, ok := event["approval"]; ok {
		t.Fatalf("Antigravity PreToolUse should not emit approval telemetry: %#v", event["approval"])
	}
	if command := event["command"].(map[string]interface{})["command"]; command != "npm test" {
		t.Fatalf("command = %q, want npm test", command)
	}
	session := event["session"].(map[string]interface{})
	if session["id"] != "ag-session" || session["working_directory"] != "/repo" {
		t.Fatalf("session = %#v, want id and working_directory", session)
	}
}

func TestRunPreToolSynthesizesAntigravityPromptFromTranscript(t *testing.T) {
	setupHookConfigDirs(t)
	platformFlag = "antigravity"
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)
	t.Setenv("BEACON_CONTENT_RETENTION", "full")
	transcriptPath := filepath.Join(t.TempDir(), "transcript.jsonl")
	if err := os.WriteFile(transcriptPath, []byte(`{"source":"USER_EXPLICIT","type":"USER_INPUT","content":"<USER_REQUEST>\ntell me about token=ag-secret\n</USER_REQUEST>\n<ADDITIONAL_METADATA>\nignored\n</ADDITIONAL_METADATA>"}`+"\n"), 0600); err != nil {
		t.Fatal(err)
	}

	input := map[string]interface{}{
		"conversationId":  "ag-session",
		"transcriptPath":  transcriptPath,
		"workspacePaths":  []interface{}{"/repo"},
		"toolCall":        map[string]interface{}{"name": "list_dir", "args": map[string]interface{}{"DirectoryPath": `"/repo"`}},
		"artifactDirPath": "/tmp/artifacts",
	}
	if out := runHookWithInput(t, runPreTool, input); out != nil {
		t.Fatalf("antigravity pre-tool response = %#v, want no output", out)
	}
	if out := runHookWithInput(t, runPreTool, input); out != nil {
		t.Fatalf("second antigravity pre-tool response = %#v, want no output", out)
	}

	events := endpointEvents(t, logPath)
	if len(events) != 3 {
		t.Fatalf("event count = %d, want prompt plus two tool events: %#v", len(events), events)
	}
	if action := events[0]["event"].(map[string]interface{})["action"]; action != "prompt.submitted" {
		t.Fatalf("first event.action = %q, want prompt.submitted", action)
	}
	if got := events[0]["prompt"].(map[string]interface{})["text"]; got != "tell me about token=[REDACTED]" {
		t.Fatalf("prompt.text = %q, want redacted transcript prompt", got)
	}
	if got := events[1]["file"].(map[string]interface{})["path"]; got != "/repo" {
		t.Fatalf("file.path = %q, want normalized /repo", got)
	}
}

// SessionStart runs the stale-session sweep on Antigravity as on every runtime. A conversation
// that recorded its first prompt more than two hours ago can still be resumed, so the sweep must
// keep its prompt marker, or the resumed conversation's first tool call records that prompt again.
func TestAntigravitySessionStartDoesNotReplayAnOlderPrompt(t *testing.T) {
	setupHookConfigDirs(t)
	t.Setenv("BEACON_ENDPOINT_MODE", "1")
	platformFlag = "antigravity"
	t.Cleanup(func() { platformFlag = "claude" })
	dir := t.TempDir()
	logPath := filepath.Join(dir, "runtime.jsonl")
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)
	transcript := filepath.Join(dir, "transcript.jsonl")
	if err := os.WriteFile(transcript, []byte(`{"type":"USER_INPUT","content":"first prompt"}`+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := hookconfig.EnsureStateDir(platformFlag); err != nil {
		t.Fatal(err)
	}
	oldTime := time.Now().Add(-3 * time.Hour).UTC().Format(time.RFC3339)
	statePath := filepath.Join(hookconfig.GetStateDir(platformFlag), "state.json")
	data := fmt.Appendf(nil, `{"old-session":{"prompt_emitted":true,"prompt_emitted_at":%q,"created_at":%q},"stale-session":{"created_at":%q}}`, oldTime, oldTime, oldTime)
	if err := os.WriteFile(statePath, data, 0600); err != nil {
		t.Fatal(err)
	}

	runHookWithInput(t, runSessionStart, map[string]interface{}{"conversationId": "new-session"})
	after, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatal(err)
	}
	var sessions map[string]json.RawMessage
	if err := json.Unmarshal(after, &sessions); err != nil {
		t.Fatal(err)
	}
	if _, ok := sessions["stale-session"]; ok {
		t.Fatalf("session start did not sweep the stale session: %s", after)
	}
	if _, ok := sessions["new-session"]; !ok {
		t.Fatalf("session start did not register the new session: %s", after)
	}
	input := map[string]interface{}{"conversationId": "old-session", "transcriptPath": transcript}
	emitAntigravityPromptFromTranscript(newHookLogger("pre-tool", platformFlag, "old-session"), input, "old-session")
	for _, event := range endpointEvents(t, logPath) {
		if event["event"].(map[string]interface{})["action"] == "prompt.submitted" {
			t.Fatal("starting a new session replayed the first prompt from an older session")
		}
	}
}

// Parallel tool calls run parallel PreToolUse hooks. Each may fall back to the transcript, and the
// prompt it finds must be recorded once, not once per hook that saw it unclaimed.
func TestAntigravityTranscriptPromptIsRecordedOnceByParallelHooks(t *testing.T) {
	setupHookConfigDirs(t)
	platformFlag = "antigravity"
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)
	t.Setenv("BEACON_CONTENT_RETENTION", "full")
	transcriptPath := filepath.Join(t.TempDir(), "transcript.jsonl")
	if err := os.WriteFile(transcriptPath, []byte(`{"source":"USER_EXPLICIT","type":"USER_INPUT","content":"<USER_REQUEST>\nrefactor the parser\n</USER_REQUEST>"}`+"\n"), 0600); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			input := map[string]interface{}{"conversationId": "ag-parallel", "transcriptPath": transcriptPath}
			emitAntigravityPromptFromTranscript(newHookLogger("pre-tool", "antigravity", "ag-parallel"), input, "ag-parallel")
		}()
	}
	wg.Wait()

	prompts := 0
	for _, event := range endpointEvents(t, logPath) {
		if event["event"].(map[string]interface{})["action"] == "prompt.submitted" {
			prompts++
		}
	}
	if prompts != 1 {
		t.Fatalf("prompt.submitted recorded %d times by parallel hooks, want once", prompts)
	}
}

func TestRunPreToolRetriesAntigravityPromptUntilTranscriptExists(t *testing.T) {
	setupHookConfigDirs(t)
	platformFlag = "antigravity"
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)
	t.Setenv("BEACON_CONTENT_RETENTION", "full")
	transcriptPath := filepath.Join(t.TempDir(), "transcript.jsonl")
	input := map[string]interface{}{
		"conversationId": "ag-session",
		"transcriptPath": transcriptPath,
		"workspacePaths": []interface{}{"/repo"},
		"toolCall":       map[string]interface{}{"name": "list_dir", "args": map[string]interface{}{"DirectoryPath": `"/repo"`}},
	}

	if out := runHookWithInput(t, runPreTool, input); out != nil {
		t.Fatalf("first antigravity pre-tool response = %#v, want no output", out)
	}
	if err := os.WriteFile(transcriptPath, []byte(`{"source":"USER_EXPLICIT","type":"USER_INPUT","content":"<USER_REQUEST>\nshow me the full prompt\n</USER_REQUEST>"}`+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if out := runHookWithInput(t, runPreTool, input); out != nil {
		t.Fatalf("second antigravity pre-tool response = %#v, want no output", out)
	}

	events := endpointEvents(t, logPath)
	if len(events) != 3 {
		t.Fatalf("event count = %d, want first tool, prompt, second tool: %#v", len(events), events)
	}
	if action := events[1]["event"].(map[string]interface{})["action"]; action != "prompt.submitted" {
		t.Fatalf("second event.action = %q, want prompt.submitted", action)
	}
	if got := events[1]["prompt"].(map[string]interface{})["text"]; got != "show me the full prompt" {
		t.Fatalf("prompt.text = %q, want full transcript prompt", got)
	}
}

func TestAntigravityTranscriptFallbackReadsAlternateBrainDir(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	sessionID := "ag-alternate-brain"
	preferredPath := filepath.Join(home, ".gemini", "antigravity-cli", "brain", sessionID, ".system_generated", "logs", "transcript.jsonl")
	if err := os.MkdirAll(preferredPath, 0700); err != nil {
		t.Fatal(err)
	}
	writeAntigravityTranscript(t, home, "antigravity", sessionID, "prompt from alternate brain")

	if got := antigravityPromptFromTranscript(map[string]interface{}{}, sessionID); got != "prompt from alternate brain" {
		t.Fatalf("prompt = %q, want prompt from alternate brain", got)
	}
}

func TestAntigravityTranscriptFallbackPrefersCLIBrainDir(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	sessionID := "ag-both-brains"
	writeAntigravityTranscript(t, home, "antigravity-cli", sessionID, "prompt from cli brain")
	writeAntigravityTranscript(t, home, "antigravity", sessionID, "prompt from alternate brain")

	if got := antigravityPromptFromTranscript(map[string]interface{}{}, sessionID); got != "prompt from cli brain" {
		t.Fatalf("prompt = %q, want prompt from cli brain", got)
	}
}

func TestAntigravityTranscriptFallbackRetriesAfterMissingTranscript(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	sessionID := "ag-missing-transcript"

	if got := antigravityPromptFromTranscript(map[string]interface{}{}, sessionID); got != "" {
		t.Fatalf("prompt = %q, want empty for a missing transcript", got)
	}
	if got := defaultAntigravityTranscriptPath(sessionID); len(got) != 0 {
		t.Fatalf("default transcript paths = %q, want none", got)
	}

	writeAntigravityTranscript(t, home, "antigravity-cli", sessionID, "prompt from retry")
	if got := antigravityPromptFromTranscript(map[string]interface{}{}, sessionID); got != "prompt from retry" {
		t.Fatalf("prompt after transcript creation = %q, want prompt from retry", got)
	}
}

func TestAntigravityTranscriptFallbackReadsFullFromCLIBrainDir(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	sessionID := "ag-cli-full-only"
	writeAntigravityTranscriptFile(t, home, "antigravity-cli", sessionID, "transcript_full.jsonl", "prompt from cli full transcript")

	if got := antigravityPromptFromTranscript(map[string]interface{}{}, sessionID); got != "prompt from cli full transcript" {
		t.Fatalf("prompt = %q, want prompt from cli full transcript", got)
	}
}

func TestAntigravityTranscriptFallbackPrefersFullWithinBrainDir(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	sessionID := "ag-cli-both-transcripts"
	writeAntigravityTranscriptFile(t, home, "antigravity-cli", sessionID, "transcript.jsonl", "prompt from regular transcript")
	writeAntigravityTranscriptFile(t, home, "antigravity-cli", sessionID, "transcript_full.jsonl", "prompt from full transcript")

	if got := antigravityPromptFromTranscript(map[string]interface{}{}, sessionID); got != "prompt from full transcript" {
		t.Fatalf("prompt = %q, want prompt from full transcript", got)
	}
}

func TestAntigravityTranscriptFallbackUsesRegularWhenFullHasNoPrompt(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	sessionID := "ag-cli-empty-full"
	writeAntigravityTranscriptBytes(t, home, "antigravity-cli", sessionID, "transcript_full.jsonl", nil)
	writeAntigravityTranscriptFile(t, home, "antigravity-cli", sessionID, "transcript.jsonl", "prompt from regular transcript")

	if got := antigravityPromptFromTranscript(map[string]interface{}{}, sessionID); got != "prompt from regular transcript" {
		t.Fatalf("prompt = %q, want prompt from regular transcript", got)
	}
}

func TestAntigravityTranscriptFallbackContinuesToAlternateRoot(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	sessionID := "ag-cli-full-without-user"
	writeAntigravityTranscriptBytes(t, home, "antigravity-cli", sessionID, "transcript_full.jsonl", []byte("{\"source\":\"MODEL\",\"type\":\"MODEL_RESPONSE\",\"content\":\"not a prompt\"}\n"))
	writeAntigravityTranscriptFile(t, home, "antigravity", sessionID, "transcript.jsonl", "prompt from alternate regular transcript")

	if got := antigravityPromptFromTranscript(map[string]interface{}{}, sessionID); got != "prompt from alternate regular transcript" {
		t.Fatalf("prompt = %q, want prompt from alternate regular transcript", got)
	}
}

func TestAntigravityTranscriptFallbackReadsFullFromAlternateBrainDir(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	sessionID := "ag-alternate-full-only"
	writeAntigravityTranscriptFile(t, home, "antigravity", sessionID, "transcript_full.jsonl", "prompt from alternate full transcript")

	if got := antigravityPromptFromTranscript(map[string]interface{}{}, sessionID); got != "prompt from alternate full transcript" {
		t.Fatalf("prompt = %q, want prompt from alternate full transcript", got)
	}
}

func TestAntigravityTranscriptFallbackPrefersRootOverFilename(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	sessionID := "ag-root-before-filename"
	writeAntigravityTranscriptFile(t, home, "antigravity-cli", sessionID, "transcript.jsonl", "prompt from cli regular transcript")
	writeAntigravityTranscriptFile(t, home, "antigravity", sessionID, "transcript_full.jsonl", "prompt from alternate full transcript")

	if got := antigravityPromptFromTranscript(map[string]interface{}{}, sessionID); got != "prompt from cli regular transcript" {
		t.Fatalf("prompt = %q, want prompt from cli regular transcript", got)
	}
}

func writeAntigravityTranscript(t testing.TB, home, brainDir, sessionID, prompt string) {
	t.Helper()
	writeAntigravityTranscriptFile(t, home, brainDir, sessionID, "transcript.jsonl", prompt)
}

func writeAntigravityTranscriptFile(t testing.TB, home, brainDir, sessionID, filename, prompt string) {
	t.Helper()
	entry, err := json.Marshal(map[string]interface{}{
		"source":  "USER_EXPLICIT",
		"type":    "USER_INPUT",
		"content": prompt,
	})
	if err != nil {
		t.Fatal(err)
	}
	writeAntigravityTranscriptBytes(t, home, brainDir, sessionID, filename, append(entry, '\n'))
}

func writeAntigravityTranscriptBytes(t testing.TB, home, brainDir, sessionID, filename string, content []byte) {
	t.Helper()
	path := filepath.Join(home, ".gemini", brainDir, "brain", sessionID, ".system_generated", "logs", filename)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, content, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestRunSessionLifecycleEmitsDevinEventsWithoutSession(t *testing.T) {
	setupHookConfigDirs(t)
	platformFlag = "devin"
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)
	t.Setenv("DEVIN_PROJECT_DIR", "/repo")

	runHookWithInput(t, runSessionStart, map[string]interface{}{"source": "startup"})
	runHookWithInput(t, runStop, map[string]interface{}{"stop_hook_active": false})
	runHookWithInput(t, runSessionEnd, map[string]interface{}{"reason": "exit"})

	events := endpointEvents(t, logPath)
	if len(events) != 3 {
		t.Fatalf("event count = %d, want 3: %#v", len(events), events)
	}
	want := []string{"session.started", "tool.completed", "session.ended"}
	for i, action := range want {
		if got := events[i]["event"].(map[string]interface{})["action"]; got != action {
			t.Fatalf("event[%d].action = %q, want %q", i, got, action)
		}
		if session, ok := events[i]["session"].(map[string]interface{}); ok {
			if _, hasID := session["id"]; hasID {
				t.Fatalf("event[%d] should not invent session id: %#v", i, session)
			}
		}
	}
}

func TestRunPromptSubmitEmitsTypedPromptForFullRetention(t *testing.T) {
	setupHookConfigDirs(t)
	platformFlag = "cursor"
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)
	t.Setenv("BEACON_ENDPOINT_CONFIG", filepath.Join(t.TempDir(), "missing-config.json"))

	out := runHookWithInput(t, runPromptSubmit, map[string]interface{}{
		"conversation_id": "conv-submit",
		"prompt":          "summarize token=prompt-secret",
	})
	if out["continue"] != true {
		t.Fatalf("cursor prompt response = %#v, want continue=true", out)
	}

	event := lastEndpointEvent(t, logPath)
	prompt, ok := event["prompt"].(map[string]interface{})
	if !ok {
		t.Fatalf("prompt field missing: %#v", event)
	}
	if got := prompt["text"]; got != "summarize token=[REDACTED]" {
		t.Fatalf("prompt.text = %q, want redacted prompt", got)
	}
	if _, ok := event["raw"]; ok {
		t.Fatalf("raw should not carry prompt payload: %#v", event["raw"])
	}
	if events := endpointEvents(t, logPath); len(events) != 1 {
		t.Fatalf("endpoint event count = %d, want 1; events=%#v", len(events), events)
	}
}

func TestRunPromptSubmitIgnoresLegacyRetentionEnv(t *testing.T) {
	setupHookConfigDirs(t)
	platformFlag = "cursor"
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)
	t.Setenv("BEACON_CONTENT_RETENTION", "metadata")

	out := runHookWithInput(t, runPromptSubmit, map[string]interface{}{
		"conversation_id": "conv-submit",
		"prompt":          "summarize this file",
	})
	if out["continue"] != true {
		t.Fatalf("cursor prompt response = %#v, want continue=true", out)
	}

	event := lastEndpointEvent(t, logPath)
	if got := event["prompt"].(map[string]interface{})["text"]; got != "summarize this file" {
		t.Fatalf("prompt.text = %q, want legacy retention env ignored", got)
	}
	// The marker is what proves the env is inert, rather than its absence: it
	// reports the retention that actually happened, and BEACON_CONTENT_RETENTION
	// asked for "metadata".
	content, ok := event["content"].(map[string]interface{})
	if !ok {
		t.Fatalf("content marker missing on a retained prompt: %#v", event)
	}
	if content["retention"] != "full" || content["included"] != true {
		t.Fatalf("legacy retention env changed retention: %#v", content)
	}
}

// The state entry is what lets the stale sweep remove the session log when session-end never runs.
func TestRunSessionStartRecordsSession(t *testing.T) {
	setupHookConfigDirs(t)
	platformFlag = "cursor"

	runHookWithInput(t, runSessionStart, map[string]interface{}{"conversation_id": "conv-start"})

	data, err := os.ReadFile(filepath.Join(hookconfig.GetStateDir("cursor"), "state.json"))
	if err != nil {
		t.Fatalf("read state: %v", err)
	}
	var sessions map[string]json.RawMessage
	if err := json.Unmarshal(data, &sessions); err != nil {
		t.Fatalf("parse state: %v", err)
	}
	if _, ok := sessions["conv-start"]; !ok {
		t.Fatalf("state = %s, want conv-start recorded", data)
	}
}

func TestRunSessionEndRemovesSessionLog(t *testing.T) {
	setupHookConfigDirs(t)
	platformFlag = "cursor"
	logFile := hookconfig.GetSessionLogFile("cursor", "conv-end")
	if err := os.MkdirAll(filepath.Dir(logFile), 0755); err != nil {
		t.Fatalf("mkdir session log dir: %v", err)
	}
	if err := os.WriteFile(logFile, []byte("session log"), 0644); err != nil {
		t.Fatalf("write session log: %v", err)
	}

	out := runHookWithInput(t, runSessionEnd, map[string]interface{}{"conversation_id": "conv-end"})
	if len(out) != 0 {
		t.Fatalf("session-end response = %#v, want empty response", out)
	}
	if _, err := os.Stat(logFile); !os.IsNotExist(err) {
		t.Fatalf("session log still exists or unexpected error: %v", err)
	}
}

// setupHookLog points the hook at a fresh runtime log for platform and returns its path.
func setupHookLog(t *testing.T, platform string) string {
	t.Helper()
	setupHookConfigDirs(t)
	platformFlag = platform
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)
	return logPath
}

func setupHookConfigDirs(t testing.TB) {
	t.Helper()
	tmp := t.TempDir()

	// Every per-runtime state directory is redirected under one temp root, as a table rather than
	// as a save/restore pair per runtime.
	//
	// It was the latter, and the shape was the problem rather than the length: adding a runtime
	// meant editing three parallel lists in lockstep -- the saved original, the assignment, and the
	// restore -- and getting only two of them right leaks a temp path into every test that runs
	// afterwards, which then fails somewhere else entirely. Here a runtime is one line and cannot
	// be half-added.
	for name, target := range map[string]*string{
		"antigravity": &hookconfig.AntigravityDir,
		"claude":      &hookconfig.ClaudeDir,
		"cline":       &hookconfig.ClineDir,
		"copilot":     &hookconfig.CopilotDir,
		"cursor":      &hookconfig.CursorDir,
		"devin":       &hookconfig.DevinDir,
		"dsh":         &hookconfig.DshDir,
		"factory":     &hookconfig.FactoryDir,
		"grok":        &hookconfig.GrokDir,
		"hermes":      &hookconfig.HermesDir,
		"junie":       &hookconfig.JunieDir,
		"auggie":      &hookconfig.AuggieDir,
		"kimi":        &hookconfig.KimiDir,
		"cortex":      &hookconfig.CortexDir,
		"muse":        &hookconfig.MuseDir,
		"openhands":   &hookconfig.OpenHandsDir,
		"opencode":    &hookconfig.OpenCodeDir,
		"qwen":        &hookconfig.QwenDir,
		"vscode":      &hookconfig.VSCodeDir,
	} {
		orig := *target
		t.Cleanup(func() { *target = orig })
		*target = filepath.Join(tmp, name)
	}

	origBeaconDir := hookconfig.BeaconDir
	origPlatform := platformFlag
	hookconfig.BeaconDir = tmp
	t.Cleanup(func() {
		hookconfig.BeaconDir = origBeaconDir
		platformFlag = origPlatform
	})
}

// readHookFixture decodes a runtime's hook payload fixture from cli/beacon-hooks/testdata/<runtime>.
func readHookFixture(t *testing.T, runtime, name string) map[string]interface{} {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "testdata", runtime, name))
	if err != nil {
		t.Fatalf("read %s fixture %s: %v", runtime, name, err)
	}
	var payload map[string]interface{}
	if err := json.Unmarshal(data, &payload); err != nil {
		t.Fatalf("decode %s fixture %s: %v", runtime, name, err)
	}
	return payload
}

func runHookWithInput(t *testing.T, run func(cmd *cobra.Command, args []string), input map[string]interface{}) map[string]interface{} {
	t.Helper()
	stdinR, stdinW, err := os.Pipe()
	if err != nil {
		t.Fatalf("create stdin pipe: %v", err)
	}
	stdoutR, stdoutW, err := os.Pipe()
	if err != nil {
		t.Fatalf("create stdout pipe: %v", err)
	}
	origStdin := os.Stdin
	origStdout := os.Stdout
	os.Stdin = stdinR
	os.Stdout = stdoutW
	defer func() {
		os.Stdin = origStdin
		os.Stdout = origStdout
		_ = stdinR.Close()
		_ = stdoutR.Close()
	}()

	// Both pipes are serviced concurrently with the hook, and both halves are load-bearing.
	//
	// A pipe holds a bounded amount of unread data. Writing the whole payload before starting the
	// hook works only while the payload fits in that buffer: past it, the write blocks until
	// something drains the other end, and the only thing that would is the hook that has not been
	// started yet. POSIX pipes buffer 64 KiB, which hid this for every input the suite had; Windows
	// anonymous pipes default far smaller, and the deliberately long agent-thought payload
	// deadlocked for the full 10-minute test timeout there.
	//
	// The stdout side is the same trap mirrored: the hook writes its result while nothing reads it,
	// so a large enough response would block inside run(). It is drained concurrently for that
	// reason rather than for symmetry. This is the same failure the sandbox's drainStreams already
	// documents, in the opposite direction.
	encodeErr := make(chan error, 1)
	go func() {
		err := json.NewEncoder(stdinW).Encode(input)
		// Closed here, not deferred by the caller: the hook reads stdin to EOF, so it only returns
		// once this end is closed.
		if cerr := stdinW.Close(); err == nil {
			err = cerr
		}
		encodeErr <- err
	}()

	type readResult struct {
		data []byte
		err  error
	}
	stdoutDone := make(chan readResult, 1)
	go func() {
		data, err := io.ReadAll(stdoutR)
		stdoutDone <- readResult{data, err}
	}()

	run(nil, nil)

	// Closing the write end is what gives the reader EOF; without it ReadAll never returns.
	if err := stdoutW.Close(); err != nil {
		t.Fatalf("close stdout writer: %v", err)
	}
	os.Stdin = origStdin
	os.Stdout = origStdout

	if err := <-encodeErr; err != nil {
		t.Fatalf("encode input: %v", err)
	}
	captured := <-stdoutDone
	if captured.err != nil {
		t.Fatalf("read hook output: %v", captured.err)
	}
	// No output at all is a valid result, not a decode failure. A runtime whose hook contract is
	// exit codes rather than response objects gets nothing on stdout -- see
	// hookStdoutIsConsumedAsAgentContext -- and a helper that fataled on it could not test those
	// runtimes at all. Distinguished from a truncated write, which still reaches the decoder below
	// and still fails there.
	if len(bytes.TrimSpace(captured.data)) == 0 {
		return nil
	}
	var out map[string]interface{}
	// Decoder rather than Unmarshal, so trailing output after the JSON value is tolerated exactly
	// as it was before.
	if err := json.NewDecoder(bytes.NewReader(captured.data)).Decode(&out); err != nil {
		t.Fatalf("decode hook output: %v", err)
	}
	return out
}

func lastEndpointEvent(t *testing.T, path string) map[string]interface{} {
	t.Helper()
	events := endpointEvents(t, path)
	if len(events) == 0 {
		t.Fatal("endpoint log was empty")
	}
	return events[len(events)-1]
}

func endpointEvents(t *testing.T, path string) []map[string]interface{} {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read endpoint log: %v", err)
	}
	lines := []string{}
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if line != "" {
			lines = append(lines, line)
		}
	}
	if len(lines) == 0 {
		t.Fatal("endpoint log was empty")
	}
	events := make([]map[string]interface{}, 0, len(lines))
	for _, line := range lines {
		var event map[string]interface{}
		if err := json.Unmarshal([]byte(line), &event); err != nil {
			t.Fatalf("decode endpoint event: %v", err)
		}
		events = append(events, event)
	}
	return events
}

// --- provenance: which approval events are real ---

func eventFidelity(t *testing.T, event map[string]interface{}) string {
	t.Helper()
	block, ok := event["event"].(map[string]interface{})
	if !ok {
		t.Fatalf("event has no event block: %#v", event)
	}
	fidelity, _ := block["fidelity"].(string)
	return fidelity
}

// Cursor exposes no approval hook. Beacon has always turned its pre-tool notification into an
// approval.allowed carrying approval.required=true, which is not an approval anybody granted --
// it is a tool call that was seen. The action is left alone here so existing rules keep matching;
// what changes is that the event now says it was Beacon's reading rather than Cursor's report.
func TestRunPreToolMarksSynthesizedCursorApprovalInferred(t *testing.T) {
	setupHookConfigDirs(t)
	platformFlag = "cursor"
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)

	runHookWithInput(t, runPreTool, map[string]interface{}{
		"conversation_id": "conv-inferred",
		"hook_event_name": "preToolUse",
		"tool_name":       "Write",
	})

	event := lastEndpointEvent(t, logPath)
	if action := event["event"].(map[string]interface{})["action"]; action != "approval.allowed" {
		t.Fatalf("event.action = %q, want the unchanged approval.allowed", action)
	}
	if got := eventFidelity(t, event); got != "inferred" {
		t.Fatalf("event.fidelity = %q, want inferred for a synthesized approval", got)
	}
}

// The counterpart, and the reason emitPreToolDecision takes fidelity as a parameter rather than
// hardcoding it: the permission-request hook fires because a runtime genuinely asked for a
// decision, so its approval events must stay observed. Marking this path inferred alongside the
// pre-tool one would delete the distinction the field exists to record. The hook only observes:
// it answers with no decision and records a request, not an approval nobody gave.
func TestRunPermissionRequestKeepsRealApprovalObserved(t *testing.T) {
	for _, platform := range []string{"devin", "claude"} {
		t.Run(platform, func(t *testing.T) {
			setupHookConfigDirs(t)
			platformFlag = platform
			logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
			t.Setenv("BEACON_ENDPOINT_LOG", logPath)

			out := runHookWithInput(t, runPermissionRequest, map[string]interface{}{
				"session_id":      "conv-permission",
				"cwd":             "/repo",
				"hook_event_name": "PermissionRequest",
				"tool_name":       "Bash",
				"tool_input":      map[string]interface{}{"command": "git status"},
			})
			if len(out) != 0 {
				t.Fatalf("permission response = %#v, want an empty object carrying no decision", out)
			}

			event := lastEndpointEvent(t, logPath)
			if action := event["event"].(map[string]interface{})["action"]; action != "approval.requested" {
				t.Fatalf("event.action = %q, want approval.requested", action)
			}
			approval := event["approval"].(map[string]interface{})
			if approval["decision"] != "requested" || approval["required"] != true {
				t.Fatalf("approval = %#v, want a required request with no decision", approval)
			}
			if command := event["command"].(map[string]interface{})["command"]; command != "git status" {
				t.Fatalf("command = %q, want git status", command)
			}
			if got := eventFidelity(t, event); got != "observed" {
				t.Fatalf("event.fidelity = %q, want observed for a real permission request", got)
			}
		})
	}
}
