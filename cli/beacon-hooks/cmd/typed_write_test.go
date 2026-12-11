package cmd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon-hooks/internal/logging"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// A hook event a mapper builds typed is written as the event the same mapper's field map was
// written as before the hook adapter wrote events typed. typed_write_golden.json holds those
// lines, written by the map path (emitHookEvent over the map helpers) and decoded: the typed
// builders below write the same events through emitEndpointEvent, and each decodes to the same
// Event. Only what a write stamps afresh -- its time, its sequence, its host and the content id
// those make -- is left out of the comparison.
func TestTypedHookEventsWriteWhatTheMapPathWrote(t *testing.T) {
	setupTypedWriteEnv(t)
	data, err := os.ReadFile(filepath.Join("..", "testdata", "typed_write_golden.json"))
	if err != nil {
		t.Fatal(err)
	}
	var golden map[string]asymptoteobserve.Event
	if err := json.Unmarshal(data, &golden); err != nil {
		t.Fatal(err)
	}
	usage := func(in, out int64) *asymptoteobserve.GenAIUsageInfo {
		return &asymptoteobserve.GenAIUsageInfo{InputTokens: &in, OutputTokens: &out}
	}
	exitCode := 0
	cases := []struct {
		name, action, category, message, hook string
		build                                 func(input map[string]interface{}) *asymptoteobserve.Event
	}{
		{"prompt", "prompt.submitted", "prompt", "Prompt submitted", "UserPromptSubmit", func(in map[string]interface{}) *asymptoteobserve.Event {
			event := sessionEvent("sess-typed", in)
			setPrompt(event, "fix the failing test in parser.go")
			return event
		}},
		{"tool_call", "file.read", "file", "Tool invoked", "PreToolUse", func(in map[string]interface{}) *asymptoteobserve.Event {
			event := sessionEvent("sess-typed", in)
			event.Tool = &asymptoteobserve.ToolInfo{Name: "Read", Path: "/work/repo/parser.go"}
			event.File = &asymptoteobserve.FileInfo{Path: "/work/repo/parser.go", Operation: "read", Language: "go"}
			return event
		}},
		{"command_result", "command.executed", "command", "Command executed", "PostToolUse", func(in map[string]interface{}) *asymptoteobserve.Event {
			event := sessionEvent("sess-typed", in)
			event.Tool = &asymptoteobserve.ToolInfo{Name: "Bash", Command: "go test ./..."}
			event.Command = &asymptoteobserve.CommandInfo{Command: "go test ./...", Output: "ok  \tparser\t0.01s\n", ExitCode: &exitCode}
			return event
		}},
		{"file_edit", "file.modified", "file", "File edit observed", "PostToolUse", func(in map[string]interface{}) *asymptoteobserve.Event {
			event := sessionEvent("sess-typed", in)
			setDiff(event, "/work/repo/parser.go", "@@ -1 +1 @@\n-old\n+new\n")
			event.Tool = &asymptoteobserve.ToolInfo{Name: "Edit", Path: "/work/repo/parser.go"}
			return event
		}},
		{"approval", "approval.allowed", "approval", "Approval requested", "PermissionRequest", func(in map[string]interface{}) *asymptoteobserve.Event {
			event := sessionEvent("sess-typed", in)
			event.Tool = &asymptoteobserve.ToolInfo{Name: "Bash", Command: "rm -rf build"}
			event.Approval = &asymptoteobserve.ApprovalInfo{Required: true, Decision: "allow"}
			return event
		}},
		{"agent_message", "agent.message", "session", "Agent response captured", "Stop", func(in map[string]interface{}) *asymptoteobserve.Event {
			const reply = "The parser test passes now."
			event := sessionEvent("sess-typed", in)
			setOutput(event, asymptoteobserve.TextOutputMessages(reply), reply)
			return event
		}},
		{"token_usage", "model.usage", "session", "Token usage reported", "Stop", func(in map[string]interface{}) *asymptoteobserve.Event {
			event := sessionEvent("sess-typed", in)
			event.Model = "anthropic/claude-sonnet-4-5"
			genAIOf(event).Usage = usage(1200, 340)
			return event
		}},
	}
	if len(cases) != len(golden) {
		t.Fatalf("%d cases for %d golden events", len(cases), len(golden))
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
			t.Setenv("BEACON_ENDPOINT_LOG", logPath)
			input := typedWriteInput(tc.hook)
			emitEndpointEvent(logging.NewLoggerForPlatform("test", "claude"), tc.action, tc.category, "info", tc.message, input, tc.build(input))
			got, want := typedWrittenEvent(t, logPath), golden[tc.name]
			want.Endpoint = asymptoteobserve.EndpointInfo{}
			if !reflect.DeepEqual(got, want) {
				gotJSON, _ := json.Marshal(got)
				wantJSON, _ := json.Marshal(want)
				t.Fatalf("typed path wrote\n%s\nthe map path wrote\n%s", gotJSON, wantJSON)
			}
		})
	}
}

// typedWrittenEvent is the one event the log at path holds, less what each write stamps afresh
// and the host it ran on.
func typedWrittenEvent(t *testing.T, path string) asymptoteobserve.Event {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var event asymptoteobserve.Event
	if err := json.Unmarshal(data, &event); err != nil {
		t.Fatal(err)
	}
	event.Timestamp, event.Sequence, event.Event.ID, event.Endpoint = "", 0, "", asymptoteobserve.EndpointInfo{}
	return event
}

// typedWriteInput is a Claude Code payload of hook in session sess-typed, for the call toolu_typed_1.
func typedWriteInput(hook string) map[string]interface{} {
	return map[string]interface{}{
		"session_id": "sess-typed", "hook_event_name": hook, "cwd": "/work/repo", "tool_use_id": "toolu_typed_1",
	}
}

// setupTypedWriteEnv makes what the logger reads from the environment the same on every machine.
func setupTypedWriteEnv(t *testing.T) {
	setupHookConfigDirs(t)
	platformFlag = "claude"
	t.Setenv("HOME", t.TempDir())
	t.Setenv("USER", "typed-user")
	t.Setenv("BEACON_CLOUD_USER_ID", "uid-typed")
	t.Setenv("BEACON_DISABLE_GIT_METADATA", "1")
	for _, key := range []string{
		"BEACON_ORIGIN", "BEACON_RUN_PROVIDER", "BEACON_RUN_ID", "CLAUDE_CODE_REMOTE_SESSION_ID", "BEACON_RUN_ATTEMPT",
		"BEACON_RUN_WORKFLOW", "BEACON_RUN_JOB", "BEACON_RUN_EVENT_NAME", "BEACON_RUN_COMMIT", "BEACON_RUN_REPOSITORY",
		"BEACON_RUN_BRANCH", "BEACON_RUN_PR", "BEACON_RUN_PR_NUMBER", "BEACON_RUN_ACTOR", "BEACON_RUN_EPHEMERAL",
		"BEACON_CLOUD_USER_ID_HASH", "BEACON_ENDPOINT_CONFIG",
	} {
		t.Setenv(key, "")
	}
}
