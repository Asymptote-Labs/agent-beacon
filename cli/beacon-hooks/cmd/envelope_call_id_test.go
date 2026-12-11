package cmd

import (
	"path/filepath"
	"testing"

	"github.com/spf13/cobra"
)

// Cline, Antigravity and Hermes nest their own id for a tool call below the envelope's top level.
// Both hook reports of one call must carry it, and so name one action: before the id was read,
// each report was an action of its own and never met the other report or the store's record.
// Hermes reissues call ids within a session, so its id names the call only to a reader that
// follows the log in order (asymptoteobserve.ActionGrouper): its lines carry the id and no action.
func TestNestedEnvelopeCallIDNamesOneCallAcrossItsHooks(t *testing.T) {
	cases := []struct {
		platform  string
		pre, post func(*cobra.Command, []string)
		prePay    map[string]interface{}
		postPay   map[string]interface{}
		want      string
		reused    bool
	}{
		{
			platform: "cline", pre: runClineEvent, post: runClineEvent, want: "toolu_cline_1",
			prePay: map[string]interface{}{"type": "beforeTool", "taskId": "task-1", "workspaceRoots": []interface{}{"/repo"},
				"toolCall": map[string]interface{}{"toolCallId": "toolu_cline_1", "name": "read_file", "input": map[string]interface{}{"path": "a.go"}}},
			postPay: map[string]interface{}{"type": "afterTool", "taskId": "task-1", "workspaceRoots": []interface{}{"/repo"},
				"toolCall": map[string]interface{}{"toolCallId": "toolu_cline_1", "name": "read_file", "input": map[string]interface{}{"path": "a.go"}}, "result": "package a"},
		},
		{
			platform: "antigravity", pre: runPreTool, post: runPostTool, want: "call_4348867811380184766",
			prePay: map[string]interface{}{"conversationId": "ag-1", "workspacePaths": []interface{}{"/repo"},
				"toolCall": map[string]interface{}{"id": "call_4348867811380184766", "name": "run_command", "args": map[string]interface{}{"CommandLine": "ls", "Cwd": "/repo"}}},
			postPay: map[string]interface{}{"conversationId": "ag-1", "workspacePaths": []interface{}{"/repo"},
				"toolCall": map[string]interface{}{"id": "call_4348867811380184766", "name": "run_command", "args": map[string]interface{}{"CommandLine": "ls", "Cwd": "/repo"}}},
		},
		{
			platform: "hermes", pre: runPreTool, post: runPostTool, want: "call_hermes_1", reused: true,
			prePay: map[string]interface{}{"hook_event_name": "pre_tool_call", "session_id": "h-1", "cwd": "/repo", "tool_name": "terminal",
				"tool_input": map[string]interface{}{"command": "ls"}, "extra": map[string]interface{}{"tool_call_id": "call_hermes_1"}},
			postPay: map[string]interface{}{"hook_event_name": "post_tool_call", "session_id": "h-1", "cwd": "/repo", "tool_name": "terminal",
				"tool_input": map[string]interface{}{"command": "ls"}, "extra": map[string]interface{}{"tool_call_id": "call_hermes_1", "result": `{"exit_code":0}`}},
		},
	}
	for _, tc := range cases {
		t.Run(tc.platform, func(t *testing.T) {
			setupHookConfigDirs(t)
			platformFlag = tc.platform
			t.Cleanup(func() { platformFlag = "claude" })
			logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
			t.Setenv("BEACON_ENDPOINT_MODE", "1")
			t.Setenv("BEACON_ENDPOINT_LOG", logPath)
			t.Setenv("BEACON_DISABLE_GIT_METADATA", "1")

			runHookWithInput(t, tc.pre, tc.prePay)
			runHookWithInput(t, tc.post, tc.postPay)

			actions := map[string]bool{}
			calls := 0
			for _, event := range endpointEvents(t, logPath) {
				if leaf(event, "gen_ai", "tool", "call", "id") == "" {
					continue
				}
				calls++
				if got := leaf(event, "gen_ai", "tool", "call", "id"); got != tc.want {
					t.Fatalf("%s gen_ai.tool.call.id = %q, want %q", leaf(event, "event", "action"), got, tc.want)
				}
				kind := leaf(event, "action", "kind")
				if tc.reused {
					if kind != "" {
						t.Fatalf("%s action.kind = %q, want no stamped action for a reused call id", leaf(event, "event", "action"), kind)
					}
					continue
				}
				if kind != "tool_call" {
					t.Fatalf("%s action.kind = %q, want tool_call", leaf(event, "event", "action"), kind)
				}
				actions[leaf(event, "action", "id")] = true
			}
			if tc.reused {
				if calls < 2 {
					t.Fatalf("%d reports carried the call id, want both hooks", calls)
				}
				return
			}
			if calls < 2 || len(actions) != 1 {
				t.Fatalf("%d reports carried the call id under %d actions, want both hooks under one", calls, len(actions))
			}
		})
	}
}
