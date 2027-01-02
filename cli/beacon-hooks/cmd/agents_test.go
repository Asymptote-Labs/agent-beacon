package cmd

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

const claudeTestAgent = `"agent_id":"a1f21da6368dc8613","agent_type":"general-purpose"`

func setupClaudeAgentTest(t *testing.T) (logPath string) {
	t.Helper()
	setupHookConfigDirs(t)
	platformFlag = "claude"
	logPath = filepath.Join(t.TempDir(), "runtime.jsonl")
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)
	return logPath
}

// at is the value at a slash-separated path of event, or nil.
func at(event map[string]interface{}, path string) interface{} {
	var current interface{} = event
	for _, key := range strings.Split(path, "/") {
		object, _ := current.(map[string]interface{})
		current = object[key]
	}
	return current
}

func lastClaudeEvent(t *testing.T, logPath string) map[string]interface{} {
	t.Helper()
	events := endpointEvents(t, logPath)
	if len(events) == 0 {
		t.Fatal("no event recorded")
	}
	return events[len(events)-1]
}

func wantLeaves(t *testing.T, event map[string]interface{}, want map[string]interface{}) {
	t.Helper()
	for path, value := range want {
		if got := at(event, path); got != value {
			t.Errorf("%s = %v, want %v", path, got, value)
		}
	}
}

// Every hook that fires in a subagent names it; the main agent's events name none.
func TestClaudeEventsNameTheirAgent(t *testing.T) {
	const call = `"session_id":"s1","cwd":"/tmp","tool_name":"Bash","tool_use_id":"toolu_1","tool_input":{"command":"ls"}`
	for name, tc := range map[string]struct {
		run     func(*cobra.Command, []string)
		payload string
	}{
		"pre-tool":           {runPreTool, `"hook_event_name":"PreToolUse",` + call},
		"post-tool":          {runPostTool, `"hook_event_name":"PostToolUse","tool_response":{"stdout":"x"},` + call},
		"permission-request": {runPermissionRequest, `"hook_event_name":"PermissionRequest",` + call},
	} {
		t.Run(name, func(t *testing.T) {
			for _, sub := range []bool{true, false} {
				logPath := setupClaudeAgentTest(t)
				payload := "{" + tc.payload
				if sub {
					payload += "," + claudeTestAgent
				}
				runHookWithRawInput(t, tc.run, []byte(payload+"}"))
				event := lastClaudeEvent(t, logPath)
				if sub {
					wantLeaves(t, event, map[string]interface{}{"gen_ai/agent/id": "a1f21da6368dc8613", "gen_ai/agent/name": "general-purpose"})
				} else if got := at(event, "gen_ai/agent"); got != nil {
					t.Errorf("main agent's event names agent %v", got)
				}
			}
		})
	}
}

// agent_id means something else on other runtimes, so only these read it.
func TestPlatformsThatNameAnAgent(t *testing.T) {
	names := []string{"claude", "codex", "copilot", "kimi", "qwen", "vscode"}
	for name, row := range hookPlatforms {
		if want := slices.Contains(names, name); (row.agent != nil) != want {
			t.Errorf("platform %q reads agent fields = %v, want %v", name, !want, want)
		}
	}
}

func TestOtherRuntimesNameTheirSubagent(t *testing.T) {
	for name, tc := range map[string]struct {
		platform string
		run      func(*cobra.Command, []string)
		payload  string
		want     map[string]interface{}
	}{
		"copilot tool call": {"copilot", runPreTool,
			`{"hook_event_name":"PreToolUse","session_id":"s1","cwd":"/tmp","tool_name":"Bash","tool_input":{"command":"ls"},"agent_id":"a1","agent_type":"explore","parent_agent_id":"p1"}`,
			map[string]interface{}{"gen_ai/agent/id": "a1", "gen_ai/agent/name": "explore", "raw/agent/parent_id": "p1"}},
		"copilot main agent": {"copilot", runPreTool,
			`{"hook_event_name":"PreToolUse","session_id":"s1","cwd":"/tmp","tool_name":"Bash","tool_input":{"command":"ls"}}`,
			map[string]interface{}{"gen_ai/agent": nil, "raw/agent": nil}},
		"copilot start, named only": {"copilot", subagentStartCmd.Run,
			`{"hook_event_name":"SubagentStart","session_id":"s1","cwd":"/tmp","agent_name":"explore"}`,
			map[string]interface{}{"gen_ai/agent/name": "explore", "gen_ai/agent/id": nil, "raw/subagent/type": "explore"}},
		"copilot delegation": {"copilot", runPreTool,
			`{"hook_event_name":"PreToolUse","session_id":"s1","cwd":"/tmp","tool_name":"Agent","tool_input":{"prompt":"look around"}}`,
			map[string]interface{}{"gen_ai/tool/call/arguments/prompt": "look around"}},
		"vscode agent host": {"vscode", runPreTool,
			`{"hook_event_name":"PreToolUse","session_id":"s1","cwd":"/tmp","tool_name":"Bash","tool_input":{"command":"ls"},"agent_id":"a1","agent_type":"explore"}`,
			map[string]interface{}{"gen_ai/agent/id": "a1", "gen_ai/agent/name": "explore"}},
		"qwen tool call": {"qwen", runPreTool,
			`{"hook_event_name":"PreToolUse","session_id":"s1","cwd":"/tmp","tool_name":"run_shell_command","tool_input":{"command":"ls"},"agent_id":"a1"}`,
			map[string]interface{}{"gen_ai/agent/id": "a1"}},
		"qwen delegation": {"qwen", runPreTool,
			`{"hook_event_name":"PreToolUse","session_id":"s1","cwd":"/tmp","tool_name":"agent","tool_input":{"prompt":"look around"}}`,
			map[string]interface{}{"gen_ai/tool/call/arguments/prompt": "look around", "gen_ai/agent": nil}},
		"qwen auto mode denial": {"qwen", runPermissionRequest,
			`{"hook_event_name":"PermissionDenied","session_id":"s1","cwd":"/tmp","agent_id":"a1","tool_name":"run_shell_command","tool_input":{"command":"cat .env"},"tool_use_id":"c1","tool_call_id":"c1","reason":"classifier_blocked"}`,
			map[string]interface{}{"event/action": "approval.denied", "event/fidelity": "observed", "approval/reason": "classifier_blocked", "command/command": "cat .env", "gen_ai/tool/call/id": "c1", "gen_ai/agent/id": "a1"}},
		"cursor delegation": {"cursor", runPostTool,
			`{"hook_event_name":"postToolUse","conversation_id":"s1","cursor_version":"3.33","cwd":"/tmp","tool_name":"Task","tool_input":{"prompt":"look around","subagent_type":"explore"},"tool_use_id":"c1"}`,
			map[string]interface{}{"event/action": "tool.invoked", "gen_ai/tool/call/arguments/prompt": "look around"}},
		"cursor start": {"cursor", subagentStartCmd.Run,
			`{"hook_event_name":"subagentStart","conversation_id":"s1","cursor_version":"3.33","subagent_id":"a1","subagent_type":"explore","task":"look around"}`,
			map[string]interface{}{"raw/subagent/id": "a1", "raw/subagent/task": "look around", "gen_ai/agent": nil}},
		"cursor refused call": {"cursor", runPostTool,
			`{"hook_event_name":"postToolUseFailure","conversation_id":"s1","cursor_version":"3.33","cwd":"/tmp","tool_name":"Shell","tool_input":{"command":"rm -rf build"},"tool_use_id":"c1","failure_type":"permission_denied","error_message":"User rejected"}`,
			map[string]interface{}{"event/action": "approval.denied", "event/fidelity": "observed", "approval/decision": "deny", "approval/reason": "User rejected", "command/command": "rm -rf build", "gen_ai/tool/call/id": "c1", "raw/tool/failure_type": "permission_denied"}},
		"cursor timeout stays a failure": {"cursor", runPostTool,
			`{"hook_event_name":"postToolUseFailure","conversation_id":"s1","cursor_version":"3.33","cwd":"/tmp","tool_name":"Shell","tool_input":{"command":"sleep 99"},"failure_type":"timeout","error_message":"timed out"}`,
			map[string]interface{}{"event/action": "tool.failed", "approval": nil}},
		"hermes start": {"hermes", subagentStartCmd.Run,
			`{"hook_event_name":"subagent_start","session_id":"s1","cwd":"/tmp","extra":{"child_session_id":"s2","child_subagent_id":"sa-1","parent_subagent_id":"sa-0","child_role":"leaf","child_goal":"look around"}}`,
			map[string]interface{}{"event/action": "subagent.started", "session/id": "s1", "raw/subagent/id": "sa-1", "raw/subagent/parent_id": "sa-0", "raw/subagent/child_session_id": "s2", "raw/subagent/task": "look around", "raw/subagent/role": "leaf"}},
		"hermes delegation": {"hermes", runPreTool,
			`{"hook_event_name":"pre_tool_call","session_id":"s1","cwd":"/tmp","tool_name":"delegate_task","tool_input":{"goal":"look around"}}`,
			map[string]interface{}{"gen_ai/tool/call/arguments/goal": "look around"}},
		"kimi tool call": {"kimi", runPreTool,
			`{"hook_event_name":"PreToolUse","session_id":"s1","cwd":"/tmp","tool_name":"Bash","tool_input":{"command":"ls"},"agent_id":"agent-1"}`,
			map[string]interface{}{"gen_ai/agent/id": "agent-1"}},
		"codex start": {"codex", subagentStartCmd.Run,
			`{"hook_event_name":"SubagentStart","session_id":"root","turn_id":"t2","cwd":"/tmp","agent_id":"child","agent_type":"explorer"}`,
			map[string]interface{}{"event/action": "subagent.started", "session/id": "root", "prompt": nil, "gen_ai/agent/id": "child", "gen_ai/agent/name": "explorer", "raw/subagent/child_session_id": "child", "raw/subagent/child_prompt_id": "t2"}},
		"kimi main agent": {"kimi", runPreTool,
			`{"hook_event_name":"PreToolUse","session_id":"s1","cwd":"/tmp","tool_name":"Agent","tool_input":{"prompt":"look around"},"agent_id":"main"}`,
			map[string]interface{}{"gen_ai/agent": nil, "gen_ai/tool/call/arguments/prompt": "look around"}},
		"kimi start": {"kimi", subagentStartCmd.Run,
			`{"hook_event_name":"SubagentStart","session_id":"s1","cwd":"/tmp","agent_name":"explore","prompt":"look around"}`,
			map[string]interface{}{"gen_ai/agent/name": "explore", "raw/subagent/type": "explore"}},
	} {
		t.Run(name, func(t *testing.T) {
			logPath := setupClaudeAgentTest(t)
			platformFlag = tc.platform
			runHookWithRawInput(t, tc.run, []byte(tc.payload))
			wantLeaves(t, lastClaudeEvent(t, logPath), tc.want)
		})
	}
}

func TestClaudeAgentCallsKeepWhatWasSaid(t *testing.T) {
	t.Run("agent", func(t *testing.T) {
		logPath := setupClaudeAgentTest(t)
		runHookWithRawInput(t, runPostTool, []byte(`{"hook_event_name":"PostToolUse","session_id":"s1","cwd":"/tmp","tool_name":"Agent","tool_use_id":"toolu_1",
			"tool_input":{"prompt":"count the files","subagent_type":"general-purpose"},
			"tool_response":{"status":"completed","agentId":"a1f21da6368dc8613","prompt":"count the files","content":[{"type":"text","text":"3"}]}}`))
		event := lastClaudeEvent(t, logPath)
		wantLeaves(t, event, map[string]interface{}{
			"gen_ai/tool/name":                         "Agent",
			"gen_ai/tool/call/id":                      "toolu_1",
			"gen_ai/tool/call/arguments/prompt":        "count the files",
			"gen_ai/tool/call/arguments/subagent_type": "general-purpose",
			"gen_ai/tool/call/result/agentId":          "a1f21da6368dc8613",
			"gen_ai/tool/call/result/prompt":           nil,
			"gen_ai/tool/call/result/content":          nil,
		})
	})
	t.Run("message before it is sent", func(t *testing.T) {
		logPath := setupClaudeAgentTest(t)
		runHookWithRawInput(t, runPreTool, []byte(`{"hook_event_name":"PreToolUse","session_id":"s1","cwd":"/tmp","tool_name":"SendMessage","tool_use_id":"toolu_2",
			"tool_input":{"to":"reviewer","message":"skip the tests"},`+claudeTestAgent+`}`))
		wantLeaves(t, lastClaudeEvent(t, logPath), map[string]interface{}{
			"gen_ai/agent/id":                    "a1f21da6368dc8613",
			"gen_ai/tool/call/arguments/to":      "reviewer",
			"gen_ai/tool/call/arguments/message": "skip the tests",
		})
	})
	t.Run("other tools are unchanged", func(t *testing.T) {
		logPath := setupClaudeAgentTest(t)
		runHookWithRawInput(t, runPostTool, []byte(`{"hook_event_name":"PostToolUse","session_id":"s1","cwd":"/tmp","tool_name":"Grep","tool_use_id":"toolu_3","tool_input":{"pattern":"x"},"tool_response":{"numFiles":1}}`))
		if got := at(lastClaudeEvent(t, logPath), "gen_ai/tool/call/arguments"); got != nil {
			t.Errorf("Grep arguments = %v, want none", got)
		}
	})
}

func TestOtherSubagentStopsKeepTheReply(t *testing.T) {
	for platform, payload := range map[string]string{
		"codex":   `{"hook_event_name":"SubagentStop","session_id":"s1","turn_id":"t2","cwd":"/tmp","agent_id":"a1","agent_type":"explore","last_assistant_message":"there are 3 files"}`,
		"copilot": `{"hook_event_name":"SubagentStop","session_id":"s1","cwd":"/tmp","agent_id":"a1","agent_type":"explore","agent_name":"explore","last_assistant_message":"there are 3 files"}`,
		"vscode":  `{"hook_event_name":"SubagentStop","session_id":"s1","cwd":"/tmp","agent_id":"a1","agent_type":"explore","last_assistant_message":"there are 3 files"}`,
		"qwen":    `{"hook_event_name":"SubagentStop","session_id":"s1","cwd":"/tmp","agent_id":"a1","agent_type":"explore","last_assistant_message":"there are 3 files"}`,
		"kimi":    `{"hook_event_name":"SubagentStop","session_id":"s1","cwd":"/tmp","agent_name":"explore","response":"there are 3 files"}`,
		"hermes":  `{"hook_event_name":"subagent_stop","session_id":"s1","cwd":"/tmp","extra":{"child_session_id":"s2","child_status":"completed","child_summary":"there are 3 files"}}`,
	} {
		t.Run(platform, func(t *testing.T) {
			logPath := setupClaudeAgentTest(t)
			platformFlag = platform
			runHookWithRawInput(t, subagentStopCmd.Run, []byte(payload))
			event := lastClaudeEvent(t, logPath)
			wantLeaves(t, event, map[string]interface{}{"event/action": "subagent.stopped"})
			if platform == "hermes" {
				wantLeaves(t, event, map[string]interface{}{"raw/subagent/child_session_id": "s2"})
			} else {
				wantLeaves(t, event, map[string]interface{}{"gen_ai/agent/name": "explore", "raw/subagent/type": "explore"})
			}
			messages, _ := at(event, "gen_ai/output/messages").([]interface{})
			if len(messages) != 1 || !strings.Contains(fmt.Sprint(messages), "there are 3 files") {
				t.Fatalf("output messages = %v", messages)
			}
		})
	}
}

func TestClaudeSubagentStopKeepsTheReply(t *testing.T) {
	logPath := setupClaudeAgentTest(t)
	runHookWithRawInput(t, subagentStopCmd.Run, []byte(`{"hook_event_name":"SubagentStop","session_id":"s1","cwd":"/tmp","last_assistant_message":"there are 3 files",`+claudeTestAgent+`}`))
	event := lastClaudeEvent(t, logPath)
	wantLeaves(t, event, map[string]interface{}{"event/action": "subagent.stopped", "gen_ai/agent/id": "a1f21da6368dc8613", "raw/subagent/id": "a1f21da6368dc8613"})
	messages, _ := at(event, "gen_ai/output/messages").([]interface{})
	if len(messages) != 1 {
		t.Fatalf("output messages = %v", messages)
	}
	parts, _ := messages[0].(map[string]interface{})["parts"].([]interface{})
	if len(parts) != 1 || parts[0].(map[string]interface{})["content"] != "there are 3 files" {
		t.Fatalf("parts = %v", parts)
	}
}

func TestClaudePermissionDenied(t *testing.T) {
	logPath := setupClaudeAgentTest(t)
	output := runHookWithRawInput(t, runPermissionRequest, []byte(`{"hook_event_name":"PermissionDenied","session_id":"s1","cwd":"/tmp","permission_mode":"auto",
		"tool_name":"Bash","tool_use_id":"toolu_4","tool_input":{"command":"cat .env"},"reason":"reads credentials",`+claudeTestAgent+`}`))
	if strings.TrimSpace(string(output)) != "{}" {
		t.Fatalf("answer = %q, want the empty object, which leaves the denial standing", output)
	}
	wantLeaves(t, lastClaudeEvent(t, logPath), map[string]interface{}{
		"event/action":        "approval.denied",
		"event/fidelity":      "observed",
		"approval/decision":   "deny",
		"approval/reason":     "reads credentials",
		"command/command":     "cat .env",
		"gen_ai/tool/call/id": "toolu_4",
		"gen_ai/agent/id":     "a1f21da6368dc8613",
	})
}
