package cmd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/textscan"
)

// claudeBashFailurePayload is the PostToolUseFailure payload Claude Code's hook documentation
// gives for a failed Bash command: no tool_response, and the exit status and output in `error`.
func claudeBashFailurePayload(errText string) map[string]interface{} {
	return map[string]interface{}{
		"session_id":      "s-743",
		"cwd":             "/repo",
		"permission_mode": "default",
		"hook_event_name": "PostToolUseFailure",
		"tool_name":       "Bash",
		"tool_input":      map[string]interface{}{"command": "npm test", "description": "Run test suite"},
		"tool_use_id":     "toolu_743",
		"error":           errText,
		"is_interrupt":    false,
		"duration_ms":     float64(4187),
	}
}

// runClaudePostTool runs one Claude payload through the post-tool command against a log that
// already holds the given lines, and returns the log's path and every event in it.
func runClaudePostTool(t *testing.T, payload map[string]interface{}, existing ...string) (string, []map[string]interface{}) {
	t.Helper()
	setupHookConfigDirs(t)
	platformFlag = "claude"
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)
	if len(existing) > 0 {
		var data []byte
		for _, line := range existing {
			data = append(data, line+"\n"...)
		}
		if err := os.WriteFile(logPath, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	runHookWithInput(t, runPostTool, payload)
	return logPath, endpointEvents(t, logPath)
}

// claudeCommandLine is a command.executed line for the call in claudeBashFailurePayload, in the
// shape another capture path writes it: under the account every writer on the device records.
func claudeCommandLine(t *testing.T, fields map[string]interface{}) string {
	t.Helper()
	event := map[string]interface{}{
		"timestamp":      time.Now().UTC().Format(time.RFC3339Nano),
		"vendor":         "beacon",
		"product":        "endpoint-agent",
		"schema_version": "1.0",
		"event":          map[string]interface{}{"action": "command.executed", "category": "command"},
		"user":           map[string]interface{}{"uid": asymptoteobserve.ProcessUser().UID},
		"tool":           map[string]interface{}{"name": "Bash", "command": "npm test"},
		"gen_ai":         map[string]interface{}{"tool": map[string]interface{}{"call": map[string]interface{}{"id": "toolu_743"}, "name": "Bash"}},
	}
	for key, value := range fields {
		event[key] = value
	}
	data, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestClaudeBashPostToolCapturesTypedResult(t *testing.T) {
	payload := postToolPayload("Bash", map[string]interface{}{"command": "sh scripts/probe.sh"},
		map[string]interface{}{"stdout": "Shell output marker.\n", "stderr": "warning\n", "interrupted": false, "isImage": false})
	payload["tool_use_id"] = "toolu_live_bash_1"
	raw, event := runPostToolOnce(t, "claude", payload)

	if event.Event.Action != "command.executed" || event.Severity != "info" {
		t.Fatalf("event = %s/%s, want info command.executed", event.Event.Action, event.Severity)
	}
	if event.Command == nil || event.Command.Command != "sh scripts/probe.sh" ||
		event.Command.Output != "Shell output marker.\nwarning\n" {
		t.Fatalf("command = %+v, want command and captured stdout/stderr", event.Command)
	}
	if event.Command.ExitCode != nil {
		t.Fatalf("command.exit_code = %v, want absent because a success reports no exit code", *event.Command.ExitCode)
	}
	if toolCallResult(event) != nil {
		t.Fatalf("gen_ai.tool.call.result = %#v, want no duplicate of command.output", toolCallResult(event))
	}
	if event.GenAI == nil || event.GenAI.Tool == nil || event.GenAI.Tool.Call == nil || event.GenAI.Tool.Call.ID != "toolu_live_bash_1" {
		t.Fatalf("gen_ai = %+v, want Claude's tool_use_id as the call id", event.GenAI)
	}
	if _, ok := raw["raw"]; ok {
		t.Fatalf("raw = %v, want none for a command that was not interrupted", raw["raw"])
	}
}

// stdout and stderr arrive as separate strings; they are stored stdout first, joined by one
// newline when stdout does not already end in one.
func TestClaudeBashPostToolJoinsStreams(t *testing.T) {
	cases := []struct {
		name, stdout, stderr, want string
	}{
		{"stdout without a trailing newline", "out", "err", "out\nerr"},
		{"stdout with a trailing newline", "out\n", "err\n", "out\nerr\n"},
		{"stderr only", "", "err\n", "err\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, event := runPostToolOnce(t, "claude", postToolPayload("Bash",
				map[string]interface{}{"command": "sh scripts/probe.sh"},
				map[string]interface{}{"stdout": tc.stdout, "stderr": tc.stderr, "interrupted": false}))
			if event.Command == nil || event.Command.Output != tc.want {
				t.Fatalf("command = %+v, want output %q", event.Command, tc.want)
			}
		})
	}
}

// A failed command reaches the hook with its exit status and interleaved output in `error`. The
// exit status proves the shell ran, so the event stays command.executed and is marked failed.
func TestClaudeBashFailureRecordsExitCodeAndOutput(t *testing.T) {
	_, event := runPostToolOnce(t, "claude", claudeBashFailurePayload("Exit code 1\nError: Cannot find module 'express'"))

	if event.Event.Action != "command.executed" || event.Severity != "high" {
		t.Fatalf("event = %s/%s, want high-severity command.executed", event.Event.Action, event.Severity)
	}
	if event.Command == nil || event.Command.Command != "npm test" || event.Command.Output != "Error: Cannot find module 'express'" {
		t.Fatalf("command = %+v, want the command and its output without the exit line", event.Command)
	}
	if event.Command.ExitCode == nil || *event.Command.ExitCode != 1 {
		t.Fatalf("command.exit_code = %v, want 1 from Claude's exit line", event.Command.ExitCode)
	}
	if event.Error == nil || event.Error.Type != "tool_error" {
		t.Fatalf("error = %+v, want tool_error", event.Error)
	}
	if event.Content == nil || !event.Content.Included || event.Content.Bytes != len("Error: Cannot find module 'express'") {
		t.Fatalf("content = %+v, want a marker describing the retained output", event.Content)
	}
}

func TestClaudePowerShellFailureRecordsExitCodeAndOutput(t *testing.T) {
	payload := claudeBashFailurePayload("Exit code 7\nPowerShell failure")
	payload["tool_name"] = "PowerShell"
	payload["tool_input"] = map[string]interface{}{"command": "Write-Error failure"}
	_, event := runPostToolOnce(t, "claude", payload)

	if event.Event.Action != "command.executed" || event.Severity != "high" || event.Command == nil ||
		event.Command.ExitCode == nil || *event.Command.ExitCode != 7 || event.Command.Output != "PowerShell failure" {
		t.Fatalf("event = %s/%s command %+v, want high PowerShell command.executed exit 7", event.Event.Action, event.Severity, event.Command)
	}
}

func TestClaudeAllowDecisionIsNotAFailureType(t *testing.T) {
	payload := claudeBashFailurePayload("Exit code 1\nfailed")
	payload["permissionDecision"] = "approve"
	_, event := runPostToolOnce(t, "claude", payload)
	if event.Event.Action != "command.executed" || event.Error == nil || event.Error.Type != "tool_error" {
		t.Fatalf("event = %s error %+v, want executed failure with tool_error", event.Event.Action, event.Error)
	}
}

func TestClaudeBashExitMarkerMakesFailureWordsCommandOutput(t *testing.T) {
	for _, output := range []string{
		"cat: /etc/shadow: Permission denied",
		"Aborted (core dumped)",
		"UnhandledPromiseRejection: rejected promise",
	} {
		t.Run(output, func(t *testing.T) {
			_, event := runPostToolOnce(t, "claude", claudeBashFailurePayload("Exit code 1\n"+output))
			if event.Event.Action != "command.executed" || event.Command == nil || event.Command.ExitCode == nil || *event.Command.ExitCode != 1 {
				t.Fatalf("event = %s command %+v, want command.executed with exit 1", event.Event.Action, event.Command)
			}
		})
	}
}

// Without an `Exit code N` line the shell never started, so there is no command output to keep.
func TestClaudeBashFailureWithoutExitLineStaysAToolFailure(t *testing.T) {
	_, event := runPostToolOnce(t, "claude", claudeBashFailurePayload("spawn /bin/zsh ENOENT"))

	if event.Event.Action != "tool.failed" || event.Severity != "high" {
		t.Fatalf("event = %s/%s, want high-severity tool.failed", event.Event.Action, event.Severity)
	}
	if event.Command != nil && (event.Command.Output != "" || event.Command.ExitCode != nil) {
		t.Fatalf("command = %+v, want no output or exit code for a shell that never started", event.Command)
	}
}

func TestClaudeBashRejectedOrZeroExitFailureIsNotExecuted(t *testing.T) {
	for _, tc := range []struct {
		name        string
		errorText   string
		failureType string
	}{
		{"rejected payload with stray exit", "Exit code 1\nnot run", "rejected"},
		{"is_error despite exit zero", "Exit code 0\npost-processing failed", "tool_error"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			payload := claudeBashFailurePayload(tc.errorText)
			payload["failure_type"] = tc.failureType
			_, event := runPostToolOnce(t, "claude", payload)
			if event.Event.Action != "tool.failed" || event.Command == nil || event.Command.ExitCode != nil {
				t.Fatalf("event = %s command %+v, want tool.failed with no exit code", event.Event.Action, event.Command)
			}
		})
	}
}

// An interrupted command's output is partial, which a reader has to be told.
func TestClaudeBashInterruptedOutputIsMarked(t *testing.T) {
	t.Run("success with interrupted", func(t *testing.T) {
		raw, event := runPostToolOnce(t, "claude", postToolPayload("Bash",
			map[string]interface{}{"command": "sleep 60"},
			map[string]interface{}{"stdout": "partial", "stderr": "", "interrupted": true}))
		if event.Event.Action != "command.executed" || event.Command == nil || event.Command.Output != "partial" {
			t.Fatalf("event = %s command = %+v, want command.executed with the partial output", event.Event.Action, event.Command)
		}
		if got := nested(t, raw, "raw")["claude_interrupted"]; got != true {
			t.Fatalf("raw.claude_interrupted = %v, want true", got)
		}
	})
	t.Run("failure with is_interrupt", func(t *testing.T) {
		payload := claudeBashFailurePayload("Exit code 130\npartial")
		payload["is_interrupt"] = true
		raw, _ := runPostToolOnce(t, "claude", payload)
		if got := nested(t, raw, "raw")["claude_interrupted"]; got != true {
			t.Fatalf("raw.claude_interrupted = %v, want true", got)
		}
	})
}

// Claude Code's OTLP tool_result for the same call carries no output. The collector writes it
// without a working directory, so its dedupe key differs from the hook's and the hook's output
// reaches the log even when the collector's report is written first.
func TestClaudeBashOutputSurvivesAnEarlierCollectorReport(t *testing.T) {
	payload := postToolPayload("Bash", map[string]interface{}{"command": "npm test"},
		map[string]interface{}{"stdout": "ok\n", "stderr": "", "interrupted": false})
	otlp := claudeCommandLine(t, map[string]interface{}{
		"harness": map[string]interface{}{"name": "claude_code", "collection_method": "otlp"},
		"session": map[string]interface{}{"id": "s-743"},
		"command": map[string]interface{}{"command": "npm test", "duration_ms": 24},
	})
	_, events := runClaudePostTool(t, payload, otlp)
	if len(events) != 2 {
		t.Fatalf("events = %d, want the collector's report and the hook's", len(events))
	}
	if got := nested(t, events[1], "command")["output"]; got != "ok\n" {
		t.Fatalf("hook command.output = %v, want the output kept", got)
	}
}

// The transcript copy of a failed command is command.executed with the same call id and output, as the
// session sync classifies it. It is the hook's report again under the same event.id, so a reader
// listing the log skips it and the output is not shown a second time.
func TestClaudeBashFailureMatchesTheTranscriptCopy(t *testing.T) {
	logPath, _ := runClaudePostTool(t, claudeBashFailurePayload("Exit code 1\nError: Cannot find module 'express'"))
	poll := claudeCommandLine(t, map[string]interface{}{
		"event":      map[string]interface{}{"action": "command.executed", "category": "command"},
		"severity":   "high",
		"harness":    map[string]interface{}{"name": "claude_code", "collection_method": "poll"},
		"session":    map[string]interface{}{"id": "s-743", "working_directory": "/repo"},
		"repository": "/repo",
		"command":    map[string]interface{}{"command": "npm test", "output": "Error: Cannot find module 'express'", "exit_code": 1},
		"error":      map[string]interface{}{"type": "tool_error"},
	})
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	projector := asymptoteobserve.NewPhaseProjector(nil)
	var repeats []bool
	for _, line := range append(strings.Split(strings.TrimSpace(string(data)), "\n"), poll) {
		var event asymptoteobserve.Event
		if err := json.Unmarshal([]byte(line), &event); err != nil {
			t.Fatal(err)
		}
		if event.Event.ID == "" {
			event.Event.ID = asymptoteobserve.EventID(event)
		}
		repeats = append(repeats, projector.Place(event).Repeat)
	}
	if !repeats[len(repeats)-1] {
		t.Fatal("the transcript copy of a failed command should repeat the hook's report")
	}
}

// A Bash command's output past the 4 KB cut is searched before it is cut: with the plan of an
// installed rule `e.command.output.matches("PROBE-MARK-[0-9]+")` in the endpoint's rules store,
// a marker at the end of 8.5 KB of stdout is kept in content.excerpts under command.output.
func TestClaudeBashPostToolKeepsTheExcerptOfOutputPastTheCut(t *testing.T) {
	plan := &textscan.Plan{EngineSpec: "test", Fields: map[string]*textscan.PlanField{
		textscan.FieldCommandOutput: {
			Patterns: []string{`PROBE-MARK-[0-9]+`},
			Rules:    []textscan.PlanRule{{ID: "output-marker", When: textscan.Pattern(0)}},
		},
	}}
	plan.Seal()
	endpoint := t.TempDir()
	if err := os.MkdirAll(filepath.Join(endpoint, "rules"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := textscan.WritePlanFile(textscan.PlanPath(filepath.Join(endpoint, "rules")), plan); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BEACON_ENDPOINT_CONFIG", filepath.Join(endpoint, "config.json"))

	stdout := strings.Repeat("filler line of build output, nothing to see here\n", 175) + "PROBE-MARK-42\n"
	payload := postToolPayload("Bash", map[string]interface{}{"command": "sh scripts/probe.sh"},
		map[string]interface{}{"stdout": stdout, "stderr": "", "interrupted": false})
	_, event := runPostToolOnce(t, "claude", payload)

	if event.Command == nil || len(event.Command.Output) > asymptoteobserve.DefaultStringLimit || strings.Contains(event.Command.Output, "PROBE-MARK") {
		t.Fatalf("command = %+v, want the output cut before the marker", event.Command)
	}
	c := event.Content
	if c == nil || c.ExcerptScan == nil || !c.ExcerptScan.Complete || c.ExcerptScan.Plan != plan.Short() || c.ExcerptScan.Candidates == 0 {
		t.Fatalf("content = %+v, want a complete scan with the installed plan", c)
	}
	if len(c.Excerpts) != 1 || c.Excerpts[0].Field != textscan.FieldCommandOutput || !strings.Contains(c.Excerpts[0].Text, "PROBE-MARK-42") {
		t.Fatalf("excerpts = %+v, want the marker under command.output", c.Excerpts)
	}
}
