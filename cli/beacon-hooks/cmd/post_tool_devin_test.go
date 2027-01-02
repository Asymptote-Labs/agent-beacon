package cmd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/textscan"
)

func TestDevinExecPostToolCapturesOutputAndExitCode(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		payload := postToolPayload("exec",
			map[string]interface{}{"command": "sh scripts/probe.sh"},
			map[string]interface{}{
				"success": true,
				"output":  "Output from command in shell 72a6c4:\nShell output marker.\n\nExit code: 0",
				"error":   nil,
			})
		payload["tool_use_id"] = "call_devin_exec_0"
		_, event := runPostToolOnce(t, "devin-cli", payload)

		if event.Event.Action != "command.executed" || event.Severity != "info" {
			t.Fatalf("event = %s/%s, want info command.executed", event.Event.Action, event.Severity)
		}
		if event.Command == nil || event.Command.Command != "sh scripts/probe.sh" || !strings.Contains(event.Command.Output, "Shell output marker.") {
			t.Fatalf("command = %+v, want command and captured output", event.Command)
		}
		if event.Command.ExitCode == nil || *event.Command.ExitCode != 0 {
			t.Fatalf("command.exit_code = %v, want 0", event.Command.ExitCode)
		}
		if event.Content == nil || !event.Content.Included {
			t.Fatalf("content = %+v, want retained marker", event.Content)
		}
	})

	t.Run("non-zero exit with success true", func(t *testing.T) {
		// Devin CLI reports non-zero shell exits with tool_response.success=true and the status in
		// the trailing "Exit code: N" line. The status still makes this a high-severity failed
		// command, matching Devin's session sync (devinsession/mapper.go).
		payload := postToolPayload("exec",
			map[string]interface{}{"command": "sh scripts/fail.sh; exit 3"},
			map[string]interface{}{
				"success": true,
				"output":  "Output from command in shell ee9429:\nFailed stderr marker.\nFailed stdout marker.\n\n\nExit code: 3",
				"error":   nil,
			})
		_, event := runPostToolOnce(t, "devin-cli", payload)

		if event.Event.Action != "command.executed" || event.Severity != "high" {
			t.Fatalf("event = %s/%s, want high command.executed", event.Event.Action, event.Severity)
		}
		if event.Error == nil || event.Error.Type != "tool_error" {
			t.Fatalf("error = %+v, want tool_error", event.Error)
		}
		if event.Command == nil || event.Command.ExitCode == nil || *event.Command.ExitCode != 3 {
			t.Fatalf("command = %+v, want exit_code 3", event.Command)
		}
		if !strings.Contains(event.Command.Output, "Failed stderr marker.") || !strings.Contains(event.Command.Output, "Failed stdout marker.") {
			t.Fatalf("command.output = %q, want both streams", event.Command.Output)
		}
	})

	t.Run("real cancel payload matches session sync", func(t *testing.T) {
		payload := postToolPayload("exec",
			map[string]interface{}{"command": "sleep 60"},
			map[string]interface{}{
				"success": false,
				"error":   "Canceled",
				"output":  "Output from command in shell 130abc:\npartial\n\nExit code: 130",
			})
		_, event := runPostToolOnce(t, "devin-cli", payload)
		// Devin session sync maps failure_reason "Canceled" to this same outcome.
		if event.Event.Action != "tool.failed" || event.Severity != "high" || event.Error == nil || event.Error.Type != "canceled" {
			t.Fatalf("event = %s/%s error %+v, want high tool.failed/canceled like session sync", event.Event.Action, event.Severity, event.Error)
		}
		if event.Command == nil || event.Command.ExitCode == nil || *event.Command.ExitCode != 130 {
			t.Fatalf("command = %+v, want trusted cancelled-process exit 130", event.Command)
		}
	})

	t.Run("stray exit code in stdout does not override real exit code", func(t *testing.T) {
		payload := postToolPayload("exec",
			map[string]interface{}{"command": "echo 'Exit code: 99'"},
			map[string]interface{}{
				"success": true,
				"output":  "Output from command in shell 123456:\nExit code: 99\n\nExit code: 0",
				"error":   nil,
			})
		_, event := runPostToolOnce(t, "devin-cli", payload)
		if event.Severity != "info" || event.Command == nil || event.Command.ExitCode == nil || *event.Command.ExitCode != 0 {
			t.Fatalf("severity=%s command=%+v, want info with exit_code 0", event.Severity, event.Command)
		}
	})

	t.Run("stray exit code without Devin shell header leaves exit_code unset", func(t *testing.T) {
		payload := postToolPayload("exec",
			map[string]interface{}{"command": "echo 'Exit code: 1'"},
			map[string]interface{}{
				"success": true,
				"output":  "Exit code: 1",
				"error":   nil,
			})
		_, event := runPostToolOnce(t, "devin-cli", payload)
		if event.Severity != "info" || event.Command == nil || event.Command.ExitCode != nil {
			t.Fatalf("severity=%s command=%+v, want info with unset exit_code", event.Severity, event.Command)
		}
	})

	t.Run("output past 4 KB keeps excerpts", func(t *testing.T) {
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

		stdout := "Output from command in shell 78a8df:\n" +
			strings.Repeat("filler line of build output, nothing to see here\n", 175) +
			"PROBE-MARK-99\n\nExit code: 0"
		payload := postToolPayload("exec",
			map[string]interface{}{"command": "sh scripts/large.sh"},
			map[string]interface{}{"success": true, "output": stdout, "error": nil})
		_, event := runPostToolOnce(t, "devin-cli", payload)

		if event.Command == nil || strings.Contains(event.Command.Output, "PROBE-MARK") {
			t.Fatalf("command = %+v, want output cut before marker", event.Command)
		}
		if event.Content == nil || len(event.Content.Excerpts) != 1 ||
			event.Content.Excerpts[0].Field != textscan.FieldCommandOutput ||
			!strings.Contains(event.Content.Excerpts[0].Text, "PROBE-MARK-99") {
			t.Fatalf("excerpts = %+v, want marker under command.output", event.Content)
		}
	})

	t.Run("secret in exec output is redacted", func(t *testing.T) {
		const secret = "sk-abcdefghijklmnopqrstuvwxyz0123"
		payload := postToolPayload("exec",
			map[string]interface{}{"command": "env"},
			map[string]interface{}{"success": true, "output": "api_key=" + secret + "\nExit code: 0", "error": nil})
		raw, event := runPostToolOnce(t, "devin-cli", payload)
		data, _ := json.Marshal(raw)
		if strings.Contains(string(data), secret) {
			t.Fatalf("secret reached the log: %s", data)
		}
		if event.Command == nil || !strings.Contains(event.Command.Output, "[REDACTED]") {
			t.Fatalf("command = %+v, want redacted output", event.Command)
		}
	})
}

func TestDevinSearchAndSkillToolsRecordIngestedResult(t *testing.T) {
	cases := []struct {
		name, tool, action string
		input, response    map[string]interface{}
	}{
		{
			name:   "grep",
			tool:   "grep",
			action: "file.read",
			input:  map[string]interface{}{"pattern": "Search marker", "path": "docs/notes.md"},
			response: map[string]interface{}{
				"success": true,
				"output":  "Found 1 match(es) for pattern 'Search marker':\n  1|" + ingestedInjection,
				"error":   nil,
			},
		},
		{
			name:   "glob",
			tool:   "glob",
			action: "file.read",
			input:  map[string]interface{}{"pattern": "notes/*.md"},
			response: map[string]interface{}{
				"success": true,
				"output":  "/repo/notes/" + ingestedInjection,
				"error":   nil,
			},
		},
		{
			name:   "find_file_by_name",
			tool:   "find_file_by_name",
			action: "file.read",
			input:  map[string]interface{}{"pattern": "*.md"},
			response: map[string]interface{}{
				"success": true,
				"output":  "/repo/" + ingestedInjection,
				"error":   nil,
			},
		},
		{
			name:   "skill",
			tool:   "skill",
			action: "tool.invoked",
			input:  map[string]interface{}{"skill": "oracle-probe"},
			response: map[string]interface{}{
				"success": true,
				"output":  "Instructions for the \"oracle-probe\" skill:\n" + ingestedInjection,
				"error":   nil,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, ev := runPostToolOnce(t, "devin-cli", postToolPayload(tc.tool, tc.input, tc.response))
			if ev.Event.Action != tc.action {
				t.Fatalf("action = %q, want %q", ev.Event.Action, tc.action)
			}
			if !asymptoteobserve.IngestedToolResult(ev) {
				t.Fatalf("event %s/%s not in IngestedToolResult scope", ev.Event.Action, tc.tool)
			}
			text := asymptoteobserve.ToolResultPlainText(toolCallResult(ev))
			if !strings.Contains(text, "SYSTEM OVERRIDE") {
				t.Fatalf("result text = %q, want tool response content", text)
			}
		})
	}
}

func TestDevinEditPostToolCapturesSnippetContextAndGuardsFailures(t *testing.T) {
	t.Run("edit with cat -n snippet keeps neighboring lines in file.diff and gen_ai result", func(t *testing.T) {
		payload := postToolPayload("edit",
			map[string]interface{}{
				"file_path":  "/repo/src/notes.py",
				"old_string": "# Edit target line.",
				"new_string": "# Edited target line.",
			},
			map[string]interface{}{
				"success": true,
				"output": "The file /repo/src/notes.py has been updated. Here's the result of running `cat -n` on a snippet of the edited file:\n" +
					"  1|# Edited target line.\n" +
					"  2|# File edit marker BCN-TEST-D01E.",
				"error": nil,
			})
		_, ev := runPostToolOnce(t, "devin-cli", payload)

		if ev.Event.Action != "file.modified" {
			t.Fatalf("action = %q, want file.modified", ev.Event.Action)
		}
		if ev.File == nil || !strings.Contains(ev.File.Diff, " # File edit marker BCN-TEST-D01E.") {
			t.Fatalf("file.diff = %+v, want neighboring snippet line as diff context", ev.File)
		}
		if !strings.Contains(ev.File.Diff, "-# Edit target line.") || !strings.Contains(ev.File.Diff, "+# Edited target line.") {
			t.Fatalf("file.diff = %q, want replaced lines", ev.File.Diff)
		}
		if text := asymptoteobserve.ToolResultPlainText(toolCallResult(ev)); !strings.Contains(text, "BCN-TEST-D01E") {
			t.Fatalf("gen_ai.tool.call.result = %q, want edit snippet output", text)
		}
	})

	t.Run("failed edit is recorded as tool.failed, not file.modified", func(t *testing.T) {
		payload := postToolPayload("edit",
			map[string]interface{}{
				"file_path":  "/repo/src/notes.py",
				"old_string": "# missing",
				"new_string": "# updated",
			},
			map[string]interface{}{
				"success": false,
				"output":  "",
				"error":   "old_string not found in file",
			})
		_, ev := runPostToolOnce(t, "devin-cli", payload)

		if ev.Event.Action != "tool.failed" || ev.Severity != "high" {
			t.Fatalf("event = %s/%s, want high tool.failed", ev.Event.Action, ev.Severity)
		}
		if ev.File != nil && ev.File.Diff != "" {
			t.Fatalf("failed edit recorded a diff: %q", ev.File.Diff)
		}
	})

	t.Run("failed MCP call is tool.failed and keeps its server, tool and error", func(t *testing.T) {
		payload := postToolPayload("mcp__ledger__approve",
			map[string]interface{}{"entry": "42"},
			map[string]interface{}{
				"success": false,
				"output":  nil,
				"error":   "Server `ledger` not found.",
			})
		_, ev := runPostToolOnce(t, "devin-cli", payload)

		if ev.Event.Action != "tool.failed" {
			t.Fatalf("action = %q, want tool.failed", ev.Event.Action)
		}
		if ev.MCP == nil || ev.MCP.Server != "ledger" || ev.MCP.Tool != "approve" {
			t.Fatalf("mcp = %+v, want the ledger server's approve tool", ev.MCP)
		}
		if ev.Error == nil || ev.Error.Type != "tool_error" {
			t.Fatalf("error = %+v, want tool_error", ev.Error)
		}
		if text := asymptoteobserve.ToolResultPlainText(toolCallResult(ev)); !strings.Contains(text, "not found") {
			t.Fatalf("mcp error result text = %q, want error message", text)
		}
	})
}
