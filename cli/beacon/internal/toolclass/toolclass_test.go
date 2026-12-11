package toolclass

import (
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
)

// Each runtime's cases are the calls its collector's own classifier used to sort, one or more per
// branch of it, so a change to a shared rule shows which runtime it moved.
func TestClassifyKeepsEveryRuntimesClassification(t *testing.T) {
	for _, tc := range []struct {
		table  Table
		call   Call
		action string
	}{
		{Cline, Call{Name: "list_files"}, "file.read"},
		{Cline, Call{Name: "search_files"}, "file.read"},
		{Cline, Call{Name: "list_code_definition_names"}, "file.read"},
		{Cline, Call{Name: "use_mcp_tool"}, "mcp.tool_invoked"},
		{Cline, Call{Name: "access_mcp_resource"}, "mcp.tool_invoked"},
		{Cline, Call{Name: "execute_command"}, "command.executed"},
		{Cline, Call{Name: "run_terminal"}, "command.executed"},
		{Cline, Call{Name: "read_file"}, "file.read"},
		{Cline, Call{Name: "thread_dump"}, "tool.completed"},
		{Cline, Call{Name: "write_to_file"}, "file.modified"},
		{Cline, Call{Name: "replace_in_file"}, "file.modified"},
		{Cline, Call{Name: "create_file"}, "file.modified"},
		{Cline, Call{Name: "attempt_completion", Failed: true}, "tool.failed"},
		{Cline, Call{Name: "attempt_completion"}, "tool.completed"},

		{Copilot, Call{Name: "mcp__github__list_issues"}, "mcp.tool_invoked"},
		{Copilot, Call{Name: "bash"}, "command.executed"},
		{Copilot, Call{Name: "view"}, "file.read"},
		{Copilot, Call{Name: "rg"}, "file.read"},
		{Copilot, Call{Name: "create"}, "file.created"},
		{Copilot, Call{Name: "write"}, "file.created"},
		{Copilot, Call{Name: "str_replace_editor"}, "file.modified"},
		{Copilot, Call{Name: "edit"}, "file.modified"},
		{Copilot, Call{Name: "read_bash"}, "tool.completed"},
		{Copilot, Call{Name: "report_intent", Failed: true}, "tool.failed"},

		{Cursor, Call{Name: "mcp_linear_get"}, "mcp.tool_invoked"},
		{Cursor, Call{Name: "server__tool"}, "mcp.tool_invoked"},
		{Cursor, Call{Name: "run_terminal_cmd"}, "command.executed"},
		{Cursor, Call{Name: "anything", Command: true}, "command.executed"},
		{Cursor, Call{Name: "read_file", Path: true}, "file.read"},
		{Cursor, Call{Name: "read_file"}, "tool.completed"},
		{Cursor, Call{Name: "list_dir", Path: true}, "file.read"},
		{Cursor, Call{Name: "write", Path: true}, "file.created"},
		{Cursor, Call{Name: "edit_file", Path: true}, "file.modified"},
		{Cursor, Call{Name: "delete_file", Path: true}, "file.modified"},
		// A call with a path no file rule names is not reported failed, even when it failed.
		{Cursor, Call{Name: "todo", Path: true, Failed: true}, "tool.completed"},
		{Cursor, Call{Name: "todo", Failed: true}, "tool.failed"},

		{DeepSeek, Call{Name: "mcp__fs__read", Failed: true}, "mcp.tool_invoked"},
		{DeepSeek, Call{Name: "bash", Failed: true, Evidence: Command}, "tool.failed"},
		{DeepSeek, Call{Name: "bash", Evidence: Command}, "command.executed"},
		{DeepSeek, Call{Name: "read", Evidence: FileRead}, "file.read"},
		{DeepSeek, Call{Name: "write", Evidence: FileModified}, "file.modified"},
		{DeepSeek, Call{Name: "web_fetch"}, "tool.completed"},

		{FX, Call{Name: "mcp_github_list_issues"}, "mcp.tool_invoked"},
		{FX, Call{Name: "mcp_search_tools"}, "tool.completed"},
		{FX, Call{Name: "mcp_select_tool", Failed: true}, "tool.failed"},
		{FX, Call{Name: "run_command", Failed: true}, "command.executed"},
		{FX, Call{Name: "terminal"}, "command.executed"},
		{FX, Call{Name: "write_file", Evidence: FileCreated}, "file.created"},
		{FX, Call{Name: "edit", Evidence: FileModified, Failed: true}, "file.modified"},
		{FX, Call{Name: "read", Evidence: FileRead}, "file.read"},
		{FX, Call{Name: "read", Failed: true}, "tool.failed"},

		{Hermes, Call{Name: "terminal"}, "command.executed"},
		{Hermes, Call{Name: "read_file"}, "file.read"},
		{Hermes, Call{Name: "write_file"}, "file.created"},
		{Hermes, Call{Name: "edit_file"}, "file.modified"},
		{Hermes, Call{Name: "unknown"}, "tool.completed"},
		{Hermes, Call{Name: "unknown", Failed: true}, "tool.failed"},
		{Hermes, Call{Name: "run", Command: true}, "command.executed"},
		{Hermes, Call{Name: "mcp__server__bash"}, "mcp.tool_invoked"},
		{Hermes, Call{Name: "mcp__linear__read_document", Command: true}, "mcp.tool_invoked"},
		{Hermes, Call{Name: "mcp_github"}, "mcp.tool_invoked"},

		{OpenClaw, Call{Name: "github__create_issue"}, "mcp.tool_invoked"},
		{OpenClaw, Call{Name: "mcp__openclaw__automations"}, "mcp.tool_invoked"},
		{OpenClaw, Call{Name: "exec"}, "command.executed"},
		{OpenClaw, Call{Name: "bash"}, "command.executed"},
		{OpenClaw, Call{Name: "ls"}, "file.read"},
		{OpenClaw, Call{Name: "read_file"}, "tool.completed"},
		{OpenClaw, Call{Name: "write"}, "file.created"},
		{OpenClaw, Call{Name: "apply_patch"}, "file.modified"},
		{OpenClaw, Call{Name: "browser", Failed: true}, "tool.failed"},

		{OpenCode, Call{Name: "github_mcp_call"}, "mcp.tool_invoked"},
		{OpenCode, Call{Name: "bash"}, "command.executed"},
		{OpenCode, Call{Name: "powershell"}, "command.executed"},
		{OpenCode, Call{Name: "glob"}, "file.read"},
		{OpenCode, Call{Name: "write"}, "file.created"},
		{OpenCode, Call{Name: "multiedit"}, "file.modified"},
		{OpenCode, Call{Name: "applypatch"}, "file.modified"},
		{OpenCode, Call{Name: "todowrite", Failed: true}, "tool.failed"},
		{OpenCode, Call{Name: "todowrite"}, "tool.completed"},

		{Harness2, Call{Name: "Read"}, "file.read"},
		{Harness2, Call{Name: "edit"}, "file.modified"},
		{Harness2, Call{Name: "webfetch", Failed: true}, "tool.failed"},
	} {
		if got := tc.table.Classify(tc.call).Action; got != tc.action {
			t.Errorf("%s %+v: action = %q, want %q", tc.table.Runtime, tc.call, got, tc.action)
		}
	}
}

func TestClassifyNamesTheRuntimeAndRaisesOnlyFailures(t *testing.T) {
	failed := Hermes.Classify(Call{Name: "unknown", Failed: true})
	if failed.Message != "Hermes tool failed" || failed.Severity != schema.SeverityHigh || failed.Category != "tool" {
		t.Fatalf("failed = %+v", failed)
	}
	command := Harness2.Classify(Call{Name: "bash", Failed: true})
	if command.Message != "Harness² executor command executed" || command.Severity != schema.SeverityInfo || command.Category != "command" {
		t.Fatalf("command = %+v", command)
	}
}
