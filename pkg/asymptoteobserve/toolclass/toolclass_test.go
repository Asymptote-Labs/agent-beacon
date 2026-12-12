package toolclass

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"testing"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// Each runtime's cases are the calls its hook and its collector used to sort, one or more per
// branch of the classifiers the table replaced, so a change to a shared rule shows which runtime it
// moved. Tool-level failures are checked once below; executed failures are checked separately.
func TestClassifyKeepsEveryRuntimesClassification(t *testing.T) {
	for _, tc := range []struct {
		table Table
		call  Call
		kind  Kind
	}{
		{Claude, Call{Name: "mcp__github__list_issues"}, MCP},
		{Claude, Call{Name: "Bash"}, Command},
		{Claude, Call{Name: "PowerShell"}, Command},
		{Claude, Call{Name: "KillShell"}, Tool},
		{Claude, Call{Name: "ReadMcpResourceTool"}, Tool},
		{Claude, Call{Name: "Read", Path: true}, FileRead},
		// Claude Code's default OTLP export carries no tool input: the name alone is a file read.
		{Claude, Call{Name: "Read"}, FileRead},
		{Claude, Call{Name: "NotebookEdit"}, FileModified},
		{Claude, Call{Name: "Write", Path: true}, FileCreated},
		{Claude, Call{Name: "Write", Path: true, Result: map[string]any{"type": "update"}}, FileModified},
		{Claude, Call{Name: "Write", Path: true, Result: map[string]any{"type": "create"}}, FileCreated},
		{Claude, Call{Name: "NotebookEdit", Path: true}, FileModified},
		{Claude, Call{Name: "Grep", Path: true}, Tool},

		{Cline, Call{Name: "list_files"}, FileRead},
		{Cline, Call{Name: "search_files"}, FileRead},
		{Cline, Call{Name: "use_mcp_tool"}, MCP},
		{Cline, Call{Name: "access_mcp_resource"}, MCP},
		{Cline, Call{Name: "execute_command"}, Command},
		{Cline, Call{Name: "read_file"}, FileRead},
		{Cline, Call{Name: "thread_dump"}, Tool},
		{Cline, Call{Name: "write_to_file"}, FileCreated},
		{Cline, Call{Name: "replace_in_file"}, FileModified},
		{Cline, Call{Name: "attempt_completion"}, Tool},

		{Copilot, Call{Name: "mcp__github__list_issues"}, MCP},
		{Copilot, Call{Name: "bash"}, Command},
		{Copilot, Call{Name: "view"}, FileRead},
		{Copilot, Call{Name: "create"}, FileCreated},
		{Copilot, Call{Name: "str_replace_editor"}, FileModified},
		{Copilot, Call{Name: "read_bash"}, Tool},
		{Copilot, Call{Name: "powershell"}, Command},
		{Copilot, Call{Name: "run_in_terminal"}, Command},
		{Copilot, Call{Name: "copilot_runInTerminal"}, Command},
		{Copilot, Call{Name: "copilot_readFile"}, FileRead},
		{Copilot, Call{Name: "copilot_listDirectory"}, FileRead},

		// The Gemini CLI lineage's mcp_<server>_<tool>, beside the shared spelling.
		{Generic, Call{Name: "mcp_github_create_issue"}, MCP},
		{Qwen, Call{Name: "mcp_github_create_issue"}, MCP},
		{Qwen, Call{Name: "mcp__notion__edit"}, MCP},

		{Cursor, Call{Name: "mcp_linear_get"}, MCP},
		{Cursor, Call{Name: "server__tool"}, MCP},
		{Cursor, Call{Name: "MCP:search"}, MCP},
		{Cursor, Call{Name: "run_terminal_cmd"}, Command},
		{Cursor, Call{Name: "anything", Command: true}, Command},
		{Cursor, Call{Name: "read_file", Path: true}, FileRead},
		{Cursor, Call{Name: "read_file"}, Tool},
		{Cursor, Call{Name: "write", Path: true}, FileCreated},
		{Cursor, Call{Name: "edit_file", Path: true}, FileModified},
		{Cursor, Call{Name: "delete_file", Path: true}, FileDeleted},
		{Cursor, Call{Name: "todo", Path: true}, Tool},

		{DeepSeek, Call{Name: "mcp__fs__read"}, MCP},
		{DeepSeek, Call{Name: "bash"}, Command},
		{DeepSeek, Call{Name: "terminal_send"}, Command},
		{DeepSeek, Call{Name: "read"}, FileRead},
		{DeepSeek, Call{Name: "write"}, FileCreated},
		{DeepSeek, Call{Name: "str_replace_editor", Args: map[string]any{"command": "view"}}, FileRead},
		{DeepSeek, Call{Name: "str_replace_editor", Args: map[string]any{"command": "insert"}}, FileModified},
		{DeepSeek, Call{Name: "str_replace_editor"}, FileCreated},
		{DeepSeek, Call{Name: "read_mcp_resource"}, Tool},
		{DeepSeek, Call{Name: "unknown_tool"}, Tool},

		{Devin, Call{Name: "mcp__linear__get"}, MCP},
		{Devin, Call{Name: "mcp_call_tool"}, MCP},
		{Devin, Call{Name: "get_output", Command: false, Result: map[string]any{"kind": "execute"}}, Tool},
		{Devin, Call{Name: "exec", Command: true}, Command},
		{Devin, Call{Name: "view", Result: map[string]any{"kind": "read"}}, FileRead},
		{Devin, Call{Name: "write"}, FileModified},

		{Factory, Call{Name: "Execute"}, Command},
		{Factory, Call{Name: "Create"}, FileCreated},
		{Factory, Call{Name: "MultiEdit"}, FileModified},
		{Factory, Call{Name: "LS"}, FileRead},
		{Factory, Call{Name: "TodoWrite"}, Tool},

		{FX, Call{Name: "mcp_github_list_issues"}, MCP},
		{FX, Call{Name: "mcp_search_tools"}, Tool},
		{FX, Call{Name: "run_command"}, Command},
		{FX, Call{Name: "write_file", Evidence: FileCreated}, FileCreated},
		{FX, Call{Name: "move", Evidence: FileRenamed}, FileRenamed},
		{FX, Call{Name: "read"}, Tool},

		{Grok, Call{Name: "run_terminal_command"}, Command},
		{Grok, Call{Name: "list_dir"}, FileRead},
		{Grok, Call{Name: "grep"}, FileRead},
		{Grok, Call{Name: "write_file"}, FileCreated},
		{Grok, Call{Name: "search_replace"}, FileModified},
		{Grok, Call{Name: "mcp__x__y"}, MCP},

		{Antigravity, Call{Name: "run_command"}, Command},
		{Antigravity, Call{Name: "view_file"}, FileRead},
		{Antigravity, Call{Name: "write_to_file"}, FileCreated},
		{Antigravity, Call{Name: "multi_replace_file_content"}, FileModified},
		{Antigravity, Call{Name: "some_mcp_tool"}, MCP},
		{Antigravity, Call{Name: "browser"}, Tool},

		{Hermes, Call{Name: "terminal"}, Command},
		{Hermes, Call{Name: "read_file"}, FileRead},
		{Hermes, Call{Name: "search_files"}, FileRead},
		{Hermes, Call{Name: "web_search"}, Tool},
		{Hermes, Call{Name: "session_search"}, Tool},
		{Hermes, Call{Name: "skills_list"}, Tool},
		{Hermes, Call{Name: "write_file"}, FileCreated},
		{Hermes, Call{Name: "patch"}, FileModified},
		{Hermes, Call{Name: "run", Command: true}, Command},
		{Hermes, Call{Name: "mcp__linear__read_document", Command: true}, MCP},
		{Hermes, Call{Name: "mcp_github"}, MCP},

		{OpenClaw, Call{Name: "github__create_issue"}, MCP},
		{OpenClaw, Call{Name: "exec"}, Command},
		{OpenClaw, Call{Name: "ls"}, FileRead},
		{OpenClaw, Call{Name: "read_file"}, Tool},
		{OpenClaw, Call{Name: "write"}, FileCreated},
		{OpenClaw, Call{Name: "apply_patch"}, FileModified},

		{OpenCode, Call{Name: "github_mcp_call"}, MCP},
		{OpenCode, Call{Name: "powershell"}, Command},
		{OpenCode, Call{Name: "glob"}, FileRead},
		{OpenCode, Call{Name: "list"}, FileRead},
		{OpenCode, Call{Name: "write"}, FileCreated},
		{OpenCode, Call{Name: "applypatch"}, FileModified},
		{OpenCode, Call{Name: "todowrite"}, Tool},
		{Harness2, Call{Name: "Read"}, FileRead},

		{Harness2Codex, Call{Name: "command_execution"}, Command},
		{Harness2Codex, Call{Name: "mcp_tool_call"}, MCP},
		{Harness2Codex, Call{Name: "file_change", Args: map[string]any{"kind": "add"}}, FileCreated},
		{Harness2Codex, Call{Name: "file_change", Args: map[string]any{"kind": "delete"}}, FileDeleted},
		{Harness2Codex, Call{Name: "file_change"}, FileModified},

		{Auggie, Call{Name: "launch_process"}, Command},
		{Auggie, Call{Name: "read-file"}, FileRead},
		{Auggie, Call{Name: "write"}, FileCreated},
		{Auggie, Call{Name: "web-search"}, Tool},
		{Auggie, Call{Name: "search_github", Evidence: MCP}, MCP},

		{Cortex, Call{Name: "mcp__snow__query"}, MCP},
		{Cortex, Call{Name: "Glob"}, FileRead},
		{Cortex, Call{Name: "NotebookEdit"}, Tool},
		{Cortex, Call{Name: "sql_execute"}, Tool},

		{Junie, Call{Name: "apply_patch"}, FileModified},
		{Junie, Call{Name: "powershell"}, Command},
		{Junie, Call{Name: "mcp_ijembedded_xdebug_run"}, MCP},
		{Junie, Call{Name: "ExitPlanMode"}, Tool},

		{Kimi, Call{Name: "Write"}, FileCreated},
		{Kimi, Call{Name: "Write", Args: map[string]any{"mode": "append"}}, FileModified},
		{Kimi, Call{Name: "CronCreate"}, Tool},
		{Kimi, Call{Name: "mcp__files__read"}, MCP},

		{Kiro, Call{Name: "@postgres/query"}, MCP},
		{Kiro, Call{Name: "@builtin"}, Tool},
		{Kiro, Call{Name: "execute_bash"}, Command},
		{Kiro, Call{Name: "fs_write", Args: map[string]any{"command": "str_replace"}}, FileModified},
		{Kiro, Call{Name: "fs_write", Args: map[string]any{"command": "delete"}}, FileDeleted},
		{Kiro, Call{Name: "fs_write"}, FileCreated},
		{Kiro, Call{Name: "delete_file"}, FileDeleted},
		{Kiro, Call{Name: "use_aws"}, Tool},

		{Qwen, Call{Name: "run_shell_command"}, Command},
		{Qwen, Call{Name: "search_file_content"}, FileRead},
		{Qwen, Call{Name: "write_file"}, FileCreated},
		{Qwen, Call{Name: "replace"}, FileModified},
		{Qwen, Call{Name: "web_fetch"}, Tool},

		{Amp, Call{Name: "Bash"}, Command},
		{Amp, Call{Name: "create_file"}, FileCreated},
		{Amp, Call{Name: "delete_file"}, FileDeleted},
		{Amp, Call{Name: "shell_command_status"}, Tool},
		{Amp, Call{Name: "plugin_tool", Evidence: MCP}, MCP},

		{Goose, Call{Name: "shell"}, Command},
		{Goose, Call{Name: "developer__shell"}, Command},
		{Goose, Call{Name: "developer.write"}, FileCreated},
		{Goose, Call{Name: "github__create_issue"}, MCP},
		{Goose, Call{Name: "read_image", Args: map[string]any{"source": "/tmp/a.png"}}, FileRead},
		{Goose, Call{Name: "read_image", Args: map[string]any{"source": "https://x/a.png"}}, Tool},
		{Goose, Call{Name: "tree"}, FileRead},

		{OpenHands, Call{Name: "edit", Result: map[string]any{"kind": "MCPToolObservation"}}, MCP},
		{OpenHands, Call{Name: "file_editor", Args: map[string]any{"command": "view"}}, FileRead},
		{OpenHands, Call{Name: "file_editor", Result: map[string]any{"command": "create"}}, FileCreated},
		{OpenHands, Call{Name: "file_editor"}, Tool},
		{OpenHands, Call{Name: "terminal"}, Command},
		{OpenHands, Call{Name: "write_file"}, FileCreated},
	} {
		if got := tc.table.Classify(tc.call).Kind; got != tc.kind {
			t.Errorf("%s %+v: kind = %d, want %d", tc.table.Runtime, tc.call, got, tc.kind)
		}
	}
}

// A failure outranks every name rule, on every table, and keeps the kind the call was.
func TestClassifyFailureOutranksTheName(t *testing.T) {
	for _, tc := range []struct {
		table Table
		call  Call
		kind  Kind
	}{
		{Claude, Call{Name: "Edit", Path: true, Failed: true}, FileModified},
		{OpenCode, Call{Name: "bash", Failed: true}, Command},
		{Cline, Call{Name: "execute_command", Failed: true}, Command},
		{FX, Call{Name: "run_command", Failed: true}, Command},
		{DeepSeek, Call{Name: "mcp__fs__read", Failed: true}, MCP},
		{Cursor, Call{Name: "todo", Path: true, Failed: true}, Tool},
	} {
		class := tc.table.Classify(tc.call)
		if class.Action != "tool.failed" || class.Category != "tool" || class.Severity != asymptoteobserve.SeverityHigh || class.Kind != tc.kind || !class.Failed {
			t.Errorf("%s %+v = %+v, want tool.failed/tool/high keeping kind %d", tc.table.Runtime, tc.call, class, tc.kind)
		}
		if want := tc.table.Runtime + " tool failed"; class.Message != want {
			t.Errorf("%s %+v: message = %q, want %q", tc.table.Runtime, tc.call, class.Message, want)
		}
	}
}

func TestOutcomeSeparatesExecutedCommandsFromToolFailures(t *testing.T) {
	zero, one, two, oneThirty := 0, 1, 2, 130
	for _, tc := range []struct {
		name      string
		kind      Kind
		failed    bool
		exitCode  *int
		errorType string
		action    string
		executed  bool
	}{
		{"missing exit code", Command, true, nil, "tool_error", "tool.failed", false},
		{"exit zero with is_error", Command, true, &zero, "tool_error", "tool.failed", false},
		{"rejected with exit present", Command, true, &one, "rejected", "tool.failed", false},
		{"hook deny with exit present", Command, true, &one, "deny", "tool.failed", false},
		{"blocked with exit present", Command, true, &one, "blocked", "tool.failed", false},
		{"declined with exit present", Command, true, &one, "declined", "tool.failed", false},
		{"permission denied with exit present", Command, true, &two, "permission_denied", "tool.failed", false},
		{"aborted with signal-style exit", Command, true, &oneThirty, "aborted", "tool.failed", false},
		{"non-shell failure", Tool, true, &one, "tool_error", "tool.failed", false},
		{"MCP failure", MCP, true, &one, "tool_error", "tool.failed", false},
		{"bash nonzero", Command, true, &one, "tool_error", "command.executed", true},
		{"PowerShell nonzero", Command, true, &two, "", "command.executed", true},
		{"exit evidence without failure flag", Command, false, &one, "", "command.executed", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			class := Claude.Outcome(tc.kind, tc.failed, tc.exitCode, tc.errorType)
			if class.Action != tc.action || class.Executed != tc.executed {
				t.Fatalf("class = %+v, want action %s executed %t", class, tc.action, tc.executed)
			}
			if tc.executed && (!class.Failed || class.Severity != asymptoteobserve.SeverityHigh || class.ErrorType != "tool_error") {
				t.Fatalf("executed failure = %+v, want failed/high/tool_error", class)
			}
			if !tc.executed && tc.failed && class.ErrorType != tc.errorType {
				t.Fatalf("tool-level failure type = %q, want %q", class.ErrorType, tc.errorType)
			}
			if !tc.failed && tc.exitCode == nil && (class.Failed || class.ErrorType != "" || class.Severity != asymptoteobserve.SeverityInfo) {
				t.Fatalf("runtime success = %+v, want unchanged info-severity base class", class)
			}
		})
	}
}

func TestClaudeBashFailureRequiresTheRuntimeMarker(t *testing.T) {
	for name, tc := range map[string]struct {
		text       string
		code       int
		output     string
		recognized bool
	}{
		"runtime marker":    {"Exit code 7\nfailed\n", 7, "failed\n", true},
		"no output line":    {"Exit code 7", 7, "", true},
		"not first line":    {"failed\nExit code 7", 0, "", false},
		"permission denial": {"Permission denied by user", 0, "", false},
		"malformed code":    {"Exit code nope\nfailed", 0, "", false},
	} {
		t.Run(name, func(t *testing.T) {
			code, output, ok := ClaudeBashFailure(tc.text)
			if code != tc.code || output != tc.output || ok != tc.recognized {
				t.Fatalf("ClaudeBashFailure(%q) = %d, %q, %t; want %d, %q, %t", tc.text, code, output, ok, tc.code, tc.output, tc.recognized)
			}
		})
	}
}

func TestFailureTypeUsesExplicitTypeBeforeFailureText(t *testing.T) {
	for _, tc := range []struct {
		name, explicit, text, want string
	}{
		{"explicit type", "failed_to_spawn", "permission denied", "failed_to_spawn"},
		{"permission denial", "", "Permission denied by user", "permission_denied"},
		{"denied label", "", "Denied", "denied"},
		{"canceled label", "", "Canceled", "canceled"},
		{"cancelled label", "", "Cancelled", "cancelled"},
		{"aborted", "", "Aborted", "aborted"},
		{"unrunnable", "", "command is unrunnable", "unrunnable"},
		{"failed to spawn", "", "Failed to spawn shell", "unrunnable"},
		{"generic", "", "ordinary failure", "tool_error"},
		{"ordinary permission error", "", "open /root/x: permission denied", "tool_error"},
		{"promise rejection", "", "Promise rejected", "tool_error"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := FailureType(Command, tc.explicit, tc.text); got != tc.want {
				t.Fatalf("FailureType(Command, %q, %q) = %q, want %q", tc.explicit, tc.text, got, tc.want)
			}
		})
	}
	if got := FailureType(FileRead, "", "Permission denied by user"); got != "tool_error" {
		t.Fatalf("FailureType(FileRead, denial text) = %q, want tool_error", got)
	}
}

func TestFailureDecisionAcceptsOnlyDenials(t *testing.T) {
	for value, want := range map[string]string{
		"deny": "denied", "REJECTED": "rejected", "block": "blocked", "declined": "declined",
		"approve": "", "allow": "", "ask": "", "true": "",
	} {
		if got := FailureDecision(value); got != want {
			t.Errorf("FailureDecision(%q) = %q, want %q", value, got, want)
		}
	}
}

func TestInterruptedFailureCanKeepATrustedExit(t *testing.T) {
	for value, want := range map[string]bool{
		"cancelled": true, "aborted": true, "interrupted_by_user": true,
		"rejected": false, "permission_denied": false, "failed_to_spawn": false,
	} {
		if got := InterruptedFailure(value); got != want {
			t.Errorf("InterruptedFailure(%q) = %t, want %t", value, got, want)
		}
	}
}

// The action and the operation come from one kind, so they cannot disagree (a whole-file write is
// file.created with operation create, never file.modified with create).
func TestKindActionAndOperationAgree(t *testing.T) {
	for kind, want := range map[Kind][2]string{
		FileRead:     {"file.read", "read"},
		FileCreated:  {"file.created", "create"},
		FileModified: {"file.modified", "modify"},
		FileDeleted:  {"file.modified", "delete"},
		FileRenamed:  {"file.modified", "rename"},
		FileCopied:   {"file.modified", "copy"},
		Command:      {"command.executed", ""},
		MCP:          {"mcp.tool_invoked", ""},
		Tool:         {"tool.completed", ""},
	} {
		if kind.Action() != want[0] || kind.FileOperation() != want[1] {
			t.Errorf("kind %d = %s/%s, want %s/%s", kind, kind.Action(), kind.FileOperation(), want[0], want[1])
		}
		if kind.WritesFile() != (want[1] != "" && want[1] != "read") {
			t.Errorf("kind %d WritesFile = %v", kind, kind.WritesFile())
		}
	}
}

func TestClassMCPSplitsByTheRuntimesGrammar(t *testing.T) {
	for _, tc := range []struct {
		table        Table
		name         string
		server, tool string
	}{
		{Hermes, "mcp__github__create_issue", "github", "create_issue"},
		{Hermes, "mcp_github", "", "mcp_github"},
		{Cursor, "MCP:search", "", "search"},
		{OpenClaw, "github__create_issue", "github", "create_issue"},
		{Kiro, "@postgres/query/v2", "postgres", "query/v2"},
		{Goose, "GitHub__create_issue", "github", "create_issue"},
		{Claude, "mcp__beacon_managed_beacon_lookup", "", "mcp__beacon_managed_beacon_lookup"},
	} {
		mcp := tc.table.Classify(Call{Name: tc.name}).MCP(tc.name)
		if mcp == nil || mcp.Server != tc.server || mcp.Tool != tc.tool {
			t.Errorf("%s %q: mcp = %+v, want %s/%s", tc.table.Runtime, tc.name, mcp, tc.server, tc.tool)
		}
	}
	if mcp := Claude.Classify(Call{Name: "Bash"}).MCP("Bash"); mcp != nil {
		t.Fatalf("a command got an mcp block: %+v", mcp)
	}
}

var updateFixtures = flag.Bool("update", false, "rewrite the fixtures this package owns")

// openCodeMutatingFixture is the OpenCode table's answer to "does this tool change a file", which
// the OpenCode plugin must give too before Beacon sees the call: it suppresses a session.diff entry
// the tool already reported. The plugin's test reads the same file, so a rule changed on one side
// fails here or there rather than double-recording or dropping a change.
type openCodeMutatingFixture struct {
	Comment string                 `json:"comment"`
	Exact   []string               `json:"exact"`
	Tokens  []string               `json:"tokens"`
	Cases   []openCodeMutatingCase `json:"cases"`
}

type openCodeMutatingCase struct {
	Tool     string `json:"tool"`
	Mutating bool   `json:"mutating"`
}

var openCodeFixtureTools = []string{
	"edit", "write", "patch", "create", "applypatch", "multiedit", "apply_patch", "file_write",
	"read", "list", "grep", "glob", "bash", "todowrite", "webfetch", "mcp_edit", "github_mcp_write",
	"thread_create_view",
}

func TestOpenCodeMutatingToolsFixture(t *testing.T) {
	exact, tokens := OpenCode.MutatingNames()
	want := openCodeMutatingFixture{
		Comment: "Written by pkg/asymptoteobserve/toolclass (go test ./toolclass -run OpenCodeMutating -update) from toolclass.OpenCode. A tool changes a file when no earlier rule claims it (mcp token, shell, read verbs) and its whole name is in exact or one of its [a-z0-9] runs is in tokens; cases are the table's answers.",
		Exact:   exact,
		Tokens:  tokens,
	}
	for _, tool := range openCodeFixtureTools {
		want.Cases = append(want.Cases, openCodeMutatingCase{Tool: tool, Mutating: OpenCode.Classify(Call{Name: tool}).Kind.WritesFile()})
	}
	data, err := json.MarshalIndent(want, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	data = append(data, '\n')
	path := filepath.Join("..", "..", "..", "plugins", "shared", "testdata", "opencode-mutating-tools.json")
	if *updateFixtures {
		if err := os.WriteFile(path, data, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run go test ./toolclass -run OpenCodeMutating -update)", err)
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("%s is not toolclass.OpenCode's answer; run go test ./toolclass -run OpenCodeMutating -update and update the plugin", path)
	}
}
