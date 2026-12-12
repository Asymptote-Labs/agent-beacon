package toolclass

import (
	"slices"
	"strings"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// The tables below are one per runtime, each covering every path that records the runtime's tool
// calls: its hook adapter and its session store alike. Two conventions run through all of them.
//
// A tool that writes a whole file is FileCreated -- its own description, in every runtime that
// has one, is "create a file (or overwrite it)" -- unless the runtime's record says the file
// existed (Claude Code's result type, Kimi Code's append mode, Devin's own edit kind). A tool that
// changes part of a file is FileModified.
//
// A search or listing tool that names the file or directory it searched is FileRead: a search did
// happen, and that path is what it touched.

// genericRules are what the hook adapter's shared classifier decides for a name a runtime's own
// table does not know: the shared MCP and shell predicates, then the read verb and Claude Code's
// file tools, the convention most runtimes copied. A table whose runtime ships tools this build has
// not seen ends with them. A name with "mcp" anywhere in it is MCP: the Gemini CLI lineage names an
// MCP tool mcp_<server>_<tool>, which no shared spelling covers, and other runtimes their own way.
var genericRules = []Rule{
	{Kind: MCP, Name: asymptoteobserve.IsMCPToolName},
	{Kind: MCP, Contains: []string{"mcp"}},
	{Kind: Command, Name: asymptoteobserve.IsShellCommandTool},
	{Kind: FileRead, Contains: []string{"read"}},
	{Kind: FileCreated, Exact: []string{"write"}},
	{Kind: FileModified, Exact: []string{"edit", "multiedit"}},
}

// withGeneric is rules followed by genericRules.
func withGeneric(rules ...Rule) []Rule {
	return append(slices.Clip(rules), genericRules...)
}

// Generic is the table for a runtime with none of its own. Its messages name no runtime.
var Generic = Table{Rules: genericRules}

// Claude is Claude Code. Its built-in file tools have fixed names, so the name alone says what a
// call did: Claude Code's default OTLP export carries no tool input, and a Read there is still a
// read of a file it does not name. A mapper fills file.path only when it has one. A Write's result
// says whether it created the file or replaced one (`type`: create or update), which the hook reads
// from tool_response and the collector from the transcript's toolUseResult. Glob, Grep and LS are
// search tools that are recorded as the tools they are.
var Claude = Table{Runtime: "Claude Code", Evidence: claudeEvidence, Rules: []Rule{
	{Kind: MCP, Name: asymptoteobserve.IsMCPToolName},
	{Kind: Command, Name: asymptoteobserve.IsShellCommandTool},
	{FromEvidence: true},
	{Kind: FileRead, Exact: []string{"read", "notebookread"}},
	{Kind: FileCreated, Exact: []string{"write"}},
	{Kind: FileModified, Exact: []string{"edit", "multiedit", "notebookedit"}},
}}

func claudeEvidence(c Call) Kind {
	if !strings.EqualFold(strings.TrimSpace(c.Name), "write") {
		return None
	}
	switch c.Result["type"] {
	case "create":
		return FileCreated
	case "update":
		return FileModified
	}
	return None
}

// Cline names its file tools by verb, with a few listing tools that read without saying so, and
// reaches MCP through use_mcp_tool and access_mcp_resource. Its names are matched by token, so a
// tool a plugin registers is classified by the same verbs.
var Cline = Table{Runtime: "Cline", Rules: []Rule{
	{Kind: FileRead, Exact: []string{"list_files", "search_files", "list_code_definition_names"}},
	{Kind: MCP, Tokens: []string{"mcp"}},
	{Kind: Command, Tokens: []string{"command", "commands", "bash", "shell", "terminal"}},
	{Kind: FileRead, Tokens: []string{"read", "view", "list"}},
	{Kind: FileCreated, Tokens: []string{"write", "create"}},
	{Kind: FileModified, Tokens: []string{"edit", "replace", "patch"}},
}}

// Copilot is GitHub Copilot CLI, whose built-in tools have fixed names and whose MCP tools follow
// the shared mcp__<server>__<tool> convention. Copilot CLI edits through apply_patch on GPT models.
// VS Code also runs the hooks Copilot CLI's config installs (~/.copilot/hooks, .github/hooks), so a
// hook on this table also sees VS Code Copilot Chat's internal tool ids (copilot_createFile,
// copilot_insertEdit, ...); they are listed here so that hook keeps their diffs. Its shell is bash,
// or powershell on Windows, and VS Code's is run_in_terminal (copilot_runInTerminal inside), so a
// command is any shared shell tool. A name with "read" in it is not a read: read_bash reads the
// output of a shell Copilot left running.
var Copilot = Table{Runtime: "GitHub Copilot CLI", Rules: []Rule{
	{Kind: MCP, Name: asymptoteobserve.IsMCPToolName},
	{Kind: Command, Name: asymptoteobserve.IsShellCommandTool},
	{Kind: Command, Exact: []string{"copilot_runinterminal"}},
	{Kind: FileRead, Exact: []string{
		"view", "read", "read_file", "glob", "rg", "grep", "search",
		"copilot_readfile", "copilot_listdirectory",
	}},
	{Kind: FileCreated, Exact: []string{"create", "write", "create_file", "copilot_createfile"}},
	{Kind: FileModified, Exact: []string{
		"edit", "str_replace_editor", "replace", "patch", "apply_patch",
		"copilot_insertedit", "copilot_applypatch", "copilot_replacestring", "copilot_multireplacestring",
	}},
}}

// Cursor's tool names are free-form, so a file verb in one counts only when the call carries the
// path it acted on. Its MCP tools are named mcp_<server>... or <server>__<tool>, and its hooks
// spell one MCP:<tool>.
var Cursor = Table{Runtime: "Cursor", Rules: []Rule{
	{Kind: MCP, Name: asymptoteobserve.IsMCPToolName, Prefixes: []string{"mcp_"}, Contains: []string{"__"}},
	{Kind: Command, IfCommand: true},
	{Kind: Command, Contains: []string{"terminal", "command", "bash", "shell"}},
	{Kind: FileRead, IfPath: true, Contains: []string{"read", "grep", "search", "list"}},
	{Kind: FileCreated, IfPath: true, Contains: []string{"write", "create"}},
	{Kind: FileDeleted, IfPath: true, Contains: []string{"delete"}},
	{Kind: FileModified, IfPath: true, Contains: []string{"edit", "apply"}},
}}

// DeepSeek is DeepSeek Harness, whose catalog (DeepSeekToolKind) decides every tool it ships; a
// name it does not know is a tool, not a guess from its spelling.
var DeepSeek = Table{Runtime: "DeepSeek", Evidence: deepSeekEvidence, Rules: []Rule{
	{Kind: MCP, Name: asymptoteobserve.IsMCPToolName},
	{FromEvidence: true},
}}

// Devin is Devin CLI. A call whose arguments carry a command is one -- the execute-kind tools that
// carry none (get_output and friends) are not, by name or kind alone -- its result metadata names
// the kind of a file call (read or edit), and Devin files a write as an edit.
var Devin = Table{Runtime: "Devin CLI", Evidence: devinEvidence, Rules: []Rule{
	{Kind: MCP, Name: asymptoteobserve.IsMCPToolName, Exact: []string{"mcp_call_tool"}},
	{Kind: Command, IfCommand: true},
	{FromEvidence: true},
	{Kind: FileRead, Exact: []string{"read", "grep", "glob", "find_file_by_name", "notebook_read"}},
	{Kind: FileModified, Exact: []string{"edit", "write", "notebook_edit", "apply_patch"}},
}}

func devinEvidence(c Call) Kind {
	kind, _ := c.Result["kind"].(string)
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "read":
		return FileRead
	case "edit":
		return FileModified
	}
	return None
}

// Factory is Factory Droid, whose shell tool is Execute and whose file tools have fixed names.
var Factory = Table{Runtime: "Factory Droid", Rules: []Rule{
	{Kind: MCP, Name: asymptoteobserve.IsMCPToolName},
	{Kind: Command, Exact: []string{"execute"}, Name: asymptoteobserve.IsShellCommandTool},
	{Kind: FileRead, Exact: []string{"read", "ls", "grep", "glob"}},
	{Kind: FileCreated, Exact: []string{"create", "write"}},
	{Kind: FileModified, Exact: []string{"edit", "multiedit", "applypatch"}},
}}

// FX is Vercel's fx, which names a tool it imported from an MCP server mcp_<server>_<tool>,
// sanitizing anything outside [A-Za-z0-9_-] to an underscore, truncating to 64 bytes and appending
// _2 on a collision. The prefix is reliable; the server is not recoverable from it, which is why
// fx's events carry mcp.tool and leave mcp.server unset. fx's own MCP control tools share the prefix
// without calling a server -- they search the catalog, select a tool and report server features --
// so they are excluded by name. run_command is its foreground command tool and terminal the durable
// session form for servers and watchers. What a file tool did is evidence: fx records the files a
// call committed and the file actions it took.
var FX = Table{Runtime: "fx", Rules: []Rule{
	{Kind: MCP, Prefixes: []string{"mcp_"}, Except: []string{"mcp_search_tools", "mcp_select_tool", "mcp_features"}},
	{Kind: Command, Exact: []string{"run_command", "terminal"}},
	{FromEvidence: true},
}}

// Grok is Grok Build, whose built-in tools have fixed names.
var Grok = Table{Runtime: "Grok", Rules: []Rule{
	{Kind: MCP, Name: asymptoteobserve.IsMCPToolName},
	{Kind: Command, Exact: []string{"run_terminal_command"}},
	{Kind: FileRead, Exact: []string{"read_file", "list_dir", "grep"}},
	{Kind: FileCreated, Exact: []string{"write_file"}},
	{Kind: FileModified, Exact: []string{"search_replace"}},
}}

// Antigravity is Antigravity CLI. The named tools are its documented ones
// (https://antigravity.google/docs/hooks/) plus edit_file, write_file and apply_patch, which earlier
// releases used; a name it does not know is classified by substring.
var Antigravity = Table{Runtime: "Antigravity CLI", Rules: []Rule{
	{Kind: Command, Exact: []string{"run_command"}},
	{Kind: FileRead, Exact: []string{"view_file", "list_dir", "grep_search", "find_by_name"}},
	{Kind: FileCreated, Exact: []string{"write_to_file", "write_file"}},
	{Kind: FileModified, Exact: []string{"replace_file_content", "multi_replace_file_content", "edit_file", "apply_patch"}},
	{Kind: MCP, Contains: []string{"mcp"}},
	{Kind: Command, Contains: []string{"shell", "terminal", "command"}},
	{Kind: FileRead, Contains: []string{"read"}},
	{Kind: FileCreated, Contains: []string{"write", "create"}},
	{Kind: FileModified, Contains: []string{"edit", "patch"}},
}}

// Hermes reaches MCP tools under mcp_ and mcp__<server>__<tool> names, and runs a command through
// terminal or any tool whose arguments carry one. Its file tools are read_file, write_file, patch
// and search_files; web_search, session_search and skills_list search or list no file.
var Hermes = Table{Runtime: "Hermes", Rules: []Rule{
	{Kind: MCP, Name: asymptoteobserve.IsMCPToolName, Contains: []string{"__"}, Prefixes: []string{"mcp_"}},
	{Kind: Command, Exact: []string{"terminal"}, Contains: []string{"shell", "bash"}},
	{Kind: Command, IfCommand: true},
	{Kind: FileRead, Exact: []string{"search_files"}, Tokens: []string{"read"}},
	{Kind: FileCreated, Tokens: []string{"create", "write"}},
	{Kind: FileModified, Tokens: []string{"edit", "patch", "replace"}},
}}

// OpenClaw names an MCP tool <server>__<tool> (asymptoteobserve.SplitOpenClawMCPToolName) and its
// own tools by fixed short names.
var OpenClaw = Table{Runtime: "OpenClaw", SplitMCP: asymptoteobserve.SplitOpenClawMCPToolName, Rules: []Rule{
	{Kind: MCP, Name: func(name string) bool {
		_, _, ok := asymptoteobserve.SplitOpenClawMCPToolName(name)
		return ok
	}},
	{Kind: Command, Exact: []string{"exec"}, Tokens: []string{"bash", "shell"}},
	{Kind: FileRead, Exact: []string{"read", "grep", "find", "ls"}},
	{Kind: FileCreated, Exact: []string{"write"}},
	{Kind: FileModified, Exact: []string{"edit", "apply_patch"}},
}}

// openCodeRules sort OpenCode's tool names. The Harness² executor runs OpenCode and records its
// tool parts, and OpenCode's plugin decides which session.diff entries a tool already reported, so
// all of them read these rules (the plugin through plugins/shared/testdata/opencode-mutating-tools.json).
var openCodeRules = []Rule{
	{Kind: MCP, Tokens: []string{"mcp"}},
	{Kind: Command, Tokens: []string{"bash", "shell", "terminal"}, Exact: []string{"powershell"}},
	{Kind: FileRead, Tokens: []string{"read", "view", "list", "grep", "glob"}},
	{Kind: FileCreated, Tokens: []string{"write", "create"}},
	{Kind: FileModified, Tokens: []string{"edit", "patch"}, Exact: []string{"applypatch", "multiedit"}},
}

// OpenCode is OpenCode, through its hook plugin and its session store.
var OpenCode = Table{Runtime: "opencode", Rules: openCodeRules}

// Harness2 is the OpenCode executor inside Harness² trajectories.
var Harness2 = Table{Runtime: "Harness² executor", Rules: openCodeRules}

// Harness2Codex is the Codex executor inside Harness² trajectories, whose `exec --json` stream
// states each item's kind rather than naming a tool: Call.Name is the item type, and a file
// change's Args carry its `kind` (add, update or delete).
var Harness2Codex = Table{Runtime: "Harness² executor", Evidence: codexChangeEvidence, Rules: []Rule{
	{Kind: Command, Exact: []string{"command_execution"}},
	{Kind: MCP, Exact: []string{"mcp_tool_call"}},
	{FromEvidence: true},
	{Kind: FileModified, Exact: []string{"file_change"}},
}}

func codexChangeEvidence(c Call) Kind {
	kind, _ := c.Args["kind"].(string)
	switch kind {
	case "add":
		return FileCreated
	case "update":
		return FileModified
	case "delete":
		return FileDeleted
	}
	return None
}

// Auggie's built-in tools have fixed lowercase names, with the pre-1.x spellings a hook matcher can
// still produce. An MCP call says so only on the envelope (is_mcp_tool), which the caller passes as
// evidence: its name is <tool>_<server>, with nothing in it to tell.
var Auggie = Table{Runtime: "Auggie", Rules: withGeneric(
	Rule{FromEvidence: true},
	Rule{Kind: FileRead, Exact: []string{"read", "grep", "find", "ls", "read-file", "read_file", "grep_search", "file-search", "file_search", "find-by-name"}},
	Rule{Kind: FileCreated, Exact: []string{"write", "write-file", "write_file"}},
	Rule{Kind: FileModified, Exact: []string{"edit", "edit-file", "edit_file"}},
	Rule{Kind: Command, Exact: []string{"bash", "launch_process", "terminal"}},
	Rule{Kind: Tool, Exact: []string{
		"codebase-retrieval", "web-fetch", "web-search", "agent", "get-subagent-result", "steer-subagent",
		"session-retrieval", "view-session", "search-untruncated", "view-range-untruncated", "ask-user",
	}},
)}

// Cortex is Cortex Code. Its table is Cortex Code's own rename table in both spellings; a name in
// neither it nor the MCP namespace is a tool, not a guess from its spelling (`sql_execute` runs SQL
// on a Snowflake connection, not a command here).
var Cortex = Table{Runtime: "Cortex Code", Rules: []Rule{
	{Kind: MCP, Name: asymptoteobserve.IsMCPToolName},
	{Kind: FileRead, Exact: []string{"read", "glob", "grep"}},
	{Kind: FileCreated, Exact: []string{"write"}},
	{Kind: FileModified, Exact: []string{"edit"}},
	{Kind: Command, Exact: []string{"bash"}},
}}

// Junie is Junie CLI, whose names are matched case-insensitively. apply_patch can add, update and
// delete several files in one call; the hook records each file with its own operation. Junie names
// an MCP tool mcp_<server>_<tool>, where no split recovers the server (splitJunieMCPToolName).
var Junie = Table{Runtime: "Junie", SplitMCP: splitJunieMCPToolName, Rules: withGeneric(
	Rule{Kind: FileRead, Exact: []string{"read", "grep", "glob"}},
	Rule{Kind: FileCreated, Exact: []string{"write"}},
	Rule{Kind: FileModified, Exact: []string{"edit", "apply_patch"}},
	Rule{Kind: Command, Exact: []string{"bash", "powershell"}},
	Rule{Kind: Tool, Exact: []string{"webfetch", "websearch", "askuserquestion", "agent", "exitplanmode"}},
	Rule{Kind: MCP, Prefixes: []string{"mcp_"}},
)}

// splitJunieMCPToolName reads a Junie MCP tool name. The shared spellings split as everywhere;
// Junie's own mcp_<server>_<tool> has no separator distinct from the underscores a server or tool
// name may hold (mcp_ijembedded_xdebug_control_session), so the server is left blank rather than
// guessed, and the tool is the name after the mcp_ prefix.
func splitJunieMCPToolName(name string) (server, tool string, ok bool) {
	if server, tool, ok := asymptoteobserve.SplitMCPToolName(name); ok {
		return server, tool, true
	}
	trimmed := strings.TrimSpace(name)
	if len(trimmed) <= len("mcp_") || !strings.EqualFold(trimmed[:len("mcp_")], "mcp_") {
		return "", "", false
	}
	return "", trimmed[len("mcp_"):], true
}

// Kimi is Kimi Code. Its table is exhaustive, so `CronCreate`, `TodoList` and the Tower family never
// reach a substring rule; a `Write` whose mode is append changes a file that exists.
var Kimi = Table{Runtime: "Kimi Code", Evidence: kimiEvidence, Rules: withGeneric(
	Rule{FromEvidence: true},
	Rule{Kind: FileRead, Exact: []string{"read", "readmediafile", "glob", "grep"}},
	Rule{Kind: FileCreated, Exact: []string{"write"}},
	Rule{Kind: FileModified, Exact: []string{"edit"}},
	Rule{Kind: Command, Exact: []string{"bash"}},
	Rule{Kind: Tool, Exact: []string{
		"websearch", "fetchurl", "enterplanmode", "exitplanmode", "todolist", "agent", "agentswarm",
		"askuserquestion", "notifyuser", "skill", "tasklist", "taskoutput", "taskstop", "waitfor",
		"croncreate", "cronlist", "crondelete", "creategoal", "getgoal", "updategoal", "setgoalbudget",
		"towerinit", "towermission", "towerplan", "towerspawn", "towersend", "towerinbox", "towerstatus",
		"towerreview", "towerfinding", "towermerge", "towerteardown",
	}},
)}

func kimiEvidence(c Call) Kind {
	if !strings.EqualFold(strings.TrimSpace(c.Name), "write") {
		return None
	}
	if mode, _ := c.Args["mode"].(string); strings.EqualFold(strings.TrimSpace(mode), "append") {
		return FileModified
	}
	return None
}

// Kiro names an MCP tool @<server>/<tool>, and lists its file writes both as one multiplexed
// `write` tool (whose `command` names the editor operation, the Amazon Q Developer CLI shape) and as
// separate tools. aws/use_aws runs the AWS CLI from a service and an operation, not a command line,
// so it is a tool.
var Kiro = Table{Runtime: "Kiro", Evidence: kiroEvidence, SplitMCP: splitKiroMCPToolName, Rules: withGeneric(
	Rule{Kind: MCP, Name: func(name string) bool {
		_, _, ok := splitKiroMCPToolName(name)
		return ok
	}},
	Rule{FromEvidence: true},
	Rule{Kind: FileRead, Exact: []string{
		"read", "fs_read", "fsread", "read_file", "read_files", "list_directory", "file_search", "glob",
		"grep_search", "grep", "code", "read_code",
	}},
	Rule{Kind: FileCreated, Exact: []string{"write", "fs_write", "fswrite"}},
	Rule{Kind: FileModified, Exact: []string{"fs_append", "str_replace"}},
	Rule{Kind: FileDeleted, Exact: []string{"delete_file"}},
	Rule{Kind: Command, Exact: []string{"shell", "execute_bash", "execute_cmd", "control_bash_process"}},
	Rule{Kind: Tool, Exact: []string{
		"get_process_output", "list_processes", "aws", "use_aws", "web_search", "web_fetch",
		"invoke_subagent", "subagent", "use_subagent", "delegate", "disclose_context", "introspect",
		"knowledge", "thinking", "todo", "todo_list", "goal", "session", "session_settings",
		"tool_search", "create_hook", "kiro_powers", "report",
	}},
)}

// kiroWriteKinds are the editor operations Kiro's multiplexed write tool selects between.
var kiroWriteKinds = map[string]Kind{
	"create":      FileCreated,
	"str_replace": FileModified,
	"insert":      FileModified,
	"append":      FileModified,
	"delete":      FileDeleted,
	"undo_edit":   FileModified,
}

// KiroWriteOperation is the editor operation a multiplexed Kiro write call named in its arguments
// or result (`command`, else `mode`), or "" when the call is not one. The tool name guards it:
// `command` is the command line on Kiro's shell tool.
func KiroWriteOperation(toolName string, args, result map[string]any) string {
	switch strings.ToLower(strings.TrimSpace(toolName)) {
	case "write", "fs_write", "fswrite":
	default:
		return ""
	}
	for _, source := range []map[string]any{args, result} {
		for _, key := range []string{"command", "mode"} {
			value, _ := source[key].(string)
			if value = strings.ToLower(strings.TrimSpace(value)); value != "" {
				if _, ok := kiroWriteKinds[value]; ok {
					return value
				}
				return ""
			}
		}
	}
	return ""
}

func kiroEvidence(c Call) Kind {
	return kiroWriteKinds[KiroWriteOperation(c.Name, c.Args, c.Result)]
}

// splitKiroMCPToolName splits @<server>/<tool>. Both halves are required: `@builtin` and `@mcp`
// are matcher prefixes, not tools. The tool keeps any further slash.
func splitKiroMCPToolName(name string) (server, tool string, ok bool) {
	rest, found := strings.CutPrefix(strings.TrimSpace(name), "@")
	if !found {
		return "", "", false
	}
	server, tool, found = strings.Cut(rest, "/")
	server, tool = strings.TrimSpace(server), strings.TrimSpace(tool)
	if !found || server == "" || tool == "" {
		return "", "", false
	}
	return server, tool, true
}

// Qwen is Qwen Code, with the Gemini CLI spellings of the tools it renamed.
var Qwen = Table{Runtime: "Qwen Code", Rules: withGeneric(
	Rule{Kind: Command, Exact: []string{"run_shell_command"}},
	Rule{Kind: FileRead, Exact: []string{"read_file", "read_many_files", "list_directory", "glob", "grep_search", "search_file_content"}},
	Rule{Kind: FileCreated, Exact: []string{"write_file"}},
	Rule{Kind: FileModified, Exact: []string{"edit", "replace", "notebook_edit"}},
)}

// Amp is Amp, whose built-in tools have fixed names. A name it does not ship is a plugin or MCP
// tool, recorded as MCP when the call says so (evidence from the hook's MCP fields) or its name is
// in the MCP namespace.
var Amp = Table{Runtime: "Amp", Rules: []Rule{
	{FromEvidence: true},
	{Kind: Command, Exact: []string{"bash", "shell_command", "async_shell_command"}},
	{Kind: FileRead, Exact: []string{"read", "grep", "glob"}},
	{Kind: FileCreated, Exact: []string{"create_file"}},
	{Kind: FileModified, Exact: []string{"edit_file", "apply_patch"}},
	{Kind: FileDeleted, Exact: []string{"delete_file"}},
	{Kind: Tool, Exact: []string{"shell_command_status", "shell_command_kill", "read_web_page", "web_search", "get_diagnostics", "task"}},
	{Kind: MCP, Name: asymptoteobserve.IsMCPToolName},
}}

// gooseExtensions are the extensions goose builds in. goose gives every other extension an MCP
// server and names its tools <extension>__<tool>, with nothing else to say so, so a prefix that is
// not one of these is an MCP server's.
var gooseExtensions = map[string]bool{
	"analyze": true, "apps": true, "chatrecall": true, "code_execution": true, "developer": true,
	"extension manager": true, "extensionmanager": true, "orchestrator": true, "scheduler": true,
	"skills": true, "summarize": true, "summon": true, "todo": true, "tom": true,
}

// SplitGooseToolName separates a goose tool name into the extension that owns it and the tool's own
// name, both lowercased. `__` is goose's separator and any prefix is taken; `.` is the spelling
// goose's resolver recovers for a built-in, taken only when the prefix is a built-in extension. An
// unprefixed name, the common case for the developer extension, returns an empty extension.
func SplitGooseToolName(toolName string) (extension, local string) {
	trimmed := strings.TrimSpace(toolName)
	if index := strings.LastIndex(trimmed, "__"); index >= 0 {
		return strings.ToLower(trimmed[:index]), strings.ToLower(trimmed[index+2:])
	}
	if index := strings.LastIndex(trimmed, "."); index >= 0 {
		if candidate := strings.ToLower(trimmed[:index]); gooseExtensions[candidate] {
			return candidate, strings.ToLower(trimmed[index+1:])
		}
	}
	return "", strings.ToLower(trimmed)
}

func splitGooseMCPToolName(name string) (server, tool string, ok bool) {
	extension, local := SplitGooseToolName(name)
	if extension == "" || local == "" || gooseExtensions[extension] {
		return "", "", false
	}
	return extension, local, true
}

func gooseLocal(lower string) string {
	_, local := SplitGooseToolName(lower)
	return local
}

// gooseEvidence reads read_image's source, a local path or an http(s) URL: a URL read no file.
func gooseEvidence(c Call) Kind {
	if gooseLocal(c.Name) != "read_image" {
		return None
	}
	source, _ := c.Args["source"].(string)
	lower := strings.ToLower(strings.TrimSpace(source))
	if lower == "" || strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		return Tool
	}
	return None
}

// Goose is goose. Its rules read a built-in's name without its extension prefix.
var Goose = Table{Runtime: "goose", Local: gooseLocal, Evidence: gooseEvidence, SplitMCP: splitGooseMCPToolName, Rules: withGeneric(
	Rule{Kind: MCP, Name: func(name string) bool {
		_, _, ok := splitGooseMCPToolName(name)
		return ok
	}},
	Rule{FromEvidence: true},
	Rule{Kind: Command, Exact: []string{"shell"}},
	Rule{Kind: FileCreated, Exact: []string{"write"}},
	Rule{Kind: FileModified, Exact: []string{"edit"}},
	Rule{Kind: FileRead, Exact: []string{"tree", "read_image"}},
)}

// openHandsEditorKinds are the operations file_editor and planning_file_editor select with their
// `command` argument.
var openHandsEditorKinds = map[string]Kind{
	"view":        FileRead,
	"create":      FileCreated,
	"str_replace": FileModified,
	"insert":      FileModified,
	"undo_edit":   FileModified,
}

// openHandsEvidence reads what an OpenHands call's action and observation say. An MCP tool is called
// by its server's own name, so the observation's `kind` is what says it was MCP; the file editors
// multiplex their operations onto one name, and one whose command did not arrive is a tool. A
// write_file observation says whether the file was new (is_new_file), as Claude's Write result
// does, so an overwrite of a file that existed is an edit.
func openHandsEvidence(c Call) Kind {
	if kind, _ := c.Result["kind"].(string); kind == "MCPToolObservation" {
		return MCP
	}
	switch strings.ToLower(strings.TrimSpace(c.Name)) {
	case "file_editor", "planning_file_editor":
	case "write_file":
		switch c.Result["is_new_file"] {
		case true:
			return FileCreated
		case false:
			return FileModified
		}
		return None
	default:
		return None
	}
	for _, source := range []map[string]any{c.Args, c.Result} {
		if command, _ := source["command"].(string); strings.TrimSpace(command) != "" {
			if kind, ok := openHandsEditorKinds[strings.ToLower(strings.TrimSpace(command))]; ok {
				return kind
			}
			return Tool
		}
	}
	return Tool
}

// OpenHands is OpenHands. MCP is decided first, from the observation, because an MCP server's tool
// may share a built-in's name.
var OpenHands = Table{Runtime: "OpenHands", Evidence: openHandsEvidence, Rules: withGeneric(
	Rule{FromEvidence: true},
	Rule{Kind: Command, Exact: []string{"terminal"}},
	Rule{Kind: FileRead, Exact: []string{"read_file", "list_directory", "glob", "grep"}},
	Rule{Kind: FileCreated, Exact: []string{"write_file"}},
	Rule{Kind: FileModified, Exact: []string{"apply_patch", "edit"}},
)}

// editVerbRules are the shared rules followed by a file verb anywhere in the name: for a runtime
// whose tool names are free-form or unpublished, so no exact list can be written for them, and
// whose file tools say what they do somewhere in the name.
var editVerbRules = append(slices.Clip(genericRules),
	Rule{Kind: FileCreated, Contains: []string{"write", "create"}},
	Rule{Kind: FileModified, Contains: []string{"edit", "patch"}},
)

// Muse is Muse Code, whose tool names are not published: the confirmed ones are snake_case, so a
// file verb anywhere in a name counts (editVerbRules).
var Muse = Table{Runtime: "Muse Code", Rules: editVerbRules}

// VSCode is VS Code's agent hooks, whose tool names come from Copilot Chat and every extension
// that contributes a language-model tool (create_file, replace_string_in_file,
// insert_edit_into_file, ...), so like Muse Code's they are read by verb (editVerbRules).
var VSCode = Table{Runtime: "VS Code", Rules: editVerbRules}
