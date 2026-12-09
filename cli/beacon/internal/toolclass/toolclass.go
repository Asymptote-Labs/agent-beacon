// Package toolclass decides which endpoint action a finished tool call a session collector read
// is: an MCP call, a command, a file read, create or modify, or a plain tool that completed or
// failed.
//
// Every collector used to make that call with its own switch, each a copy of the last with the
// runtime's tool names spliced in, and the copies drifted: one checked failure before the names,
// another let a name rule fire only when the call carried a path. Here the procedure is written
// once -- walk a runtime's rules in order, take the first that matches, else fall back to failed
// or completed -- and what really differs between runtimes, the names their tools go by, is data:
// one Table per runtime, all of them in this file, so a reader comparing two runtimes compares
// two tables.
package toolclass

import (
	"slices"
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// Kind is the family of action a tool call is.
type Kind uint8

const (
	// None is no kind: the zero Call.Evidence, and never a classification.
	None Kind = iota
	MCP
	Command
	FileRead
	FileCreated
	FileModified
	Failed
	Completed
)

// Call is what a rule can test about one finished tool call.
type Call struct {
	// Name is the tool's name as the runtime recorded it; rules match it trimmed and lowercased.
	Name string
	// Failed is set when the runtime recorded the call as failed.
	Failed bool
	// Command and Path are set when the call's arguments carry a command or a file path.
	Command bool
	Path    bool
	// Evidence is what the runtime's own record says the call did, beyond its name: a file it
	// committed, a file action it logged, an editor subcommand. None when it says nothing.
	Evidence Kind
}

// Rule is one row of a runtime's table. It matches a call when every condition it sets holds and,
// if it names any tools, the call's name is one of them. A rule naming no tools matches any name.
type Rule struct {
	// Kind is what a matching call is.
	Kind Kind
	// Exact names match the whole name; Tokens match one of the name's alphanumeric runs (HasToken);
	// Contains match anywhere in it; Prefixes at its start. Name is a runtime's own name grammar,
	// such as an MCP naming convention. Except names never match, whatever else does.
	Exact    []string
	Tokens   []string
	Contains []string
	Prefixes []string
	Name     func(lower string) bool
	Except   []string
	// IfFailed, IfCommand and IfPath limit the rule to calls with Call.Failed, Call.Command or
	// Call.Path set.
	IfFailed  bool
	IfCommand bool
	IfPath    bool
	// FromEvidence matches a call that has Evidence, and the call is what the evidence says.
	FromEvidence bool
}

// Table is one runtime's rules, in the order they are tried.
type Table struct {
	// Runtime opens every message, as "Cline command executed".
	Runtime string
	Rules   []Rule
}

// As is t with its messages opened by runtime instead, for a runtime whose tool calls follow another's
// grammar (Grok Build's desktop app records Cursor's).
func (t Table) As(runtime string) Table {
	t.Runtime = runtime
	return t
}

// Class is the action a call was classified as, with the category, severity and message its event
// carries.
type Class struct {
	Kind     Kind
	Action   string
	Category string
	Severity schema.Severity
	Message  string
}

// Classify returns the first of t's rules that matches c, or, when none does, tool.failed for a
// call that failed and tool.completed for one that did not.
func (t Table) Classify(c Call) Class {
	name := strings.ToLower(strings.TrimSpace(c.Name))
	kind := Completed
	if c.Failed {
		kind = Failed
	}
	for _, rule := range t.Rules {
		if rule.matches(name, c) {
			kind = rule.Kind
			if rule.FromEvidence {
				kind = c.Evidence
			}
			break
		}
	}
	class := Class{Kind: kind, Severity: schema.SeverityInfo}
	var what string
	switch kind {
	case MCP:
		class.Action, class.Category, what = "mcp.tool_invoked", "mcp", "MCP tool invoked"
	case Command:
		class.Action, class.Category, what = "command.executed", "command", "command executed"
	case FileRead:
		class.Action, class.Category, what = "file.read", "file", "file read"
	case FileCreated:
		class.Action, class.Category, what = "file.created", "file", "file created"
	case FileModified:
		class.Action, class.Category, what = "file.modified", "file", "file modified"
	case Failed:
		class.Action, class.Category, what = "tool.failed", "tool", "tool failed"
		class.Severity = schema.SeverityHigh
	default:
		class.Action, class.Category, what = "tool.completed", "tool", "tool completed"
	}
	class.Message = t.Runtime + " " + what
	return class
}

func (r Rule) matches(name string, c Call) bool {
	if r.IfFailed && !c.Failed || r.IfCommand && !c.Command || r.IfPath && !c.Path {
		return false
	}
	if r.FromEvidence {
		return c.Evidence != None
	}
	if slices.Contains(r.Except, name) {
		return false
	}
	if len(r.Exact) == 0 && len(r.Tokens) == 0 && len(r.Contains) == 0 && len(r.Prefixes) == 0 && r.Name == nil {
		return true
	}
	if slices.Contains(r.Exact, name) {
		return true
	}
	for _, token := range r.Tokens {
		if HasToken(name, token) {
			return true
		}
	}
	for _, part := range r.Contains {
		if strings.Contains(name, part) {
			return true
		}
	}
	for _, prefix := range r.Prefixes {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return r.Name != nil && r.Name(name)
}

// HasToken reports whether token is one of the runs of lowercase letters and digits that make up
// name, so "read" names `read_file` and `file.read` but not `thread`. name is expected lowercased:
// any other character separates runs.
func HasToken(name, token string) bool {
	for _, part := range strings.FieldsFunc(name, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9')
	}) {
		if part == token {
			return true
		}
	}
	return false
}

// Cline names its file tools by verb, with a few listing tools that read without saying so, and
// reaches MCP through use_mcp_tool and access_mcp_resource. A create is filed as a modification.
var Cline = Table{Runtime: "Cline", Rules: []Rule{
	{Kind: FileRead, Exact: []string{"list_files", "search_files", "list_code_definition_names"}},
	{Kind: MCP, Tokens: []string{"mcp"}, Exact: []string{"use_mcp_tool", "access_mcp_resource"}},
	{Kind: Command, Tokens: []string{"command", "commands", "bash", "shell", "terminal"}},
	{Kind: FileRead, Tokens: []string{"read"}},
	{Kind: FileModified, Tokens: []string{"write", "edit", "replace", "patch", "create"}},
}}

// Copilot is GitHub Copilot CLI, whose built-in tools have fixed names and whose MCP tools follow
// the shared mcp__<server>__<tool> convention.
var Copilot = Table{Runtime: "GitHub Copilot CLI", Rules: []Rule{
	{Kind: MCP, Name: asymptoteobserve.IsMCPToolName},
	{Kind: Command, Exact: []string{"bash"}},
	{Kind: FileRead, Exact: []string{"view", "read", "read_file", "glob", "rg", "grep", "search"}},
	{Kind: FileCreated, Exact: []string{"create", "write"}},
	{Kind: FileModified, Exact: []string{"edit", "str_replace_editor", "replace", "patch"}},
}}

// Cursor's tool names are free-form, so a file verb in one counts only when the call carries the
// path it acted on. A call with a path that no file rule names stays tool.completed, failed or not.
var Cursor = Table{Runtime: "Cursor", Rules: []Rule{
	{Kind: MCP, Prefixes: []string{"mcp_"}, Contains: []string{"__"}},
	{Kind: Command, IfCommand: true},
	{Kind: Command, Contains: []string{"terminal", "command", "bash", "shell"}},
	{Kind: FileRead, IfPath: true, Contains: []string{"read", "grep", "search", "list"}},
	{Kind: FileCreated, IfPath: true, Contains: []string{"write", "create"}},
	{Kind: FileModified, IfPath: true, Contains: []string{"edit", "delete", "apply"}},
	{Kind: Completed, IfPath: true},
}}

// DeepSeek keeps its own catalog of tool names (dshsession's taxonomy), which also decides a
// file's operation, so its classification arrives as evidence. A failure outranks it: DeepSeek
// marks a failed call with nothing else that says what it did.
var DeepSeek = Table{Runtime: "DeepSeek", Rules: []Rule{
	{Kind: MCP, Name: asymptoteobserve.IsMCPToolName},
	{Kind: Failed, IfFailed: true},
	{FromEvidence: true},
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

// Hermes reaches MCP tools under mcp_ and mcp__<server>__<tool> names, and runs a command through
// terminal or any tool whose arguments carry one.
var Hermes = Table{Runtime: "Hermes", Rules: []Rule{
	{Kind: MCP, Contains: []string{"__"}, Prefixes: []string{"mcp_"}},
	{Kind: Command, Exact: []string{"terminal"}, Contains: []string{"shell", "bash"}},
	{Kind: Command, IfCommand: true},
	{Kind: FileRead, Contains: []string{"read", "grep", "search", "list", "find"}},
	{Kind: FileCreated, Contains: []string{"create", "write"}},
	{Kind: FileModified, Contains: []string{"edit", "patch", "replace"}},
}}

// OpenClaw names an MCP tool <server>__<tool> (asymptoteobserve.SplitOpenClawMCPToolName) and its
// own tools by fixed short names.
var OpenClaw = Table{Runtime: "OpenClaw", Rules: []Rule{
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
// tool parts, so both tables share them and a tool call reads the same whichever path recorded it.
var openCodeRules = []Rule{
	{Kind: MCP, Tokens: []string{"mcp"}},
	{Kind: Command, Tokens: []string{"bash", "shell", "terminal"}, Exact: []string{"powershell"}},
	{Kind: FileRead, Tokens: []string{"read", "view", "list", "grep", "glob"}},
	{Kind: FileCreated, Tokens: []string{"write", "create"}},
	{Kind: FileModified, Tokens: []string{"edit", "patch"}, Exact: []string{"applypatch", "multiedit"}},
}

// OpenCode is the OpenCode session store.
var OpenCode = Table{Runtime: "opencode", Rules: openCodeRules}

// Harness2 is the OpenCode executor inside Harness² trajectories.
var Harness2 = Table{Runtime: "Harness² executor", Rules: openCodeRules}
