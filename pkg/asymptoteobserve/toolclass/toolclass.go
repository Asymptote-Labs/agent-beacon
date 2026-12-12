// Package toolclass decides what a finished tool call was: an MCP call, a command, a file read,
// create, modification, deletion, rename or copy, or a plain tool -- and, apart from that, whether
// it failed.
//
// Every capture path used to make that call with its own switch: each session collector, and each
// runtime's hook mapper in a separate module that could not import the collectors' copy. The
// copies drifted, so one tool call read as two different actions depending on which path recorded
// it, and a failure outranked the tool's name on one path and not the other. Here the procedure is
// written once -- walk a runtime's rules in order and take the first that matches -- and what
// really differs between runtimes, the names their tools go by and what their records say a call
// did, is data: one Table per runtime, covering both its hook and its session store, so a reader
// comparing two runtimes compares two tables.
//
// A tool-level failure is decided before any name rule and the same way for every runtime: a call
// rejected, denied, aborted, or otherwise failed without execution evidence is tool.failed. A
// command with a real non-zero exit remains command.executed. Its Kind still says what the call
// was, so either outcome keeps the command block and a failed edit keeps its file block.
package toolclass

import (
	"slices"
	"strconv"
	"strings"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// Kind is the family of action a tool call is.
type Kind uint8

const (
	// None is no kind: the zero Call.Evidence, and never a classification.
	None Kind = iota
	// Tool is a call with no MCP, command or file meaning a rule could assert.
	Tool
	MCP
	Command
	FileRead
	FileCreated
	FileModified
	FileDeleted
	FileRenamed
	FileCopied
)

// Action is the endpoint action a call of this kind that did not fail is recorded as. A deletion,
// a rename and a copy stay in the file family as a modification, the action every file-change rule
// matches on; FileOperation keeps which one it was.
func (k Kind) Action() string {
	switch k {
	case MCP:
		return "mcp.tool_invoked"
	case Command:
		return "command.executed"
	case FileRead:
		return "file.read"
	case FileCreated:
		return "file.created"
	case FileModified, FileDeleted, FileRenamed, FileCopied:
		return "file.modified"
	default:
		return "tool.completed"
	}
}

// FileOperation is the file.operation word for a file kind, "" for any other: read, create,
// modify, delete, rename or copy. It is derived from the kind so the operation can never disagree
// with the action the same classification chose.
func (k Kind) FileOperation() string {
	switch k {
	case FileRead:
		return "read"
	case FileCreated:
		return "create"
	case FileModified:
		return "modify"
	case FileDeleted:
		return "delete"
	case FileRenamed:
		return "rename"
	case FileCopied:
		return "copy"
	default:
		return ""
	}
}

// IsFile reports whether a call of this kind acted on a file, and so carries a file block.
func (k Kind) IsFile() bool {
	return k.FileOperation() != ""
}

// WritesFile reports whether a call of this kind changes a file: every file kind but a read. It is
// asymptoteobserve.IsFileWriteOperation over the kind's operation, the rule the readers of the log
// apply to the operation a writer recorded.
func (k Kind) WritesFile() bool {
	return asymptoteobserve.IsFileWriteOperation(k.FileOperation())
}

// what is how a message names a call of this kind that did not fail: by its action, so a deletion
// is "file modified" like the action it is recorded as.
func (k Kind) what() string {
	switch k {
	case MCP:
		return "MCP tool invoked"
	case Command:
		return "command executed"
	case FileRead:
		return "file read"
	case FileCreated:
		return "file created"
	case FileModified, FileDeleted, FileRenamed, FileCopied:
		return "file modified"
	default:
		return "tool completed"
	}
}

// Call is what a rule can test about one finished tool call.
type Call struct {
	// Name is the tool's name as the runtime recorded it; rules match it trimmed and lowercased.
	Name string
	// Failed is set when the runtime recorded the call as failed.
	Failed bool
	// Command and Path are set when the call's arguments carry a command or a file path.
	Command bool
	Path    bool
	// Args and Result are the call's decoded arguments and result, for a table whose runtime says
	// what a call did in them (Table.Evidence). Either may be nil.
	Args   map[string]any
	Result map[string]any
	// Evidence is what the runtime's own record says the call did, beyond its name, when the
	// caller has read it itself: a file fx committed, a change Codex reported, an envelope flag.
	// None when it says nothing; Table.Evidence is then asked.
	Evidence Kind
}

// Rule is one row of a runtime's table. It matches a call when every condition it sets holds and,
// if it names any tools, the call's name is one of them. A rule naming no tools matches any name.
type Rule struct {
	// Kind is what a matching call is.
	Kind Kind
	// Exact names match the whole name; Tokens match one of the name's alphanumeric runs (HasToken);
	// Contains match anywhere in it; Prefixes at its start. These read the name after Table.Local.
	// Name is a runtime's own name grammar, such as an MCP naming convention, and reads the whole
	// lowercased name. Except names never match, whatever else does.
	Exact    []string
	Tokens   []string
	Contains []string
	Prefixes []string
	Name     func(lower string) bool
	Except   []string
	// IfCommand and IfPath limit the rule to calls with Call.Command or Call.Path set.
	IfCommand bool
	IfPath    bool
	// FromEvidence matches a call that has evidence, and the call is what the evidence says.
	FromEvidence bool
}

// Table is one runtime's rules, in the order they are tried. A call no rule matches is Tool.
type Table struct {
	// Runtime opens every message, as "Cline command executed".
	Runtime string
	Rules   []Rule
	// Local, when set, is the name the list rules match: the lowercased name with the runtime's
	// own namespace removed (goose prefixes a built-in with its extension).
	Local func(lower string) string
	// Evidence, when set, reads what the call's arguments or result say it did, for a runtime that
	// multiplexes several operations onto one tool or marks an MCP call outside its name. It
	// returns None when they say nothing.
	Evidence func(c Call) Kind
	// SplitMCP reads the server and tool out of an MCP tool's name; nil is
	// asymptoteobserve.SplitMCPToolName.
	SplitMCP func(name string) (server, tool string, ok bool)
}

// As is t with its messages opened by runtime instead, for a runtime whose tool calls follow another's
// grammar (Grok Build's desktop app records Cursor's).
func (t Table) As(runtime string) Table {
	t.Runtime = runtime
	return t
}

// Class is what a call was classified as: its kind, whether it failed, and the action, category,
// severity and message its event carries.
type Class struct {
	Kind     Kind
	Failed   bool
	Action   string
	Category string
	Severity asymptoteobserve.Severity
	Message  string
	// ErrorType is the error.type a failed result contributes. It is set for an executed command
	// with a non-zero exit and for a tool-level failure whose caller supplied a type.
	ErrorType string
	// Executed is true when a non-zero exit code proves a command ran. It distinguishes that
	// result from a rejected, denied, aborted, or otherwise tool-level failure of a command tool.
	Executed bool

	split func(string) (string, string, bool)
}

// Outcome classifies a finished call after a result reader has attached execution evidence.
// A non-zero exit proves a command ran, so it remains command.executed at high severity with a
// failed outcome and error.type tool_error. A failure with no exit evidence, a zero exit, or an
// explicit rejection/denial/abort remains tool.failed. Callers retain a code from a trusted
// terminal record (a cancelled process can really exit 130), but drop one parsed from untrusted
// result text when Executed is false: a rejected call did not run merely because text says it did.
func (t Table) Outcome(kind Kind, failed bool, exitCode *int, errorType string) Class {
	if kind == None {
		kind = Tool
	}
	if kind == Command && exitCode != nil && *exitCode != 0 && (!failed || !toolLevelFailure(errorType)) {
		class := t.class(kind, false)
		class.Failed = true
		class.Executed = true
		class.Severity = asymptoteobserve.SeverityHigh
		class.ErrorType = "tool_error"
		return class
	}
	class := t.class(kind, failed)
	if failed {
		class.ErrorType = strings.TrimSpace(errorType)
		if class.ErrorType == "" {
			class.ErrorType = "tool_error"
		}
	}
	return class
}

// FailureType returns a runtime's explicit failure type when it supplied one, otherwise it
// classifies the exact failure text runtimes use for command-level denials and launch failures.
// Text heuristics do not apply to ordinary tools: an EACCES from Read or a rejected Promise is an
// ordinary tool error, not evidence that a command was denied before execution. Callers with an
// authenticated process exit marker pass an empty text because command output is never an outcome
// label.
func FailureType(kind Kind, explicit, text string) string {
	if explicit = strings.TrimSpace(explicit); explicit != "" {
		return explicit
	}
	if kind != Command {
		return "tool_error"
	}
	lower := strings.ToLower(strings.TrimSpace(text))
	switch {
	case lower == "permission denied by user", strings.HasPrefix(lower, "permission denied by user:"),
		lower == "user denied permission", strings.HasPrefix(lower, "user denied permission:"):
		return "permission_denied"
	case lower == "rejected", lower == "rejected by user", strings.HasPrefix(lower, "rejected by user:"):
		return "rejected"
	case lower == "denied", lower == "denied by user", strings.HasPrefix(lower, "denied by user:"):
		return "denied"
	case lower == "cancelled", lower == "cancelled by user":
		return "cancelled"
	case lower == "canceled", lower == "canceled by user":
		return "canceled"
	case lower == "aborted", lower == "aborted by user":
		return "aborted"
	case lower == "command is unrunnable", strings.HasPrefix(lower, "failed to spawn "):
		return "unrunnable"
	default:
		return "tool_error"
	}
}

// FailureDecision returns a failure type only for a decision value that denied a call. Values
// such as allow, ask, approve and true describe a successful or pending decision and are not error
// types merely because a runtime placed them in a permissionDecision field.
func FailureDecision(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "deny", "denied":
		return "denied"
	case "reject", "rejected":
		return "rejected"
	case "block", "blocked":
		return "blocked"
	case "decline", "declined":
		return "declined"
	default:
		return ""
	}
}

// InterruptedFailure reports a tool-level outcome that can happen after a process started. A
// trusted terminal exit can therefore coexist with tool.failed for these labels. Rejection,
// denial, blocking and launch failure instead mean no process ran and must not keep an exit code.
func InterruptedFailure(errorType string) bool {
	normalized := strings.ToLower(strings.TrimSpace(errorType))
	return strings.Contains(normalized, "cancel") || strings.Contains(normalized, "abort") || strings.Contains(normalized, "interrupt")
}

// toolLevelFailure reports whether an error type says the command did not complete as a process.
// These are deliberately broad word families: runtimes spell permission denials as rejected,
// denied, blocked, declined, permission_denied, cancelled, aborted, or unrunnable.
func toolLevelFailure(errorType string) bool {
	normalized := strings.ToLower(strings.TrimSpace(errorType))
	for _, word := range []string{"reject", "deny", "deni", "block", "declin", "permission", "cancel", "abort", "unrunnable", "failed_to_spawn", "failed to spawn"} {
		if strings.Contains(normalized, word) {
			return true
		}
	}
	return false
}

// ClaudeBashFailure reads Claude Code's authenticated first-line marker from a failed Bash
// result. Its absence is not an exit code: the shell may have been rejected or failed to start.
func ClaudeBashFailure(text string) (exitCode int, output string, ok bool) {
	first, rest, _ := strings.Cut(text, "\n")
	codeText, found := strings.CutPrefix(strings.TrimSpace(first), "Exit code ")
	if !found {
		return 0, "", false
	}
	code, err := strconv.Atoi(strings.TrimSpace(codeText))
	if err != nil {
		return 0, "", false
	}
	return code, rest, true
}

// Classify returns the class of c under t: what its first matching rule says it was, or Tool when
// none matches, and tool.failed whatever it was when c failed.
func (t Table) Classify(c Call) Class {
	name := strings.ToLower(strings.TrimSpace(c.Name))
	local := name
	if t.Local != nil {
		local = t.Local(name)
	}
	if c.Evidence == None && t.Evidence != nil {
		c.Evidence = t.Evidence(c)
	}
	kind := Tool
	for _, rule := range t.Rules {
		if rule.matches(name, local, c) {
			kind = rule.Kind
			if rule.FromEvidence {
				kind = c.Evidence
			}
			break
		}
	}
	return t.class(kind, c.Failed)
}

// Of is the class of a call already known to be of kind, as Classify would return it: for a
// runtime whose record states the kind itself (a typed item) rather than naming a tool.
func (t Table) Of(kind Kind, failed bool) Class {
	if kind == None {
		kind = Tool
	}
	return t.class(kind, failed)
}

func (t Table) class(kind Kind, failed bool) Class {
	class := Class{Kind: kind, Failed: failed, Severity: asymptoteobserve.SeverityInfo, split: t.SplitMCP}
	what := kind.what()
	class.Action = kind.Action()
	if failed {
		class.Action, class.Severity, what = "tool.failed", asymptoteobserve.SeverityHigh, "tool failed"
	}
	class.Category = asymptoteobserve.InferEventCategory(class.Action)
	class.Message = strings.TrimSpace(t.Runtime + " " + what)
	return class
}

// MCP is the mcp block of a call named name that this class says reached an MCP server, failed or
// not, and nil for any other: the server and tool its runtime's grammar splits the name into, or,
// when the name says no server, the whole name as the tool.
func (c Class) MCP(name string) *asymptoteobserve.MCPInfo {
	if c.Kind != MCP {
		return nil
	}
	split := c.split
	if split == nil {
		split = asymptoteobserve.SplitMCPToolName
	}
	if server, tool, ok := split(name); ok {
		return &asymptoteobserve.MCPInfo{Server: server, Tool: tool}
	}
	return &asymptoteobserve.MCPInfo{Tool: strings.TrimSpace(name)}
}

func (r Rule) matches(name, local string, c Call) bool {
	if r.IfCommand && !c.Command || r.IfPath && !c.Path {
		return false
	}
	if r.FromEvidence {
		return c.Evidence != None
	}
	if slices.Contains(r.Except, local) {
		return false
	}
	if len(r.Exact) == 0 && len(r.Tokens) == 0 && len(r.Contains) == 0 && len(r.Prefixes) == 0 && r.Name == nil {
		return true
	}
	if slices.Contains(r.Exact, local) {
		return true
	}
	for _, token := range r.Tokens {
		if HasToken(local, token) {
			return true
		}
	}
	for _, part := range r.Contains {
		if strings.Contains(local, part) {
			return true
		}
	}
	for _, prefix := range r.Prefixes {
		if strings.HasPrefix(local, prefix) {
			return true
		}
	}
	return r.Name != nil && r.Name(name)
}

// HasToken reports whether token is one of the runs of lowercase letters and digits that make up
// name, so "read" names `read_file` and `file.read` but not `thread`. name is lowercased here;
// any character other than a letter or digit separates runs.
func HasToken(name, token string) bool {
	for _, part := range strings.FieldsFunc(strings.ToLower(name), func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9')
	}) {
		if part == token {
			return true
		}
	}
	return false
}

// MutatingNames are the tool names and name tokens table t files as a change to a file: the Exact
// and Tokens of every rule whose kind writes one. A plugin that must decide the same thing before
// Beacon sees the call reads them, through a fixture pinned to this table.
func (t Table) MutatingNames() (exact, tokens []string) {
	for _, rule := range t.Rules {
		if !rule.Kind.WritesFile() {
			continue
		}
		exact = append(exact, rule.Exact...)
		tokens = append(tokens, rule.Tokens...)
	}
	slices.Sort(exact)
	slices.Sort(tokens)
	return slices.Compact(exact), slices.Compact(tokens)
}
