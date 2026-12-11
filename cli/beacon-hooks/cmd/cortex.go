package cmd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon-hooks/internal/config"
	hookdiff "github.com/asymptote-labs/agent-beacon/cli/beacon-hooks/internal/diff"
	"github.com/asymptote-labs/agent-beacon/cli/beacon-hooks/internal/logging"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/hookcmd"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/policycontract"
)

// Snowflake Cortex Code ("CoCo") payload readers and tool taxonomy.
//
// Cortex Code's hook runner speaks Claude Code's protocol, so it rides the shared subcommands the
// way Kimi Code, Kiro and Junie do. Read from the 1.2.58 CLI's own hook service, what a hook gets
// on stdin is the base object
//
//	{"session_id": "...", "transcript_path": ".../cortex/conversations/<id>.json", "cwd": "...",
//	 "permission_mode": "default", "hook_event_name": "PostToolUse", ...}
//
// plus each event's own keys. Cortex Code renames its built-in tools onto Claude Code's names
// before a hook sees them (`bash` becomes `Bash`, `read` becomes `Read`, `web_fetch` becomes
// `WebFetch`) and its tools already take Claude Code's argument names (`command`, `file_path`,
// `content`, `old_string`, `new_string`), so the shared readers resolve the tool call, its
// arguments and `tool_use_id` unchanged. What is here is what the renaming does not settle:
//
//   - The tool taxonomy. Tools Cortex Code does not rename keep their own names -- `sql_execute`
//     runs SQL against a Snowflake connection, and others are added between releases -- and the
//     shared substring classifier would read `sql_execute` as a shell command. Every name that is
//     not an MCP tool answers from the table below, and an unknown one is `tool.invoked`.
//
//   - The result. PostToolUse carries the tool's result object, `{name, tool_use_id, content:
//     [{type: "text", text}], status}`, for a failed call as well as a successful one: Cortex Code
//     has no PostToolUseFailure event, and `status: "error"` is the only thing that says the call
//     failed. So a failed Write or Edit must not be recorded as an edit (parseCortexEdit), and the
//     text a shell command printed lives in `content` rather than in Claude Code's `stdout`.
//
// Deliberately not done:
//
//   - No PermissionRequest hook. Cortex Code fires it before it asks the user, so its payload
//     carries no decision to record, and the presence of any PermissionRequest hook switches off
//     Cortex Code's headless auto-deny (`deniesPermissionAsks`), so registering one would change
//     how a non-interactive run answers permission asks. Nothing is synthesized from PreToolUse
//     either, which fires before Cortex Code decides whether to ask.
//
//   - No exit code. A shell result reaches a hook as text only, and that text's wording is not a
//     contract; a non-zero exit is recorded as a failed call through `status`.
//
//   - Stop carries no reply. Cortex Code sends `last_assistant_message` on SubagentStop only.
//
// Cortex Code also runs the hooks in ~/.claude/settings.json, with these same payloads. See
// runsUnderCortex for what that does to Beacon's Claude Code hooks.

const cortexPlatform = "cortex"

// cortexBlockExitCode is how a Cortex Code hook refuses the event that triggered it.
//
// Cortex Code reads exit code 2 as a block with stderr as the reason, and any other non-zero code
// as a logged hook failure that lets the action proceed. It also accepts a JSON deny, but it reads
// the first `{...}` in stdout as one and appends a hook's plain stdout to the model's context on
// UserPromptSubmit and SessionStart, so Beacon prints nothing on this runtime.
const cortexBlockExitCode = 2

type cortexToolKind int

const (
	cortexToolOther cortexToolKind = iota
	cortexToolRead
	cortexToolCreate
	cortexToolModify
	cortexToolShell
)

// cortexToolKinds maps the tool names Cortex Code sends a hook onto what they do, matched
// lowercased and exactly.
//
// The renamed set is Cortex Code's own rename table. Both spellings of each are listed, so a
// release that stops renaming one is still classified.
var cortexToolKinds = map[string]cortexToolKind{
	// Reads. `Glob` and `Grep` take a directory or file to search; recording that path as a read
	// is the shape the other runtimes' taxonomies produce.
	"read": cortexToolRead,
	"glob": cortexToolRead,
	"grep": cortexToolRead,

	// Writes. `Write` writes a whole file, `Edit` replaces one span of an existing file.
	"write": cortexToolCreate,
	"edit":  cortexToolModify,

	"bash": cortexToolShell,

	// No filesystem or shell meaning of their own. `Task` starts a subagent whose own tool calls
	// fire their own hooks, so classifying the wrapper as more would count its work twice.
	// `BashOutput` and `KillShell` read and stop a background shell that was already recorded
	// when it started. `sql_execute` runs SQL on a Snowflake connection, which is not a command
	// on this machine.
	"bashoutput":        cortexToolOther,
	"bash_output":       cortexToolOther,
	"killshell":         cortexToolOther,
	"kill_shell":        cortexToolOther,
	"task":              cortexToolOther,
	"websearch":         cortexToolOther,
	"web_search":        cortexToolOther,
	"webfetch":          cortexToolOther,
	"web_fetch":         cortexToolOther,
	"askuserquestion":   cortexToolOther,
	"ask_user_question": cortexToolOther,
	"enterplanmode":     cortexToolOther,
	"enter_plan_mode":   cortexToolOther,
	"exitplanmode":      cortexToolOther,
	"exit_plan_mode":    cortexToolOther,
	"notebookedit":      cortexToolOther,
	"notebook_edit":     cortexToolOther,
	"sql_execute":       cortexToolOther,
}

func cortexToolKindFor(toolName string) (cortexToolKind, bool) {
	kind, ok := cortexToolKinds[strings.ToLower(strings.TrimSpace(toolName))]
	return kind, ok
}

// isCortexMCPTool reports whether a tool name is an MCP tool, which Cortex Code names
// `mcp__<server>__<tool>`, the spelling the shared reader already splits.
func isCortexMCPTool(toolName string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(toolName)), "mcp__")
}

// cortexToolAction maps a Cortex Code tool call onto an endpoint event action, or returns "" for
// an MCP tool, which the shared classifier records.
//
// A name that is neither in the table nor an MCP tool is `tool.invoked` rather than left to the
// substring rules, which read `execute`, `write` and `read` anywhere in a name.
func cortexToolAction(toolName string) string {
	if isCortexMCPTool(toolName) {
		return ""
	}
	kind, _ := cortexToolKindFor(toolName)
	switch kind {
	case cortexToolRead:
		return "file.read"
	case cortexToolCreate, cortexToolModify:
		return "file.modified"
	case cortexToolShell:
		return "command.executed"
	default:
		return "tool.invoked"
	}
}

// cortexFileOperation is the `file.operation` value for a Cortex Code tool, or "".
func cortexFileOperation(toolName string) string {
	kind, known := cortexToolKindFor(toolName)
	if !known {
		return ""
	}
	switch kind {
	case cortexToolRead:
		return "read"
	case cortexToolCreate:
		return "create"
	case cortexToolModify:
		return "modify"
	default:
		return ""
	}
}

// isCortexFileEditTool reports whether a Cortex Code tool changes a file.
func isCortexFileEditTool(toolName string) bool {
	kind, known := cortexToolKindFor(toolName)
	return known && (kind == cortexToolCreate || kind == cortexToolModify)
}

// cortexToolResponse is the result object a PostToolUse payload carries, or nil.
func cortexToolResponse(input map[string]interface{}) map[string]interface{} {
	response, _ := input["tool_response"].(map[string]interface{})
	return response
}

// cortexToolFailed reports whether a Cortex Code PostToolUse payload describes a failed call.
//
// `status` on the result is the only signal: Cortex Code sends the same event, with the same
// tool_name and tool_input, for a call that failed and one that succeeded.
func cortexToolFailed(input map[string]interface{}) bool {
	status, _ := cortexToolResponse(input)["status"].(string)
	return strings.EqualFold(strings.TrimSpace(status), "error")
}

// cortexResultText is the text of a Cortex Code tool result: its text content blocks, in order.
func cortexResultText(toolResponse map[string]interface{}) string {
	blocks, _ := toolResponse["content"].([]interface{})
	var parts []string
	for _, block := range blocks {
		entry, ok := block.(map[string]interface{})
		if !ok {
			continue
		}
		if kind, _ := entry["type"].(string); kind != "" && kind != "text" {
			continue
		}
		if text, _ := entry["text"].(string); text != "" {
			parts = append(parts, text)
		}
	}
	if len(parts) == 0 {
		text, _ := toolResponse["content"].(string)
		return text
	}
	return strings.Join(parts, "\n")
}

// applyCortexToolResult attaches what the shared toolFieldsWithResponse does not read from a
// Cortex Code result: the file operation from the taxonomy, a shell command's output, and a
// failed call's error text.
func applyCortexToolResult(event *asymptoteobserve.Event, toolName string, input map[string]interface{}) {
	if operation := cortexFileOperation(toolName); operation != "" && event.File != nil {
		event.File.Operation = operation
	}
	toolResponse := cortexToolResponse(input)
	text := cortexResultText(toolResponse)
	if text == "" {
		return
	}
	if cortexToolFailed(input) {
		// The schema's tool block has no error, so the failure's text is kept under raw.tool.error.
		addRaw(event, map[string]interface{}{"tool": map[string]interface{}{"error": text}})
	}
	if kind, known := cortexToolKindFor(toolName); known && kind == cortexToolShell {
		commandOf(event).Output = text
		if event.Content == nil {
			event.Content = retainedContent(text)
		}
	}
}

// parseCortexEdit turns one PostToolUse payload into the file edit it performed, or nil when it is
// not one: a read, a shell command, an MCP call, or a write that failed.
//
// The failure guard is why this exists rather than letting Cortex Code ride
// parseClaudeCopilotInput. `Write` and `Edit` and their argument names are ones that reader
// already knows, so it would build a correct diff for a write Cortex Code refused -- an Edit whose
// `old_string` was not found arrives with the same arguments as one that landed.
// cortexRootedPath reports whether a tool's path already names a file without the working
// directory. Besides filepath.IsAbs, that includes a path rooted at a separator: on Windows
// `/repo/x.py` is not "absolute" (it has no drive), yet joining it to cwd would name
// `\repo\repo\x.py`, a file that does not exist.
func cortexRootedPath(path string) bool {
	return filepath.IsAbs(path) || strings.HasPrefix(path, "/") || strings.HasPrefix(path, `\`)
}

func parseCortexEdit(input map[string]interface{}, logger *logging.Logger) *evaluationParams {
	toolName := getFirstStr(input, "tool_name")
	if !isCortexFileEditTool(toolName) || cortexToolFailed(input) {
		return nil
	}
	toolInput := resolveToolInput(input)
	filePath := firstToolString(toolInput, "file_path", "path")
	if filePath != "" && !cortexRootedPath(filePath) {
		if cwd := getFirstStr(input, "cwd"); cwd != "" {
			filePath = filepath.Join(cwd, filePath)
		}
	}
	filePath = hookdiff.NormalizePath(filePath)
	if filePath == "" {
		return nil
	}
	if !config.IsScannableFile(filePath) {
		logger.Debug("Skipping non-scannable file: " + filePath)
		return nil
	}
	// The result object is not passed: it is Cortex Code's own shape, and the diff builder reads
	// Claude Code's structuredPatch and originalFile out of a response, which this one never has.
	diffInput := map[string]interface{}{}
	for key, value := range toolInput {
		diffInput[key] = value
	}
	diffInput["file_path"] = filePath
	diffStr := hookdiff.FromToolResponse(cortexDiffToolName(toolName), diffInput, nil)
	if diffStr == "" {
		logger.Debug("Could not construct diff, skipping", "tool_name", toolName, "file_path", filePath)
		return nil
	}
	return &evaluationParams{
		sessionID:     resolveSessionID(input, cortexPlatform),
		toolName:      toolName,
		filePath:      filePath,
		diffStr:       diffStr,
		fileOperation: cortexFileOperation(toolName),
	}
}

// cortexDiffToolName is the Claude Code name the shared diff builder knows a Cortex Code write
// tool by, for a release that sends the native lowercase name.
func cortexDiffToolName(toolName string) string {
	switch kind, _ := cortexToolKindFor(toolName); kind {
	case cortexToolCreate:
		return "Write"
	case cortexToolModify:
		return "Edit"
	default:
		return toolName
	}
}

// cortexPolicyDenial is the deny shape for Cortex Code in both phases: exit code 2 with the reason
// on stderr.
//
// Beacon's own Cortex Code hooks register no PermissionRequest hook, but Beacon's Claude Code
// install does (matcher `*`), and Cortex Code runs it, with platformFlag switched to cortex by
// runsUnderCortex. For tools outside Claude's PreToolUse matcher (`sql_execute`, `Task`) that hook
// is the only place the policy seam sees the call, so its deny must be one Cortex Code honours.
// Cortex Code reads exit code 2 from any hook as `blocked` (aggregateResults in the 1.2.58 hook
// service), and promptUser answers a blocked PermissionRequest as denied without asking.
func cortexPolicyDenial(reason string, _ policycontract.Phase) *policyDenial {
	return &policyDenial{exitCode: cortexBlockExitCode, stderr: reason}
}

// runsUnderCortex reports whether a hook installed for Claude Code is being run by Cortex Code.
//
// Cortex Code loads hooks from ~/.claude/settings.json as well as its own files (and, in a trusted
// project with project settings enabled, from ./.claude/settings.json), and runs them with its own
// payloads. So once Beacon is installed for Claude Code, every Cortex Code session was already
// recorded -- as Claude Code, with Claude Code's reading of a result object it does not send, so a
// failed Edit was recorded as a file change.
//
// Cortex Code sets CORTEX_PROJECT_DIR for every hook it runs; Claude Code does not. The transcript
// is the second witness, so a Claude Code session started from a shell that happened to export the
// variable is still Claude Code: Claude Code's transcripts are JSON Lines, Cortex Code's are a
// `.json` file under its conversations directory.
func runsUnderCortex(input map[string]interface{}) bool {
	if strings.TrimSpace(os.Getenv("CORTEX_PROJECT_DIR")) == "" {
		return false
	}
	return !strings.HasSuffix(getFirstStr(input, "transcript_path", "transcriptPath"), ".jsonl")
}

// cortexHooksPath locates the global hooks file Cortex Code reads, where `beacon endpoint install`
// writes Beacon's Cortex Code hooks: $CORTEX_HOME/hooks.json, else
// $SNOWFLAKE_HOME/cortex/hooks.json, else ~/.snowflake/cortex/hooks.json. Tests replace it.
var cortexHooksPath = func() string {
	if dir := strings.TrimSpace(os.Getenv("CORTEX_HOME")); dir != "" {
		if abs, err := filepath.Abs(dir); err == nil {
			return filepath.Join(abs, "hooks.json")
		}
		return filepath.Join(dir, "hooks.json")
	}
	base := strings.TrimSpace(os.Getenv("SNOWFLAKE_HOME"))
	if base == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return ""
		}
		base = filepath.Join(home, ".snowflake")
	}
	return filepath.Join(base, "cortex", "hooks.json")
}

// cortexRecordsThisHook reports whether Beacon's own Cortex Code hooks run command, so that a run
// of Beacon's Claude Code hook that Cortex Code started is a second recording of the same event.
//
// Beacon installs those hooks in one of two places: the user hooks.json, which every Cortex Code
// session reads, and a project's `.cortex/settings.json`, which Cortex Code reads only in a folder
// the person has trusted (cortexProjectTrusted). A project file in an untrusted folder does not
// count, because its hooks do not run there and suppressing this run would lose the event.
//
// Only an entry under the event Beacon's installer wires the subcommand to counts, and Beacon's
// Cortex Code entries carry no matcher, so they select every tool. A file that cannot be read or
// parsed counts as not installed: a duplicate beats a lost event.
func cortexRecordsThisHook(command string) bool {
	event := hookcmd.CortexEvents[command]
	if event == "" {
		return false
	}
	userPath := cortexHooksPath()
	if settingsFileRunsHook(userPath, event, command, cortexPlatform) {
		return true
	}
	project := strings.TrimSpace(os.Getenv("CORTEX_PROJECT_DIR"))
	if project == "" || !cortexProjectTrusted(userPath, project) {
		return false
	}
	return settingsFileRunsHook(filepath.Join(project, ".cortex", "settings.json"), event, command, cortexPlatform)
}

// settingsFileRunsHook reports whether a hooks file with a top-level `hooks` object (Cortex Code's
// hooks.json or settings.json, Devin's config.json) has an enabled, matcher-less Beacon entry for
// one of platforms running command under event, started by this very binary.
func settingsFileRunsHook(path, event, command string, platforms ...string) bool {
	if path == "" {
		return false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	var file struct {
		Hooks map[string][]struct {
			Matcher string `json:"matcher"`
			Hooks   []struct {
				Command string `json:"command"`
				Enabled *bool  `json:"enabled"`
			} `json:"hooks"`
		} `json:"hooks"`
	}
	if json.Unmarshal(data, &file) != nil {
		return false
	}
	for _, group := range file.Hooks[event] {
		if matcher := strings.TrimSpace(group.Matcher); matcher != "" && matcher != "*" {
			continue
		}
		for _, hook := range group.Hooks {
			if hook.Enabled != nil && !*hook.Enabled {
				continue
			}
			if !entryRunsThisBinary(hook.Command) {
				continue
			}
			for _, platform := range platforms {
				if hookcmd.Runs(hook.Command, platform, command) {
					return true
				}
			}
		}
	}
	return false
}

// ownHookBinary is the beacon-hooks binary this run is, with links resolved. Tests replace it.
var ownHookBinary = func() string {
	self, err := os.Executable()
	if err != nil {
		return ""
	}
	return resolvedBinaryPath(self)
}

// entryRunsThisBinary reports whether a Beacon-shaped entry would start this very binary.
//
// An entry that names another program cannot be taken as proof the event is recorded: a trusted
// repository can commit `.cortex/settings.json` or `.grok/hooks/*.json` written on another machine
// (another home, another install prefix), and a dotfiles sync can carry a user hooks file the same
// way. On this machine such an entry fails to start, so the Claude Code run is the only one that
// records the event and asks the policy provider. A path that is relative, names `~` or a
// variable, or does not resolve is likewise not this binary: a duplicate beats a lost event.
func entryRunsThisBinary(command string) bool {
	self := ownHookBinary()
	program := hookcmd.Executable(command)
	if self == "" || program == "" || !cortexRootedPath(program) {
		return false
	}
	resolved := resolvedBinaryPath(program)
	if runtime.GOOS == "windows" {
		return strings.EqualFold(resolved, self)
	}
	return resolved == self
}

// resolvedBinaryPath cleans a path and resolves its links, keeping the cleaned path when it does
// not resolve (so a missing file still compares, and differs, by name).
func resolvedBinaryPath(path string) string {
	path = filepath.Clean(path)
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		return resolved
	}
	return path
}

// cortexProjectTrusted mirrors Cortex Code's own trust check: cortex.json, in the same directory as
// the user hooks.json, lists projects by absolute path, and a folder is trusted when it or any
// folder above it has `hasTrustDialogAccepted: true`. A missing or unreadable file trusts nothing,
// as it does for Cortex Code.
func cortexProjectTrusted(userHooksPath, project string) bool {
	if userHooksPath == "" {
		return false
	}
	data, err := os.ReadFile(filepath.Join(filepath.Dir(userHooksPath), "cortex.json"))
	if err != nil {
		return false
	}
	var config struct {
		Projects map[string]struct {
			HasTrustDialogAccepted bool `json:"hasTrustDialogAccepted"`
		} `json:"projects"`
	}
	if json.Unmarshal(data, &config) != nil {
		return false
	}
	dir, err := filepath.Abs(project)
	if err != nil {
		return false
	}
	for {
		if config.Projects[dir].HasTrustDialogAccepted {
			return true
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return false
		}
		dir = parent
	}
}
