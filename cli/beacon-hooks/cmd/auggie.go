package cmd

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/asymptote-labs/agent-beacon/cli/beacon-hooks/internal/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon-hooks/internal/logging"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	hookdiff "github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/diff"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/policycontract"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/toolclass"
)

// Augment Code's Auggie CLI payload readers and tool taxonomy.
//
// Auggie 1.x is a rewrite on the pi coding agent with a hook runner of its own, configured in the
// `hooks` object of its settings.json files. Every payload carries the same base envelope:
//
//	{"hook_type": "PostToolUse", "hook_event_name": "PostToolUse",
//	 "conversation_id": "...", "cwd": "/repo", "workspace_roots": ["/repo"], ...}
//
// and the event adds its own fields: `tool_name`, `tool_input` and `is_mcp_tool` on both tool
// events; `tool_result` (content blocks), `tool_output` (their text), `tool_error`,
// `tool_is_error` and, for `write` and `edit`, `file_changes` on PostToolUse; `user_prompt` on
// PromptSubmit; `agent_stop_cause` on Stop. Read from @augmentcode/auggie 1.2.3, not from a
// captured run. It rides the shared subcommands, as the other Claude-shaped runtimes do; what is
// here is what the shared readers do not settle:
//
//   - The session id is `conversation_id` (see resolveSessionID), and the prompt is `user_prompt`,
//     which the shared prompt reader already knows.
//
//   - The tool taxonomy. Auggie's tools are pi's lowercase names plus Augment's own
//     (`codebase-retrieval`, `web-fetch`, `web-search`, the sub-agent tools), and a hook whose
//     matcher names a pre-1.x tool receives that tool's old name instead (`launch_process`,
//     `read-file`, `edit_file`). `web-search` and `codebase-retrieval` would read as file reads to
//     the shared substring classifier, so every known name answers from the table.
//
//   - MCP. Auggie names an MCP tool `<tool>_<server>`, with no `mcp` in it, and says the call is an
//     MCP call only through `is_mcp_tool` on the envelope. Beacon's hooks opt into
//     `includeMCPMetadata`, which adds the server and the tool's own name as `mcp_metadata`.
//
//   - The result. It is `tool_output` beside the tool name rather than a `tool_response` object,
//     and a failure is `tool_is_error`. A shell command that exits non-zero is a failure whose
//     text ends with `Command exited with code N`; that is recorded as the command it is, with the
//     exit code, as Claude Code's failed Bash is.
//
//   - Edits. `file_changes` lists, per call, what `write` and `edit` changed. It is present on a
//     failed call too, computed from the arguments, so it is read only when `tool_is_error` is
//     false.
//
// Not collected, because the payloads do not carry them: approvals (Auggie fires no hook when it
// asks the user, so none is synthesized), token usage, and the agent's final reply. The reply is
// available only by opting a Stop hook into `includeConversationData`, which makes Auggie read
// every file before and after each edit and send the full contents of every changed file to the
// Stop hook. Beacon does not impose that on every session for one field.

const auggiePlatform = "auggie"

// auggieBlockExitCode is how an Auggie hook refuses the tool call that triggered it.
//
// Auggie's PreToolUse runner reads exit code 2 as a deny, with stderr as the reason, whatever
// stdout says. A JSON deny would have to be printed, and Auggie hands a hook's plain stdout to
// the session (as context on SessionStart, as a message to the user elsewhere), so Beacon prints
// nothing on this runtime and refuses by exit code.
const auggieBlockExitCode = 2

// auggieCall is what the current payload's envelope says about its tool call, kept for the shared
// readers that are handed only the tool's name and arguments. readStdinJSON sets it for every
// Auggie payload, so it never describes an earlier one.
type auggieCall struct {
	cwd       string
	isMCP     bool
	mcpServer string
	mcpTool   string
}

var currentAuggieCall auggieCall

// noteAuggiePayload records the envelope fields of an Auggie payload. A no-op on other platforms.
func noteAuggiePayload(input map[string]interface{}) {
	currentAuggieCall = auggieCall{}
	if platformFlag != auggiePlatform || input == nil {
		return
	}
	currentAuggieCall.cwd = getFirstStr(input, "cwd")
	if currentAuggieCall.cwd == "" {
		if roots, ok := input["workspace_roots"].([]interface{}); ok && len(roots) > 0 {
			currentAuggieCall.cwd, _ = roots[0].(string)
		}
	}
	isMCP, _ := input["is_mcp_tool"].(bool)
	currentAuggieCall.isMCP = isMCP
	if !isMCP {
		return
	}
	if metadata, ok := input["mcp_metadata"].(map[string]interface{}); ok {
		currentAuggieCall.mcpServer = firstToolString(metadata, "mcpExecutedToolServerName")
		currentAuggieCall.mcpTool = firstToolString(metadata, "mcpExecutedToolName")
	}
}

// auggieMCPServerTool returns the server and tool of the current MCP call.
//
// The metadata Beacon opts into names both. Without it -- a payload from a hook that did not opt
// in -- the server is unknown and the whole name is recorded as the tool, rather than guessing
// where `<tool>_<server>` splits when either half may contain an underscore.
func auggieMCPServerTool(toolName string) (server, tool string) {
	server, tool = currentAuggieCall.mcpServer, currentAuggieCall.mcpTool
	if tool == "" {
		tool = strings.TrimSpace(toolName)
		if server != "" {
			tool = strings.TrimSuffix(tool, "_"+auggieSanitizeServer(server))
		}
	}
	return server, tool
}

// auggieSanitizeServer is how Auggie writes a server name into an MCP tool name: every character
// outside [A-Za-z0-9_-] becomes an underscore.
var auggieServerNameUnsafe = sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(`[^A-Za-z0-9_-]`) })

func auggieSanitizeServer(server string) string {
	return auggieServerNameUnsafe().ReplaceAllString(server, "_")
}

// auggieRooted reports whether path starts at the root of a drive: `/` everywhere, and also `\`
// on Windows.
func auggieRooted(path string) bool {
	return strings.HasPrefix(path, "/") || (filepath.Separator == '\\' && strings.HasPrefix(path, `\`))
}

// auggieResolvePath resolves a tool's path the way Auggie does before it touches the file: `~` is
// the home directory and a relative path is relative to the session's working directory. A
// relative path with no working directory to resolve against is returned as written.
func auggieResolvePath(path string) string {
	path = strings.TrimSpace(path)
	if path == "" {
		return ""
	}
	if path == "~" || strings.HasPrefix(path, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, strings.TrimPrefix(path, "~"))
		}
		return path
	}
	// A rooted path is not joined to the working directory, as Node's path.resolve does not: on
	// Windows `\repo\a.go` has no drive but is rooted. This also keeps resolution idempotent, which
	// matters because a path is resolved once when the fields are built and checked again later.
	if !filepath.IsAbs(path) && !auggieRooted(path) && currentAuggieCall.cwd != "" {
		return filepath.Join(currentAuggieCall.cwd, path)
	}
	return path
}

// auggieToolFailed reports whether a post-tool payload is a failed call.
func auggieToolFailed(input map[string]interface{}) bool {
	failed, _ := input["tool_is_error"].(bool)
	return failed
}

// auggieToolResponse is the result of an Auggie call in the shape the shared readers take.
func auggieToolResponse(input map[string]interface{}) map[string]interface{} {
	if output := getFirstStr(input, "tool_output"); output != "" {
		return map[string]interface{}{"output": output}
	}
	return nil
}

// auggieExitLine is the sentence Auggie's bash tool appends to a command's output when the command
// exited non-zero, as the last thing in the failure text.
var auggieExitLine = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`Command exited with code (-?\d+)\s*$`)
})

// auggieExitCode reads the exit code from a failed shell call's text. Only the end of the text is
// read: everything above it is the command's own output, and a command that prints the same
// sentence must not decide the event's exit code.
func auggieExitCode(text string) (int, bool) {
	match := auggieExitLine().FindStringSubmatch(text)
	if match == nil {
		return 0, false
	}
	code, err := strconv.Atoi(match[1])
	if err != nil {
		return 0, false
	}
	return code, true
}

// applyAuggieToolResult attaches what the shared readers do not take from an Auggie result: a
// failure's text, and a shell command's output with the exit code a failed one reports.
//
// Auggie reports a command that exited non-zero as an error because its bash tool throws on a
// non-zero exit; the shared outcome rule keeps it command.executed and marks the failed outcome,
// and the command it ran keeps its output and exit code here. The exit code of a successful call is not
// written: Auggie's bash tool treats a command killed by a signal as a success, so success does not
// mean 0.
func applyAuggieToolResult(event *asymptoteobserve.Event, toolName string, input map[string]interface{}) {
	auggieResolveEventPaths(event)
	failed := auggieToolFailed(input)
	if failed {
		tool := asymptoteobserve.ToolInfo{}
		if event.Tool != nil {
			tool = *event.Tool
		}
		tool.Name = toolName
		event.Tool = &tool
		// The schema's tool block has no error, so the failure's text is kept under raw.tool.error.
		if text := getFirstStr(input, "tool_error", "tool_output"); text != "" {
			addRaw(event, map[string]interface{}{"tool": map[string]interface{}{"error": text}})
		}
	}
	if hookToolKind(toolName, resolveToolInput(input), nil) != toolclass.Command {
		return
	}
	output := getFirstStr(input, "tool_output", "tool_error")
	if output != "" {
		commandOf(event).Output = output
		if event.Content == nil {
			event.Content = asymptoteobserve.ContentMarker(output)
		}
	}
	if failed {
		if code, ok := auggieExitCode(output); ok {
			commandOf(event).ExitCode = &code
		}
	}
}

// auggieFieldPath is the path Auggie acts on for a path argument, in the form file events carry.
func auggieFieldPath(path string) string {
	if resolved := hookdiff.NormalizePath(auggieResolvePath(path)); resolved != "" {
		return resolved
	}
	return path
}

// auggieResolveEventPaths rewrites the file path the shared reader took from the tool's arguments
// into the path Auggie acted on. toolEventWithResponse already resolves it, so this is a no-op for
// an event it built; it stays for an event assembled another way.
func auggieResolveEventPaths(event *asymptoteobserve.Event) {
	if event.File == nil {
		return
	}
	resolved := auggieFieldPath(event.File.Path)
	if resolved == "" || resolved == event.File.Path {
		return
	}
	event.File.Path = resolved
	if event.Tool != nil && event.Tool.Path != "" {
		event.Tool.Path = resolved
	}
}

// parseAuggieEdits turns one post-tool payload into the file edits it performed: one per file in
// `file_changes`, which for `edit` lists each replaced span of the file separately.
//
// An empty result is not a failure: it means this payload is not a recordable edit, and the caller
// falls through to the observing path, which still records the call. A failed call is one of
// those, because Auggie computes `file_changes` from the arguments and sends it whether or not the
// write landed.
func parseAuggieEdits(input map[string]interface{}, logger *logging.Logger) []*evaluationParams {
	toolName := getFirstStr(input, "tool_name")
	if !writesContent(hookToolKind(toolName, resolveToolInput(input), nil)) || auggieToolFailed(input) {
		return nil
	}
	changes, ok := input["file_changes"].([]interface{})
	if !ok || len(changes) == 0 {
		return nil
	}
	type fileEdit struct {
		kind  toolclass.Kind
		diffs []string
	}
	var order []string
	byPath := map[string]*fileEdit{}
	for _, entry := range changes {
		change, ok := entry.(map[string]interface{})
		if !ok {
			continue
		}
		path := hookdiff.NormalizePath(auggieResolvePath(firstToolString(change, "path")))
		if path == "" {
			continue
		}
		content, _ := change["content"].(string)
		oldContent, _ := change["oldContent"].(string)
		var kind toolclass.Kind
		var diffStr string
		switch firstToolString(change, "changeType") {
		case "create":
			// The whole file as it now is.
			kind, diffStr = toolclass.FileCreated, hookdiff.FromContentChange(path, "", content)
		case "edit":
			// One replaced span: `oldContent` is the text matched and `content` what replaced it,
			// not the file before and after.
			kind, diffStr = toolclass.FileModified, hookdiff.FromEditFragments(path, oldContent, content)
		case "delete":
			kind = toolclass.FileDeleted
		default:
			continue
		}
		edit, seen := byPath[path]
		if !seen {
			edit = &fileEdit{kind: kind}
			byPath[path] = edit
			order = append(order, path)
		}
		if diffStr != "" {
			edit.diffs = append(edit.diffs, diffStr)
		}
	}
	var edits []*evaluationParams
	for _, path := range order {
		edit := byPath[path]
		if !config.IsScannableFile(path) {
			logger.Debug("Skipping non-scannable file: " + path)
			continue
		}
		if len(edit.diffs) == 0 {
			logger.Debug("Could not construct diff, skipping", "tool_name", toolName, "file_path", path)
			continue
		}
		edits = append(edits, &evaluationParams{
			sessionID: resolveSessionID(input, auggiePlatform),
			toolName:  toolName,
			filePath:  path,
			diffStr:   strings.Join(edit.diffs, "\n\n"),
			kind:      edit.kind,
		})
	}
	return edits
}

// auggieStop adds how the turn ended, which Auggie reports as `agent_stop_cause`: `end_turn`,
// `interrupted`, `error` or `empty_completion`. Recorded verbatim as turn.status, the field
// Cursor's stop status uses, so an interrupted or failed turn does not read like a finished one.
func auggieStop(event *asymptoteobserve.Event, input map[string]interface{}) {
	if cause := strings.TrimSpace(getFirstStr(input, "agent_stop_cause")); cause != "" {
		event.Turn = &asymptoteobserve.TurnInfo{Status: cause}
	}
}

// auggiePolicyDenial is the policy seam's denial on Auggie: exit code 2 with the reason on stderr.
// Only the pre-tool phase can reach it, because Auggie has no permission-request hook.
func auggiePolicyDenial(reason string, phase policycontract.Phase) *policyDenial {
	if phase != policycontract.PhasePreTool {
		return nil
	}
	return &policyDenial{exitCode: auggieBlockExitCode, stderr: reason}
}
