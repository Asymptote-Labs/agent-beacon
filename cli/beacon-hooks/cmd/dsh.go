package cmd

import (
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon-hooks/internal/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon-hooks/internal/logging"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	hookdiff "github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/diff"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/toolclass"
)

// DeepSeek Harness payload readers and tool taxonomy.
//
// DeepSeek Harness (`dsh`) is a plugin-composed TypeScript agent runtime. It reaches Beacon
// through a bridge DeepSeek ships in the CLI, `@deepseek-ai/dsh-hooks-claude-code`, whose whole
// purpose is to run an existing Claude Code hooks file against the harness's own extension points.
// So the envelope is not merely similar to Claude Code's, it is Claude Code's, field for field:
//
//	{"hook_event_name": "PreToolUse", "session_id": "...", "transcript_path": "",
//	 "cwd": "...", "tool_name": "bash", "tool_input": {...}, "tool_use_id": "...",
//	 "tool_response": "...", "prompt": "...", "source": "...",
//	 "agent_id": "...", "agent_type": "general-purpose", "stop_hook_active": false}
//
// dsh therefore rides the shared subcommands, the way Kiro and OpenHands do and for the same
// reason: the shared path already carries log rotation, session state, the policy seam, content
// retention and the tool call id, and a second implementation of those is the thing that drifts.
// There is no envelope reader in this file, because there is nothing to translate -- `session_id`,
// `cwd`, `prompt`, `tool_use_id` and the subagent pair all resolve through the shared default
// cases. MCP is the same story: dsh names an MCP tool `mcp__<server>__<tool>`, which is the
// spelling the shared detection and the shared server/tool split already read.
//
// What is here is everything the envelope does not settle:
//
//   - The tool taxonomy. dsh publishes a generated tool catalog with both the names and the full
//     argument schemas, so unlike Kiro this table is backed by schemas rather than inferred from
//     names -- and it is exhaustive over what the catalog lists rather than a best guess.
//
//   - `str_replace_editor`, which multiplexes view/create/str_replace/insert onto a `command`
//     argument. That is the OpenHands `file_editor` and Kiro `fs_write` hazard exactly, and it is
//     guarded the same way.
//
//   - `terminal_send`, whose command line is named `text`. Nothing in the shared reader's key list
//     finds it, so a persistent-terminal command would be recorded with no command in it.
//
//   - The flattened result. The bridge collapses a tool result to text before it reaches the hook
//     (`tool_response` is a string, not an object), so a shell command's output arrives as one
//     string and the exit code arrives inside it, as the `[exit code: N]` marker dsh's bash and
//     pwsh tools document.
//
// Deliberately not read: `hook_event_name`. Beacon binds each dsh event to a distinct subcommand
// in the hooks file it writes, so the command that is running already knows which event it is
// answering.
//
// Deliberately not read: `transcript_path`. The bridge always sends the empty string -- the
// harness's persistence seam exposes no artifact path, and its default session log is Zstandard
// compressed and not readable by a hook script. The shared default reader asks for the key and
// gets "", which is the correct answer rather than a gap to work around.
//
// Not collected, because the bridge exposes none of it on a hook: token usage and cost, a
// session-end event (dsh has none; `Stop` is the closing event and fires per turn), operator
// approval decisions (there is no PermissionRequest event -- see the pre-tool observing branch),
// compaction, and a per-tool error flag. That last one is why this file has no failure predicate:
// the bridge hands a hook `blocksToText(result.content)` and nothing else, so a tool that failed
// and a tool that succeeded are indistinguishable at the hook, and inventing a `tool.failed` from
// a non-zero shell exit would turn every failing test run into a high-severity event -- the call
// the Kiro and OpenHands readers already settled the same way.

const dshPlatform = "dsh"

// dshResultText is the tool output the bridge flattened into `tool_response`.
//
// `tool_response` arrives as a plain string -- the bridge calls blocksToText on the result's
// content blocks before building the payload -- and the shared resolveToolResponse wraps a string
// response as {"result": <string>} so the rest of the pipeline has a map to work with. This reads
// that one key back out.
//
// The type assertion is deliberate rather than a call to the shared string reader, for the reason
// the Kiro version gives: that reader normalizes any value through fmt.Sprint, so a non-string
// would come back as Go's rendering of whatever it is, written into a field a person reads as
// command output.
func dshResultText(toolResponse map[string]interface{}) string {
	if toolResponse == nil {
		return ""
	}
	if text, ok := toolResponse["result"].(string); ok {
		return text
	}
	return ""
}

// applyDshToolResult attaches what the shared toolEventWithResponse cannot reach: a shell
// command's output and exit status (toolclass.DeepSeekExitCode). The bridge flattens a tool result
// to text before the hook sees it, so the output of a command call is the whole result.
func applyDshToolResult(event *asymptoteobserve.Event, toolName string, toolInput, toolResponse map[string]interface{}) {
	if hookToolKind(toolName, toolInput, nil) != toolclass.Command {
		return
	}
	output := dshResultText(toolResponse)
	if output == "" {
		return
	}
	command := commandOf(event)
	command.Output = output
	if code, ok := toolclass.DeepSeekExitCode(output); ok {
		command.ExitCode = &code
	}
	// The retention marker describes the command output specifically, so it is not overwritten: a
	// caller that already retained something -- a diff -- has the more specific claim.
	if event.Content == nil {
		event.Content = asymptoteobserve.ContentMarker(output)
	}
}

// parseDshEdit turns one post-tool payload into the file edit it performed, or nil when it is not
// one.
//
// nil is not a failure. It means this payload is not a recordable edit -- a read, a shell command,
// an editor `view`, a write whose arguments this build could not read -- and the caller falls
// through to the observing path, which still records the tool call with its path and operation.
//
// There is no failed-write guard here, unlike the Kiro and Qwen readers, and its absence is the
// one thing about this function worth knowing. Those runtimes report a failed write with the same
// tool name and arguments as a successful one and a flag on the result that separates them; the
// dsh bridge sends no such flag, so a write that threw is indistinguishable at the hook from one
// that landed. The diff is built from the arguments either way. What that costs is a diff recorded
// for a write that failed -- stated here rather than papered over by substring-matching the result
// text for the word "error", which would drop real diffs whenever a file's contents contain it.
func parseDshEdit(input map[string]interface{}, logger *logging.Logger) *evaluationParams {
	toolName := getFirstStr(input, "tool_name")
	toolInput := resolveToolInput(input)
	toolResponse := resolveToolResponse(input)

	kind := hookToolKind(toolName, toolInput, nil)
	if !writesContent(kind) {
		return nil
	}
	filePath := hookdiff.NormalizePath(firstToolString(toolInput, "file_path", "path"))
	if filePath == "" {
		return nil
	}
	if !config.IsScannableFile(filePath) {
		logger.Debug("Skipping non-scannable file: " + filePath)
		return nil
	}
	diffStr := dshDiff(toolName, toolInput, toolResponse)
	if diffStr == "" {
		logger.Debug("Could not construct diff, skipping", "tool_name", toolName, "file_path", filePath)
		return nil
	}
	return &evaluationParams{
		sessionID: resolveSessionID(input, dshPlatform),
		toolName:  toolName,
		filePath:  filePath,
		diffStr:   diffStr,
		kind:      kind,
	}
}

// dshDiff builds the unified diff for a dsh write, choosing the builder by the shape of the call's
// arguments rather than by the tool's name alone.
//
// `write` and `edit` go through the shared FromToolResponse, which already knows both by those
// exact lowercase names and reads `file_path` with `content` and `old_string`/`new_string` -- dsh's
// fs tools use the ecosystem spellings verbatim, so there is nothing to translate.
//
// `str_replace_editor` goes through FromEditorCommandWrite, which is the Anthropic text-editor
// shape: `path` with `file_text`, `old_str` and `new_str`, selected by a `command` argument. dsh is
// the second runtime to ship that tool and the builder is the same one Kiro's write path uses.
func dshDiff(toolName string, toolInput, toolResponse map[string]interface{}) string {
	if strings.EqualFold(strings.TrimSpace(toolName), "str_replace_editor") {
		operation := strings.ToLower(strings.TrimSpace(firstToolString(toolInput, "command")))
		return hookdiff.FromEditorCommandWrite(operation, toolName, toolInput, toolResponse)
	}
	return hookdiff.FromToolResponse(strings.ToLower(strings.TrimSpace(toolName)), toolInput, toolResponse)
}
