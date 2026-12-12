package cmd

import (
	"github.com/asymptote-labs/agent-beacon/cli/beacon-hooks/internal/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon-hooks/internal/logging"
	hookdiff "github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/diff"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/toolclass"
)

// goose payload readers and tool taxonomy.
//
// goose (Block) ships a native hook system modelled on the Open Plugins hooks specification: a
// plugin declares commands in `<plugin-root>/hooks/hooks.json`, goose runs each matching command
// with the event as JSON on stdin, and the events line up closely enough with the subcommands this
// binary already has that goose rides them rather than getting a mapper of its own. That is the
// OpenHands and Kiro shape, and it is chosen for the same reason: the shared path already carries
// the inventory heartbeat, log rotation, session state, the policy seam, content retention and the
// tool call id, and a second implementation of those is the thing that drifts.
//
// The envelope is goose's HookContext:
//
//	{"event": "PreToolUse", "session_id": "...", "matcher_context": "shell",
//	 "tool_call_id": "...", "tool_name": "shell", "tool_input": {...},
//	 "message": "...", "last_assistant_message": "...", "working_dir": "..."}
//
// Three fields differ from the Claude spelling the shared readers use: the event name is `event`
// and not `hook_event_name`, the working directory is `working_dir` and not `cwd`, and the prompt
// is `message` and not `prompt`. `session_id`, `tool_name`, `tool_input` and `tool_call_id` are
// spelled exactly as Claude spells them, so the shared readers find those with no branch -- the
// tool call id in particular already resolves through asymptoteobserve.ToolCallIDKeys, which
// carries `tool_call_id`.
//
// Unlike OpenHands, `event` *is* read here rather than being left to the subcommand binding. goose
// reports a failed tool call as a separate event, `PostToolUseFailure`, whose payload is otherwise
// identical to `PostToolUse` -- same tool name, same arguments, no result either way. The event
// name is therefore the only thing that distinguishes a write that landed from one that did not,
// and both are bound to `post-tool`.
//
// What goose does not send, and what that costs:
//
//   - No tool output, ever. `HookContext` has a `tool_output` field and no emission site in the
//     runtime populates it, so a shell command's exit code and output, a file read's contents and
//     an MCP call's result are all absent. Commands are recorded as executed with their command
//     line and nothing about how they went.
//   - No token usage and no cost. goose reports both, but over OTLP rather than to a hook; that is
//     what the OTLP path collects, and it is why a goose endpoint wants both paths installed.
//   - No operator approval decision. goose does ask -- `ToolApprovalOperation` runs the permission
//     judge and can stop for a person -- and exposes none of it to a hook. Approvals are therefore
//     not synthesized here, matching the Cline, Pi, OpenHands and Kiro decision. The branch in
//     runPreTool carries that reasoning, together with why answering goose's blocking events with
//     an explicit allow is nevertheless safe.
//   - No working directory on three of the events; see gooseWorkingDir.
const goosePlatform = "goose"

// gooseEventPostToolUseFailure is the only goose event name this binary has to recognize.
//
// Every other event it subscribes to is bound to its own subcommand, so the command that is
// running already knows which event it is answering -- the OpenHands reasoning. `PostToolUse` and
// `PostToolUseFailure` are the exception: they share the `post-tool` subcommand because their
// payloads are identical, and the name is the only thing that tells them apart.
const gooseEventPostToolUseFailure = "PostToolUseFailure"

// gooseBlockingEventResponse is the reply goose's two blocking events require.
//
// goose runs `PreToolUse` and `Stop` through emit_blocking, which classifies what the hook wrote to
// stdout instead of ignoring it. Exit 0 with empty stdout or `{"decision":"allow"}` allows the
// call, while exit 0 with any other non-empty stdout carrying no recognized decision is classified
// as a *failure*: goose logs one per tool call and per turn, and on a PreToolUse rule configured
// `on_failure: block` it denies the call outright. The no-op `{}` every other runtime reads as "no
// opinion" lands there, and so does `{"permission":"allow"}` -- goose reads `decision` and accepts
// only "allow" and "block". Printing an explicit `{"decision":"allow"}` keeps Beacon aligned with
// the shared JSON-stdout response path without triggering that failure classification.
//
// Saying "allow" approves nothing. goose's hook chain is a plugin-policy layer inside
// ToolExecutionOperation, and the pipeline registers ToolApprovalOperation *before* it, so the
// operator's decision has already been made by the time a hook is consulted; HookDecision::Allow
// means "this policy hook does not object" and reaches no permission judge. That is what separates
// goose from Qwen Code, where "allow" would genuinely disarm the user's own prompts and Beacon
// therefore answers with an empty object.
//
// Shared by both callers rather than written twice, because the two events are one contract: a
// change to what goose accepts has to reach pre-tool and stop together, and the literal appearing
// in two files is how one of them gets left behind.
var gooseBlockingEventResponse = map[string]interface{}{"decision": "allow"}

// gooseHookEvent reads which goose lifecycle event a payload describes.
func gooseHookEvent(input map[string]interface{}) string {
	return getFirstStr(input, "event")
}

// gooseToolFailed reports whether a post-tool payload describes a call that failed.
//
// The event name, and nothing else, because on this runtime there is nothing else. goose splits
// the post-tool event in two -- `PostToolUse` for a result that is not flagged `is_error`,
// `PostToolUseFailure` for one that is or for a transport error -- and then sends an identical
// payload either way. No error string, no exit code, no result.
//
// This is what the diff path guards on. goose's `edit` requires its `before` text to match the
// file exactly and uniquely and fails the call otherwise, so a failed edit arrives carrying the
// same `before` and `after` as a successful one. Building a diff from it would assert that a file
// changed when the edit never landed -- the same false positive the Qwen and OpenHands guards
// exist to prevent, reached by a different route.
func gooseToolFailed(input map[string]interface{}) bool {
	return gooseHookEvent(input) == gooseEventPostToolUseFailure
}

// gooseWorkingDir resolves the directory the agent is working in.
//
// The payload field is `working_dir`, which the shared resolveCwd does not read.
//
// There is deliberately no fallback. goose omits the field on three of the events Beacon
// subscribes to -- `SessionStart` and `SessionEnd` when they come from the agent rather than the
// CLI session loop, and a `UserPromptSubmit` raised by steering mid-turn -- and the obvious
// fallback, the hook process's own working directory, is wrong in exactly the case that matters:
// goose runs hooks with `sh -c` inheriting its own cwd, which is the project directory under the
// CLI and the application bundle under the desktop app. A desktop session would therefore record
// every event against a path that looks like a repository, resolves to nothing, and reaches
// customer logs -- which is worse than recording no path, the judgement the Cline workspace reader
// already makes about file:// URIs.
//
// What the omission costs is bounded and known: those three events carry no session.working_directory
// and no repository. Every tool event does carry `working_dir`, and those are the events a
// repository attribution is actually read from.
func gooseWorkingDir(input map[string]interface{}) string {
	return getFirstStr(input, "working_dir")
}

// goosePrompt reads the submitted prompt text.
//
// `message` is deliberately not added to the shared key list in runPromptSubmit, for the reason
// the OpenHands reader states: that list is consulted for every hook runtime, and `message` is an
// ordinary key that carries something other than the user's prompt in other runtimes' payloads --
// a status line, a tool result, an error -- so widening it would put one of those into prompt.text
// for a runtime that has nothing to do with goose.
func goosePrompt(input map[string]interface{}) string {
	return getFirstStr(input, "message")
}

// gooseToolPath reads the file a `read_image` call read, which the shared path list misses: its
// argument is `source`, documented as "local file path or http(s) URL". A URL is not a filesystem
// path, so a call that fetched one (toolclass.Goose classifies it as a plain tool) records no file
// -- the judgement the Cline workspace reader already makes, applied to the one built-in whose
// argument is ambiguous.
func gooseToolPath(toolName string, toolInput map[string]interface{}) string {
	if _, local := toolclass.SplitGooseToolName(toolName); local != "read_image" {
		return ""
	}
	if toolclass.Goose.Classify(toolclass.Call{Name: toolName, Args: toolInput}).Kind != toolclass.FileRead {
		return ""
	}
	return firstToolString(toolInput, "source")
}

// parseGooseEdit turns one post-tool payload into the file edit it performed, or nil when it
// performed none.
//
// nil is not a failure. It means this payload is a read, a shell command, an MCP call, a failed
// write, or a built-in whose arguments this build could not read -- and the caller falls through
// to the observing path, which still records the tool call with its path and operation.
func parseGooseEdit(input map[string]interface{}, logger *logging.Logger) *evaluationParams {
	// A failure is not an edit. goose sends the same tool name and the same arguments either way,
	// so the event name is the only guard there is; without it a `before`/`after` pair from an edit
	// that never matched would be recorded as a completed file.modified.
	if gooseToolFailed(input) {
		return nil
	}

	toolName := getFirstStr(input, "tool_name")
	toolInput := resolveToolInput(input)
	kind := hookToolKind(toolName, toolInput, nil)
	if !writesContent(kind) {
		return nil
	}

	path := hookdiff.NormalizePath(firstToolString(toolInput, "path"))
	if path == "" {
		return nil
	}
	if !config.IsScannableFile(path) {
		logger.Debug("Skipping non-scannable file: " + path)
		return nil
	}

	var diffStr string
	if kind == toolclass.FileModified {
		// `before` and `after` are fragments of the file rather than whole copies of it -- goose's
		// edit replaces one exactly-matching, uniquely-occurring span -- so this is the same shape
		// as Claude Code's old_string/new_string and takes the fragment builder, not the
		// whole-content one. FromContentChange would render the two fragments as if they were the
		// entire file before and after.
		diffStr = hookdiff.FromEditFragments(path, firstToolString(toolInput, "before"), firstToolString(toolInput, "after"))
	} else {
		// `write` carries the whole new file under `content`, which is exactly the shape the shared
		// reader's "write" case already handles, down to resolving the path from `path`. Reused
		// rather than restated so goose's creation diffs and every other runtime's stay one
		// implementation.
		diffStr = hookdiff.FromToolResponse("write", toolInput, nil)
	}
	if diffStr == "" {
		logger.Debug("Could not construct diff, skipping", "tool_name", toolName, "file_path", path)
		return nil
	}

	return &evaluationParams{
		sessionID: resolveSessionID(input, goosePlatform),
		toolName:  toolName,
		filePath:  path,
		diffStr:   diffStr,
		kind:      kind,
	}
}
