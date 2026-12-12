package cmd

import (
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon-hooks/internal/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon-hooks/internal/logging"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	hookdiff "github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/diff"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/toolclass"
)

// Kiro payload readers and tool taxonomy.
//
// Kiro (AWS) runs one agent harness behind the Kiro IDE, the Kiro CLI, Web, Mobile and Crew, and
// the local surfaces all load the same `.kiro/hooks/*.json` files. Its hook envelope is spelled
// exactly the way Claude Code spells its own:
//
//	{"hook_event_name": "preToolUse", "cwd": "...", "session_id": "...",
//	 "tool_name": "read", "tool_input": {...}, "tool_response": {...},
//	 "prompt": "...", "assistant_response": "..."}
//
// So Kiro rides the shared subcommands, the way OpenHands does and for the same reason: the shared
// path already carries log rotation, session state, the policy seam,
// content retention and the tool call id, and a second implementation of those would be the thing
// that drifts. There is not one envelope reader in this file, because there is nothing to
// translate -- `session_id`, `cwd` and `prompt` all resolve through the shared default cases.
//
// What is here is everything the envelope does not settle:
//
//   - The tool taxonomy. Kiro's tool names are published and its argument schemas are not, so the
//     classification below is keyed on names only. Every entry in the table comes from Kiro's own
//     tool catalog and its CLI tool reference, including the aliases, because a hook payload
//     carries whichever spelling the surface used.
//
//   - The read tool's arguments. `read`/`fs_read` takes an `operations` array rather than a `path`,
//     which is the one argument shape Kiro documents, and the shared path reader cannot see into
//     it.
//
//   - MCP. Kiro names an MCP tool `@server/tool`, which contains none of the signals the shared
//     MCP detection looks for.
//
//   - Stdout. On Kiro a hook's stdout is not a response object, it is text handed to the model.
//     See hookStdoutIsConsumedAsAgentContext.
//
// Deliberately not read: `hook_event_name`. Beacon binds each Kiro event to a distinct subcommand
// in the hooks file it writes, so the command that is running already knows which event it is
// answering.
//
// Deliberately not retained under `raw`: the envelope has no field left over once the readers
// below have run, so keeping the whole payload would duplicate `tool_input` and `tool_response`
// -- file contents included -- to preserve nothing.

const kiroPlatform = "kiro"

// hookStdoutIsConsumedAsAgentContext reports whether a runtime feeds a hook's stdout to the model
// rather than parsing it as a response object.
//
// Kiro does. Its contract is exit codes, not JSON: on exit 0 the hook's stdout is *added to the
// agent's context* for SessionStart and UserPromptSubmit and ignored for everything else, and a
// block is exit code 2 with the reason on stderr. There is no response object to return.
//
// Beacon's shared commands all finish by writing a JSON object to stdout -- `{}` for most of them,
// `{"permission":"allow"}` for Cursor's pre-tool -- which every other runtime reads as "no opinion". On
// Kiro those same bytes are not read at all on the tool events, and are pasted into the model's
// context on the two events that are. A hook whose job is to observe would be putting `{}` in
// front of the model at the start of every session and before every prompt: a small amount of
// unexplained text in the context window, contributed by a component the user installed to watch
// rather than to speak.
//
// So on Kiro nothing is written to stdout at all. Silence is a valid and complete answer under an
// exit-code contract, which is what makes this safe rather than merely tidy.
//
// Written as a question about the runtime rather than as `platform == kiroPlatform` inline,
// because it is a property other runtimes have -- Claude Code's SessionStart additionalContext
// works the same way -- and the next one is one more row with stdoutIsAgentContext set, not a
// second copy of the condition next to each writer.
//
// Kimi Code is that next one, and it needs only one of the two halves above to qualify. Its hook
// contract does parse stdout as a response object -- that is how a `permissionDecision` deny is
// spelled -- but on UserPromptSubmit a hook that exits 0 also has its raw stdout appended to the
// model's context, wrapped in a `<hook_result>` element. So the `{}` these commands finish with
// would be pasted in front of the model once per prompt. Silence costs Beacon nothing there
// because the deny shape it needs on Kimi Code is an exit code rather than an object, which is
// checked before stdout is read at all; see kimiPolicyDenial.
//
// Junie CLI is another. Its runner appends a hook's plain stdout to the model's context on
// PreToolUse, PostToolUse and UserPromptSubmit, and its deny is exit code 2, read whatever stdout
// says; see juniePolicyDenial.
//
// Cortex Code is another. It appends a hook's plain stdout to the model's context on
// UserPromptSubmit and SessionStart, reads the first `{...}` anywhere in stdout as a decision, and
// takes exit code 2 as its deny; see cortexPolicyDenial.
//
// Auggie is another. A hook's plain stdout becomes `additionalContext` on SessionStart and is
// shown to the user as a hook message on the other events, and its PreToolUse deny is exit code 2;
// see auggiePolicyDenial.
func hookStdoutIsConsumedAsAgentContext(platform string) bool {
	return platformOf(platform).stdoutIsAgentContext
}

// kiroToolPath reads the file a call names, out of the one argument shape Kiro documents.
//
// `read`/`fs_read` takes `{"operations": [{"mode": "Line", "path": "..."}]}` rather than a `path`,
// so the shared reader -- which looks for a path at the top level of tool_input -- finds nothing
// and a read event carries no file at all. That is Kiro's most frequent tool.
//
// The first operation's path, when there are several. The endpoint schema's file.path is one
// string, so a multi-file read has to choose, and the alternative -- joining them -- would produce
// a value that is not a path and that no rule matching on file.path could use. What is lost is
// recorded honestly rather than hidden: the event still names the tool, and a reader can see from
// tool.name that a read happened, just not that it covered four files.
//
// Returns "" for anything else, which leaves the shared reader's own key list in charge.
func kiroToolPath(toolInput map[string]interface{}) string {
	operations, ok := toolInput["operations"].([]interface{})
	if !ok {
		return ""
	}
	for _, raw := range operations {
		operation, ok := raw.(map[string]interface{})
		if !ok {
			continue
		}
		if path := firstToolString(operation, "path", "file_path", "filePath"); path != "" {
			return path
		}
	}
	return ""
}

// kiroToolFailed reports whether a tool result describes a failure.
//
// `success` on the tool_response, which Kiro documents on its postToolUse example
// (`{"success": true, "result": [...]}`). Read only when the key is actually present and boolean:
// an absent `success` is not a failure, and treating it as one would record every tool whose
// result Kiro shapes differently as a high-severity failure.
//
// Deliberately not a shell command's exit code. Kiro reports a non-zero exit inside the result of
// a command that ran, which is an ordinary outcome the log should record as command.executed --
// the same call OpenHands' reader makes, and for the same reason: reading it as a failure would
// turn every failing test run and every grep that matched nothing into tool.failed at high
// severity.
func kiroToolFailed(toolResponse map[string]interface{}) bool {
	if toolResponse == nil {
		return false
	}
	value, ok := toolResponse["success"]
	if !ok {
		return false
	}
	switch success := value.(type) {
	case bool:
		return !success
	case string:
		return strings.EqualFold(strings.TrimSpace(success), "false")
	default:
		return false
	}
}

// kiroAssistantResponse reads the agent's final message off a Stop payload.
//
// `assistant_response` is Kiro's own field and the only place the agent's reply reaches a hook.
// Deliberately not added to a shared key list: "assistant_response" is unambiguous here, but the
// shared readers are consulted for every runtime and a key added there is a key read from payloads
// that mean something else by it.
func kiroAssistantResponse(input map[string]interface{}) string {
	return getFirstStr(input, "assistant_response")
}

// applyKiroToolResult attaches what the shared toolEventWithResponse cannot reach: a shell
// command's output.
func applyKiroToolResult(event *asymptoteobserve.Event, toolName string, toolResponse map[string]interface{}) {
	if hookToolKind(toolName, nil, nil) != toolclass.Command {
		return
	}
	output := kiroResultText(toolResponse)
	if output == "" {
		return
	}
	commandOf(event).Output = output
	// The retention marker describes the command output specifically, so it is not overwritten:
	// a caller that already retained something -- a diff -- has the more specific claim.
	if event.Content == nil {
		event.Content = asymptoteobserve.ContentMarker(output)
	}
}

// kiroResultText joins the text a tool returned.
//
// Kiro's documented tool_response is `{"success": true, "result": [...]}`, where result is a list.
// Its element type is not documented, so both shapes are read: a plain string, and an object with
// the text under one of the usual keys. Anything else is skipped rather than formatted, because
// the alternative is writing a Go rendering of a map into a field a person reads as output.
//
// A bare string `result` is read too, for the same reason the table above carries two catalogs:
// the shape is inferred from one example and the cost of being wrong is a missing field.
//
// The type assertions are deliberate rather than a call to the shared string reader. That reader
// normalizes any value through fmt.Sprint, so a `result` list would come back as Go's rendering of
// a slice -- `[ok  \tbeacon\t0.2s\n]`, brackets and all -- written into a field a person reads as
// command output.
func kiroResultText(toolResponse map[string]interface{}) string {
	if toolResponse == nil {
		return ""
	}
	for _, key := range []string{"result", "output", "stdout"} {
		if text, ok := toolResponse[key].(string); ok && text != "" {
			return text
		}
	}
	items, ok := toolResponse["result"].([]interface{})
	if !ok {
		return ""
	}
	var out strings.Builder
	for _, item := range items {
		switch value := item.(type) {
		case string:
			out.WriteString(value)
		case map[string]interface{}:
			if text := firstToolString(value, "text", "output", "content", "stdout"); text != "" {
				out.WriteString(text)
			}
		}
	}
	return out.String()
}

// parseKiroEdit turns one post-tool payload into the file edit it performed, or nil when it is not
// one.
//
// A single edit rather than the slice the OpenHands reader returns: Kiro's write tools each name
// one file, and there is no patch tool that commits several at once.
//
// nil is not a failure. It means this payload is not a recordable edit -- a read, a shell command,
// a delete, a write whose arguments this build could not read -- and the caller falls through to
// the observing path, which still records the tool call with its path and operation.
func parseKiroEdit(input map[string]interface{}, logger *logging.Logger) *evaluationParams {
	toolName := getFirstStr(input, "tool_name")
	toolInput := resolveToolInput(input)
	toolResponse := resolveToolResponse(input)

	kind := hookToolKind(toolName, toolInput, toolResponse)
	if !writesContent(kind) {
		return nil
	}
	// A failure is not an edit. Kiro reports a failed write with the same tool name and the same
	// arguments as a successful one -- `success` on the result is the only thing that separates
	// them -- so without this guard a diff would be built from the content of a write that never
	// landed, and the log would assert a file changed when it did not. Same guard, same reason, as
	// the Qwen and OpenHands branches.
	if kiroToolFailed(toolResponse) {
		return nil
	}

	filePath := hookdiff.NormalizePath(kiroEditPath(toolInput, toolResponse))
	if filePath == "" {
		return nil
	}
	if !config.IsScannableFile(filePath) {
		logger.Debug("Skipping non-scannable file: " + filePath)
		return nil
	}
	diffStr := hookdiff.FromEditorCommandWrite(toolclass.KiroWriteOperation(toolName, toolInput, toolResponse), toolName, toolInput, toolResponse)
	if diffStr == "" {
		logger.Debug("Could not construct diff, skipping", "tool_name", toolName, "file_path", filePath)
		return nil
	}
	return &evaluationParams{
		sessionID: resolveSessionID(input, kiroPlatform),
		toolName:  toolName,
		filePath:  filePath,
		diffStr:   diffStr,
		kind:      kind,
	}
}

// kiroEditPath resolves the file a write call targeted.
//
// The arguments first and the result second, both across the same key list, because Kiro publishes
// neither shape and the two plausible spellings -- `path` from the Amazon Q lineage, `file_path`
// from the ecosystem convention -- cost nothing to read together. The operations array is
// consulted last: a write does not use it, but a tool that multiplexes reads and writes onto one
// name would.
func kiroEditPath(toolInput, toolResponse map[string]interface{}) string {
	if path := firstToolStringAcross(
		[]map[string]interface{}{toolInput, toolResponse},
		"path", "file_path", "filePath", "Path", "absolute_path"); path != "" {
		return path
	}
	return kiroToolPath(toolInput)
}

// kiroBlockExitCode is the status a Kiro hook exits with to block the event that fired it.
//
// Two, and only two. Kiro documents exit 0 as success and exit 2 as a block on the three
// blockable triggers -- PreToolUse, UserPromptSubmit, PreTaskExec -- with STDERR returned to the
// agent as the reason. Every other non-zero code is an error: the operator sees a warning and the
// call proceeds. So a hook that failed and a hook that denied are distinguished by this number
// alone, which is why Beacon exits 0 on every path except a policy deny.
const kiroBlockExitCode = 2
