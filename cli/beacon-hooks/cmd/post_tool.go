package cmd

import (
	"encoding/json"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/asymptote-labs/agent-beacon/cli/beacon-hooks/internal/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon-hooks/internal/logging"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/diff"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/toolclass"
)

var postToolCmd = &cobra.Command{
	Use:   "post-tool",
	Short: "Record file-edit telemetry",
	Long: `PostToolUse hook - triggered after Write, Edit, or MultiEdit operations.
The public Beacon build writes local endpoint telemetry with local redaction and size limits.`,
	Run: runPostTool,
}

func init() {
	rootCmd.AddCommand(postToolCmd)
}

// evaluationParams holds the platform-independent fields needed for local hook handling.
type evaluationParams struct {
	sessionID string
	toolName  string
	filePath  string
	diffStr   string
	// kind is what the edit was, as the runtime's tool table classified it: a created file is
	// file.created with operation create, a deletion keeps operation delete, and None -- an edit
	// the runtime reports without naming a tool (Cursor's afterFileEdit, Devin Desktop's
	// post_write_code) -- is a modification.
	kind toolclass.Kind
	// extra is what the runtime's parser read beyond the edit itself (Cascade's session metadata);
	// the edit's own blocks are written over it.
	extra *asymptoteobserve.Event
}

func runPostTool(cmd *cobra.Command, args []string) {
	input, err := readStdinJSON()
	if err != nil {
		outputJSON(emptyResponse)
		return
	}

	// Resolve session ID early so we can use per-session logger
	sessionID := resolveSessionID(input, platformFlag)
	logger := newHookLogger("post-tool-async-scan", platformFlag, sessionID)

	// The runtime's edit reader (hookPlatform.edits) says which files this payload changed. A
	// reader returns nothing for a payload that is not an edit -- a read, a shell command, an MCP
	// call, a failed write, or a write whose arguments this build cannot read -- and that payload
	// is recorded by the row's observer instead, which still records the call with its path and
	// operation.
	row := platformOf(platformFlag)
	parse := row.edits
	if parse == nil {
		parse = oneEdit(parseClaudeCopilotInput)
	}
	edits := parse(input, logger)
	if len(edits) == 0 {
		if row.observePostTool != nil {
			row.observePostTool(logger, input)
		} else {
			emitPostToolObserved(logger, input)
		}
		maybeUploadCursorCloudTelemetry(logger)
		maybeUploadDevinCloudTelemetry(logger)
		outputJSON(emptyResponse)
		return
	}

	seedCursorCloudRunID(input)
	seedDevinCloudRunID(input)
	for _, edit := range edits {
		recordLocalEdit(edit, input, logger)
	}
	maybeUploadCursorCloudTelemetry(logger)
	maybeUploadDevinCloudTelemetry(logger)
	outputJSON(emptyResponse)
}

// parseCursorInput extracts evaluation params from Cursor's afterFileEdit format.
func parseCursorInput(input map[string]interface{}, logger *logging.Logger) *evaluationParams {
	sessionID := resolveSessionID(input, "cursor")
	filePath, _ := input["file_path"].(string)
	if sessionID == "" || filePath == "" {
		return nil
	}

	if !config.IsScannableFile(filePath) {
		logger.Debug("Skipping non-scannable file: " + filePath)
		return nil
	}

	// Construct diff from Cursor's edits array
	edits, _ := input["edits"].([]interface{})
	if len(edits) == 0 {
		logger.Debug("No edits in input, skipping")
		return nil
	}

	diffStr := diff.FromCursorEdits(filePath, edits)
	if diffStr == "" {
		logger.Debug("Could not construct diff from edits, skipping")
		return nil
	}

	logger.Debug("Constructed diff from cursor edits", "file_path", filePath, "num_edits", len(edits))

	return &evaluationParams{
		sessionID: sessionID,
		toolName:  "afterFileEdit",
		filePath:  filePath,
		diffStr:   diffStr,
	}
}

// parseClaudeCopilotInput extracts evaluation params from Claude/Copilot-compatible PostToolUse format.
func parseClaudeCopilotInput(input map[string]interface{}, logger *logging.Logger) *evaluationParams {
	var sessionID, toolName string
	var toolInput, toolResponse map[string]interface{}

	row := platformOf(platformFlag)
	if row.envelopeToolCall {
		sessionID = resolveSessionID(input, platformFlag)
		toolName = getFirstStr(input, "toolName", "tool_name")
		if platformFlag == "antigravity" {
			toolName = antigravityToolName(input)
		}
		toolInput = resolveToolInput(input)
		toolResponse = resolveToolResponse(input)
	} else {
		sessionID, _ = input["session_id"].(string)
		toolName, _ = input["tool_name"].(string)
		toolInput, _ = input["tool_input"].(map[string]interface{})
		toolResponse, _ = input["tool_response"].(map[string]interface{})
	}

	kind := hookToolKind(toolName, toolInput, toolResponse)
	if !writesContent(kind) {
		return nil
	}

	// A failure is not an edit. A runtime reports a failed call with the same tool_name and
	// tool_input as a success -- Claude Code's PostToolUseFailure carries an `error`, `is_interrupt`
	// and no tool_response (claudeFailedEditPayload pins the shape) -- so without this guard a
	// write that hit EACCES, or an Edit that found its file changed since it was read, would be
	// sent down the diff path and recorded as a change that never landed. Returning nil hands the
	// payload back to emitPostToolObserved, which records it as tool.failed, by the same predicate.
	if postToolFailed(input, toolResponse) {
		return nil
	}

	filePath := diff.GetStringFromMaps("file_path", toolInput, toolResponse)
	if filePath == "" {
		filePath = diff.GetStringFromMaps("filePath", toolInput, toolResponse)
	}
	if filePath == "" {
		filePath = diff.GetStringFromMaps("path", toolInput, toolResponse)
	}
	if filePath == "" {
		filePath = diff.GetStringFromMaps("Path", toolInput, toolResponse)
	}
	if filePath == "" {
		filePath = diff.GetStringFromMaps("AbsolutePath", toolInput, toolResponse)
	}
	if filePath == "" {
		filePath = diff.GetStringFromMaps("absolute_path", toolInput, toolResponse)
	}
	// `notebook_path` completes the set: it is read by toolEventWithResponse, so leaving it out
	// here made one key resolve in one reader and not its two siblings -- the exact asymmetry that
	// produced the earlier defects on this branch.
	//
	// Stated plainly: adding it changes no behavior today. `notebook_edit` targets a `.ipynb`, which
	// is not in scannableExtensions, so this path returns before the diff is built whether or not
	// the path resolved. The event is still recorded as `file.modified` with the right path, from
	// toolEventWithResponse, and still carries no diff. This exists so the three readers agree, and
	// so the path is already resolvable if `.ipynb` ever becomes scannable.
	if filePath == "" {
		filePath = diff.GetStringFromMaps("notebook_path", toolInput, toolResponse)
	}
	filePath = diff.NormalizePath(filePath)

	if (sessionID == "" && !row.recordsWithoutSession) || toolName == "" || filePath == "" {
		return nil
	}

	if !config.IsScannableFile(filePath) {
		logger.Debug("Skipping non-scannable file: " + filePath)
		return nil
	}

	logger.Debug("Constructing diff", "tool_name", toolName, "file_path", filePath,
		"has_tool_input", toolInput != nil, "has_tool_response", toolResponse != nil)

	var diffStr string
	var extra *asymptoteobserve.Event
	if build := platformOf(platformFlag).editDiff; build != nil {
		diffStr, extra = build(toolName, filePath, toolInput, toolResponse)
	} else {
		diffStr = diff.FromToolResponse(toolName, toolInput, toolResponse)
	}
	if diffStr == "" {
		logger.Debug("Could not construct diff, skipping", "tool_name", toolName)
		return nil
	}

	return &evaluationParams{
		sessionID: sessionID,
		toolName:  toolName,
		filePath:  filePath,
		diffStr:   diffStr,
		kind:      kind,
		extra:     extra,
	}
}

// recordLocalEdit logs file-edit metadata without sending code or diffs to a hosted service. The
// edit is the action its kind names (file.created for a file the tool created, file.modified
// otherwise), with the kind's operation.
func recordLocalEdit(params *evaluationParams, input map[string]interface{}, logger *logging.Logger) {
	logger.Info("File edit observed", "file_path", params.filePath, "tool_name", params.toolName)
	event := params.extra
	if event == nil {
		event = &asymptoteobserve.Event{}
	}
	kind := params.kind
	if kind == toolclass.None {
		kind = toolclass.FileModified
	}
	setDiff(event, params.filePath, params.diffStr)
	if event.File != nil {
		event.File.Operation = kind.FileOperation()
	}
	if event.Tool == nil {
		event.Tool = &asymptoteobserve.ToolInfo{}
	}
	if params.toolName != "" {
		event.Tool.Name = params.toolName
	}
	if params.filePath != "" {
		event.Tool.Path = params.filePath
	}
	if params.sessionID != "" {
		if event.Session == nil {
			event.Session = &asymptoteobserve.SessionInfo{}
		}
		event.Session.ID = params.sessionID
	}
	// This emitter writes its event without going through emitEndpointEvent, so it takes the
	// shared enrichment step itself. Every file edit in the log is recorded twice -- once here,
	// once from OTLP -- and the call ID that step promotes is what lets the writer tell that the
	// two are one edit. The edit's own directory seeds the branch when the payload names no
	// working directory.
	enrichHookEvent(event, input, platformFlag, filepath.Dir(params.filePath))
	logger.EndpointEvent(kind.Action(), "info", "File edit observed", event)
}

// toolEventInSession is the event of a tool call in the session sessionID: the blocks
// toolEventWithResponse reads from the call, in the session and working directory the --platform
// runtime's payload names, and the call's class under the runtime's table as it would be had it
// not failed.
func toolEventInSession(sessionID string, input map[string]interface{}, toolName string, toolInput, toolResponse map[string]interface{}) (*asymptoteobserve.Event, toolclass.Class) {
	event, class := classifiedToolEvent(hookToolTable(platformFlag), toolName, toolInput, toolResponse)
	base := sessionEvent(sessionID, input)
	event.Session, event.Repository = base.Session, base.Repository
	if keep := platformOf(platformFlag).toolCall; keep != nil {
		keep(event, toolName, toolInput, toolResponse)
	}
	return event, class
}

// resolveToolInput extracts tool input from Copilot's various formats.
func resolveToolInput(input map[string]interface{}) map[string]interface{} {
	if toolCall, ok := input["toolCall"].(map[string]interface{}); ok {
		if args, ok := toolCall["args"].(map[string]interface{}); ok {
			return args
		}
	}
	if m, ok := input["tool_input"].(map[string]interface{}); ok {
		return m
	}
	if m, ok := input["toolInput"].(map[string]interface{}); ok {
		return m
	}
	// Fallback: some Copilot versions send toolArgs as stringified JSON
	if argsStr, ok := input["toolArgs"].(string); ok && argsStr != "" {
		var parsed map[string]interface{}
		if err := json.Unmarshal([]byte(argsStr), &parsed); err == nil {
			return parsed
		}
	}
	if m, ok := input["toolArgs"].(map[string]interface{}); ok {
		return m
	}
	return nil
}

// resolveToolResponse extracts tool response from Copilot's various formats.
func resolveToolResponse(input map[string]interface{}) map[string]interface{} {
	if platformFlag == "antigravity" {
		response := map[string]interface{}{}
		if errMsg := getFirstStr(input, "error"); errMsg != "" {
			response["error"] = errMsg
		}
		if result, ok := input["toolResult"]; ok {
			response["result"] = result
		}
		if result, ok := input["toolResult"].(map[string]interface{}); ok {
			for key, value := range result {
				response[key] = value
			}
		}
		if len(response) > 0 {
			return response
		}
	}
	if m, ok := input["tool_response"].(map[string]interface{}); ok {
		return m
	}
	if m, ok := input["toolResponse"].(map[string]interface{}); ok {
		return m
	}
	if m, ok := input["toolResult"].(map[string]interface{}); ok {
		return m
	}
	if platformFlag == "hermes" {
		if extra := hermesExtra(input); extra != nil {
			if result, ok := extra["result"].(map[string]interface{}); ok {
				return result
			}
			if result, ok := extra["result"].(string); ok && result != "" {
				return map[string]interface{}{"result": result}
			}
		}
	}
	// Auggie puts the text of the result under `tool_output`, a plain string beside the tool name.
	if platformFlag == auggiePlatform {
		if response := auggieToolResponse(input); response != nil {
			return response
		}
	}
	// Cursor's postToolUse puts the result under `tool_output`, as a JSON-encoded string. Scoped to
	// Cursor because Kimi Code uses the same key with its own reader (applyKimiToolResult).
	if platformFlag == "cursor" {
		if output := strings.TrimSpace(getFirstStr(input, "tool_output")); output != "" {
			var parsed map[string]interface{}
			if strings.HasPrefix(output, "{") && json.Unmarshal([]byte(output), &parsed) == nil && len(parsed) > 0 {
				return parsed
			}
			return map[string]interface{}{"result": output}
		}
	}
	// Claude Code sends an MCP tool's result as a bare list of content blocks. A list from any
	// other runtime is read the same way: until this, every list response was dropped.
	if content, ok := input["tool_response"].([]interface{}); ok {
		return contentBlockResponse(content)
	}
	// If tool_response is a plain string, wrap it for downstream compatibility
	if respStr, ok := input["tool_response"].(string); ok && respStr != "" {
		return map[string]interface{}{"result": respStr}
	}
	return nil
}

// contentBlockResponse is a tool result that arrived as a list of content blocks, in the shape every
// capture path records one: under "content", where an MCP CallToolResult holds its blocks, so a
// result reads the same whichever path or runtime recorded it, with each block's encoded bytes
// replaced by their size and digest. An empty list is a result with no content.
func contentBlockResponse(blocks []interface{}) map[string]interface{} {
	if len(blocks) == 0 {
		return nil
	}
	return map[string]interface{}{"content": asymptoteobserve.SummarizeEncodedContent(blocks)}
}

func emitPostToolObserved(logger *logging.Logger, input map[string]interface{}) {
	if platformFlag == "cursor" && emitCursorPostHookObserved(logger, input) {
		return
	}
	toolName := getFirstStr(input, "tool_name", "toolName")
	if platformFlag == "antigravity" {
		toolName = antigravityToolName(input)
	}
	toolInput := resolveToolInput(input)
	if toolInput == nil {
		if nested, ok := input["tool_input"].(map[string]interface{}); ok {
			toolInput = nested
		}
	}
	sessionID := resolveSessionID(input, platformFlag)
	toolResponse := resolveToolResponse(input)
	event, class := toolEventInSession(sessionID, input, toolName, toolInput, toolResponse)
	applyRuntimeToolResult(event, toolName, toolInput, toolResponse, input)
	failed := postToolFailed(input, toolResponse)
	var exitCode *int
	if event.Command != nil {
		exitCode = event.Command.ExitCode
	}
	executedFailureOutcome := hookUsesExecutedFailureOutcome(platformFlag)
	if executedFailureOutcome {
		class = hookToolTable(platformFlag).Outcome(class.Kind, failed, exitCode, postToolErrorType(class.Kind, input, toolResponse, event, failed, exitCode != nil))
	} else {
		class = hookToolTable(platformFlag).Of(class.Kind, failed)
	}
	action := hookToolAction(class)
	if class.Failed && class.ErrorType != "" {
		event.Error = &asymptoteobserve.ErrorInfo{Type: class.ErrorType}
	}
	if executedFailureOutcome && class.Failed && !class.Executed && event.Command != nil && !toolclass.InterruptedFailure(class.ErrorType) {
		// A rejected or otherwise tool-level failure has no process status. Do not let a malformed
		// payload make it look as though the command ran. Cancellation and interruption are the
		// exception: a trusted runtime marker can carry the real exit of a process that started.
		event.Command.ExitCode = nil
	}
	if action == "tool.failed" {
		emitEndpointEvent(logger, action, string(class.Severity), "Tool execution failed", input, event)
		return
	}
	applyIngestedToolResult(event, action, toolName, toolResponse)
	message := "Tool execution observed"
	if action == "command.executed" {
		message = "Shell command executed"
	}
	emitEndpointEvent(logger, action, string(class.Severity), message, input, event)
}

// hookUsesExecutedFailureOutcome limits the new outcome rule to runtimes whose session-sync path
// applies the same rule. Other runtimes retain their prior hook behavior until their sync mapper
// can move with them.
func hookUsesExecutedFailureOutcome(platform string) bool {
	switch platform {
	case "claude", auggiePlatform, kimiPlatform, "devin", "devin-cli":
		return true
	default:
		return false
	}
}

// postToolErrorType reads the runtime's explicit failure type. Only a result with no authenticated
// exit marker falls back to classifying failure text, except Devin: its exit marker is parsed from
// output while tool_response.error independently carries the failure label.
func postToolErrorType(kind toolclass.Kind, input, toolResponse map[string]interface{}, event *asymptoteobserve.Event, failed, hasExit bool) string {
	if !failed {
		return ""
	}
	// Payload labels are the runtime's statement of why the call failed. Read them before a
	// result parser's generic command_failed type, and treat permission/decision fields as types
	// only when they actually deny the call.
	explicit := firstToolStringAcross([]map[string]interface{}{input, toolResponse}, "error.type", "error_type", "failure_type")
	if explicit == "" {
		for _, parent := range []map[string]interface{}{input, toolResponse} {
			if nested, ok := parent["error"].(map[string]interface{}); ok {
				explicit = firstToolString(nested, "type", "failure_type")
			}
			if explicit != "" {
				break
			}
		}
	}
	if explicit == "" {
		for _, parent := range []map[string]interface{}{input, toolResponse} {
			decision := firstToolString(parent, "permissionDecision", "permission_decision", "decision", "permission")
			if hook, ok := parent["hookSpecificOutput"].(map[string]interface{}); ok && decision == "" {
				decision = firstToolString(hook, "permissionDecision", "decision")
			}
			if explicit = toolclass.FailureDecision(decision); explicit != "" {
				break
			}
		}
	}
	if explicit == "" && event.Error != nil {
		explicit = strings.TrimSpace(event.Error.Type)
	}
	text := ""
	devinExitFromOutput := false
	if asymptoteobserve.NormalizeHarnessName(platformFlag) == devinCLIPlatform {
		_, devinExitFromOutput = devinExecExitCode(getFirstStr(toolResponse, "output"))
	}
	if !hasExit || devinExitFromOutput {
		text = firstToolStringAcross([]map[string]interface{}{input, toolResponse}, "error", "error_message", "reason")
	}
	return toolclass.FailureType(kind, explicit, text)
}

// applyRuntimeToolResult attaches what the --platform runtime's result says beyond the shared
// blocks: a shell command's output and exit code, in the shape each runtime sends them
// (hookPlatform.toolResult).
//
// Kimi Code's result is neither an object nor under a key resolveToolResponse reads: a successful
// call carries `tool_output` and a failed one an `error` object, both siblings of `tool_name`, so
// it is passed the whole payload. Junie's shell result carries its merged output under `stdout`
// and the real exit code beside it; Cortex Code's is an object of its own shape; DeepSeek Harness's
// bridge flattens a result to text with the exit code appended.
func applyRuntimeToolResult(event *asymptoteobserve.Event, toolName string, toolInput, toolResponse, input map[string]interface{}) {
	if apply := platformOf(platformFlag).toolResult; apply != nil {
		apply(event, toolName, toolInput, toolResponse, input)
	}
}

// postToolFailed reports whether a post-tool payload of the --platform runtime is a call that
// failed. It is the one predicate the diff path's guard and the classification both ask, so the
// two cannot disagree the way they once did for Qwen (an interrupt with an empty error skipped the
// diff as a failure and was then recorded as a successful file.modified).
//
// Every runtime's failure event name and a top-level `error` string first, then each runtime's
// own signal: Qwen's `is_interrupt`, Cortex Code's `status: "error"`, Auggie's `tool_is_error`,
// OpenHands' `is_error` on the observation, Kiro's `success: false`, Kimi Code's `error` object
// (for a payload that reached this build without its event name), and goose's event name, which it
// sends under `event`. DeepSeek Harness's bridge flattens a result to text before a hook sees it,
// so nothing tells a tool that threw from one that returned, and Junie fires PostToolUse only for
// a call that completed.
func postToolFailed(input, toolResponse map[string]interface{}) bool {
	if reportedPostToolFailure(getFirstStr(input, "hook_event_name", "hookEventName"), input) {
		return true
	}
	failed := platformOf(platformFlag).toolFailed
	return failed != nil && failed(input, toolResponse)
}

func reportedPostToolFailure(hookEvent string, input map[string]interface{}) bool {
	return hookEvent == "PostToolUseFailure" || hookEvent == "postToolUseFailure" ||
		hookEvent == "post_tool_use_failure" || getFirstStr(input, "error") != ""
}

func emitCursorPostHookObserved(logger *logging.Logger, input map[string]interface{}) bool {
	hookEvent := getFirstStr(input, "hook_event_name", "hookEventName")
	sessionID := resolveSessionID(input, "cursor")
	switch hookEvent {
	case "afterShellExecution":
		event := sessionEvent(sessionID, input)
		event.Command = &asymptoteobserve.CommandInfo{Command: getFirstStr(input, "command")}
		if output := getFirstStr(input, "output"); output != "" {
			event.Command.Output = output
			event.Content = asymptoteobserve.ContentMarker(output)
		}
		if duration, ok := input["duration"].(float64); ok && duration == float64(int64(duration)) {
			event.Command.DurationMS = int64(duration)
		}
		emitEndpointEvent(logger, "command.executed", "info", "Shell command executed", input, event)
		return true
	case "postToolUseFailure":
		toolName := getFirstStr(input, "tool_name", "toolName")
		event, _ := toolEventInSession(sessionID, input, toolName, resolveToolInput(input), resolveToolResponse(input))
		if toolName != "" {
			if event.Tool == nil {
				event.Tool = &asymptoteobserve.ToolInfo{}
			}
			event.Tool.Name = toolName
		}
		// The schema's tool block has no field for Cursor's failure detail, so it is kept under
		// raw.tool at the path it has always been written to.
		failure := map[string]interface{}{}
		if failureType := getFirstStr(input, "failure_type"); failureType != "" {
			failure["failure_type"] = failureType
		}
		if errText := getFirstStr(input, "error_message", "error"); errText != "" {
			failure["error"] = errText
		}
		if len(failure) > 0 {
			if event.Raw == nil {
				event.Raw = map[string]interface{}{}
			}
			event.Raw["tool"] = failure
		}
		emitEndpointEvent(logger, "tool.failed", "high", "Tool execution failed", input, event)
		return true
	case "postToolUse":
		toolName := strings.ToLower(getFirstStr(input, "tool_name", "toolName"))
		if isCursorCloudMode() {
			// Cloud setups also register dedicated read/shell hooks, so avoid
			// emitting a second generic postToolUse event for the same action.
			if toolName == "read" || toolName == "shell" || strings.Contains(toolName, "terminal") {
				return true
			}
		}
		return false
	default:
		return false
	}
}

func antigravityToolName(input map[string]interface{}) string {
	if toolCall, ok := input["toolCall"].(map[string]interface{}); ok {
		if name, ok := toolCall["name"].(string); ok {
			return name
		}
	}
	return getFirstStr(input, "tool_name", "toolName")
}
