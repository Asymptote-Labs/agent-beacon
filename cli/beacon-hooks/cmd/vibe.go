package cmd

import (
	"strings"

	"github.com/spf13/cobra"

	hookdiff "github.com/asymptote-labs/agent-beacon/cli/beacon-hooks/internal/diff"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/policycontract"
)

// Mistral Vibe (the `vibe` coding agent) exposes its observation surface as engine hooks: a
// `[[hooks]]` array in `$VIBE_HOME/hooks.toml`, each entry binding one lifecycle `type` to a command
// Vibe runs with the event payload on stdin. Every type carries the payload's own `hook_event_name`,
// so unlike the Claude Code family -- where each lifecycle event is a distinct subcommand -- Vibe's
// events are one envelope discriminated by a field. That, and a payload vocabulary of its own
// (`tool_status`, `tool_output_text`, `response_text`, `usage`, `finish_reason`, `notification_type`)
// plus two events with no Claude Code counterpart (`post_llm`, `notification`), is why this is a
// single dispatching command rather than a set of `--platform mistral_vibe` branches scattered
// through the shared subcommands: the mapping lives in one file and touches no other runtime's path.
//
// The envelope is Vibe's engine-hook shape, read from the installed runtime (v3.2.1):
//
//	{"hook_event_name": "pre_tool", "session_id": "...", "transcript_path": "...", "cwd": "...",
//	 "parent_session_id": "...", "agent_name": "...", "turn_id": "...",
//	 "tool_name": "file_system.edit", "tool_call_id": "...", "tool_input": {...},
//	 "tool_status": "success", "tool_output_text": "...", "tool_error": null, "duration_ms": 12,
//	 "response_text": "...", "usage": {...}, "model": "...", "source": "startup",
//	 "reason": "exit", "notification_type": "turn_failed", "message": "...", "input_kind": "user"}
//
// with only the fields an event uses set. `session_id` and `cwd` are the default spellings the shared
// readers already resolve, `tool_call_id` and `turn_id` are in the shared identity lists so they
// promote to gen_ai.tool.call.id and prompt.id with no per-runtime wiring, and Vibe's built-in tools
// take Claude Code's argument names (`file_path`, `old_string`, `new_string`, `content`, `command`),
// so the shared diff and command readers resolve a write unchanged. What this file carries is what
// that shape does not settle:
//
//   - The tool taxonomy. Vibe's built-in tools are qualified by group -- `file_system.bash`,
//     `file_system.edit`, `skill.read`, `process.start` -- which the shared substring classifier
//     would misread, and anything outside the built-in set is a provided (MCP/connector) tool named
//     `<group>.<tool>`. Every name answers from the table below or is split into an MCP call, and the
//     file operation is set from the table rather than left to the substring rules.
//
//   - The result. Vibe reports a tool result as `tool_status` ("success"/"failure") with
//     `tool_output_text` and a nullable `tool_error`, not Claude Code's response object, so a failed
//     call is recorded as what it is -- a call that did not complete -- and a shell command's output
//     comes from that text. No exit code is synthesized: Vibe's hook payload does not carry one, and
//     a missing one is not exit 0 (a best-effort read of a structured `tool_output.exit_code` is the
//     only exit code recorded).
//
//   - Tokens. Vibe is not configured to export OpenTelemetry, so `post_llm`'s `usage` object is the
//     only token source on this runtime; it is normalized into gen_ai.usage, the one token
//     representation, and recorded per model call.
//
// Deliberately not done:
//
//   - No approval of any kind. Vibe exposes no operator decision to a hook: `pre_tool` announces a
//     call the agent is about to make, and the only approval signal is a `notification` of type
//     "approval_requested" that carries the request but never its outcome. Synthesizing an
//     approval.allowed/denied from either would put a decision in the log that no operator made, the
//     call Cline, Pi, Amp and OpenHands already settled the same way. The optional policy seam still
//     refuses a call in the pre_tool phase (vibePolicyDenial).
//
//   - No stdout on the observing path. Vibe treats any non-JSON stdout from a hook as a failure and,
//     when the entry is `strict`, denies the call or ends the turn; Beacon never installs a strict
//     entry and writes nothing to stdout except the policy seam's deny object.
//
//   - No turn-end from `notification` of type "turn_completed": `post_agent` already records the
//     turn's normal end, so recording the notification too would count one turn end twice. Only
//     "turn_failed" is recorded, as the turn-end's failure counterpart.
//
// `parent_session_id` has no field in the endpoint session schema, so it is preserved under
// raw.mistral_vibe (where a query can still reach it) rather than promoted to an invented field.
const vibePlatform = "mistral_vibe"

var vibeEventCmd = &cobra.Command{
	Use:   "vibe-event",
	Short: "Record Mistral Vibe hook telemetry",
	Long:  `vibe-event receives a Mistral Vibe engine-hook payload and writes local endpoint telemetry.`,
	Run:   runVibeEvent,
}

func init() {
	rootCmd.AddCommand(vibeEventCmd)
}

// runVibeEvent reads one hook payload from stdin and writes the events it justifies.
//
// It writes nothing to stdout on the observing path and does not fail the run it observes: a hook
// that errors must not take the agent down, and on a non-strict Vibe entry a non-zero exit or
// non-JSON stdout is discarded anyway. The one thing written to stdout is the policy seam's deny
// object, in the pre_tool phase only.
func runVibeEvent(cmd *cobra.Command, args []string) {
	input, err := readStdinJSON()
	if err != nil {
		return
	}
	sessionID := resolveSessionID(input, vibePlatform)
	hookEvent := getFirstStr(input, "hook_event_name")
	logger := newHookLogger("vibe-event", vibePlatform, sessionID)

	if hookEvent == "pre_tool" {
		if denial := enforcePolicy(logger, input, sessionID, policycontract.PhasePreTool); denial != nil {
			// emitPolicyDenied inside enforcePolicy has already recorded the refusal; the observing
			// event below would describe a call that is not going to happen, so it is skipped.
			denial.emit()
			return
		}
	}

	for _, event := range vibeEndpointEvents(input, sessionID, hookEvent) {
		if event.action == "" {
			continue
		}
		logger.EndpointEvent(event.action, event.category, event.severity, event.message, event.fields)
	}
}

// vibeEndpointEvents maps one Vibe hook payload onto the endpoint events it justifies. An
// unrecognized event, or one with nothing worth recording, returns nothing rather than a generic
// event.
func vibeEndpointEvents(input map[string]interface{}, sessionID, hookEvent string) []normalizedEvent {
	switch hookEvent {
	case "session_start":
		fields := vibeBaseFields(input, sessionID)
		if model := getFirstStr(input, "model"); model != "" {
			fields["model"] = model
		}
		return vibeOne("session.started", "session", "info", "session started", fields)

	case "session_end":
		return vibeOne("session.ended", "session", "info", "session ended", vibeBaseFields(input, sessionID))

	case "pre_agent":
		// A "context" turn is an injected context block, not a user prompt (its `prompt` is empty and
		// the text is in `context`), so it is not recorded as a prompt submission.
		if strings.EqualFold(strings.TrimSpace(getFirstStr(input, "input_kind")), "context") {
			return nil
		}
		prompt := getFirstStr(input, "prompt")
		if strings.TrimSpace(prompt) == "" {
			return nil
		}
		fields := vibeBaseFields(input, sessionID)
		setPromptFields(fields, prompt)
		// setPromptFields replaces the whole prompt object with {text}, which drops the prompt.id
		// vibeBaseFields set from turn_id, so the turn id is reapplied here -- otherwise the one event
		// that opens a turn would be the one event not joined to it. Every other event keeps the id
		// from vibeBaseFields because none of them rebuilds the prompt object.
		applyPromptID(fields, input)
		events := vibeOne("prompt.submitted", "prompt", "info", "prompt submitted", fields)
		if link, ok := handoffLinkEvent(fields, prompt); ok {
			events = append(events, link)
		}
		return events

	case "post_agent":
		fields := vibeBaseFields(input, sessionID)
		var events []normalizedEvent
		if message := assistantMessageEvent(cloneFields(fields), getFirstStr(input, "response_text")); message.action != "" {
			events = append(events, message)
		}
		events = append(events, normalizedEvent{
			action: "tool.completed", category: "session", severity: "info",
			message: "Agent turn completed", fields: fields,
		})
		return events

	case "pre_tool":
		return vibeToolCallEvents(input, sessionID)

	case "post_tool":
		return vibeToolResultEvents(input, sessionID)

	case "post_llm":
		return vibeModelUsageEvents(input, sessionID)

	case "notification":
		// turn_failed is the failure counterpart of post_agent's turn end; every other notification
		// type is a UI prompt or is already covered by another event (see the file comment).
		if strings.EqualFold(strings.TrimSpace(getFirstStr(input, "notification_type")), "turn_failed") {
			fields := vibeBaseFields(input, sessionID)
			fields["turn"] = map[string]interface{}{"status": "failed"}
			return vibeOne("tool.completed", "session", "high", "agent turn failed", fields)
		}
		return nil
	}
	return nil
}

func vibeOne(action, category, severity, messageSuffix string, fields map[string]interface{}) []normalizedEvent {
	return []normalizedEvent{{action: action, category: category, severity: severity, message: "Vibe " + messageSuffix, fields: fields}}
}

// vibeBaseFields builds the session, workspace and raw fields every Vibe event carries. The whole
// payload is kept under raw.mistral_vibe so the fields with no first-class home -- source, reason,
// agent_name, finish_reason, parent_session_id -- stay queryable.
func vibeBaseFields(input map[string]interface{}, sessionID string) map[string]interface{} {
	fields := sessionFieldsForPlatform(sessionID, input, vibePlatform)
	applyWorkspaceFieldsForPlatform(fields, input, "", vibePlatform)
	fields["raw"] = map[string]interface{}{vibePlatform: input}
	applyPromptID(fields, input)
	return fields
}

// vibeToolKind is what one of Vibe's built-in tools does, as far as the endpoint schema is concerned.
type vibeToolKind int

const (
	vibeToolOther vibeToolKind = iota
	vibeToolRead
	vibeToolCreate
	vibeToolModify
	vibeToolShell
)

// vibeToolKinds maps Vibe's built-in, group-qualified tool names onto what they do, matched exactly.
// The set is fixed (read from the runtime): anything not here is either a provided MCP/connector tool
// (`<group>.<tool>`) handled by vibeConnectorTool, or an unknown name recorded as tool activity. The
// `other` rows -- skill, process, agents, self -- are listed so they are never left to the substring
// rules, which would read `process.write` as a write and `skill.read` as a file read; their
// arguments are not a documented file path or shell command, so classifying them as a file or
// command action would record a target they do not have.
var vibeToolKinds = map[string]vibeToolKind{
	"file_system.bash":       vibeToolShell,
	"file_system.read_file":  vibeToolRead,
	"file_system.write_file": vibeToolCreate,
	"file_system.edit":       vibeToolModify,

	"skill.read": vibeToolOther,

	"process.start":  vibeToolOther,
	"process.output": vibeToolOther,
	"process.write":  vibeToolOther,
	"process.list":   vibeToolOther,
	"process.stop":   vibeToolOther,

	"agents.list_configs": vibeToolOther,
	"agents.list":         vibeToolOther,
	"agents.spawn":        vibeToolOther,
	"agents.send_message": vibeToolOther,
	"agents.interrupt":    vibeToolOther,

	"self.wait":  vibeToolOther,
	"self.sleep": vibeToolOther,
}

func vibeToolKindFor(toolName string) (vibeToolKind, bool) {
	kind, ok := vibeToolKinds[strings.TrimSpace(toolName)]
	return kind, ok
}

// vibeConnectorTool reports whether a tool name is a provided (MCP/connector) tool, and splits it
// into the server and tool parts. Vibe names a provided tool `<group>.<tool>`, the group being the
// connector; a built-in name is excluded because it is in the taxonomy table, and a name with no dot
// is not a provided tool.
func vibeConnectorTool(toolName string) (server, tool string, ok bool) {
	name := strings.TrimSpace(toolName)
	if _, known := vibeToolKindFor(name); known {
		return "", "", false
	}
	group, rest, found := strings.Cut(name, ".")
	if !found || group == "" || rest == "" {
		return "", "", false
	}
	return group, rest, true
}

// vibeToolAction maps a Vibe tool call onto the endpoint action it performs.
func vibeToolAction(toolName string) string {
	if kind, known := vibeToolKindFor(toolName); known {
		switch kind {
		case vibeToolRead:
			return "file.read"
		case vibeToolCreate, vibeToolModify:
			return "file.modified"
		case vibeToolShell:
			return "command.executed"
		default:
			return "tool.invoked"
		}
	}
	if _, _, ok := vibeConnectorTool(toolName); ok {
		return "mcp.tool_invoked"
	}
	return "tool.invoked"
}

// vibeFileOperation is the file.operation value for a Vibe built-in tool, or "".
func vibeFileOperation(toolName string) string {
	kind, known := vibeToolKindFor(toolName)
	if !known {
		return ""
	}
	switch kind {
	case vibeToolRead:
		return "read"
	case vibeToolCreate:
		return "create"
	case vibeToolModify:
		return "modify"
	default:
		return ""
	}
}

// vibeToolFields builds the tool, command, file and mcp fields for a Vibe tool call. It starts from
// the shared builder -- which resolves the command and file path from the Claude-named arguments Vibe
// uses -- then sets the file operation from the taxonomy (the shared builder would otherwise guess it
// from the qualified name) and fills the mcp block for a provided tool, which the shared MCP
// detection does not recognize in Vibe's `<group>.<tool>` spelling.
func vibeToolFields(toolName string, toolInput, toolResponse map[string]interface{}) map[string]interface{} {
	fields := toolFieldsWithResponse(toolName, toolInput, toolResponse)
	if operation := vibeFileOperation(toolName); operation != "" {
		if file, ok := fields["file"].(map[string]interface{}); ok {
			file["operation"] = operation
		}
	}
	if _, ok := fields["mcp"]; !ok {
		if server, tool, isConnector := vibeConnectorTool(toolName); isConnector {
			fields["mcp"] = map[string]interface{}{"server": server, "tool": tool}
		}
	}
	return fields
}

// vibeToolCallEvents records a pre_tool event: the call the agent is about to make, recorded as
// tool.invoked with the classified tool, command and file fields -- the same shape every other
// runtime's pre-tool path uses (see emitPreToolObserved). The call's real action
// (command.executed, file.modified, mcp.tool_invoked, ...) is left to the post_tool event, so a
// shell command or a file write is not recorded twice, and a call that is then denied or fails is
// never recorded as having run. The policy seam still matches on the real action: it is computed
// separately by newPolicyCandidate -> actionForTool, which classifies Vibe's names in its own right.
func vibeToolCallEvents(input map[string]interface{}, sessionID string) []normalizedEvent {
	toolName := getFirstStr(input, "tool_name")
	toolInput := resolveToolInput(input)
	fields := vibeBaseFields(input, sessionID)
	mergeMap(fields, vibeToolFields(toolName, toolInput, nil))
	applyToolCallID(fields, input)
	return []normalizedEvent{{
		action: "tool.invoked", category: "tool", severity: "info",
		message: "Vibe tool invocation observed", fields: fields,
	}}
}

// vibeToolResultEvents records a post_tool event: the completed call with its result, or a failure.
func vibeToolResultEvents(input map[string]interface{}, sessionID string) []normalizedEvent {
	toolName := getFirstStr(input, "tool_name")
	toolInput := resolveToolInput(input)
	resultText := getFirstStr(input, "tool_output_text")
	response := vibeToolResponse(resultText)
	fields := vibeBaseFields(input, sessionID)
	mergeMap(fields, vibeToolFields(toolName, toolInput, response))
	applyToolCallID(fields, input)

	if vibeToolFailed(input) {
		// Output is kept -- a failing command's own output is what an investigation reads -- but no
		// diff, because a write that failed did not land.
		fields["error"] = map[string]interface{}{"type": "tool_error"}
		if message := getFirstStr(input, "tool_error"); message != "" {
			fields["error"].(map[string]interface{})["message"] = message
		}
		if kind, known := vibeToolKindFor(toolName); known && kind == vibeToolShell {
			vibeApplyShellResult(fields, input, resultText)
		}
		applyIngestedToolResult(fields, "tool.failed", toolName, response)
		return vibeOne("tool.failed", "tool", "high", "tool failed", fields)
	}

	action := vibeDowngradeAction(vibeToolAction(toolName), fields)
	switch {
	case action == "command.executed":
		vibeApplyShellResult(fields, input, resultText)
	case action == "file.modified":
		if diff := hookdiff.FromToolResponse(vibeDiffToolName(toolName), vibeDiffInput(toolInput, fields), nil); diff != "" {
			if file, ok := fields["file"].(map[string]interface{}); ok {
				fields["content"] = retainedDiffFields(file, diff)
			}
		}
	default:
		applyIngestedToolResult(fields, action, toolName, response)
	}
	return vibeOne(action, categoryForAction(action), "info", vibeMessageSuffix(action), fields)
}

// vibeDowngradeAction turns a file or command action back into tool.invoked/tool.completed when the
// fields the action promises are absent -- a file action with no file, a command with no command --
// so an event never claims a target it does not carry.
func vibeDowngradeAction(action string, fields map[string]interface{}) string {
	switch {
	case strings.HasPrefix(action, "file."):
		if _, ok := fields["file"].(map[string]interface{}); !ok {
			return "tool.invoked"
		}
	case strings.HasPrefix(action, "command."):
		if _, ok := fields["command"].(map[string]interface{}); !ok {
			return "tool.invoked"
		}
	}
	return action
}

// vibeDiffInput copies the tool arguments and overlays the resolved absolute file path, so the diff
// builder names the same file the event does.
func vibeDiffInput(toolInput, fields map[string]interface{}) map[string]interface{} {
	diffInput := map[string]interface{}{}
	for key, value := range toolInput {
		diffInput[key] = value
	}
	if file, ok := fields["file"].(map[string]interface{}); ok {
		if path, _ := file["path"].(string); path != "" {
			diffInput["file_path"] = path
		}
	}
	return diffInput
}

// vibeDiffToolName is the Claude Code name the shared diff builder knows a Vibe write tool by.
func vibeDiffToolName(toolName string) string {
	switch kind, _ := vibeToolKindFor(toolName); kind {
	case vibeToolCreate:
		return "Write"
	case vibeToolModify:
		return "Edit"
	default:
		return toolName
	}
}

// vibeToolFailed reports whether a post_tool payload describes a call that failed. Vibe reports it
// two ways -- `tool_status` of "failure", and a non-null `tool_error` -- and either is a failure.
func vibeToolFailed(input map[string]interface{}) bool {
	if strings.EqualFold(strings.TrimSpace(getFirstStr(input, "tool_status")), "failure") {
		return true
	}
	return strings.TrimSpace(getFirstStr(input, "tool_error")) != ""
}

// vibeToolResponse puts a tool's output text in the content-block shape every capture path records a
// result in, or nil when there is none.
func vibeToolResponse(text string) map[string]interface{} {
	if strings.TrimSpace(text) == "" {
		return nil
	}
	return contentBlockResponse([]interface{}{map[string]interface{}{"type": "text", "text": text}})
}

// vibeApplyShellResult records a shell command's output as command.output and, when Vibe reports one
// in the structured `tool_output`, its exit code. No exit code is assumed: a missing one is not
// exit 0.
func vibeApplyShellResult(fields, input map[string]interface{}, resultText string) {
	command := mutableChild(fields["command"])
	if len(command) == 0 {
		return
	}
	if resultText != "" {
		command["output"] = resultText
		if _, exists := fields["content"]; !exists {
			fields["content"] = retainedContentFields(resultText)
		}
	}
	if structured := firstMap(input, "tool_output"); structured != nil {
		if code, ok := firstToolIntAcross([]map[string]interface{}{structured}, "exit_code", "exitCode", "code"); ok {
			command["exit_code"] = code
		}
	}
	fields["command"] = command
}

// vibeModelUsageEvents records the token usage of one model call. post_llm fires once per model call
// within a turn and carries Vibe's own usage object; its response text is not recorded here, because
// post_agent records the turn's final reply and recording both would store the reply twice.
func vibeModelUsageEvents(input map[string]interface{}, sessionID string) []normalizedEvent {
	usage := vibeUsage(firstMap(input, "usage"))
	if len(usage) == 0 {
		return nil
	}
	fields := vibeBaseFields(input, sessionID)
	if model := getFirstStr(input, "model"); model != "" {
		fields["model"] = model
	}
	fields["gen_ai"] = mergeNested(fields["gen_ai"], map[string]interface{}{"usage": usage})
	return vibeOne("token.usage", "metric", "info", "token usage", fields)
}

// vibeUsage normalizes Vibe's RustTokenUsage object into gen_ai.usage, the one token representation.
//
// Vibe reports `input_tokens`, `output_tokens`, `cached_input_tokens` and `cache_write_tokens`, and
// its `cached_input_tokens` is counted inside `input_tokens`. gen_ai.usage keeps input and cache-read
// disjoint, so the cache-read count is subtracted out of the input count; a count Vibe did not report
// is left absent rather than written as zero, and `total_tokens` is not copied because it is the sum
// of the parts.
func vibeUsage(usage map[string]interface{}) map[string]interface{} {
	if usage == nil {
		return nil
	}
	sources := []map[string]interface{}{usage}
	out := map[string]interface{}{}
	input, hasInput := firstToolIntAcross(sources, "input_tokens")
	cacheRead, hasCacheRead := firstToolIntAcross(sources, "cached_input_tokens")
	if hasInput {
		if hasCacheRead && cacheRead > 0 && cacheRead <= input {
			out["input_tokens"] = input - cacheRead
		} else {
			out["input_tokens"] = input
		}
	}
	if value, ok := firstToolIntAcross(sources, "output_tokens"); ok {
		out["output_tokens"] = value
	}
	if hasCacheRead {
		out["cache_read"] = map[string]interface{}{"input_tokens": cacheRead}
	}
	if value, ok := firstToolIntAcross(sources, "cache_write_tokens"); ok {
		out["cache_creation"] = map[string]interface{}{"input_tokens": value}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func vibeMessageSuffix(action string) string {
	switch action {
	case "command.executed":
		return "command executed"
	case "file.read":
		return "file read"
	case "file.modified":
		return "file modified"
	case "mcp.tool_invoked":
		return "MCP tool invoked"
	case "tool.invoked":
		return "tool invoked"
	}
	return "tool completed"
}

// vibePolicyDenial is the deny shape for Vibe: a JSON stdout object `{"decision":"deny"}` with the
// reason, which Vibe reads as a deny for the call. Only the pre_tool phase can refuse a call, so
// every other phase returns nil, as the other object-shaped runtimes do for the phases they cannot
// block.
func vibePolicyDenial(reason string, phase policycontract.Phase) *policyDenial {
	if phase != policycontract.PhasePreTool {
		return nil
	}
	return &policyDenial{response: map[string]interface{}{"decision": "deny", "reason": reason}}
}
