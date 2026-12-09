package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"runtime/debug"
	"strings"

	"github.com/spf13/cobra"

	hookdiff "github.com/asymptote-labs/agent-beacon/cli/beacon-hooks/internal/diff"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/policycontract"
)

// Charm's Crush (github.com/charmbracelet/crush) hook adapter.
//
// Crush runs every hook command for every event it is registered on, through its embedded POSIX
// shell, with one JSON payload on stdin (hooks/input.go, Payload, v0.105.0):
//
//	{"event": "PostToolUse", "hook_event_name": "PostToolUse", "session_id": "...", "cwd": "...",
//	 "tool_name": "bash", "tool_input": {"command": "go test ./..."}, "tool_use_id": "call_...",
//	 "tool_response": "ok ...", "error": "...", "last_assistant_message": "...",
//	 "decision": "granted", "source": "startup", "reason": "exit", "trigger": "auto"}
//
// Beacon installs one command for every event, so this subcommand reads the event name from the
// payload (case-insensitive, snake_case accepted, as Crush's own hooks.NormalizeEvent does) and
// falls back to CRUSH_EVENT, which Crush sets in the hook's environment.
//
// The reply contract is what shapes this file more than the mapping. Crush reads a JSON object on
// stdout as a verdict: `{"decision":"allow"}` pre-approves the tool and skips the permission
// prompt, `context` is appended to the model's context, `updated_input` rewrites the call. Exit
// code 2 denies with stderr as the reason, and exit code 49 halts the whole turn. So this command
// writes nothing to stdout at all (runCrushEvent points os.Stdout at stderr for its whole run, so
// not even shared code can print there), exits 0 on every path including internal errors, and
// exits 2 only when the optional policy provider denies a PreToolUse. It never exits 49.
const crushPlatform = "crush"

// crushBlockExitCode is Crush's deny status: the call is refused and stderr is the reason.
const crushBlockExitCode = 2

var crushEventCmd = &cobra.Command{
	Use:   "crush-event",
	Short: "Record Crush hook telemetry",
	Long:  `crush-event receives one Crush hook payload on stdin and writes local endpoint telemetry. It never writes to stdout.`,
	Run:   runCrushEvent,
}

func init() {
	rootCmd.AddCommand(crushEventCmd)
}

// crushEvents is every event Beacon registers on Crush, keyed by Crush's normalized spelling
// (lower case, underscores removed). PreCompact is not registered: it can block compaction, and
// Beacon has nothing to say there.
var crushEvents = map[string]string{
	"pretooluse":         "PreToolUse",
	"posttooluse":        "PostToolUse",
	"posttoolusefailure": "PostToolUseFailure",
	"permissionrequest":  "PermissionRequest",
	"permissionresult":   "PermissionResult",
	"sessionstart":       "SessionStart",
	"sessionend":         "SessionEnd",
	"turnstart":          "TurnStart",
	"turnend":            "TurnEnd",
	"stopfailure":        "StopFailure",
	"interrupt":          "Interrupt",
	"postcompact":        "PostCompact",
}

// registeredCrushEvents is the registered list in Crush's own spelling, for the installer and tests.
func registeredCrushEvents() []string {
	out := make([]string, 0, len(crushEvents))
	for _, name := range crushEvents {
		out = append(out, name)
	}
	return out
}

// crushPayload is the part of Crush's hook payload (hooks/input.go, Payload) the adapter decides
// on. Crush spells the session only session_id (no camelCase alias), and tool_response is a string. tool_input stays a map: its shape is the tool's own arguments, and the shared tool readers
// take it that way.
type crushPayload struct {
	Event                string                 `json:"event"`
	HookEventName        string                 `json:"hook_event_name"`
	SessionID            string                 `json:"session_id"`
	Cwd                  string                 `json:"cwd"`
	ToolName             string                 `json:"tool_name"`
	ToolInput            map[string]interface{} `json:"tool_input"`
	ToolResponse         string                 `json:"tool_response"`
	LastAssistantMessage string                 `json:"last_assistant_message"`
	Decision             string                 `json:"decision"`
}

// crushEventName resolves the event this payload is for, or "" when it names none Beacon knows.
func crushEventName(payload crushPayload) string {
	name := payload.HookEventName
	if name == "" {
		name = payload.Event
	}
	if name == "" {
		name = os.Getenv("CRUSH_EVENT")
	}
	key := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(name), "_", ""))
	return crushEvents[key]
}

// runCrushEvent records one payload. A panic anywhere in the run is recovered and reported on
// stderr: a crashing hook exits 2 under the Go runtime, which Crush would read as a deny.
func runCrushEvent(cmd *cobra.Command, args []string) {
	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintf(os.Stderr, "beacon-hooks crush-event: internal error, nothing recorded: %v\n%s", r, debug.Stack())
		}
	}()
	// Nothing this process does may reach Crush's stdout. Pointing os.Stdout at stderr for the whole
	// run makes that structural rather than a property of every function it calls.
	origStdout := os.Stdout
	os.Stdout = os.Stderr
	defer func() { os.Stdout = origStdout }()
	platformFlag = crushPlatform
	handleCrushEvent()
}

// handleCrushEvent maps one payload to Beacon events. runCrushEvent recovers its panics.
func handleCrushEvent() {
	input, payload, ok := readCrushPayload()
	if !ok {
		return
	}
	event := crushEventName(payload)
	if event == "" {
		// A future Crush event (or a payload with no name): nothing Beacon can describe truthfully.
		return
	}
	sessionID := payload.SessionID
	if sessionID == "" {
		sessionID = os.Getenv("CRUSH_SESSION_ID")
		if sessionID != "" {
			input["session_id"] = sessionID
		}
	}
	if payload.Cwd == "" {
		if cwd := os.Getenv("CRUSH_CWD"); cwd != "" {
			input["cwd"] = cwd
			payload.Cwd = cwd
		}
	}
	logger := newHookLogger("crush-event", crushPlatform, sessionID)

	if event == "PreToolUse" {
		if denial := enforcePolicy(logger, input, sessionID, policycontract.PhasePreTool); denial != nil {
			denial.emit()
			return
		}
	}
	for _, ev := range crushEndpointEvents(event, payload, input, sessionID) {
		emitEndpointEvent(logger, ev.action, ev.category, ev.severity, ev.message, input, ev.event)
	}
}

// readCrushPayload decodes stdin (one JSON value; the decoder replaces invalid UTF-8 with U+FFFD)
// into the raw map the shared hook helpers take and the typed payload the adapter decides on.
// Empty, non-JSON or non-object input is reported on stderr and recorded as nothing. A field of an
// unexpected type is left empty and reported; the rest of the payload is still used.
func readCrushPayload() (map[string]interface{}, crushPayload, bool) {
	input, err := readStdinJSON()
	if err != nil {
		fmt.Fprintf(os.Stderr, "beacon-hooks crush-event: unreadable payload, nothing recorded: %v\n", err)
		return nil, crushPayload{}, false
	}
	if input == nil {
		input = map[string]interface{}{}
	}
	return input, decodeCrushPayload(input), true
}

// decodeCrushPayload reads the typed payload out of the decoded JSON object.
func decodeCrushPayload(input map[string]interface{}) crushPayload {
	var payload crushPayload
	encoded, err := json.Marshal(input)
	if err == nil {
		err = json.Unmarshal(encoded, &payload)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "beacon-hooks crush-event: payload field ignored: %v\n", err)
	}
	return payload
}

// crushToolKind is what a Crush tool does, by its exact name (internal/agent/tools).
type crushToolKind int

const (
	crushKindOther crushToolKind = iota
	crushKindShell
	crushKindRead
	crushKindModify
	crushKindCreate
	crushKindMCP
)

var crushToolKinds = map[string]crushToolKind{
	"bash":      crushKindShell,
	"view":      crushKindRead,
	"edit":      crushKindModify,
	"multiedit": crushKindModify,
	"write":     crushKindCreate,
	// download saves a URL to file_path (tools/download.go).
	"download": crushKindCreate,
	// lsp_replace_symbol edits the symbol in file_path (tools/lsp_replace_symbol.go). lsp_rename
	// is not listed: its `path` is the directory searched, and the files it changes are not named.
	"lsp_replace_symbol": crushKindModify,
}

func crushToolKindFor(name string) crushToolKind {
	if kind, ok := crushToolKinds[strings.TrimSpace(name)]; ok {
		return kind
	}
	if _, _, ok := crushMCPName(name); ok {
		return crushKindMCP
	}
	return crushKindOther
}

// crushMCPName splits an MCP tool name the way Crush's internal/mcpname.Parse does:
// `mcp__<server>__<tool>`, or `mcp__<server>__<tool>__<6 hex>` when Crush had to clean or shorten
// the name. The legacy `mcp_<server>_<tool>` from old saved sessions is recognized as MCP but its
// server is left empty: Crush splits it at the first underscore, which is wrong for any server
// whose name has one, so Beacon does not claim a server it cannot know (as for Junie).
func crushMCPName(name string) (server, tool string, ok bool) {
	name = strings.TrimSpace(name)
	if rest, found := strings.CutPrefix(name, "mcp__"); found {
		segs := strings.Split(rest, "__")
		switch {
		case len(segs) == 2 && segs[0] != "" && segs[1] != "":
			return segs[0], segs[1], true
		case len(segs) == 3 && segs[0] != "" && segs[1] != "" && isCrushHashSegment(segs[2]):
			return segs[0], segs[1], true
		}
		return "", "", false
	}
	if rest, found := strings.CutPrefix(name, "mcp_"); found && rest != "" && strings.Contains(rest, "_") && !strings.HasPrefix(rest, "_") && !strings.HasSuffix(rest, "_") {
		return "", rest, true
	}
	return "", "", false
}

func isCrushHashSegment(s string) bool {
	if len(s) != 6 {
		return false
	}
	for _, r := range s {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
			return false
		}
	}
	return true
}

// crushPolicyDenial is the seam's deny on Crush: exit 2 with the reason on stderr, PreToolUse only.
// PermissionRequest is observe-only on Crush, so a deny there would be recorded but not enforced.
func crushPolicyDenial(reason string, phase policycontract.Phase) *policyDenial {
	if phase != policycontract.PhasePreTool {
		return nil
	}
	return &policyDenial{exitCode: crushBlockExitCode, stderr: reason}
}

// crushToolEvent builds the shared tool event and then corrects what the shared readers guess
// from substrings: the file operation, and whether the call is MCP at all.
func crushToolEvent(payload crushPayload, response map[string]interface{}) (*asymptoteobserve.Event, crushToolKind) {
	name := payload.ToolName
	toolInput := payload.ToolInput
	event := toolEventWithResponse(name, toolInput, response)
	kind := crushToolKindFor(name)
	if file := event.File; file != nil {
		switch kind {
		case crushKindRead:
			file.Operation = "read"
		case crushKindModify:
			file.Operation = "modify"
		case crushKindCreate:
			file.Operation = "create"
		}
		if file.Path != "" && !crushPathIsAbs(file.Path) {
			if cwd := payload.Cwd; cwd != "" {
				file.Path = crushJoinPath(cwd, file.Path)
				if event.Tool == nil {
					event.Tool = &asymptoteobserve.ToolInfo{}
				}
				event.Tool.Path = file.Path
			}
		}
	}
	if kind == crushKindMCP {
		server, tool, _ := crushMCPName(name)
		if event.MCP == nil {
			event.MCP = &asymptoteobserve.MCPInfo{}
		}
		event.MCP.Server = server
		event.MCP.Tool = tool
		if event.MCP.Method == nil || event.MCP.Method.Name == "" {
			event.MCP.Method = &asymptoteobserve.MCPMethodInfo{Name: "tools/call"}
		}
		if event.GenAI != nil {
			if tool != "" {
				if event.GenAI.Tool == nil {
					event.GenAI.Tool = &asymptoteobserve.GenAIToolInfo{}
				}
				event.GenAI.Tool.Name = tool
			}
		} else {
			event.GenAI = genAIToolInfo(tool, toolInput, response)
		}
	} else {
		// The shared reader calls anything with "mcp" in its name MCP and reads server/tool from
		// the arguments; on Crush the name alone decides.
		if event.MCP != nil {
			event.MCP = nil
			event.GenAI = nil
		}
	}
	if kind != crushKindShell {
		// Only bash's `command` is a command line (job_output and others carry words, not one).
		event.Command = nil
	}
	if kind == crushKindOther && crushToolDropsFile[strings.TrimSpace(name)] {
		event.File = nil
	}
	return event, kind
}

// crushToolDropsFile names tools whose path argument is a directory, not a file they touch.
var crushToolDropsFile = map[string]bool{"lsp_rename": true}

// crushPathIsAbs treats a leading slash as absolute on every OS: Crush may hand Windows paths
// over in slash form, which filepath.IsAbs rejects there.
func crushPathIsAbs(path string) bool {
	return filepath.IsAbs(path) || strings.HasPrefix(path, "/")
}

// crushJoinPath joins a relative path onto cwd in cwd's own form: a slash-form cwd (as Crush may
// send on any OS) stays slash-form, rather than turning into backslashes on Windows.
func crushJoinPath(cwd, rel string) string {
	if !strings.Contains(cwd, `\`) {
		return path.Join(cwd, filepath.ToSlash(rel))
	}
	return filepath.Join(cwd, rel)
}

func singleCrushEvent(action, category, severity, message string, event *asymptoteobserve.Event) []normalizedEvent {
	return []normalizedEvent{{action: action, category: category, severity: severity, message: "Crush " + message, event: event}}
}

// crushEndpointEvents maps one payload onto the events it justifies.
// input is the raw object, for the shared session reader; every decision reads payload.
func crushEndpointEvents(event string, payload crushPayload, input map[string]interface{}, sessionID string) []normalizedEvent {
	fields := sessionEventForPlatform(sessionID, input, crushPlatform)
	switch event {
	case "SessionStart":
		return singleCrushEvent("session.started", "session", "info", "session started", fields)
	case "SessionEnd":
		return singleCrushEvent("session.ended", "session", "info", "session ended", fields)
	case "TurnStart":
		// Crush sends no prompt text, and a turn start with nothing in it is no event Beacon has.
		return nil
	case "TurnEnd":
		var events []normalizedEvent
		reply := payload.LastAssistantMessage
		if ev := assistantMessageEvent(cloneEvent(fields), reply); ev.action != "" {
			events = append(events, ev)
		}
		return append(events, crushTurnEnd(fields, "completed", "info", ""))
	case "StopFailure":
		return []normalizedEvent{crushTurnEnd(fields, "error", "high", "stop_failure")}
	case "Interrupt":
		return []normalizedEvent{crushTurnEnd(fields, "aborted", "info", "")}
	case "PostCompact":
		return singleCrushEvent("session.compacted", "session", "info", "context compaction completed", fields)
	case "PermissionRequest", "PermissionResult":
		return crushApprovalEvents(event, payload, fields)
	case "PreToolUse":
		toolEvent, _ := crushToolEvent(payload, nil)
		overlayEvent(fields, toolEvent)
		return singleCrushEvent("tool.invoked", "tool", "info", "tool invocation observed", fields)
	case "PostToolUse", "PostToolUseFailure":
		return crushToolResultEvents(event, payload, fields)
	}
	return nil
}

// crushTurnEnd keeps the turn-end shape every runtime's Stop writes (tool.completed, "Agent
// response completed"), with how the turn ended in turn.status, in Cursor's vocabulary.
func crushTurnEnd(fields *asymptoteobserve.Event, status, severity, errorType string) normalizedEvent {
	end := cloneEvent(fields)
	end.Turn = &asymptoteobserve.TurnInfo{Status: status}
	if errorType != "" {
		end.Error = &asymptoteobserve.ErrorInfo{Type: errorType}
	}
	return normalizedEvent{action: "tool.completed", category: "tool", severity: severity, message: "Agent response completed", event: end}
}

// crushApprovalEvents records the permission prompt Crush showed and how it was answered. Both
// are real (Crush fires them only when a person saw a prompt; auto-approved calls fire neither),
// so they are observed. Nothing is ever synthesized from PreToolUse.
func crushApprovalEvents(event string, payload crushPayload, fields *asymptoteobserve.Event) []normalizedEvent {
	toolEvent, _ := crushToolEvent(payload, nil)
	overlayEvent(fields, toolEvent)
	action, decision, message := "approval.requested", "requested", "permission request observed"
	if event == "PermissionResult" {
		switch strings.ToLower(strings.TrimSpace(payload.Decision)) {
		case "granted":
			action, decision, message = "approval.allowed", "approve", "permission granted"
		case "denied":
			action, decision, message = "approval.denied", "deny", "permission denied"
		case "cancelled":
			// The prompt was abandoned because the turn was cancelled; the call did not run.
			action, decision, message = "approval.denied", "cancelled", "permission request cancelled"
		default:
			action, decision, message = "approval.requested", "unknown", "permission result observed"
		}
	}
	fields.Approval = &asymptoteobserve.ApprovalInfo{Required: true, Decision: decision}
	return singleCrushEvent(action, "approval", "info", message, fields)
}

func crushToolResultEvents(event string, payload crushPayload, fields *asymptoteobserve.Event) []normalizedEvent {
	output := payload.ToolResponse
	var response map[string]interface{}
	if output != "" {
		response = contentBlockResponse([]interface{}{map[string]interface{}{"type": "text", "text": output}})
	}
	toolEvent, kind := crushToolEvent(payload, response)
	overlayEvent(fields, toolEvent)
	name := payload.ToolName
	toolInput := payload.ToolInput

	if kind == crushKindShell {
		// Crush's bash result carries output, not a status (see below): a missing exit code is not 0.
		if command := fields.Command; command != nil {
			if output != "" {
				command.Output = output
			}
			// No exit code, ever: Crush's "Exit code N" line is indistinguishable from a
			// successful command that prints it, so the text proves nothing.
			command.ExitCode = nil
		}
	}

	if event == "PostToolUseFailure" {
		fields.Error = &asymptoteobserve.ErrorInfo{Type: "tool_error"}
		return singleCrushEvent("tool.failed", "tool", "high", "tool failed", fields)
	}

	action, category, message := "tool.completed", "tool", "tool completed"
	switch crushToolAction(kind, fields) {
	case "command.executed":
		action, category, message = "command.executed", "command", "command executed"
	case "file.read":
		action, category, message = "file.read", "file", "file read"
	case "file.modified":
		action, category, message = "file.modified", "file", "file modified"
		if file := fields.File; file != nil {
			diffTool := map[string]string{"edit": "edit", "multiedit": "MultiEdit", "write": "write"}[strings.TrimSpace(name)]
			if diff := hookdiff.FromToolResponse(diffTool, toolInput, nil); diff != "" {
				retainDiff(fields, file, diff)
			}
		}
	case "mcp.tool_invoked":
		action, category, message = "mcp.tool_invoked", "mcp", "MCP tool invoked"
	}
	applyIngestedToolResult(fields, action, name, response)
	return singleCrushEvent(action, category, "info", message, fields)
}

// crushToolAction is the action a Crush tool call is, from its kind and the event crushToolEvent
// built, or "" when it is none more specific than a tool call.
func crushToolAction(kind crushToolKind, event *asymptoteobserve.Event) string {
	switch kind {
	case crushKindShell:
		if event.Command != nil {
			return "command.executed"
		}
	case crushKindRead:
		if event.File != nil {
			return "file.read"
		}
	case crushKindModify, crushKindCreate:
		if event.File != nil {
			return "file.modified"
		}
	case crushKindMCP:
		return "mcp.tool_invoked"
	}
	return ""
}

// crushPolicyEvent classifies a PreToolUse call for the policy seam with the reader the telemetry
// uses, so a rule on file.read, file.modified, mcp.* or an absolute file.path sees the same call
// the recorded event describes. A call nothing more specific fits is a tool.invoked.
func crushPolicyEvent(toolName string, toolInput map[string]interface{}, cwd string) (*asymptoteobserve.Event, string) {
	event, kind := crushToolEvent(crushPayload{ToolName: toolName, ToolInput: toolInput, Cwd: cwd}, nil)
	action := crushToolAction(kind, event)
	if action == "" {
		action = "tool.invoked"
	}
	return event, action
}

// crushPolicyCandidate is the policy seam's candidate for a Crush PreToolUse: the call
// crushPolicyEvent classifies, in the session the payload names, with the runtime's call id so the
// provider can name the call it judged.
func crushPolicyCandidate(input map[string]interface{}, sessionID, toolName string, toolInput map[string]interface{}) policyCandidate {
	event := sessionEventForPlatform(sessionID, input, crushPlatform)
	toolEvent, action := crushPolicyEvent(toolName, toolInput, getFirstStr(input, "cwd"))
	overlayEvent(event, toolEvent)
	setToolCallID(event, input, crushPlatform)
	return policyCandidate{action: action, category: categoryForAction(action), call: event}
}
