package cmd

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	hookdiff "github.com/asymptote-labs/agent-beacon/cli/beacon-hooks/internal/diff"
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

// supportedCrushEvents is the registered list in Crush's own spelling, for the installer and tests.
func supportedCrushEvents() []string {
	out := make([]string, 0, len(crushEvents))
	for _, name := range crushEvents {
		out = append(out, name)
	}
	return out
}

// crushEventName resolves the event this payload is for, or "" when it names none Beacon knows.
func crushEventName(input map[string]interface{}) string {
	name := getFirstStr(input, "hook_event_name", "event")
	if name == "" {
		name = os.Getenv("CRUSH_EVENT")
	}
	key := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(name), "_", ""))
	return crushEvents[key]
}

func runCrushEvent(cmd *cobra.Command, args []string) {
	// Nothing this process does may reach Crush's stdout. Pointing os.Stdout at stderr for the whole
	// run makes that structural rather than a property of every function it calls.
	origStdout := os.Stdout
	os.Stdout = os.Stderr
	defer func() { os.Stdout = origStdout }()
	platformFlag = crushPlatform
	handleCrushEvent()
}

// handleCrushEvent records one payload. A panic is recovered and reported on stderr: a crashing
// hook exits 2 under the Go runtime, which Crush would read as a deny.
func handleCrushEvent() {
	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintf(os.Stderr, "beacon-hooks crush-event: internal error, nothing recorded: %v\n%s", r, debug.Stack())
		}
	}()
	input, ok := readCrushPayload()
	if !ok {
		return
	}
	event := crushEventName(input)
	if event == "" {
		// A future Crush event (or a payload with no name): nothing Beacon can describe truthfully.
		return
	}
	sessionID := getFirstStr(input, "session_id", "sessionId")
	if sessionID == "" {
		sessionID = os.Getenv("CRUSH_SESSION_ID")
		if sessionID != "" {
			input["session_id"] = sessionID
		}
	}
	if getFirstStr(input, "cwd") == "" {
		if cwd := os.Getenv("CRUSH_CWD"); cwd != "" {
			input["cwd"] = cwd
		}
	}
	logger := newHookLogger("crush-event", crushPlatform, sessionID)

	if event == "PreToolUse" {
		if denial := enforcePolicy(logger, input, sessionID, policycontract.PhasePreTool); denial != nil {
			denial.emit()
			return
		}
	}
	for _, ev := range crushEndpointEvents(event, input, sessionID) {
		emitHookEvent(logger, ev.action, ev.category, ev.severity, ev.message, input, ev.fields)
	}
}

// readCrushPayload decodes stdin (one JSON value; the decoder replaces invalid UTF-8 with U+FFFD). Empty, non-JSON or non-object input is reported on stderr and
// recorded as nothing.
func readCrushPayload() (map[string]interface{}, bool) {
	input, err := readStdinJSON()
	if err != nil {
		fmt.Fprintf(os.Stderr, "beacon-hooks crush-event: unreadable payload, nothing recorded: %v\n", err)
		return nil, false
	}
	if input == nil {
		input = map[string]interface{}{}
	}
	return input, true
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

// crushToolFields builds the shared tool fields and then corrects what the shared readers guess
// from substrings: the file operation, and whether the call is MCP at all.
func crushToolFields(input map[string]interface{}, response map[string]interface{}) (map[string]interface{}, crushToolKind) {
	name := getFirstStr(input, "tool_name")
	toolInput := firstMap(input, "tool_input")
	fields := toolFieldsWithResponse(name, toolInput, response)
	kind := crushToolKindFor(name)
	if file, ok := fields["file"].(map[string]interface{}); ok {
		switch kind {
		case crushKindRead:
			file["operation"] = "read"
		case crushKindModify:
			file["operation"] = "modify"
		case crushKindCreate:
			file["operation"] = "create"
		}
		if path, _ := file["path"].(string); path != "" && !crushPathIsAbs(path) {
			if cwd := getFirstStr(input, "cwd"); cwd != "" {
				path = filepath.Join(cwd, path)
				file["path"] = path
				fields["tool"] = mergeNested(fields["tool"], map[string]interface{}{"path": path})
			}
		}
	}
	if kind == crushKindMCP {
		server, tool, _ := crushMCPName(name)
		mcp := mutableChild(fields["mcp"])
		mcp["server"] = server
		mcp["tool"] = tool
		if _, ok := mcp["method"]; !ok {
			mcp["method"] = map[string]interface{}{"name": "tools/call"}
		}
		fields["mcp"] = mcp
		if genAI, ok := fields["gen_ai"].(map[string]interface{}); ok {
			genAI["tool"] = mergeNested(genAI["tool"], map[string]interface{}{"name": tool})
		} else {
			fields["gen_ai"] = genAIToolFields(tool, toolInput, response)
		}
	} else {
		// The shared reader calls anything with "mcp" in its name MCP and reads server/tool from
		// the arguments; on Crush the name alone decides.
		if _, ok := fields["mcp"]; ok {
			delete(fields, "mcp")
			delete(fields, "gen_ai")
		}
	}
	if kind != crushKindShell {
		// Only bash's `command` is a command line (job_output and others carry words, not one).
		delete(fields, "command")
	}
	if kind == crushKindOther && crushToolDropsFile[strings.TrimSpace(name)] {
		delete(fields, "file")
	}
	return fields, kind
}

// crushToolDropsFile names tools whose path argument is a directory, not a file they touch.
var crushToolDropsFile = map[string]bool{"lsp_rename": true}

// crushPathIsAbs treats a leading slash as absolute on every OS: Crush may hand Windows paths
// over in slash form, which filepath.IsAbs rejects there.
func crushPathIsAbs(path string) bool {
	return filepath.IsAbs(path) || strings.HasPrefix(path, "/")
}

// crushExitTrailer is exactly what Crush's bash tool appends for a non-zero exit:
// formatOutput puts shell.Describe's "Exit code N" on its own last line, and the tool then adds
// "\n\n<cwd>DIR</cwd>". Describe writes nothing on success and never "Exit code 0".
var crushExitTrailer = regexp.MustCompile(`(?:^|\n)Exit code ([1-9][0-9]{0,9})\n\n<cwd>[^\n]*</cwd>$`)

// crushExitCode reads the exit status Crush reported in a bash result, only from its own trailer.
func crushExitCode(output string) (int, bool) {
	m := crushExitTrailer.FindStringSubmatch(output)
	if m == nil {
		return 0, false
	}
	code, err := strconv.Atoi(m[1])
	if err != nil {
		return 0, false
	}
	return code, true
}

func crushOne(action, category, severity, message string, fields map[string]interface{}) []normalizedEvent {
	return []normalizedEvent{{action: action, category: category, severity: severity, message: "Crush " + message, fields: fields}}
}

// crushEndpointEvents maps one payload onto the events it justifies.
func crushEndpointEvents(event string, input map[string]interface{}, sessionID string) []normalizedEvent {
	fields := sessionFieldsForPlatform(sessionID, input, crushPlatform)
	switch event {
	case "SessionStart":
		return crushOne("session.started", "session", "info", "session started", fields)
	case "SessionEnd":
		return crushOne("session.ended", "session", "info", "session ended", fields)
	case "TurnStart":
		// Crush sends no prompt text, and a turn start with nothing in it is no event Beacon has.
		return nil
	case "TurnEnd":
		var events []normalizedEvent
		reply := getFirstStr(input, "last_assistant_message")
		if ev := assistantMessageEvent(cloneFields(fields), reply); ev.action != "" {
			events = append(events, ev)
		}
		return append(events, crushTurnEnd(fields, "completed", "info", ""))
	case "StopFailure":
		return []normalizedEvent{crushTurnEnd(fields, "error", "high", "stop_failure")}
	case "Interrupt":
		return []normalizedEvent{crushTurnEnd(fields, "aborted", "info", "")}
	case "PostCompact":
		return crushOne("session.compacted", "session", "info", "context compaction completed", fields)
	case "PermissionRequest", "PermissionResult":
		return crushApprovalEvents(event, input, fields)
	case "PreToolUse":
		toolFields, _ := crushToolFields(input, nil)
		mergeMap(fields, toolFields)
		return crushOne("tool.invoked", "tool", "info", "tool invocation observed", fields)
	case "PostToolUse", "PostToolUseFailure":
		return crushToolResultEvents(event, input, fields)
	}
	return nil
}

// crushTurnEnd keeps the turn-end shape every runtime's Stop writes (tool.completed, "Agent
// response completed"), with how the turn ended in turn.status, in Cursor's vocabulary.
func crushTurnEnd(fields map[string]interface{}, status, severity, errorType string) normalizedEvent {
	end := cloneFields(fields)
	end["turn"] = map[string]interface{}{"status": status}
	if errorType != "" {
		end["error"] = map[string]interface{}{"type": errorType}
	}
	return normalizedEvent{action: "tool.completed", category: "tool", severity: severity, message: "Agent response completed", fields: end}
}

// crushApprovalEvents records the permission prompt Crush showed and how it was answered. Both
// are real (Crush fires them only when a person saw a prompt; auto-approved calls fire neither),
// so they are observed. Nothing is ever synthesized from PreToolUse.
func crushApprovalEvents(event string, input, fields map[string]interface{}) []normalizedEvent {
	toolFields, _ := crushToolFields(input, nil)
	mergeMap(fields, toolFields)
	action, decision, message := "approval.requested", "requested", "permission request observed"
	if event == "PermissionResult" {
		switch strings.ToLower(strings.TrimSpace(getFirstStr(input, "decision"))) {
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
	fields["approval"] = map[string]interface{}{"required": true, "decision": decision}
	return crushOne(action, "approval", "info", message, fields)
}

func crushToolResultEvents(event string, input, fields map[string]interface{}) []normalizedEvent {
	output := getFirstStr(input, "tool_response")
	var response map[string]interface{}
	if output != "" {
		response = contentBlockResponse([]interface{}{map[string]interface{}{"type": "text", "text": output}})
	}
	toolFields, kind := crushToolFields(input, response)
	mergeMap(fields, toolFields)
	name := getFirstStr(input, "tool_name")
	toolInput := firstMap(input, "tool_input")

	if kind == crushKindShell {
		// Crush reports a non-zero exit only as its own `Exit code N` trailer (observed, as for
		// Auggie); without it nothing is written: a missing exit code is not 0.
		if command := mutableChild(fields["command"]); len(command) > 0 {
			if output != "" {
				command["output"] = output
			}
			delete(command, "exit_code")
			if code, ok := crushExitCode(output); ok && event == "PostToolUse" {
				command["exit_code"] = code
			}
			fields["command"] = command
		}
	}

	if event == "PostToolUseFailure" {
		fields["error"] = map[string]interface{}{"type": "tool_error"}
		return crushOne("tool.failed", "tool", "high", "tool failed", fields)
	}

	action, category, message := "tool.completed", "tool", "tool completed"
	switch kind {
	case crushKindShell:
		if _, ok := fields["command"]; ok {
			action, category, message = "command.executed", "command", "command executed"
		}
	case crushKindRead:
		if _, ok := fields["file"]; ok {
			action, category, message = "file.read", "file", "file read"
		}
	case crushKindModify, crushKindCreate:
		if file, ok := fields["file"].(map[string]interface{}); ok {
			action, category, message = "file.modified", "file", "file modified"
			diffTool := map[string]string{"edit": "edit", "multiedit": "MultiEdit", "write": "write"}[strings.TrimSpace(name)]
			if diff := hookdiff.FromToolResponse(diffTool, toolInput, nil); diff != "" {
				fields["content"] = retainedDiffFields(file, diff)
			}
		}
	case crushKindMCP:
		action, category, message = "mcp.tool_invoked", "mcp", "MCP tool invoked"
	}
	applyIngestedToolResult(fields, action, name, response)
	return crushOne(action, category, "info", message, fields)
}
