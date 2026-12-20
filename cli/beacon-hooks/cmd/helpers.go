package cmd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon-hooks/internal/logging"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// declaredPlatform is the --platform value this hook was invoked with, which names the runtime
// whose configuration holds the hook entry. readStdinJSON may then switch platformFlag to the
// runtime the payload came from: Cursor runs Claude Code's user-level hooks with Cursor payloads,
// so a hook installed for Claude Code can be handling a Cursor event, and Cortex Code runs them
// with its own payloads.
var declaredPlatform string

// duplicateCursorRun is set when this run is Cursor running Beacon's Claude Code hook for an event
// Beacon's own Cursor hook records too. Such a run writes no events; see cursorRecordsThisHook.
var duplicateCursorRun bool

// duplicateCortexRun is the Cortex Code counterpart: Cortex Code running Beacon's Claude Code hook
// for an event Beacon's own Cortex Code hook records too. Like the Cursor case it writes no events;
// see cortexRecordsThisHook.
var duplicateCortexRun bool

// cursorDraftRun is set when this run is the Cursor desktop app running its session start hook for
// a composer that is still a draft. Such a run writes no events and leaves no session behind; see
// cursorDraftComposer. Every other hook under a draft id still records, so a prompt or tool call
// Cursor runs before giving the chat its own id is never dropped from the log.
var cursorDraftRun bool

// duplicateGrokRun is the Grok Build counterpart: Grok running Beacon's Claude Code or Cursor hook
// for an event Beacon's own Grok hook records too. It writes no events, for the same reasons; see
// grokRecordsThisHook.
var duplicateGrokRun bool

// duplicateDevinRun is the Devin counterpart: Devin running Beacon's Claude Code hook for an event
// Beacon's own Devin hook records too. It writes no events, for the same reasons; see
// devinRecordsThisHook.
var duplicateDevinRun bool

// duplicateCopilotRun is the Copilot CLI / VS Code counterpart: both runtimes load every *.json
// file under ~/.copilot/hooks/, so installing hooks for both would record each event twice unless
// the other runtime's hook file suppresses itself when the active runtime's own hook file handles
// the event.
var duplicateCopilotRun bool

// duplicateManagedClaudeRun is a person's legacy copy of a Beacon Claude Code hook standing down
// once the administrator-managed drop-in is proven active for the session; see
// duplicateOfManagedClaudeHook.
var duplicateManagedClaudeRun bool

// readStdinJSON decodes JSON from stdin into a map.
func readStdinJSON() (map[string]interface{}, error) {
	declaredPlatform = platformFlag
	duplicateCursorRun = false
	duplicateCortexRun = false
	cursorDraftRun = false
	duplicateGrokRun = false
	duplicateDevinRun = false
	duplicateCopilotRun = false
	duplicateManagedClaudeRun = false
	relayedCloudRun := false
	var input map[string]interface{}
	err := json.NewDecoder(os.Stdin).Decode(&input)
	if err == nil {
		applyPayloadPlatformOverride(input)
		duplicateCursorRun = (declaredPlatform == "claude" && platformFlag == "cursor" && cursorRecordsThisHook(hookCommand, input)) ||
			(declaredPlatform == "cursor" && platformFlag == "cursor" && duplicateOfManagedCursorHook(hookCommand, input))
		relayedCloudRun = platformFlag == "cursor" && cursorRelaysCloudAgent(input)
		cursorDraftRun = platformFlag == "cursor" && hookCommand == "session-start" && cursorDraftComposer(input)
		duplicateCortexRun = declaredPlatform == "claude" && platformFlag == cortexPlatform && cortexRecordsThisHook(hookCommand)
		duplicateGrokRun = (declaredPlatform != "grok" && (runsUnderGrok(input) || declaredPlatform == "cursor" && grokRunsCursorEntry(input)) &&
			grokRecordsThisHook(hookCommand)) ||
			(declaredPlatform == "grok" && platformFlag == "grok" && duplicateOfManagedGrokHook(hookCommand, input))
		duplicateDevinRun = (declaredPlatform == "claude" && platformFlag == devinCLIPlatform && devinRecordsThisHook(hookCommand, input)) ||
			(declaredPlatform == "devin-desktop" && runsCascadeUnderDevin() && devinRecordsCascadeHook(hookCommand))
		duplicateCopilotRun = isDuplicateCopilotRun(declaredPlatform, hookCommand, input)
		duplicateManagedClaudeRun = declaredPlatform == "claude" && platformFlag == "claude" && duplicateOfManagedClaudeHook(hookCommand, input)
		if platformFlag == "claude" && !duplicateManagedClaudeRun {
			recordClaudeTranscriptsOutsideStore(input)
		}
	}
	noteAuggiePayload(input)
	logging.SuppressEndpointEvents(duplicateCursorRun || relayedCloudRun || cursorDraftRun || duplicateCortexRun || duplicateGrokRun || duplicateDevinRun || duplicateCopilotRun || duplicateManagedClaudeRun)
	compatSource := ""
	if declaredPlatform == "claude" && platformFlag == devinCLIPlatform {
		compatSource = declaredPlatform
	}
	logging.SetCompatHookSource(compatSource)
	return input, err
}

// outputJSON writes a JSON object to stdout, unless the runtime would read it as agent context.
//
// The suppression is not an optimization. On a runtime whose hook contract is exit codes rather
// than response objects, stdout is either ignored or pasted into the model's context window, so
// the no-op `{}` every command here finishes with is at best unread and at worst text Beacon put
// in front of the model. See hookStdoutIsConsumedAsAgentContext.
func outputJSON(data map[string]interface{}) {
	if hookStdoutIsConsumedAsAgentContext(platformFlag) {
		return
	}
	json.NewEncoder(os.Stdout).Encode(data)
}

// outputJSONAndExit writes a JSON object to stdout and exits.
func outputJSONAndExit(data map[string]interface{}) {
	outputJSON(data)
	os.Exit(0)
}

// emptyResponse is a reusable empty JSON response.
var emptyResponse = map[string]interface{}{}

// hookNoopResponse returns the platform's expected no-op hook reply. Call it
// after readStdinJSON so payload-based platform overrides have been applied.
func hookNoopResponse() map[string]interface{} {
	if platformFlag == "cursor" {
		return map[string]interface{}{"continue": true}
	}
	return emptyResponse
}

// newHookLogger returns a per-session logger when a session ID is known and a
// per-platform logger otherwise.
func newHookLogger(hookName, platform, sessionID string) *logging.Logger {
	if sessionID != "" {
		return logging.NewSessionLogger(hookName, platform, sessionID)
	}
	return logging.NewLoggerForPlatform(hookName, platform)
}

func isCascadePlatform(platform string) bool {
	return platform == "devin-desktop"
}

func applyPayloadPlatformOverride(input map[string]interface{}) {
	// Devin Local (and Devin CLI) runs post_cascade_response from ~/.codeium/windsurf/hooks.json
	// beside ~/.config/devin/config.json, setting trajectory_id to Devin's own session_id. When
	// Beacon's devin-cli hooks record the turn's prompt and tools (suppressing the Cascade copies),
	// relabel the kept reply onto devin-cli so the whole turn stays in one session.
	if platformFlag == "devin-desktop" && relabelCascadeResponseToDevin() {
		platformFlag = devinCLIPlatform
		return
	}
	// GitHub Copilot CLI and VS Code Copilot both read ~/.copilot/hooks/*.json. Relabel when the
	// runtime that invoked the hook is the other one so events stay attributed to the real runtime.
	if platformFlag == "vscode" && runsUnderCopilotCLI() {
		platformFlag = "copilot"
		return
	}
	if platformFlag == "copilot" && runsUnderVSCodeHook() {
		platformFlag = "vscode"
		return
	}
	if platformFlag != "claude" {
		return
	}
	switch {
	// Grok Build runs the hooks in ~/.claude/settings.json with the payload its own hooks get; see
	// runsUnderGrok. Checked first: Grok also sets CLAUDECODE=1 for its hooks.
	case runsUnderGrok(input):
		platformFlag = "grok"
	case looksLikeCursorPayload(input):
		platformFlag = "cursor"
	// Cortex Code runs the hooks in ~/.claude/settings.json with its own payloads; see
	// runsUnderCortex. Read as Claude Code, its events were attributed to the wrong runtime and a
	// failed Write or Edit was recorded as a file change.
	case runsUnderCortex(input):
		platformFlag = cortexPlatform
	// Devin CLI and Devin Local in Devin Desktop run the hooks in ~/.claude/settings.json with
	// Devin's own payloads; see runsUnderDevin. Read as Claude Code, every Devin session was
	// recorded as claude_code.
	case runsUnderDevin(input):
		platformFlag = devinCLIPlatform
	}
}

func looksLikeCursorPayload(input map[string]interface{}) bool {
	if getFirstStr(input, "conversation_id", "parent_conversation_id", "cursor_version", "generation_id") != "" {
		return true
	}
	if _, ok := input["workspace_roots"]; ok {
		return true
	}
	switch getFirstStr(input, "hook_event_name", "hookEventName") {
	case "beforeSubmitPrompt", "beforeShellExecution", "afterShellExecution", "beforeReadFile", "afterFileEdit", "afterAgentThought", "afterAgentResponse", "postToolUse", "postToolUseFailure", "preCompact", "subagentStart", "subagentStop":
		return true
	default:
		return false
	}
}

// getFirstStr returns the first non-empty string value from input for the given keys.
func getFirstStr(input map[string]interface{}, keys ...string) string {
	for _, key := range keys {
		if v, ok := input[key].(string); ok && v != "" {
			return v
		}
	}
	return ""
}

// getFirstID returns the first of keys that holds an identifier, read the one way every capture
// path reads one (asymptoteobserve.IdentifierString): a string trimmed, an integral number in base
// 10. An id is trimmed where it is read, so " s1" and "s1" cannot become two sessions or two calls
// further down, and a blank value gives way to the next key rather than shadowing it.
func getFirstID(input map[string]interface{}, keys ...string) string {
	for _, key := range keys {
		if id := asymptoteobserve.IdentifierString(input[key]); id != "" {
			return id
		}
	}
	return ""
}

// resolveSessionID extracts the session ID from input the way the platform's row reads it.
func resolveSessionID(input map[string]interface{}, platform string) string {
	row := platformOf(platform)
	if row.sessionID != nil {
		return row.sessionID(input)
	}
	if row.sessionKeys != nil {
		return getFirstID(input, row.sessionKeys...)
	}
	return getFirstID(input, "session_id")
}

// resolveTranscriptPath returns the session transcript a hook payload points at, or "" when it
// points at none.
//
// Runtimes spell the key both ways, and a runtime that keeps its conversation somewhere hooks are
// not told about -- Cline under its own data directory, the extension-driven runtimes in their
// session stores -- simply sends neither, so one reader serves every platform. Hermes is the
// exception only in where it may nest the key (hermesFirstString). The path is trimmed: it names a
// file, and a stray space would name a different one.
func resolveTranscriptPath(input map[string]interface{}, platform string) string {
	if platform == "hermes" {
		return strings.TrimSpace(hermesFirstString(input, "transcript_path", "transcriptPath"))
	}
	return asymptoteobserve.FirstNonEmpty(getFirstStr(input, "transcript_path"), getFirstStr(input, "transcriptPath"))
}

// sessionIDFromTranscriptPath extracts the UUID from a transcript filename.
// Example: ".../transcripts/ff2d7803-5799-4f18-83f0-3633b2c11809.jsonl" -> "ff2d7803-..."
func sessionIDFromTranscriptPath(transcriptPath string) string {
	if transcriptPath == "" {
		return ""
	}
	base := filepath.Base(transcriptPath)
	return strings.TrimSuffix(base, filepath.Ext(base))
}

// resolveCwd extracts the working directory from hook input the way the platform's row reads it,
// or the payload's `cwd` for a row that names no reader.
func resolveCwd(input map[string]interface{}, platform string) string {
	if cwd := platformOf(platform).cwd; cwd != nil {
		return cwd(input)
	}
	cwd, _ := input["cwd"].(string)
	return cwd
}

// firstWorkspaceRoot reads the first workspace root out of a payload that carries a list of them.
//
// Cline's documented base fields name `workspaceRoots` but not the type of its elements, and Cline
// supports multi-root workspaces, so both shapes are read: a plain path string, and an object whose
// path lives under a "path" or "root" key.
//
// A "uri" key is deliberately not read. A file:// URI is not a filesystem path, and returning one
// would be worse than returning nothing: this value is what the git helpers resolve a repository
// and branch from, and it is written into events, so a URI would produce a path that looks real,
// fails every lookup, and reaches customer logs. An empty result degrades to "no repository
// context" instead, which is the honest answer until a fixture shows what Cline actually sends.
func firstWorkspaceRoot(input map[string]interface{}, keys ...string) string {
	for _, key := range keys {
		roots, ok := input[key].([]interface{})
		if !ok || len(roots) == 0 {
			continue
		}
		switch root := roots[0].(type) {
		case string:
			if root != "" {
				return root
			}
		case map[string]interface{}:
			if path := firstToolString(root, "path", "root"); path != "" {
				return path
			}
		}
	}
	return ""
}

func hermesExtra(input map[string]interface{}) map[string]interface{} {
	if extra, ok := input["extra"].(map[string]interface{}); ok {
		return extra
	}
	return nil
}

func hermesFirstString(input map[string]interface{}, keys ...string) string {
	if value := getFirstStr(input, keys...); value != "" {
		return value
	}
	if extra := hermesExtra(input); extra != nil {
		return firstToolString(extra, keys...)
	}
	return ""
}

// Runtime-agnostic readers for decoded JSON payloads.
//
// These carried an `opencode` prefix while opencode was the only mapper that needed them. They
// are not opencode-specific -- any runtime whose payloads arrive as decoded JSON needs the same
// four questions answered -- so they live here with the rest of the shared payload helpers, and
// a second mapper can use them without reading as though it were borrowing opencode's code.

// firstMap returns the first of the named keys whose value is a JSON object.
//
// Runtime payloads disagree about where they nest things and about which spelling they use, so
// every mapper needs to ask "whichever of these keys is present". Returns nil rather than an empty
// map so callers can distinguish absent from empty.
func firstMap(input map[string]interface{}, keys ...string) map[string]interface{} {
	if input == nil {
		return nil
	}
	for _, key := range keys {
		if value, ok := input[key].(map[string]interface{}); ok {
			return value
		}
	}
	return nil
}

// jsonInt reads an integer out of a decoded JSON value.
//
// Tolerant of the four shapes a number arrives in after encoding/json: float64 for any plain
// number, json.Number under a decoder with UseNumber, and a string for runtimes that quote their
// numerics. The bool result distinguishes "absent or unparseable" from a real zero -- an exit code
// of 0 means success, so conflating the two would report every failed command as a clean one.
func jsonInt(value interface{}) (int, bool) {
	switch typed := value.(type) {
	case int:
		return typed, true
	case int64:
		return int(typed), true
	case float64:
		return int(typed), true
	case json.Number:
		result, err := typed.Int64()
		return int(result), err == nil
	case string:
		result, err := strconv.Atoi(strings.TrimSpace(typed))
		return result, err == nil
	default:
		return 0, false
	}
}

// jsonFloat reads a float out of a decoded JSON value, with the same shape tolerance as jsonInt.
func jsonFloat(value interface{}) (float64, bool) {
	switch typed := value.(type) {
	case float64:
		return typed, true
	case int:
		return float64(typed), true
	case json.Number:
		result, err := typed.Float64()
		return result, err == nil
	case string:
		result, err := strconv.ParseFloat(strings.TrimSpace(typed), 64)
		return result, err == nil
	default:
		return 0, false
	}
}

// toolNameHasToken reports whether a tool name contains the given word as a whole token.
//
// Tool names are compound and inconsistently punctuated across runtimes -- write_to_file,
// applyPatch, run-terminal-command -- so this splits on every non-alphanumeric boundary and on
// nothing else, then compares whole tokens. Substring matching is what it exists to avoid: "read"
// is inside "spreadsheet" and "thread", so a Contains rule classifies unrelated tools as file
// reads.
func toolNameHasToken(name, token string) bool {
	for _, part := range strings.FieldsFunc(strings.ToLower(name), func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < '0' || r > '9')
	}) {
		if part == token {
			return true
		}
	}
	return false
}
