package cmd

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/asymptote-labs/agent-beacon/cli/beacon-hooks/internal/logging"
	"github.com/asymptote-labs/agent-beacon/cli/beacon-hooks/internal/state"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/policycontract"
)

var preToolCmd = &cobra.Command{
	Use:   "pre-tool",
	Short: "Observe pre-tool events for local endpoint telemetry",
	Long: `PreToolUse hook - triggered before a Write tool execution in Cursor.
Records local telemetry for the tool request and allows the runtime to continue.`,
	Run: runPreTool,
}

func init() {
	rootCmd.AddCommand(preToolCmd)
}

// cursorPreToolResponse is Cursor's answer to an observed pre-tool event. Cursor and goose are the
// only runtimes an observing pre-tool hook answers with an allow, because on both it is the only
// answer that lets a call proceed and neither reads it as a pre-approval; see preToolResponse and
// gooseBlockingEventResponse.
var cursorPreToolResponse = map[string]interface{}{"permission": "allow"}

func runPreTool(cmd *cobra.Command, args []string) {
	input, err := readStdinJSON()
	if err != nil {
		writePreToolResponse()
		return
	}

	sessionID := resolveSessionID(input, platformFlag)
	logger := newHookLogger("pre-tool", platformFlag, sessionID)

	logger.Debug("Pre-tool observed")
	if denial := enforcePolicy(logger, input, sessionID, policycontract.PhasePreTool); denial != nil {
		// Upload before emit, because emit exits directly on a runtime that blocks by exit status.
		maybeUploadDevinCloudTelemetry(logger)
		// emit does not return on a runtime that blocks by exit status, so nothing after this line
		// runs there -- which is correct: the telemetry for the denial has already been written by
		// enforcePolicy, and the observing event below would describe a call that is not going to
		// happen.
		denial.emit()
		return
	}
	// A runtime records its pre-tool payload the way its row says (hookPlatform.preTool). One that
	// names no recorder has no approval gate of its own, so the call is recorded as the approval
	// Beacon inferred from seeing it. The runtimes whose rows record it as an observed invocation
	// instead either have a real approval event Beacon also subscribes to (Muse Code, Kimi Code),
	// expose none to hooks at all (OpenHands, DeepSeek Harness), or ask the operator out of a hook's
	// sight (Kiro, goose): an approval.allowed derived from PreToolUse would put a decision in the
	// log that no operator made, or a second one beside the reported decision.
	if preTool := platformOf(platformFlag).preTool; preTool != nil {
		preTool(logger, input, sessionID)
	} else {
		emitPreToolDecision(logger, input, sessionID, asymptoteobserve.ApprovalDecisionAllow, "Pre-tool observed", asymptoteobserve.FidelityInferred)
	}
	// Do not upload synchronously on the normal PreToolUse path: PostToolUse ships both the
	// invocation and the result in one pass without delaying every tool call for a full-log
	// gzip+PUT (matching Cursor Cloud). Policy denials above still flush before exiting, because
	// a denied call never reaches PostToolUse.
	writePreToolResponse()
}

// emitAntigravityPreTool records an Antigravity pre-tool payload: the turn's prompt, which
// Antigravity reports only in its transcript, then the invocation.
func emitAntigravityPreTool(logger *logging.Logger, input map[string]interface{}, sessionID string) {
	emitAntigravityPromptFromTranscript(logger, input, sessionID)
	emitPreToolObserved(logger, input, sessionID)
}

// writePreToolResponse writes preToolResponse, or nothing at all when the runtime's no-opinion
// answer is silence.
func writePreToolResponse() {
	if response := preToolResponse(); response != nil {
		outputJSON(response)
	}
}

func emitCursorPreHook(logger *logging.Logger, input map[string]interface{}, sessionID string) bool {
	switch getFirstStr(input, "hook_event_name", "hookEventName") {
	case "beforeShellExecution":
		event := sessionEvent(sessionID, input)
		event.Command = &asymptoteobserve.CommandInfo{Command: getFirstStr(input, "command")}
		action := setEventApproval(event, asymptoteobserve.ApprovalDecisionAllow, "Shell execution observed")
		emitInferredEndpointEvent(logger, action, "info", "Shell execution observed", input, event)
		return true
	case "beforeReadFile":
		event := sessionEvent(sessionID, input)
		if filePath := getFirstStr(input, "file_path", "filePath", "path"); filePath != "" {
			event.File = &asymptoteobserve.FileInfo{
				Path:      filePath,
				Operation: "read",
				Language:  strings.TrimPrefix(filepath.Ext(filePath), "."),
			}
		}
		emitEndpointEvent(logger, "file.read", "info", "File read observed", input, event)
		return true
	default:
		emitPreToolDecision(logger, input, sessionID, asymptoteobserve.ApprovalDecisionAllow, "Pre-tool observed", asymptoteobserve.FidelityInferred)
		return true
	}
}

// emitPreToolDecision writes an approval-category event for a tool call.
//
// fidelity is a required parameter rather than a constant inside because this one function serves
// both kinds of caller, and the difference between them is the whole point of the field. The
// permission-request hook reaches it when a runtime genuinely asked for a decision; the pre-tool
// hook reaches it on runtimes that expose no approval gate at all, where the approval block below
// describes what Beacon concluded from seeing a tool call rather than anything an operator did.
func emitPreToolDecision(logger *logging.Logger, input map[string]interface{}, sessionID, decision, reason, fidelity string) {
	toolName := getFirstStr(input, "tool_name", "toolName")
	toolInput := resolveToolInput(input)
	event, _ := toolEventInSession(sessionID, input, toolName, toolInput, nil)
	action := setEventApproval(event, decision, reason)
	emitEndpointEventWithFidelity(logger, action, "info", reason, fidelity, input, event)
}

// preToolResponse is what an observing pre-tool hook tells the runtime: it must leave the tool call
// exactly where the runtime's own permission flow would put it. A nil return means write nothing.
//
// The rule every branch below follows is that a telemetry hook never answers "allow" where the
// runtime reads that as a pre-approval, because an observing hook that approved would silently
// disarm the user's own confirmation prompts for every tool call. A provider deny from the policy
// seam is not this function's business; policyDenyFor answers that in each runtime's deny shape.
//
// The answer is the platform's row: silence where its no-opinion answer is no output
// (Antigravity), its own object where the empty one would block or bypass (Cursor, goose), and the
// empty object everywhere else, for the reasons below.
func preToolResponse() map[string]interface{} {
	row := platformOf(platformFlag)
	if row.preToolSilent {
		return nil
	}
	if row.preToolReply != nil {
		return row.preToolReply
	}
	// Grok Build reads a top-level `decision` and treats a response without one as no objection,
	// passing the call to Grok's own permission gate; exit 0 is success and only "deny"/"block" or
	// exit 2 stops a call (agenticcontrolplane.com/integrations/grok-build; gartnera/lite-sandbox#69
	// notes a hook "allow" does not skip Grok's approval prompt today). `{}` carries no decision,
	// so it asserts nothing about the call -- unlike "allow", which would start approving on the
	// user's behalf the day Grok honors it.
	// Qwen Code belongs with claude here, and the reason is a security property rather than a
	// convention. Qwen's PreToolUse contract reads a decision from
	// `hookSpecificOutput.permissionDecision`, where "allow" means *run the tool without the usual
	// approval prompt*. An observing hook that answered "allow" would therefore not be observing:
	// it would silently disarm the user's own permission prompts for every tool call, on a runtime
	// where the hook was installed to watch. An empty object carries no decision, so Qwen's normal
	// permission flow runs untouched -- which is the only correct answer for a telemetry hook, and
	// what TestQwenPreToolDoesNotApproveOnBehalfOfTheUser holds in place.
	// Muse Code requires the empty object for a second reason on top of the one above, and it is
	// not a preference: its hook runner rejects a stdout object carrying keys it does not know, so
	// `{"permission":"allow"}` would not read as a permissive answer -- it would fail the hook run
	// outright. Emitting nothing speculative is the only shape that leaves a Muse turn untouched.
	// OpenHands is here for the Qwen reason rather than the Muse one. It parses a hook's stdout as
	// JSON and acts on `decision`, `reason`, `additionalContext` and `continue`; a `permission` key
	// is not among them, so `{"permission":"allow"}` is inert on today's build. It is still the
	// wrong thing to send. The string is stored verbatim on the HookExecutionEvent OpenHands shows
	// in the conversation, so it puts a decision Beacon did not make in front of the user -- and if
	// OpenHands ever reads that key, an observing hook would begin approving tool calls on the
	// user's behalf without a line of Beacon changing. An empty object asserts nothing either way.
	// Kiro reaches this branch and never uses what it returns: hookStdoutIsConsumedAsAgentContext
	// suppresses the write entirely, because on Kiro stdout is model context rather than a
	// response object. The empty object is still the right value to hand back -- it is what the
	// suppression would have to fall back to if that ever changed, and it keeps this function
	// answering the same question for every runtime rather than having one whose answer is
	// "nothing, and the writer knows why".
	// goose is the one runtime where the empty object is the harmful answer; its row answers
	// gooseBlockingEventResponse.
	// DeepSeek Harness is here for the Qwen reason. Its bridge reads
	// `hookSpecificOutput.permissionDecision`, where "allow" is a real pre-approval -- so an
	// observing hook answering "allow" would not be observing, it would be disarming the
	// deployment's own permission gate for every tool call. An empty object carries no decision,
	// and the bridge's decoder treats stdout that parses to nothing as exactly that: no opinion.
	// Kimi Code reaches this branch and never uses what it returns, the way Kiro does:
	// hookStdoutIsConsumedAsAgentContext suppresses the write, because on UserPromptSubmit this
	// runtime appends a hook's stdout to the model's context. The empty object is still the right
	// value to hand back -- Kimi Code's decoder reads an object with no `permissionDecision` as no
	// opinion, so it is what the suppression would fall back to if that ever changed.
	//
	// Every other runtime gets the empty object as well, and that includes the ones that reach
	// pre-tool with no installer writing the hook (Codex CLI, GitHub Copilot CLI, Factory Droid,
	// Cline, a hand-written config). Those runtimes read their own decision keys --
	// `hookSpecificOutput.permissionDecision` on the Claude-shaped ones, where "allow" is a
	// pre-approval -- and a default that answered allow would be one key rename away from the Qwen
	// bypass. No decision is the safe default; a runtime that needs more sets its row's reply.
	return emptyResponse
}

func emitPreToolObserved(logger *logging.Logger, input map[string]interface{}, sessionID string) {
	toolName := getFirstStr(input, "tool_name", "toolName")
	if platformFlag == "antigravity" {
		toolName = antigravityToolName(input)
	}
	toolInput := resolveToolInput(input)
	event, _ := toolEventInSession(sessionID, input, toolName, toolInput, nil)
	emitEndpointEvent(logger, "tool.invoked", "info", "Tool invocation observed", input, event)
}

func emitAntigravityPromptFromTranscript(logger *logging.Logger, input map[string]interface{}, sessionID string) {
	if sessionID == "" {
		return
	}
	st := state.NewSessionState(sessionID, "antigravity")
	if st.HasPromptEmitted() {
		return
	}
	prompt := antigravityPromptFromTranscript(input, sessionID)
	if prompt == "" {
		return
	}
	// Claim the prompt before recording it. Parallel tool calls run parallel PreToolUse hooks, and
	// a check followed by a later set let each of them see "not emitted" and record the prompt.
	// A claim that could not be saved still records it: a duplicate beats a lost prompt.
	claimed, err := st.MarkPromptEmittedIfNeeded()
	if err != nil {
		logger.Warn("Failed to persist prompt state", "error", err.Error())
	} else if !claimed {
		return
	}
	event := sessionEvent(sessionID, input)
	setPrompt(event, prompt)
	emitPromptSubmitted(logger, input, event, prompt)
}

func antigravityPromptFromTranscript(input map[string]interface{}, sessionID string) string {
	if transcriptPath := resolveTranscriptPath(input, "antigravity"); transcriptPath != "" {
		return antigravityPromptFromTranscriptFile(transcriptPath)
	}
	for _, transcriptPath := range defaultAntigravityTranscriptPath(sessionID) {
		if prompt := antigravityPromptFromTranscriptFile(transcriptPath); prompt != "" {
			return prompt
		}
	}
	return ""
}

func antigravityPromptFromTranscriptFile(transcriptPath string) string {
	file, err := os.Open(transcriptPath)
	if err != nil {
		return ""
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 0, 1024*1024), 1024*1024)
	for scanner.Scan() {
		var entry map[string]interface{}
		if err := json.Unmarshal(scanner.Bytes(), &entry); err != nil {
			continue
		}
		if !asymptoteobserve.IsAntigravityUserInput(getFirstStr(entry, "source"), getFirstStr(entry, "type")) {
			continue
		}
		if content := getFirstStr(entry, "content"); content != "" {
			return asymptoteobserve.AntigravityPrompt(content)
		}
	}
	return ""
}

const (
	antigravityFullTranscriptName = "transcript_full.jsonl"
	antigravityTranscriptName     = "transcript.jsonl"
)

// defaultAntigravityTranscriptPath returns the transcripts to try when a hook payload names none.
// Within each of the two ~/.gemini roots, the full transcript is tried first, like the session
// collector. Root precedence is kept over file-name precedence. Missing and non-regular files are
// omitted, leaving the prompt unclaimed so a later tool call tries discovery again.
func defaultAntigravityTranscriptPath(sessionID string) []string {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	// Keep this order in sync with antigravitysession.DefaultBrainDirs.
	var transcriptPaths []string
	for _, brainDir := range []string{"antigravity-cli", "antigravity"} {
		logsDir := filepath.Join(home, ".gemini", brainDir, "brain", sessionID, ".system_generated", "logs")
		for _, name := range []string{antigravityFullTranscriptName, antigravityTranscriptName} {
			transcriptPath := filepath.Join(logsDir, name)
			if info, err := os.Stat(transcriptPath); err == nil && info.Mode().IsRegular() {
				transcriptPaths = append(transcriptPaths, transcriptPath)
			}
		}
	}
	return transcriptPaths
}
