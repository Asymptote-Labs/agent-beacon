package cmd

import (
	"os"
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon-hooks/internal/logging"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/policycontract"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/toolclass"
)

// hookPlatform is what this binary does differently for one --platform value. Every per-runtime
// decision a hook command makes the same way for every event is a column here, so a runtime is
// added by writing one row, and two decisions about the same runtime cannot drift into two lists
// that name it differently. A runtime's own parsing code stays a function in its own file; its row
// points at it. A nil column is the shared behaviour the column's comment names.
type hookPlatform struct {
	// name is the --platform value.
	name string

	// sessionKeys are the payload keys the session id is read from, first non-empty wins
	// (getFirstID); sessionID replaces them for a runtime whose id is not a plain key.
	sessionKeys []string
	sessionID   func(input map[string]interface{}) string
	// cwd reads the working directory; nil reads the payload's `cwd` string.
	cwd func(input map[string]interface{}) string
	// rawKey is the key the runtime's verbatim payload is kept under in `raw`, or "" for none
	// (hookEventRaw). It is keyed on the --platform value rather than derived from it because
	// devin-desktop writes under `cascade`.
	rawKey string
	// recordsWithoutSession marks a runtime whose session id may be absent from a payload that
	// still describes real activity, so session start, a file edit, the turn end and session end
	// are recorded with no session rather than dropped.
	recordsWithoutSession bool

	// envelopeToolCall marks a runtime whose post-tool payload names the call through the shared
	// envelope readers -- `toolName` or `tool_name`, and the arguments and result wherever
	// resolveToolInput and resolveToolResponse find them -- rather than in Claude Code's flat
	// `tool_name`/`tool_input`/`tool_response` (parseClaudeCopilotInput).
	envelopeToolCall bool

	// tools is the toolclass table the runtime's tool calls are classified by: the same table its
	// session collector reads, so a call is one action whichever path recorded it. Unset is
	// toolclass.Generic.
	tools toolclass.Table
	// toolFailed is the runtime's own failure signal beyond the shared ones every payload is
	// asked for (postToolFailed).
	toolFailed func(input, toolResponse map[string]interface{}) bool
	// toolResult attaches what the runtime's result says beyond the shared blocks: a shell
	// command's output and exit code, in the shape it sends them (applyRuntimeToolResult).
	toolResult func(event *asymptoteobserve.Event, toolName string, toolInput, toolResponse, input map[string]interface{})
	// editDiff builds the diff of an edit parseClaudeCopilotInput records, and what the edit event
	// carries beyond it, for a runtime whose result says more about the edit than its arguments
	// (Devin CLI's surrounding file snippet); nil is diff.FromToolResponse alone.
	editDiff func(toolName, filePath string, toolInput, toolResponse map[string]interface{}) (string, *asymptoteobserve.Event)
	// edits reads the file edits a post-tool payload made; an empty result means the payload is
	// not an edit, and it is recorded by observePostTool. nil is parseClaudeCopilotInput.
	edits func(input map[string]interface{}, logger *logging.Logger) []*evaluationParams
	// observePostTool records a post-tool payload that made no edit; nil is emitPostToolObserved.
	observePostTool func(logger *logging.Logger, input map[string]interface{})

	// preTool records a pre-tool payload; nil records it as the approval Beacon inferred from seeing
	// the call (emitPreToolDecision, fidelity inferred), for a runtime with no approval gate of its own.
	preTool func(logger *logging.Logger, input map[string]interface{}, sessionID string)
	// preToolReply is what an observing pre-tool hook answers; nil is the empty object, unless
	// preToolSilent says the runtime's no-opinion answer is no output at all (preToolResponse).
	preToolReply  map[string]interface{}
	preToolSilent bool
	// policyDeny is the runtime's denial when it is not only a stdout object (an exit code);
	// denyObject is the stdout object that denies a call. Both nil: no confirmed deny shape, so
	// the policy seam allows (policyDenyFor).
	policyDeny func(reason string, phase policycontract.Phase) *policyDenial
	denyObject func(reason string, phase policycontract.Phase) map[string]interface{}
	// stdoutIsAgentContext marks a runtime that pastes a hook's plain stdout into the model's
	// context, so no response object is written (hookStdoutIsConsumedAsAgentContext).
	stdoutIsAgentContext bool

	// stopReply reads the agent's final reply off a Stop payload; nil reports none.
	stopReply func(input map[string]interface{}) string
	// transcriptName is the transcript format a Stop hook reads ("" is claude_code), and
	// transcriptMessages its parser (nil is Claude Code's JSONL).
	transcriptName     string
	transcriptMessages func(transcriptPath string) []map[string]interface{}
}

// The session-id spellings shared by more than one row.
var (
	piFamilySessionKeys = []string{"sessionId", "session_id", "sessionID"}
	pluginSessionKeys   = []string{"sessionId", "session_id"}
)

// hookPlatformList is every --platform value this binary answers to, in the order its help lists
// them (hookRuntimeNames).
var hookPlatformList = []hookPlatform{
	{
		name:       "claude",
		tools:      toolclass.Claude,
		toolResult: claudeToolResult,
		preTool:    emitPreToolObserved,
		denyObject: claudePolicyDenyResponse,
		stopReply:  lastAssistantMessage,
	},
	{
		name: ampPlatform,
		// The Beacon Amp plugin lifts the thread id (`T-...`) onto the envelope as `sessionId`. An
		// Amp thread is what a session is everywhere else: one conversation, resumable.
		sessionKeys: pluginSessionKeys,
		// The plugin sends the workspace root Amp reports to plugins. Amp running without a
		// workspace has none, and the field is then left absent rather than filled with the
		// directory the plugin process happens to be in.
		cwd:   firstStrOf("cwd"),
		tools: toolclass.Amp,
	},
	{
		name:             "antigravity",
		envelopeToolCall: true,
		sessionKeys:      []string{"conversationId", "conversation_id", "session_id", "sessionId"},
		cwd:              antigravityCwd,
		tools:            toolclass.Antigravity,
		preTool:          emitAntigravityPreTool,
		// Antigravity gets no output at all. Its documented PreToolUse contract
		// (https://antigravity.google/docs/hooks/) makes `decision` a required field, and its
		// values are all opinions: "allow" "automatically allows the tool execution", which is
		// exactly the bypass preToolResponse exists to avoid; "ask" prompts for every call, which
		// would add prompts the user never configured; and an object with no decision -- `{}` -- is
		// read as a deny with no reason, which would block every tool call (reported by
		// integrators, e.g. spacesheep-dev/sessionpipe#50). A hook that prints nothing leaves the
		// call to Antigravity's own permission settings; PrismorSec/prismor#603 checked that live
		// and prints nothing for the calls it lets through for the same reason. Silence is
		// therefore the only no-opinion answer this runtime has.
		preToolSilent: true,
		denyObject:    decisionDenyResponse,
	},
	{
		name: auggiePlatform,
		// Auggie's envelope names the session `conversation_id`, the id of pi's session file, and
		// sends no `session_id`.
		sessionKeys: []string{"conversation_id", "session_id"},
		// Auggie keeps what the endpoint schema has no field for on the payload: `workspace_roots`,
		// `is_mcp_tool` and `mcp_metadata`, the content blocks of `tool_result`, `file_changes`,
		// and `agent_stop_cause`. Bounded like every runtime with a raw key: SanitizeMap, and first
		// to go past the 64 KiB ceiling.
		rawKey:     "auggie",
		tools:      toolclass.Auggie,
		toolFailed: inputFailure(auggieToolFailed),
		toolResult: func(event *asymptoteobserve.Event, toolName string, _, _, input map[string]interface{}) {
			applyAuggieToolResult(event, toolName, input)
		},
		// Auggie reports what `write` and `edit` changed in `file_changes`, one entry per replaced
		// span, and sends it on a failed call too. Its reader records one edit per file, and only
		// for a call that succeeded.
		edits:                parseAuggieEdits,
		preTool:              emitPreToolObserved,
		policyDeny:           auggiePolicyDenial,
		stdoutIsAgentContext: true,
	},
	{
		name: "cline",
		// Cline calls this a task, not a session: `taskId` is one of the base fields present on
		// every hook payload it sends. The session_id spellings are kept as a fallback because the
		// same binary receives payloads from Cline's plugin host and its CLI, and only the base
		// fields are documented as common to both.
		sessionKeys: []string{"taskId", "task_id", "sessionId", "session_id"},
		cwd:         clineCwd,
		tools:       toolclass.Cline,
	},
	{name: "codex"},
	{
		name:             "copilot",
		envelopeToolCall: true,
		tools:            toolclass.Copilot,
		// The transcript filename's UUID is preferred over the VS Code sessionId.
		sessionID: func(input map[string]interface{}) string {
			if id := sessionIDFromTranscriptPath(resolveTranscriptPath(input, "copilot")); id != "" {
				return id
			}
			return getFirstID(input, "sessionId", "session_id")
		},
		transcriptName:     "copilot",
		transcriptMessages: extractMessagesFromCopilotTranscript,
	},
	{
		name: cortexPlatform,
		// Cortex Code keeps what the endpoint schema has no field for on the payload:
		// `permission_mode`, `source` on SessionStart, `reason` on SessionEnd, `trigger` on
		// PreCompact, `response_metadata` on UserPromptSubmit, a tool result's `status`, and every
		// tool's arguments, since gen_ai.tool.call.arguments is written for MCP calls only --
		// including the SQL a `sql_execute` call ran, which no endpoint field holds.
		rawKey:     "cortex",
		tools:      toolclass.Cortex,
		toolFailed: inputFailure(cortexToolFailed),
		toolResult: func(event *asymptoteobserve.Event, toolName string, _, _, input map[string]interface{}) {
			applyCortexToolResult(event, toolName, input)
		},
		// Cortex Code gets its own reader for the same reason as Kimi Code: the shared reader
		// knows `Write` and `Edit` and every argument they take, and would build a correct diff
		// for a write that never landed. Cortex Code sends a failed call as an ordinary
		// PostToolUse whose result says `status: "error"`, so the failure guard has to be asked
		// before the diff is built.
		edits:      oneEdit(parseCortexEdit),
		preTool:    emitPreToolObserved,
		policyDeny: cortexPolicyDenial,
		// Cortex Code sends `last_assistant_message` with Claude Code's meaning on SubagentStop.
		// Its Stop carries none today; reading the key here records the reply if a release adds
		// it.
		stopReply:            lastAssistantMessage,
		stdoutIsAgentContext: true,
	},
	{
		name: crushPlatform,
		// Crush's `source` (SessionStart), `reason` (SessionEnd), `trigger` (PostCompact), `error`
		// (PostToolUseFailure, StopFailure) and every tool's arguments have no schema field.
		rawKey: "crush",
		// Crush classifies its own calls (crushToolEvent) on its own command, crush-event, and
		// builds its own policy candidate (crushPolicyCandidate); its row carries only what the
		// shared seams ask every runtime. Its deny is exit code 2 with the reason on stderr, in
		// PreToolUse only, and it pastes a hook's plain stdout into the model's context.
		policyDeny:           crushPolicyDenial,
		stdoutIsAgentContext: true,
	},
	{
		name:        "cursor",
		sessionKeys: []string{"conversation_id", "parent_conversation_id", "session_id", "sessionId"},
		cwd:         workspaceCwd("CURSOR_PROJECT_DIR"),
		tools:       toolclass.Cursor,
		// Cursor fires two hook types through post-tool: afterFileEdit, which carries an "edits"
		// array and a top-level "file_path" and supports no output, and postToolUse, which carries
		// "tool_name" and "tool_input". hook_event_name, present in every Cursor hook input, tells
		// them apart.
		edits:           cursorEdits,
		observePostTool: emitCursorPostToolObserved,
		preTool: func(logger *logging.Logger, input map[string]interface{}, sessionID string) {
			emitCursorPreHook(logger, input, sessionID)
			maybeUploadCursorCloudTelemetry(logger)
		},
		// Cursor answers allow, because it has no other answer that lets a call proceed. Its hooks
		// reference (https://cursor.com/docs/agent/hooks) does not mark `permission` optional on
		// preToolUse, beforeShellExecution or beforeReadFile, says a response that "doesn't match
		// the hook's schema blocks the action", and lists "no output" among the failures that let
		// an action through, so `{}` risks blocking every call and silence is read the same as
		// allow. "ask" is not an alternative: beforeReadFile does not accept it, and on the cloud
		// agent's beforeShellExecution there is no person to answer it. What makes allow an
		// observing answer here is that Cursor does not treat it as a pre-approval: Cursor staff
		// confirmed on the forum (topics 144244 and 161342, the latter May 2026) that only a hook's
		// "deny" is enforced, and that "allow" does not override the user's allowlist or approval
		// mode -- a command the allowlist would prompt for still prompts. If Cursor ever makes hook
		// verdicts authoritative, this must be revisited:
		// TestPreToolResponseAllowsOnlyWhereAllowIsNotAPreApproval exists to make that a one-line
		// decision.
		preToolReply: cursorPreToolResponse,
		denyObject: func(string, policycontract.Phase) map[string]interface{} {
			return map[string]interface{}{"permission": "deny"}
		},
		transcriptName:     "cursor",
		transcriptMessages: extractMessagesFromCursorTranscript,
	},
	devinPlatform("devin"),
	devinPlatform("devin-cli"),
	{
		name:        "devin-desktop",
		sessionKeys: []string{"trajectory_id", "session_id", "sessionId", "conversation_id"},
		cwd:         cascadeCwd,
		rawKey:      "cascade",
		edits:       oneEdit(parseCascadeWriteInput),
		// A Cascade call that wrote nothing is recorded from Cascade's own tool-info shape.
		observePostTool: emitCascadePostToolObserved,
		transcriptName:  "devin",
	},
	{
		name: dshPlatform,
		// DeepSeek Harness is a raw-key runtime for one tool and the shape of its whole tool
		// surface. `run_code` executes a TypeScript program against the other tools, and the
		// program itself -- the `code` argument -- is the entire content of that call; the endpoint
		// schema has no field for it, because it is neither a shell command line nor a file.
		// Without the payload, the highest-privilege tool dsh ships would be recorded as a bare
		// tool.invoked carrying only its name.
		//
		// It is not only run_code. Non-MCP tool arguments reach no schema field at all on any
		// runtime -- gen_ai.tool.call.arguments is written for MCP calls only -- so on dsh this is
		// also where a glob or grep pattern, a terminal_send `submit` flag and a job id survive.
		// `source` on SessionStart is the ordinary raw-key case on top of that.
		//
		// The cost is stated rather than hidden: on a `write` the payload repeats the file content
		// the diff already carries. raw goes through SanitizeMap like every other field and is the
		// first thing dropped when an event exceeds the 64 KiB ceiling, so the duplication is
		// bounded and the diff is what survives. Qwen Code and Muse Code pay the same cost for the
		// same reason.
		rawKey: "dsh",
		tools:  toolclass.DeepSeek,
		toolResult: func(event *asymptoteobserve.Event, toolName string, toolInput, toolResponse, _ map[string]interface{}) {
			applyDshToolResult(event, toolName, toolInput, toolResponse)
		},
		// DeepSeek Harness gets its own reader because `str_replace_editor` multiplexes a read and
		// three writes onto one tool name, selected by an argument, so whether a payload is an
		// edit at all depends on the arguments.
		edits: oneEdit(parseDshEdit),
		// DeepSeek Harness is on the observing side for the OpenHands reason: its Claude Code hook
		// bridge supports seven events and PermissionRequest is not among them, so there is no
		// approval decision anywhere on this runtime's hook surface.
		preTool: emitPreToolObserved,
		// DeepSeek Harness shares Claude Code's PreToolUse deny shape because its bridge exists to
		// run Claude Code hooks: the decoder reads `hookSpecificOutput.permissionDecision` as
		// allow/deny/ask and `permissionDecisionReason` as the reason, and maps a deny onto the
		// harness's own `tools/pre-execute` rejection with that reason handed to the model.
		//
		// `hookEventName` must equal the firing event or the whole hookSpecificOutput block is
		// discarded -- the bridge passes the point name as expectedEventName precisely to stop a
		// hook answering for an event that is not running. "PreToolUse" is correct in the only
		// phase that can reach this on dsh: Beacon registers no permission-request hook there,
		// because the bridge exposes no such event.
		denyObject: func(reason string, _ policycontract.Phase) map[string]interface{} {
			return map[string]interface{}{
				"hookSpecificOutput": map[string]interface{}{
					"hookEventName":            "PreToolUse",
					"permissionDecision":       "deny",
					"permissionDecisionReason": reason,
				},
			}
		},
	},
	{
		name:               "factory",
		tools:              toolclass.Factory,
		transcriptName:     "factory",
		transcriptMessages: extractMessagesFromFactoryTranscript,
	},
	{
		name:       goosePlatform,
		cwd:        gooseWorkingDir,
		tools:      toolclass.Goose,
		toolFailed: inputFailure(gooseToolFailed),
		// goose's edit tool names the replaced span `before` and `after` rather than
		// old_string/new_string, and its failure signal is the event name rather than anything in
		// the payload.
		edits: oneEdit(parseGooseEdit),
		// goose is on the observing side for the Kiro reason: ToolApprovalOperation runs the
		// permission judge, marks calls that need a person as not executable and stops the turn
		// for an answer, and none of that reaches a hook -- goose's HookEvent set has no approval
		// event at all. PreToolUse fires identically whether the call was pre-approved by
		// goose_mode, waved through, or already confirmed by somebody.
		preTool: emitPreToolObserved,
		// goose is the one runtime where the empty object is the harmful answer.
		// gooseBlockingEventResponse carries why, and carries it once because Stop needs the same
		// answer for the same reason.
		preToolReply: gooseBlockingEventResponse,
		// goose reads `decision` and `reason` with one different value: its classifier accepts the
		// literal strings "allow" and "block", and nothing else. "deny" -- the word every other
		// decision runtime uses -- is not a decision goose recognizes, so sending it would be read
		// as a hook that exited 0 without a verdict, which goose classifies as a *failed* hook and,
		// on a rule that is not configured to block on failure, waves the tool call straight
		// through. A seam that meant to deny would have allowed.
		//
		// The reason rides along because goose puts it in front of both the operator and the
		// model, prefixed with "Tool call denied by policy hook" and the instruction not to retry.
		// Exit code 2 with the reason on stderr is goose's documented alternative, not a
		// requirement alongside this: classify_output reads stdout first and a parsed
		// `decision: block` denies whatever the exit code. Beacon exits 0 on every hook path, so
		// the object is the only shape that works without changing that.
		denyObject: func(reason string, _ policycontract.Phase) map[string]interface{} {
			return map[string]interface{}{"decision": "block", "reason": reason}
		},
	},
	{
		name:             "grok",
		envelopeToolCall: true,
		sessionKeys:      []string{"sessionId", "session_id", "sessionID"},
		cwd:              grokCwd,
		rawKey:           "grok",
		tools:            toolclass.Grok,
		preTool:          emitPreToolObserved,
		denyObject:       decisionDenyResponse,
		// Grok Build's Stop payload carries the turn's final reply as `last_assistant_message`
		// (measured on grok 2.0.15, beside a camelCase `lastAssistantMessage` copy).
		stopReply: lastAssistantMessage,
	},
	{
		name:             "hermes",
		envelopeToolCall: true,
		sessionID: func(input map[string]interface{}) string {
			return strings.TrimSpace(hermesFirstString(input, "session_id", "sessionId", "session_key", "task_id"))
		},
		cwd:     hermesCwd,
		rawKey:  "hermes",
		tools:   toolclass.Hermes,
		preTool: emitPreToolObserved,
	},
	{
		name: juniePlatform,
		// Junie keeps what the endpoint schema has no field for on the payload: `project_path` (the
		// project root, which can differ from `cwd`), `duration_ms` on a tool result, `source` on
		// SessionStart and `reason` on SessionEnd, `stop_hook_active` on Stop, and every tool's
		// arguments, since gen_ai.tool.call.arguments is written for MCP calls only.
		rawKey: "junie",
		tools:  toolclass.Junie,
		toolResult: func(event *asymptoteobserve.Event, toolName string, _, toolResponse, _ map[string]interface{}) {
			applyJunieToolResult(event, toolName, toolResponse)
		},
		// Junie's `apply_patch` changes several files in one call and is recorded as one edit per
		// file.
		edits:      parseJunieEdits,
		preTool:    emitPreToolObserved,
		policyDeny: juniePolicyDenial,
		// Junie documents `last_assistant_message` on Stop under Claude Code's name for it.
		stopReply:            lastAssistantMessage,
		stdoutIsAgentContext: true,
	},
	{
		// Kilo Code forked OpenCode's core and its plugin sends OpenCode's payloads, so it reads
		// them the same way; only the name differs, which is what its events are worded and
		// attributed by (kilo-event keeps the payload under raw.kilo itself).
		name:        "kilo",
		sessionKeys: []string{"session_id", "sessionID"},
		cwd:         firstStrOf("cwd", "directory", "worktree"),
		tools:       toolclass.OpenCode.As("kilo"),
	},
	{
		name: kimiPlatform,
		// Kimi Code carries several things with no endpoint-schema field, and two of them are the
		// reason it has a raw key rather than this being a habit.
		//
		// The first is the approval pair. A PermissionResult's `scope` says whether the operator
		// approved this one call or every call like it for the rest of the session, and `feedback`
		// is the reason they typed when they refused. The approval block has a `decision` and a
		// `reason` and nowhere to put a standing grant, so without the payload the difference
		// between "yes, once" and "yes, and stop asking" is lost -- which is the single most
		// load-bearing fact about any approval row, the same one the Pi family records as
		// approval_mode.
		//
		// The second is tool arguments. gen_ai.tool.call.arguments is written for MCP calls only,
		// so on this runtime the payload is also where a Grep pattern, a Glob pattern, an Agent's
		// prompt, a CronCreate schedule and a Bash `run_in_background` flag survive.
		// `session_title`, `client_type`, `is_steer` on a prompt, `source` and `profile` on
		// SessionStart and `reason` on SessionEnd are the ordinary raw-key cases on top of that.
		rawKey:     "kimi",
		tools:      toolclass.Kimi,
		toolFailed: inputFailure(kimiToolFailed),
		toolResult: func(event *asymptoteobserve.Event, toolName string, toolInput, _, input map[string]interface{}) {
			applyKimiToolResult(event, toolName, toolInput, input)
		},
		// Kimi Code gets its own reader even though parseClaudeCopilotInput knows its two write
		// tools by name and every argument spelling they use, because that is exactly the danger:
		// the shared reader would build a correct diff for a write that never landed.
		// PostToolUseFailure carries the same tool_name and tool_input as a success and differs
		// only in the event name and in where the output lives, so the failure guard has to be
		// asked before the diff is built.
		edits: oneEdit(parseKimiEdit),
		// Kimi Code exposes two approval events, a PermissionRequest and a PermissionResult
		// carrying the operator's actual answer, and Beacon subscribes to both. Deriving an
		// approval.allowed from PreToolUse as well would record two approvals for one tool call,
		// one of them invented -- and PreToolUse on Kimi Code fires *before* the permission check
		// runs, so at that moment nobody has been asked anything yet.
		preTool:              emitPreToolObserved,
		policyDeny:           kimiPolicyDenial,
		stdoutIsAgentContext: true,
	},
	{
		name:  kiroPlatform,
		tools: toolclass.Kiro,
		toolFailed: func(_, toolResponse map[string]interface{}) bool {
			return kiroToolFailed(toolResponse)
		},
		toolResult: func(event *asymptoteobserve.Event, toolName string, _, toolResponse, _ map[string]interface{}) {
			applyKiroToolResult(event, toolName, toolResponse)
		},
		// Kiro's write may name its operation in an argument rather than in the tool name, and
		// its argument spellings are not published, which the shared reader has no way to ask
		// about.
		edits: oneEdit(parseKiroEdit),
		// Kiro genuinely asks the operator, through permissions.yaml rules and an interactive trust
		// picker, and exposes none of that to a hook. PreToolUse fires whether the call was
		// pre-approved by a rule, waved through by autopilot, or about to stop and wait for a
		// person, so an approval.allowed derived from it would claim a decision was made in the
		// very cases where one has not been made yet.
		preTool: emitPreToolObserved,
		policyDeny: func(reason string, _ policycontract.Phase) *policyDenial {
			return &policyDenial{exitCode: kiroBlockExitCode, stderr: reason}
		},
		stopReply:            kiroAssistantResponse,
		stdoutIsAgentContext: true,
	},
	{
		name: vibePlatform,
		// Mistral Vibe's group-qualified tool names (file_system.edit, `<group>.<tool>` for a
		// connector) are classified by its own taxonomy, so the policy candidate names the action
		// the recorded event does.
		tools: vibeToolTable,
		// Vibe reads a stdout `{"decision":"deny"}` with the reason, in pre_tool only.
		policyDeny: vibePolicyDenial,
	},
	{
		name: "muse",
		// Muse Code keeps the payload under raw for the reasons Qwen Code does.
		rawKey: "muse",
		tools:  toolclass.Muse,
		// Muse Code has a real approval event: its PermissionRequest is a separate hook Beacon also
		// subscribes to, so deriving an approval.allowed from PreToolUse as well would record two
		// approvals for one tool call -- one of them inferred and describing nothing an operator
		// did.
		preTool:    emitPreToolObserved,
		denyObject: musePolicyDenyResponse,
		// Muse Code carries the turn's final reply in `last_assistant_message` on Stop.
		stopReply: lastAssistantMessage,
	},
	piFamilyPlatform(omoRuntime),
	piFamilyPlatform(ompRuntime),
	{
		name: openClawPlatform,
		// The Beacon plugin lifts OpenClaw's session id onto the envelope from the hook context,
		// falling back to the event's own when the context did not carry one. `sessionKey` is
		// deliberately not read: it is the *conversation* key, stable across the session-id
		// rotation a compaction causes, so reading it as the session id would merge every
		// compaction generation of one conversation into a single session. It is kept under `raw`
		// instead, where a query that wants the conversation can still reach it.
		sessionKeys: pluginSessionKeys,
		// The plugin lifts `ctx.workspaceDir` onto the envelope as `cwd`. OpenClaw sets it for runs
		// that have a repository and omits it for the rest -- a chat turn that never touched a
		// workspace genuinely has none -- so an absent value leaves the field absent rather than
		// falling back to the gateway process's own directory.
		cwd:   firstStrOf("cwd", "workspaceDir", "workspace_dir"),
		tools: toolclass.OpenClaw,
	},
	{
		name:        "opencode",
		sessionKeys: []string{"session_id", "sessionID"},
		cwd:         firstStrOf("cwd", "directory", "worktree"),
		tools:       toolclass.OpenCode,
	},
	{
		name:       openHandsPlatform,
		cwd:        openHandsWorkingDir,
		tools:      toolclass.OpenHands,
		toolFailed: func(_, toolResponse map[string]interface{}) bool { return openHandsToolFailed(toolResponse) },
		toolResult: func(event *asymptoteobserve.Event, toolName string, toolInput, toolResponse, _ map[string]interface{}) {
			applyOpenHandsToolResult(event, toolName, toolInput, toolResponse)
		},
		// One OpenHands apply_patch call commits a change per file and reports them together,
		// keyed by path, so its reader records each edit.
		edits: parseOpenHandsEdits,
		// OpenHands exposes no approval hook at all. PreToolUse announces a tool call the agent is
		// about to make, not a question anybody was asked -- its own confirmation mode is not
		// surfaced to hooks -- so an approval.allowed synthesized from it would put an operator
		// decision in the log that no operator made.
		preTool: emitPreToolObserved,
		// OpenHands reads `decision`, and also a `reason` that antigravity and grok have no field
		// for. OpenHands surfaces the reason in the conversation as the explanation for the block
		// and hands it to the agent as the tool's failure, so without it the operator and the model
		// both see a call refused with no account of why.
		//
		// Exit code 2 is the documented alternative to this object, not a requirement alongside
		// it: the executor parses stdout first and a parsed `decision: deny` sets blocked
		// regardless of the code. Beacon exits 0 on every hook path, so saying it in the object is
		// the only shape that works without changing that.
		denyObject: func(reason string, _ policycontract.Phase) map[string]interface{} {
			return map[string]interface{}{"decision": "deny", "reason": reason}
		},
	},
	piFamilyPlatform(piRuntime),
	piFamilyPlatform(primeRuntime),
	{
		name: "qwen",
		// Qwen Code keeps its payload under raw: `permission_mode`, `tool_use_id` and the
		// arguments of every non-MCP tool have no schema field.
		rawKey:     "qwen",
		tools:      toolclass.Qwen,
		toolFailed: inputFailure(qwenToolFailed),
		preTool:    emitPreToolObserved,
		denyObject: claudePolicyDenyResponse,
	},
	{
		name:               "vscode",
		envelopeToolCall:   true,
		sessionKeys:        []string{"sessionId", "session_id", "conversation_id", "gen_ai.conversation.id"},
		cwd:                workspaceCwd("VSCODE_CWD"),
		rawKey:             "vscode",
		tools:              toolclass.VSCode,
		preTool:            emitPreToolObserved,
		transcriptName:     "vscode",
		transcriptMessages: extractMessagesFromCursorTranscript,
	},
}

// hookPlatforms indexes hookPlatformList by --platform value. It is filled in init rather than
// where it is declared because rows refer to functions that look rows up.
var hookPlatforms map[string]hookPlatform

func init() {
	hookPlatforms = make(map[string]hookPlatform, len(hookPlatformList))
	for _, row := range hookPlatformList {
		if row.tools.Rules == nil {
			row.tools = toolclass.Generic
		}
		hookPlatforms[row.name] = row
	}
}

// hookPlatformNames is the --platform values, in the order the help lists them.
func hookPlatformNames() []string {
	names := make([]string, len(hookPlatformList))
	for i, row := range hookPlatformList {
		names[i] = row.name
	}
	return names
}

// platformOf is the row of the --platform value platform. A value this binary does not know
// gets the shared behaviour of every column.
func platformOf(platform string) hookPlatform {
	if row, ok := hookPlatforms[platform]; ok {
		return row
	}
	return hookPlatform{name: platform, tools: toolclass.Generic}
}

// devinPlatform is the row of Devin CLI under either of its --platform spellings.
func devinPlatform(name string) hookPlatform {
	return hookPlatform{
		name:             name,
		envelopeToolCall: true,
		// Devin CLI's payloads can arrive with no session id and are recorded all the same.
		recordsWithoutSession: true,
		sessionKeys:           []string{"session_id", "sessionId", "conversation_id"},
		cwd:                   devinCwd,
		tools:                 toolclass.Devin,
		// Devin reports a failure inside tool_response, and a shell command's exit only in the
		// line it appends to the output.
		toolFailed: func(_, toolResponse map[string]interface{}) bool { return devinToolFailed(toolResponse) },
		toolResult: func(event *asymptoteobserve.Event, toolName string, _, toolResponse, _ map[string]interface{}) {
			applyDevinExecResult(event, toolName, toolResponse)
		},
		editDiff: devinEditDiff,
		preTool:  emitPreToolObserved,
		denyObject: func(string, policycontract.Phase) map[string]interface{} {
			return map[string]interface{}{"decision": "reject"}
		},
		transcriptName: "devin",
	}
}

// piFamilyPlatform is the row of a Pi-family runtime. The four extensions are built from the same
// contract and send the same envelope, so they share their readers.
func piFamilyPlatform(f piFamily) hookPlatform {
	return hookPlatform{
		name: f.platform,
		// The Beacon extension lifts the session id onto the envelope as `sessionId`, reading it
		// from the handler context's session manager per event. The snake_case spellings are a
		// fallback for a payload that reached this command by some other route. Some Oh My Pi
		// events -- the approval pair -- also carry a `sessionId` of their own, which lands on the
		// same key and needs no separate spelling.
		sessionKeys: piFamilySessionKeys,
		// The extension lifts the runtime's cwd onto the envelope, preferring the handler context's
		// own cwd and falling back to the session manager's. An event that carried its own cwd --
		// user_bash does, and so does Oh My Pi's user_python -- wins over both, because the
		// extension spreads event fields last.
		cwd: firstStrOf("cwd", "workingDirectory", "working_directory"),
	}
}

// oneEdit adapts a reader of at most one edit to the edits column.
func oneEdit(parse func(map[string]interface{}, *logging.Logger) *evaluationParams) func(map[string]interface{}, *logging.Logger) []*evaluationParams {
	return func(input map[string]interface{}, logger *logging.Logger) []*evaluationParams {
		if params := parse(input, logger); params != nil {
			return []*evaluationParams{params}
		}
		return nil
	}
}

// inputFailure adapts a failure predicate that reads the payload to the toolFailed column.
func inputFailure(failed func(map[string]interface{}) bool) func(map[string]interface{}, map[string]interface{}) bool {
	return func(input, _ map[string]interface{}) bool { return failed(input) }
}

func claudeToolResult(event *asymptoteobserve.Event, toolName string, _, toolResponse, input map[string]interface{}) {
	applyClaudeBashResult(event, input, toolName, toolResponse)
}

// lastAssistantMessage reads the reply a runtime documents as `last_assistant_message` on Stop.
//
// Claude Code added the field so a hook would not have to read the transcript, which is written
// asynchronously and can be missing the turn's last message when Stop fires; reading it here is
// race-free where the transcript is not. Only rows that document it read it: Devin CLI and Factory
// Droid send Claude-shaped Stop payloads but document no such field, and a key read for a runtime
// that never wrote it is a guess about what it would mean there.
func lastAssistantMessage(input map[string]interface{}) string {
	return getFirstStr(input, "last_assistant_message")
}

// decisionDenyResponse is the deny of a runtime that reads a top-level `decision` and has no field
// for a reason (Antigravity, Grok Build).
func decisionDenyResponse(string, policycontract.Phase) map[string]interface{} {
	return map[string]interface{}{"decision": "deny"}
}

// emitCursorPostToolObserved records a Cursor post-tool payload that made no edit. An afterFileEdit
// whose edits could not be read is not recorded again: Cursor reports the same call through
// postToolUse.
func emitCursorPostToolObserved(logger *logging.Logger, input map[string]interface{}) {
	if hookEvent, _ := input["hook_event_name"].(string); hookEvent != "afterFileEdit" {
		emitPostToolObserved(logger, input)
	}
}

// cursorEdits reads the edit of a Cursor afterFileEdit payload; any other Cursor hook made none.
func cursorEdits(input map[string]interface{}, logger *logging.Logger) []*evaluationParams {
	if hookEvent, _ := input["hook_event_name"].(string); hookEvent != "afterFileEdit" {
		return nil
	}
	return oneEdit(parseCursorInput)(input, logger)
}

// firstStrOf reads the working directory from the first of keys that holds one.
func firstStrOf(keys ...string) func(map[string]interface{}) string {
	return func(input map[string]interface{}) string { return getFirstStr(input, keys...) }
}

// workspaceCwd is the working directory of an editor runtime: `cwd`, else the first workspace root
// the payload lists, else the environment variable the editor sets for its hooks.
func workspaceCwd(env string) func(map[string]interface{}) string {
	return func(input map[string]interface{}) string {
		if cwd := getFirstStr(input, "cwd"); cwd != "" {
			return cwd
		}
		for _, key := range []string{"workspace_roots", "workspaceFolders"} {
			if roots, ok := input[key].([]interface{}); ok && len(roots) > 0 {
				if cwd, ok := roots[0].(string); ok && cwd != "" {
					return cwd
				}
			}
		}
		return os.Getenv(env)
	}
}

func antigravityCwd(input map[string]interface{}) string {
	if cwd := getFirstStr(input, "cwd", "workingDirectoryPath"); cwd != "" {
		return cwd
	}
	if toolInput := resolveToolInput(input); toolInput != nil {
		if cwd := firstToolString(toolInput, "Cwd", "cwd", "workingDirectoryPath"); cwd != "" {
			return cwd
		}
	}
	for _, key := range []string{"workspacePaths", "workspace_paths"} {
		if roots, ok := input[key].([]interface{}); ok && len(roots) > 0 {
			if cwd, ok := roots[0].(string); ok && cwd != "" {
				return cwd
			}
		}
	}
	return ""
}

func clineCwd(input map[string]interface{}) string {
	if cwd := getFirstStr(input, "cwd", "workingDirectory", "working_directory"); cwd != "" {
		return cwd
	}
	return firstWorkspaceRoot(input, "workspaceRoots", "workspace_roots")
}

func devinCwd(input map[string]interface{}) string {
	if cwd := getFirstStr(input, "cwd", "project_dir", "projectDir"); cwd != "" {
		return cwd
	}
	return os.Getenv("DEVIN_PROJECT_DIR")
}

func cascadeCwd(input map[string]interface{}) string {
	if cwd := getFirstStr(input, "cwd", "workspace_path", "project_path"); cwd != "" {
		return cwd
	}
	if info := cascadeToolInfo(input); info != nil {
		if cwd := firstToolString(info, "cwd", "workspace_path", "project_path", "directory", "working_directory"); cwd != "" {
			return cwd
		}
	}
	return os.Getenv("DEVIN_PROJECT_DIR")
}

func grokCwd(input map[string]interface{}) string {
	if cwd := getFirstStr(input, "workspaceRoot", "workspace_root", "cwd"); cwd != "" {
		return cwd
	}
	return os.Getenv("GROK_WORKSPACE_ROOT")
}

func hermesCwd(input map[string]interface{}) string {
	if cwd := getFirstStr(input, "cwd", "working_directory", "workingDirectory"); cwd != "" {
		return cwd
	}
	if extra := hermesExtra(input); extra != nil {
		if cwd := firstToolString(extra, "cwd", "working_directory", "workingDirectory"); cwd != "" {
			return cwd
		}
	}
	return os.Getenv("HERMES_WORKSPACE_ROOT")
}
