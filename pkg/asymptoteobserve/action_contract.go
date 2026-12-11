package asymptoteobserve

// actionContract says which of a runtime's own identifiers name an action, on every capture path
// Beacon reads it through. It is a statement about the runtime, read from its source or binary and
// recorded with evidence in Beacon's native-key research, not a guess from field names: a field
// called turn_id or tool_use_id is trusted for one runtime and not for another.
//
// A runtime missing from actionContracts trusts nothing, so its events carry no action and are
// counted per report, as before. That is the safe direction: an action key that is not unique
// merges two real actions into one, which loses data; a missing key only fails to merge.
type actionContract struct {
	// promptIDs says prompt.id on a prompt.submitted event names that one prompt, the same on
	// every path that reports it.
	promptIDs bool
	// promptValid, when set, rejects a prompt id that does not name a prompt even though the
	// runtime put one there.
	promptValid func(promptID, session string) bool
	// promptMessageIDs says prompt.message_id, on a message queued into a running prompt, names
	// that message among the messages its prompt id covers, the same on every path that reports it.
	promptMessageIDs bool
	// calls says how far gen_ai.tool.call.id can be trusted.
	calls callIDTrust
	// excludeCall, when set, rejects a call id that names no one call: a constant the runtime
	// mints for its own checks.
	excludeCall func(callID string) bool
	// envelopeCallIDs are where the runtime's hook payload nests its own id for a tool call below
	// the envelope's top level, each a path from the payload's root: the object the runtime
	// describes the call with, or the block it keeps its own metadata in. Each is the runtime's
	// documented or source-read field, never a key found by searching the payload, for the reason
	// ToolCallIDFromEnvelope gives.
	envelopeCallIDs [][]string
	// notPromptIDKeys are PromptIDKeys spellings the runtime writes that do not name one of its
	// prompts. PromptIDFromEnvelope skips them, so the event carries no prompt id rather than a
	// wrong one.
	notPromptIDKeys []string
	// requestIDs says gen_ai.response.id names one model request, the same on every path that
	// reports it.
	requestIDs bool
	// replies says an agent.message's gen_ai.response.id names one model request's whole reply,
	// the same on every path that reports it: each path reports a request's text once, every text
	// block of it in one report, so naming the reports alike loses no block.
	replies bool
	// callUIDs says gen_ai.tool.call.uid, when a report carries it, names one call or one approval
	// among those a reused call id names, the same on every path that reports it -- the runtime has
	// one path, or every path writes the same value. A report that carries none is counted in log
	// order (ActionGrouper), as before the runtime's writers wrote one.
	callUIDs bool
	// envelopeCallUIDs and envelopeApprovalUIDs are where the hook payload carries that uid for a
	// call's reports and for an approval's: the runtime's own field, or the one Beacon's plugin for
	// the runtime writes. Each is a path from the payload's root, read from the envelope only, for
	// the reason ToolCallIDFromEnvelope gives.
	envelopeCallUIDs     [][]string
	envelopeApprovalUIDs [][]string
}

// callIDTrust is how far a runtime's tool call ids identify a call.
type callIDTrust int

const (
	// callIDsNone: the runtime's call ids do not identify a call across paths.
	callIDsNone callIDTrust = iota
	// callIDsUnique: a call id names one call within its session.
	callIDsUnique
	// callIDsReused: a call id names one call at a time, and the runtime issues it again for a
	// later call in the same session (a model that numbers its calls read_12, ids issued per
	// agent, ids reissued after compaction). The action ID names the id; a projection of the log
	// tells the calls apart by occurrence (see Project).
	callIDsReused
)

// actionContracts is the key contract of every runtime whose identifiers Beacon trusts, keyed by
// canonical harness name. Each row records what the runtime's own source, binary or docs say about
// its identifiers; the comment on a row gives that evidence where the row is not the default
// reading (call ids unique per session, nothing else trusted).
var actionContracts = map[string]actionContract{
	// Claude Code mints a random UUID per prompt and sends the same value as hook prompt_id
	// (2.1.196+), OTLP prompt.id and transcript promptId. A message queued mid-turn (2.1.325+) keeps
	// the running turn's prompt id; its OTLP user_prompt (delivery.mode mid_turn) carries
	// message.uuid, the uuid of its transcript record, one value in the binary. Its request id is
	// api_request.request_id and transcript requestId, one value in the binary. Tool use ids are
	// global, except two constants it mints for internal permission checks. Its transcript writes a
	// request's text blocks as records of their own, which session sync joins into one reply, and
	// its OTLP assistant_response carries the request's whole text; its Stop hook's
	// last_assistant_message names no request, and is a reply of its own.
	"claude_code": {
		promptIDs:        true,
		promptMessageIDs: true,
		calls:            callIDsUnique,
		excludeCall:      claudeConstantCallID,
		requestIDs:       true,
		replies:          true,
	},
	// Codex call ids are unique per thread. turn_id is not a prompt id (steering adds prompts to
	// a running turn), and the rollout's response id is on no OTLP record.
	"codex_cli":     {calls: callIDsUnique},
	"codex_desktop": {calls: callIDsUnique},
	// Gemini CLI's prompt_id restarts its counter on resume.
	"gemini_cli": {calls: callIDsUnique},
	// Qwen Code seeds its hook prompt_id counter from history, so it names one prompt of the
	// session. Its hook tool_use_id is made up by the hook layer but unique per call and shared by
	// the call's pre and post hooks, so it names the call among hook reports; it never equals the
	// provider's call_id, so a report carrying that stays apart. No adapter writes Qwen's
	// response_id, so its model requests are counted per report.
	"qwen_code": {promptIDs: true, calls: callIDsUnique},
	// Copilot's provider response id is the chat span's gen_ai.response.id and the store's
	// apiCallId, but no two reports of a request carry it: the store's usage line has none, and a
	// user-initiated chat span is reported as the prompt it answers.
	"copilot_cli": {calls: callIDsUnique},
	"goose":       {calls: callIDsUnique},
	// OpenCode's user message id is the prompt and its assistant message id the request, both
	// written alike by the plugin and the store. Kilo Code runs OpenCode's core: its plugin and its
	// kilo.db write the same ids the same way.
	"opencode":  {promptIDs: true, calls: callIDsUnique, requestIDs: true},
	"kilo_code": {promptIDs: true, calls: callIDsUnique, requestIDs: true},
	// Cline's hook input names the call as toolCall.toolCallId.
	"cline": {
		calls:           callIDsUnique,
		envelopeCallIDs: [][]string{{"toolCall", "toolCallId"}, {"tool_call", "toolCallId"}},
	},
	"pi_cli":           {calls: callIDsUnique},
	"prime_agent":      {calls: callIDsUnique},
	"openclaw_gateway": {calls: callIDsUnique},
	// Antigravity's PreToolUse and PostToolUse carry toolCall.id, "the same id as in PreToolUse
	// for this call".
	"antigravity_cli":  {calls: callIDsUnique, envelopeCallIDs: [][]string{{"toolCall", "id"}}},
	"deepseek_harness": {calls: callIDsUnique},
	// Muse Code's hooks write turn_id, which lands in prompt.id but is not trusted as a key.
	"muse_code": {calls: callIDsUnique},
	// Cursor's generation_id is a prompt id in the interactive CLI and the IDE; elsewhere it
	// repeats the conversation id.
	"cursor": {
		promptIDs:   true,
		promptValid: func(promptID, session string) bool { return promptID != session },
		calls:       callIDsUnique,
	},
	// Devin's hooks and OTLP share prompt_id; its models reuse call ids (read_12).
	"devin-cli": {promptIDs: true, calls: callIDsReused},
	// Grok Build's hooks carry the call's tool_use_id on both halves of the call.
	"grok": {calls: callIDsUnique},
	// Call ids that repeat within a session: per agent (Kimi), deterministic or reissued after
	// compaction (Hermes), across concurrent loops (Oh My Pi), after completion (fx).
	//
	// Kimi Code's turn_id is a counter every agent starts at 0, the main agent and each subagent
	// alike, and it never reaches the prompt's own event, so it names no one prompt of a session.
	// Its PermissionRequest and PermissionResult carry the approval's own id (approval_<uuid>); its
	// tool hooks carry none.
	"kimi_code": {calls: callIDsReused, notPromptIDKeys: []string{"turn_id"}, callUIDs: true, envelopeApprovalUIDs: [][]string{{"id"}}},
	// Hermes passes the provider's call id in extra.tool_call_id on its tool hooks. Its hook and
	// its store sync share no per-call value, so its calls are counted. It keeps no prompt or turn
	// id on its rows; a prompt's message_uid, minted once and kept by every copy compaction,
	// rotation or a branch makes, is its prompt.id, which only session sync reports.
	"hermes": {promptIDs: true, calls: callIDsReused, envelopeCallIDs: [][]string{{"extra", "tool_call_id"}}},
	// Oh My Pi's approval events carry approvalId; Beacon's extension mints beaconCallUid when a
	// call starts and sends it with the call's result. Both reach the log through the extension
	// alone.
	"omp": {calls: callIDsReused, callUIDs: true, envelopeCallUIDs: [][]string{{"beaconCallUid"}}, envelopeApprovalUIDs: [][]string{{"approvalId"}}},
	// oh-my-opencode Senpi reports no approvals; Beacon's extension mints beaconCallUid as Oh My
	// Pi's does.
	"omo_senpi": {calls: callIDsReused, callUIDs: true, envelopeCallUIDs: [][]string{{"beaconCallUid"}}},
	// fx is read from its session log alone, and the session sync names each call by the log
	// record and the step and index it holds.
	"vercel_fx": {calls: callIDsReused, callUIDs: true},
}

func claudeConstantCallID(callID string) bool {
	return callID == "toolu_plugin_check" || callID == "toolu_01AAAAAAAAAAAAAAAAAAAAAA"
}

// contractOf is the key contract of the runtime event was reported by.
func contractOf(event *Event) actionContract {
	return actionContracts[EventHarness(event)]
}

// trustedCall is the call event reports, as far as its runtime's key contract trusts what names
// it: the runtime's call id, "" when the contract trusts none of the runtime's ids (callIDsNone, or
// a runtime with no contract) or rejects this one (excludeCall); and the uid naming one call or
// approval among those the id names, "" unless the contract says the runtime's uids do (callUIDs).
// Both are read as the written line presents them.
//
// It is the one reading of a call's identity: the action a report names (ActionOf), its call-keyed
// event.id (callKey) and the writer's duplicate check (installCall) all take the call from here,
// so no two of them can disagree about which call a line reports.
func (c actionContract) trustedCall(event *Event) (id, uid string) {
	id = jsonFieldString(ToolCallID(event))
	if id == "" || c.calls == callIDsNone || (c.excludeCall != nil && c.excludeCall(id)) {
		return "", ""
	}
	if c.callUIDs {
		uid = jsonFieldString(ToolCallUID(event))
	}
	return id, uid
}

// needsOccurrence reports a trusted call id that does not name one call: an id the runtime issues
// again for a later call (callIDsReused), with no uid to say which call this is. Only the call's
// place in the log tells such calls apart (ActionGrouper), so nothing keys it as one call.
func (c actionContract) needsOccurrence(id, uid string) bool {
	return id != "" && uid == "" && c.calls == callIDsReused
}

// callNeedsOccurrence is needsOccurrence for the call event reports.
func callNeedsOccurrence(event *Event) bool {
	c := contractOf(event)
	return c.needsOccurrence(c.trustedCall(event))
}

// CallKey names the one tool call event reports, as its runtime's key contract trusts it: the call
// id, joined with the uid that names one call among those the id names when the event carries one.
// It is "" when the contract trusts no call id of the event's.
//
// reused reports a key that names one call only until that call completes: an id the runtime issues
// again for a later call, with no uid to tell the calls apart. A reader following the log in order
// may hold such a key from a call's invocation to its completion -- the next report of the id after
// that is another call -- and nothing may treat it as naming one call beyond that.
func CallKey(event *Event) (key string, reused bool) {
	c := contractOf(event)
	id, uid := c.trustedCall(event)
	return withCallUID(id, uid), c.needsOccurrence(id, uid)
}

// oneCall is the name of the one call event reports (CallKey), or "" when it names none: no trusted
// call id, or a reused one with no uid.
func oneCall(event *Event) string {
	key, reused := CallKey(event)
	if reused {
		return ""
	}
	return key
}

// installCall is the call a report names when the writer compares two installations' reports of
// one session (duplicateEndpointEvents): oneCall for a runtime with a key contract, and for one
// without, its call id as written.
//
// A runtime missing from actionContracts trusts no id for the action layer, where a key that
// names two calls merges them and loses one. The comparison across installations is narrower: it
// is scoped to one session reported under two runtime names, where an equal call id is the
// runtime's own name for the call both wrote, and a missed match only leaves that call logged
// twice. A runtime whose contract says its ids are reused still names no one call without a uid.
func installCall(event *Event) string {
	if _, known := actionContracts[EventHarness(event)]; known {
		return oneCall(event)
	}
	return jsonFieldString(ToolCallID(event))
}

// ToolCallUIDFromEnvelope reads the uid naming one call, or one approval (approval), among those a
// reused call id names, out of a hook payload's envelope: the places harness's key contract says
// the runtime or Beacon's plugin for it writes one. harness is any spelling of the runtime's name.
func ToolCallUIDFromEnvelope(harness string, envelope map[string]interface{}, approval bool) string {
	contract := actionContracts[NormalizeHarnessName(harness)]
	paths := contract.envelopeCallUIDs
	if approval {
		paths = contract.envelopeApprovalUIDs
	}
	for _, path := range paths {
		if uid := nestedIdentifier(envelope, path...); uid != "" {
			return uid
		}
	}
	return ""
}

// ToolCallIDFromEnvelope reads a runtime's own identifier for one tool invocation out of a hook
// payload's envelope: the shared ToolCallIDKeys at the top level, then the places harness's key
// contract says the runtime nests it. harness is any spelling of the runtime's name.
//
// The envelope only. The runtime writes it itself, whereas tool arguments are model-authored and a
// tool response is the tool's own output -- neither is a statement by the runtime about which call
// this is, and reading identity out of either lets a tool argument masquerade as the join key.
func ToolCallIDFromEnvelope(harness string, envelope map[string]interface{}) string {
	if id := ToolCallIDFrom(envelope); id != "" {
		return id
	}
	for _, path := range actionContracts[NormalizeHarnessName(harness)].envelopeCallIDs {
		if id := nestedIdentifier(envelope, path...); id != "" {
			return id
		}
	}
	return ""
}

// PromptIDFromEnvelope reads the prompt a runtime's own payload or record names: the first of
// PromptIDKeys (IdentifierString) less the spellings harness's key contract says do not name one
// of its prompts. harness is any spelling of the runtime's name, "" for none. Whether the id is then
// trusted to name the prompt as an action is the contract's promptIDs, not this.
func PromptIDFromEnvelope(harness string, envelope map[string]interface{}) string {
	return promptIDFrom(envelope, actionContracts[NormalizeHarnessName(harness)].notPromptIDKeys)
}
