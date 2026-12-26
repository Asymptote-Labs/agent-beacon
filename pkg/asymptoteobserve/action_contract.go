package asymptoteobserve

import (
	"strings"
	"time"
)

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
	// promptTexts says a prompt.submitted names its prompt by what was typed and when: every path
	// that reports the prompt reports its text whole and the same submit time, to the millisecond,
	// and no id they share names it. The repeat filter then compares the runtime's prompts by their
	// session, submit time and text (promptTextKey). A prompt a path redacted has other text, and a
	// report whose time its writer did not read from the runtime has another time; both reports of
	// either are kept.
	promptTexts bool
	// promptMatch says how the repeat filter compares a prompt.submitted that no id shared with the
	// other paths names, by its text (promptMatch).
	promptMatch promptMatch
	// calls says how far gen_ai.tool.call.id can be trusted.
	calls callIDTrust
	// excludeCall, when set, rejects a call id that names no one call: a constant the runtime
	// mints for its own checks, or one the path that reported it (collectionMethod) does not mint
	// itself.
	excludeCall func(callID, collectionMethod string) bool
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

// promptMatch pairs two paths' reports of one prompt by its text, for a runtime where some path
// reports a prompt under no id the others share and without the runtime's own submit time
// (promptTexts). Each report joins at most one report of every other path, in its session, with the
// same text, made close enough to it to be the same prompt, so two prompts of one text ("yes",
// "continue") stay two on every path. The zero value compares nothing by text.
type promptMatch struct {
	enabled bool
	// storeLag is how much later than the prompt a session store's report can say it was made,
	// beyond promptMatchLate: a store that keeps no time per prompt gives the time it was last
	// written.
	storeLag time.Duration
}

// How far another path's time of a prompt can be from its hook's, which runs as the prompt is
// submitted. The early bound is small on purpose: a report made before a hook ran is of an earlier
// prompt, and joining the two would lose the later one.
const (
	promptMatchEarly = 10 * time.Second
	promptMatchLate  = 2 * time.Minute
)

// samePrompt reports whether a report by method a at time aAt and one by method b at bAt are close
// enough to be of one prompt.
func (m promptMatch) samePrompt(a string, aAt time.Time, b string, bAt time.Time) bool {
	// Of two paths, the one nearer the prompt: a hook, then any other live path, then a store.
	order := func(method string) int {
		switch method {
		case CollectionMethodHook, CollectionMethodPlugin:
			return 0
		case CollectionMethodPoll:
			return 2
		}
		return 1
	}
	if order(a) > order(b) {
		a, aAt, b, bAt = b, bAt, a, aAt
	}
	late := promptMatchLate
	if order(b) == 2 {
		late += m.storeLag
	}
	after := bAt.Sub(aAt)
	return after >= -promptMatchEarly && after <= late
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
// canonical harness name. Each contract lives on its runtime's record in harnessRegistry, beside
// the name it is keyed by, where the evidence for it is given; this is only its index.
var actionContracts = func() map[string]actionContract {
	contracts := make(map[string]actionContract, len(harnessRegistry))
	for _, h := range harnessRegistry {
		if h.contract != nil {
			contracts[h.Name] = *h.contract
		}
	}
	return contracts
}()

// claudeCodeContract is Claude Code's key contract.
//
// Claude Code mints a random UUID per prompt and sends the same value as hook prompt_id (2.1.196+),
// OTLP prompt.id and transcript promptId. A message queued mid-turn (2.1.325+) keeps the running
// turn's prompt id; its OTLP user_prompt (delivery.mode mid_turn) carries message.uuid, the uuid of
// its transcript record, one value in the binary. Its request id is api_request.request_id and
// transcript requestId, one value in the binary. Tool use ids are global, except two constants it
// mints for internal permission checks. Its transcript writes a request's text blocks as records of
// their own, which session sync joins into one reply, and its OTLP assistant_response carries the
// request's whole text; its Stop hook's last_assistant_message names no request, and is a reply of
// its own.
var claudeCodeContract = actionContract{
	promptIDs:        true,
	promptMessageIDs: true,
	calls:            callIDsUnique,
	excludeCall:      claudeConstantCallID,
	requestIDs:       true,
	replies:          true,
}

// codexContract is the key contract of Codex CLI and of Codex Desktop, its surface.
//
// Codex call ids are unique per thread. turn_id is not a prompt id: steering adds prompts to a
// running turn, and its OTLP codex.user_prompt carries no turn id at all. That record's `prompt` is
// the text the person typed and its event.timestamp the millisecond Codex accepted it; the rollout's
// user message carries the same text and timestamp, written by the same function right after the
// telemetry (Session::record_user_prompt_and_emit_turn_item), which is all the two paths share for a
// prompt (promptTexts). The rollout's response id is on no OTLP record.
var codexContract = actionContract{calls: callIDsUnique, promptTexts: true}

func claudeConstantCallID(callID, _ string) bool {
	return callID == "toolu_plugin_check" || callID == "toolu_01AAAAAAAAAAAAAAAAAAAAAA"
}

// vscodeRawCallID reports a VS Code Copilot call id that can name more than one call: the model's
// own id, which a Copilot Chat span carries. Chat's hooks add __vscode-<n> to it. The hooks and
// session store of VS Code's Agent Host carry the id as the Copilot runtime does, which names one
// call as it does for Copilot CLI, unless the model only numbers its calls (call_0).
func vscodeRawCallID(callID, collectionMethod string) bool {
	if strings.Contains(callID, "__vscode-") {
		return false
	}
	agentHost := strings.EqualFold(collectionMethod, CollectionMethodHook) || strings.EqualFold(collectionMethod, CollectionMethodPoll)
	return !agentHost || len(callID) < 16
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
	if id == "" || c.calls == callIDsNone || (c.excludeCall != nil && c.excludeCall(id, event.Harness.CollectionMethod)) {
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

// oneCall names the one tool call event reports, as its runtime's key contract trusts it: the call
// id, joined with the uid that names one call among those the id names when the event carries one.
// It is "" when the contract trusts no call id of the event's, or trusts an id the runtime issues
// again for a later call with no uid to tell the calls apart: such an id names one call only until
// that call completes, so nothing may key it as one call.
func oneCall(event *Event) string {
	c := contractOf(event)
	id, uid := c.trustedCall(event)
	if c.needsOccurrence(id, uid) {
		return ""
	}
	return withCallUID(id, uid)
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
