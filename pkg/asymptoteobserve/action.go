package asymptoteobserve

import "strings"

// ActionInfo names the real action an event reports. Where EventInfo.ID names the report -- one
// capture path's line -- the action ID is shared by every report of one action: a Claude Code
// prompt reported by its UserPromptSubmit hook, its OTLP user_prompt event and its transcript, or
// one tool call reported before it runs, after it runs, and again by a session sync.
//
// The ID is derived once, by ActionOf, from identifiers the runtime itself assigns and the event
// carries: its prompt id, its tool call id, its model request id. Nothing a capture path writes in
// its own words takes part -- not the timestamp, the message, the working directory, nor any text
// sanitizing could change -- so every path derives the same ID for the same action. A runtime's
// identifiers are trusted only as far as its key contract says they are unique (actionContracts).
//
// An event with no trustworthy identifier carries no action block: it is its own action, named by
// its event.id, and it never merges with another report.
type ActionInfo struct {
	ID   string `json:"id"`
	Kind string `json:"kind"`
	// ReplayOf is set on a report of a record the runtime copied into this session from another
	// -- the history a fork or branch starts with -- to the session the record was copied from.
	// The action is the original's, so the copy joins it instead of counting as new work.
	ReplayOf string `json:"replay_of,omitempty"`
}

// The kinds of action a report can be named into. A kind is part of the action's identity: the
// approval of a call and the call itself share the call id, and remain two actions.
const (
	// ActionKindPrompt is a user prompt, named by the runtime's prompt id.
	ActionKindPrompt = "prompt"
	// ActionKindToolCall is one tool call through all its phases -- invoked, run, completed or
	// failed -- named by the runtime's tool call id.
	ActionKindToolCall = "tool_call"
	// ActionKindApproval is the decision on one tool call, named by the call's id.
	ActionKindApproval = "approval"
	// ActionKindModelRequest is one request to the model and the usage it reported, named by the
	// runtime's request id.
	ActionKindModelRequest = "model_request"
)

// ValidActionKind reports whether kind is one ActionOf assigns.
func ValidActionKind(kind string) bool {
	switch kind {
	case ActionKindPrompt, ActionKindToolCall, ActionKindApproval, ActionKindModelRequest:
		return true
	}
	return false
}

// actionPhase is what one event action reports of an action: the kind of action, and how much the
// report says about what happened. A merge takes event.action from its most specific report.
type actionPhase struct {
	kind string
	rank int
}

// actionPhases are the event actions that report a phase of one tool call or one approval -- the
// one table every reader of those actions derives from: ActionOf names their actions, MergeReports
// ranks them, and writers compare their reports by target. Each names its call by its tool call
// id, so a pre-tool hook's tool.invoked and a post-tool hook's command.executed of one Bash call
// are two reports of one action. A tool call's result (command.executed, file.*, mcp.tool_invoked)
// outranks its failure, its completion and its invocation; an approval's denial its grant and its
// request.
var actionPhases = map[string]actionPhase{
	"tool.invoked":       {ActionKindToolCall, 1},
	"tool.completed":     {ActionKindToolCall, 2},
	"tool.failed":        {ActionKindToolCall, 3},
	"command.executed":   {ActionKindToolCall, 4},
	"file.read":          {ActionKindToolCall, 4},
	"file.modified":      {ActionKindToolCall, 4},
	"file.created":       {ActionKindToolCall, 4},
	"file.deleted":       {ActionKindToolCall, 4},
	"mcp.tool_invoked":   {ActionKindToolCall, 4},
	"approval.requested": {ActionKindApproval, 1},
	"approval.allowed":   {ActionKindApproval, 2},
	"approval.denied":    {ActionKindApproval, 3},
}

// phaseOf is the phase an event action reports, if it reports one.
func phaseOf(action string) (actionPhase, bool) {
	phase, ok := actionPhases[strings.ToLower(strings.TrimSpace(action))]
	return phase, ok
}

// approvalRequest reports an action that asks for an approval's decision rather than giving it.
func approvalRequest(action string) bool {
	phase, ok := phaseOf(action)
	return ok && phase == actionPhases["approval.requested"]
}

// replyActions report what a model request said. Its text and reasoning arrive in blocks or chunks
// that all carry the request's id -- a Claude transcript writes one record per content block, a
// Copilot reply streams in chunks -- so the request id names none of them: each block is a report
// of its own, and naming them alike would merge them and keep only one block's text.
var replyActions = map[string]bool{
	"agent.message":   true,
	"agent.reasoning": true,
}

// ActionOf is the action event reports, or nil when it reports nothing a runtime identifier
// names. It reads only the fields its runtime's key contract trusts, so it is the same for every
// capture path's report of one action, and it is meant to run before sanitizing: an identifier is
// read as the runtime wrote it.
func ActionOf(event Event) *ActionInfo {
	harness := EventHarness(&event)
	contract, ok := actionContracts[harness]
	if !ok {
		return nil
	}
	// Identifiers are read as the written line presents them (jsonFieldString), so ActionOf names
	// the same action before writing and over the line read back.
	action := jsonFieldString(event.Event.Action)
	session := ""
	if event.Session != nil {
		session = jsonFieldString(event.Session.ID)
	}
	// An action is one account's: a report another account wrote under the same session and call
	// ids -- a restricted-mode socket peer naming a session it does not own -- names an action of
	// its own rather than joining this one. Every local capture path records the account alike
	// (ProcessUser, or the account the kernel verified), so one person's reports still join.
	account := jsonFieldString(event.User.UID)
	if strings.EqualFold(action, "prompt.submitted") {
		if event.Prompt == nil || !contract.promptIDs {
			return nil
		}
		id := jsonFieldString(event.Prompt.ID)
		if id == "" || session == "" || (contract.promptValid != nil && !contract.promptValid(id, session)) {
			return nil
		}
		return newAction(ActionKindPrompt, harness, account, session, id)
	}
	if phase, ok := phaseOf(action); ok {
		id, uid := contract.trustedCall(&event)
		if id == "" || session == "" {
			return nil
		}
		parts := []string{session, id}
		// A gateway call that names several targets is one event per target, each with the
		// argument it was read from: the parts of one call stay apart.
		if event.Tool != nil && phase.kind != ActionKindApproval {
			if argument := jsonFieldString(event.Tool.Argument); argument != "" {
				parts = append(parts, argument)
			}
		}
		// A uid names one call, or one approval, among those a reused id names.
		if uid != "" {
			parts = append(parts, "uid\x00"+uid)
		}
		return newAction(phase.kind, harness, account, parts...)
	}
	if !contract.requestIDs || replyActions[strings.ToLower(action)] || readOffTheWire(&event) || event.GenAI == nil || event.GenAI.Response == nil || event.GenAI.Usage == nil {
		return nil
	}
	request := jsonFieldString(event.GenAI.Response.ID)
	if request == "" {
		return nil
	}
	// A request id is the provider's, unique across sessions, so a model request is named without
	// its session: a forked session replays the request it copied under a new session id, and the
	// copy is the same request, billed once.
	return newAction(ActionKindModelRequest, harness, account, request)
}

// readOffTheWire reports a line a capture path read off the traffic between the runtime and its
// model provider -- the gateway, beacon-netd -- rather than from the runtime. Its gen_ai.response.id
// is the provider's reply id, which is not the identifier a runtime's key contract describes for a
// request (Claude Code reports Anthropic's request_id; the reply carries the message id), and an
// OpenAI-compatible provider may give it to more than one reply: it names no request, so such a line
// never folds distinct requests into one. The tool call ids on the wire are the ones the model minted
// and the runtime records, so they still name the call.
func readOffTheWire(event *Event) bool {
	switch strings.TrimSpace(event.Harness.CollectionMethod) {
	case CollectionMethodGateway, CollectionMethodProxy:
		return true
	}
	return false
}

// Valid reports whether a names an action: an id, and a kind ActionOf assigns.
func (a *ActionInfo) Valid() bool {
	return a != nil && strings.TrimSpace(a.ID) != "" && ValidActionKind(a.Kind)
}

// stampedAction is the action a writer records on event's line: ActionOf's, unless its id does not
// name one action. Where a runtime issues one tool call id to several calls (callIDsReused), the
// id names all of them, and only a reader that follows the log in order tells them apart
// (ActionGrouper); a field on the line would claim every call of the id is one action. A line
// whose uid names its call or approval (callNeedsOccurrence) names one.
func stampedAction(event Event) *ActionInfo {
	action := ActionOf(event)
	if action != nil && action.Kind != ActionKindPrompt && action.Kind != ActionKindModelRequest && callNeedsOccurrence(&event) {
		return nil
	}
	return action
}

// ActionOfMap is ActionOf for an event still held as a map, as the hook adapter builds its
// events.
func ActionOfMap(event map[string]interface{}) *ActionInfo {
	return ActionOf(identityEvent(event))
}

// identityEvent is the part of a map-built event Beacon's identities read, and nothing else: what
// ActionOf names its action from, and what a call-keyed event.id (callKey) and the writer's
// duplicate check (endpointDedupeCandidate) name its call and its target from. Each identity is
// then derived once, from the struct, however the event was held. Identifiers are read as
// identifiers (IdentifierString); everything else as the trimmed text a line holds.
func identityEvent(event map[string]interface{}) Event {
	stub := Event{
		Event:   EventInfo{Action: nestedString(event, "event", "action")},
		Harness: HarnessInfo{Name: nestedString(event, "harness", "name"), CollectionMethod: nestedString(event, "harness", "collection_method")},
		User:    UserInfo{UID: nestedIdentifier(event, "user", "uid")},
		Session: &SessionInfo{ID: nestedIdentifier(event, "session", "id")},
		Prompt:  &PromptInfo{ID: nestedIdentifier(event, "prompt", "id")},
		Tool: &ToolInfo{
			Name:     nestedString(event, "tool", "name"),
			Command:  nestedString(event, "tool", "command"),
			Path:     nestedString(event, "tool", "path"),
			Argument: nestedString(event, "tool", "argument"),
		},
		MCP:     &MCPInfo{Server: nestedString(event, "mcp", "server"), Tool: nestedString(event, "mcp", "tool")},
		Command: &CommandInfo{Command: nestedString(event, "command", "command")},
		File:    &FileInfo{Path: nestedString(event, "file", "path")},
		Model:   nestedString(event, "model"),
		Message: nestedString(event, "message"),
		GenAI: &GenAIInfo{
			Tool:     &GenAIToolInfo{Call: &GenAIToolCallInfo{ID: nestedIdentifier(event, "gen_ai", "tool", "call", "id"), UID: nestedIdentifier(event, "gen_ai", "tool", "call", "uid")}},
			Response: &GenAIResponseInfo{ID: nestedIdentifier(event, "gen_ai", "response", "id")},
		},
	}
	if genAI, ok := event["gen_ai"].(map[string]interface{}); ok && genAI["usage"] != nil {
		stub.GenAI.Usage = &GenAIUsageInfo{}
	}
	return stub
}

// StampAction names the action event reports, unless the event already names one: a line a writer
// already wrote, staged and delivered again, keeps the action its first writer gave it.
func StampAction(event *Event) {
	if event == nil || event.Action != nil {
		return
	}
	event.Action = stampedAction(*event)
}

// StampReplay names the action of a report the runtime copied into event's session from session
// origin: the action the original record reports, as ActionOf names it in origin, marked as a
// replay of origin. origin is the session the record was first written in -- for a fork of a
// fork, the first one's origin, not the fork it was copied from -- so every copy joins the one
// original. A report whose session is origin, or that names no action, is left alone. Collectors
// call it before writing, where they can tell a copied record from a new one.
func StampReplay(event *Event, origin string) {
	origin = strings.TrimSpace(origin)
	if event == nil || event.Session == nil || origin == "" || origin == strings.TrimSpace(event.Session.ID) {
		return
	}
	original := *event
	original.Session = &SessionInfo{ID: origin}
	if action := stampedAction(original); action != nil {
		action.ReplayOf = origin
		event.Action = action
	}
}

// StampActionMap is StampAction for a map-built event.
func StampActionMap(event map[string]interface{}) {
	if event == nil {
		return
	}
	if _, ok := event["action"]; ok {
		return
	}
	if action := stampedAction(identityEvent(event)); action != nil {
		event["action"] = map[string]interface{}{"id": action.ID, "kind": action.Kind}
	}
}

// RederiveActionMap replaces event's action block with the one a writer derives from the event
// itself, for a line whose sender is not trusted to name actions: a restricted-mode socket peer,
// which could otherwise merge its report into an action another account's reports name. A replay
// mark survives only when the session it names derives the action the block claimed, as
// StampReplay derives it -- what a session sync legitimately sends for a fork's copied record.
func RederiveActionMap(event map[string]interface{}) {
	if event == nil {
		return
	}
	sent, _ := event["action"].(map[string]interface{})
	delete(event, "action")
	if origin := strings.TrimSpace(nestedString(sent, "replay_of")); origin != "" {
		copied := identityEvent(event)
		StampReplay(&copied, origin)
		if a := copied.Action; a != nil && a.ID == strings.TrimSpace(nestedString(sent, "id")) {
			event["action"] = map[string]interface{}{"id": a.ID, "kind": a.Kind, "replay_of": a.ReplayOf}
			return
		}
	}
	StampActionMap(event)
}

// newAction names an action by its kind, runtime and account and the identifiers its contract
// trusts. An event that records no account (a gateway call whose client named nobody) names the
// action by the rest alone.
func newAction(kind, harness, account string, parts ...string) *ActionInfo {
	name := kind + "\x00" + harness
	if account != "" {
		name += "\x00account:" + account
	}
	for _, part := range parts {
		name += "\x00" + part
	}
	return &ActionInfo{ID: eventUUID("action", name), Kind: kind}
}
