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

// toolCallActions are the event actions that report a phase of one tool call. Each names the call
// by its tool call id, so a pre-tool hook's tool.invoked and a post-tool hook's command.executed of
// one Bash call are two reports of one action.
var toolCallActions = map[string]bool{
	"tool.invoked":     true,
	"tool.completed":   true,
	"tool.failed":      true,
	"command.executed": true,
	"file.read":        true,
	"file.modified":    true,
	"file.created":     true,
	"file.deleted":     true,
	"mcp.tool_invoked": true,
}

var approvalActions = map[string]bool{
	"approval.requested": true,
	"approval.allowed":   true,
	"approval.denied":    true,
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
	harness := actionHarness(event.Harness.Name)
	contract, ok := actionContracts[harness]
	if !ok {
		return nil
	}
	action := strings.ToLower(strings.TrimSpace(event.Event.Action))
	session := ""
	if event.Session != nil {
		session = strings.TrimSpace(event.Session.ID)
	}
	switch {
	case action == "prompt.submitted":
		if event.Prompt == nil || !contract.promptIDs {
			return nil
		}
		id := strings.TrimSpace(event.Prompt.ID)
		if id == "" || session == "" || (contract.promptValid != nil && !contract.promptValid(id, session)) {
			return nil
		}
		return newAction(ActionKindPrompt, harness, session, id)
	case toolCallActions[action] || approvalActions[action]:
		id := ToolCallID(&event)
		if id == "" || session == "" || contract.calls == callIDsNone {
			return nil
		}
		if contract.excludeCall != nil && contract.excludeCall(id) {
			return nil
		}
		if approvalActions[action] {
			return newAction(ActionKindApproval, harness, session, id)
		}
		// A gateway call that names several targets is one event per target, each with the
		// argument it was read from: the parts of one call stay apart.
		if event.Tool != nil {
			if argument := strings.TrimSpace(event.Tool.Argument); argument != "" {
				return newAction(ActionKindToolCall, harness, session, id, argument)
			}
		}
		return newAction(ActionKindToolCall, harness, session, id)
	}
	if !contract.requestIDs || replyActions[action] || readOffTheWire(&event) || event.GenAI == nil || event.GenAI.Response == nil || event.GenAI.Usage == nil {
		return nil
	}
	request := strings.TrimSpace(event.GenAI.Response.ID)
	if request == "" {
		return nil
	}
	// A request id is the provider's, unique across sessions, so a model request is named without
	// its session: a forked session replays the request it copied under a new session id, and the
	// copy is the same request, billed once.
	return newAction(ActionKindModelRequest, harness, request)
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

// ActionOfMap is ActionOf for an event still held as a map, as the hook adapter builds its
// events. It reads the same fields ActionOf reads and nothing else.
func ActionOfMap(event map[string]interface{}) *ActionInfo {
	stub := Event{
		Event:   EventInfo{Action: nestedString(event, "event", "action")},
		Harness: HarnessInfo{Name: nestedString(event, "harness", "name"), CollectionMethod: nestedString(event, "harness", "collection_method")},
		Session: &SessionInfo{ID: nestedString(event, "session", "id")},
		Prompt:  &PromptInfo{ID: nestedString(event, "prompt", "id")},
		Tool:    &ToolInfo{Argument: nestedString(event, "tool", "argument")},
		GenAI: &GenAIInfo{
			Tool:     &GenAIToolInfo{Call: &GenAIToolCallInfo{ID: nestedString(event, "gen_ai", "tool", "call", "id")}},
			Response: &GenAIResponseInfo{ID: nestedString(event, "gen_ai", "response", "id")},
		},
	}
	if genAI, ok := event["gen_ai"].(map[string]interface{}); ok && genAI["usage"] != nil {
		stub.GenAI.Usage = &GenAIUsageInfo{}
	}
	return ActionOf(stub)
}

// StampAction names the action event reports, unless the event already names one: a line a writer
// already wrote, staged and delivered again, keeps the action its first writer gave it.
func StampAction(event *Event) {
	if event == nil || event.Action != nil {
		return
	}
	event.Action = ActionOf(*event)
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
	if action := ActionOf(original); action != nil {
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
	if action := ActionOfMap(event); action != nil {
		event["action"] = map[string]interface{}{"id": action.ID, "kind": action.Kind}
	}
}

func newAction(kind, harness string, parts ...string) *ActionInfo {
	name := kind + "\x00" + harness
	for _, part := range parts {
		name += "\x00" + part
	}
	return &ActionInfo{ID: eventUUID("action", name), Kind: kind}
}

// actionHarness is the canonical harness name an action is scoped by. A runtime the normalizer
// does not know keeps its own name, lowercased so one runtime's spellings scope alike.
func actionHarness(name string) string {
	harness := strings.ToLower(strings.TrimSpace(NormalizeHarnessName(name)))
	if alias, ok := actionHarnessAliases[harness]; ok {
		return alias
	}
	return harness
}

// actionHarnessAliases are the names one runtime is still logged under besides its own. The
// normalizer keeps them apart, since each install's token coverage differs, but they are one
// runtime's actions: hooks an older install wrote as plain devin are Devin CLI's.
var actionHarnessAliases = map[string]string{"devin": "devin-cli"}
