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
	// ActionKindReply is what one request to the model answered, named by the runtime's request
	// id, where every path reports a request's reply whole (actionContract.replies).
	ActionKindReply = "reply"
)

// ValidActionKind reports whether kind is one ActionOf assigns.
func ValidActionKind(kind string) bool {
	switch kind {
	case ActionKindPrompt, ActionKindToolCall, ActionKindApproval, ActionKindModelRequest, ActionKindReply:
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
// ranks them, writers compare their reports by target and mark another path's repeat of one, and
// the trace builder and the action grouper tell a call's invocation from its completion
// (toolReport). Each names its call by its tool call id,
// so a pre-tool hook's tool.invoked and a post-tool hook's command.executed of one Bash call are
// two reports of one action. A tool call's phases rank invocation (1), completion (2), failure (3)
// and result (4: command.executed, file.*, mcp.tool_invoked), and a merge keeps the highest; an
// approval's request (1), grant (2) and denial (3). Every spelling a writer or a runtime gives a
// phase is here, so a report under any of them is named.
var actionPhases = map[string]actionPhase{
	"tool.invoked":            {ActionKindToolCall, toolPhaseInvocation},
	"tool.started":            {ActionKindToolCall, toolPhaseInvocation},
	"tool.call":               {ActionKindToolCall, toolPhaseInvocation},
	"tool.execute.before":     {ActionKindToolCall, toolPhaseInvocation},
	"tool.execution_start":    {ActionKindToolCall, toolPhaseInvocation},
	"command.invoked":         {ActionKindToolCall, toolPhaseInvocation},
	"command.execute.before":  {ActionKindToolCall, toolPhaseInvocation},
	"mcp.tool_call":           {ActionKindToolCall, toolPhaseInvocation},
	"tool.completed":          {ActionKindToolCall, toolPhaseCompletion},
	"tool.execute.after":      {ActionKindToolCall, toolPhaseCompletion},
	"tool.execution_complete": {ActionKindToolCall, toolPhaseCompletion},
	"tool.result":             {ActionKindToolCall, toolPhaseCompletion},
	"tool.failed":             {ActionKindToolCall, toolPhaseFailure},
	"command.executed":        {ActionKindToolCall, toolPhaseResult},
	"file.read":               {ActionKindToolCall, toolPhaseResult},
	"file.modified":           {ActionKindToolCall, toolPhaseResult},
	"file.created":            {ActionKindToolCall, toolPhaseResult},
	"file.deleted":            {ActionKindToolCall, toolPhaseResult},
	"mcp.tool_invoked":        {ActionKindToolCall, toolPhaseResult},
	"approval.requested":      {ActionKindApproval, 1},
	"approval.allowed":        {ActionKindApproval, 2},
	"approval.denied":         {ActionKindApproval, 3},
}

// The ranks of a tool call's phases (actionPhases).
const (
	toolPhaseInvocation = 1
	toolPhaseCompletion = 2
	toolPhaseFailure    = 3
	toolPhaseResult     = 4
)

// toolPhase is the rank actionPhases gives action as a phase of a tool call, 0 for an action that
// names none.
func toolPhase(action string) int {
	if phase, ok := phaseOf(action); ok && phase.kind == ActionKindToolCall {
		return phase.rank
	}
	return 0
}

// dualPhaseAction reports an action that names either phase of a call: an invocation action, which
// a hook adapter also writes after a tool it has no more specific action for ran, and
// mcp.tool_invoked, which a transcript writes for an MCP call's tool_use and a hook for its result.
// A report under one is the call's result when it carries what only a finished call has
// (toolReport). Every other action of a call names one phase by itself.
func dualPhaseAction(action string) bool {
	return toolPhase(action) == toolPhaseInvocation || strings.EqualFold(strings.TrimSpace(action), "mcp.tool_invoked")
}

// ToolCallAction reports whether action reports a phase of one tool call (actionPhases), and
// whether that phase is the call's invocation: a report written before the call ran, which says
// nothing of its outcome. A reader that asks which actions belong to a tool call asks this, so an
// action a runtime's rules newly record a call under (file.created, file.deleted) is one wherever
// it is asked.
func ToolCallAction(action string) (call, invocation bool) {
	rank := toolPhase(action)
	return rank != 0, rank == toolPhaseInvocation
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

// actionClass is what an event action says of the event by itself: the event.category it implies
// and the kind it is (EventKind), where the action alone decides that. kind is "" for an action
// whose event is what its category and blocks say it is, and eventKindNoise for one that reports
// nothing the agent did. alias marks a spelling no writer writes any more, which readers still
// recognize in lines written before.
type actionClass struct {
	category string
	kind     string
	alias    bool
}

// eventKindNoise is the kind of an action that reports nothing the agent did: Beacon's own
// telemetry and a runtime's status pings. No reader shows it as the agent's work, and EventKind
// never returns it.
const eventKindNoise = "noise"

// actionClasses is the one table that says what an event action is -- its category and its kind --
// beside actionPhases, which says which phase of an action it reports. Every writer's category is
// read from it where the writer gave none (PrepareEventForWrite), and every reader's kind from it:
// EventKind and the trace projection's type, the trace message builder (classifyTraceMessage),
// the share projection (shareClass), and the actions ActionOf names as a request's reply
// (replyAction). Its exact rows are matched first, then the action's family prefix
// (actionFamilies), which no two families share.
//
// The reply spellings marked alias are what writers once wrote for the agent's answer, before
// every writer wrote agent.message: OpenCode's hook (agent.response), the Copilot CLI's store
// record name (assistant.message), netproxy's answer (agent.response.completed), and agent.plan.
// Lines under them are the agent's reply to every reader, and no writer derives an action from
// them: they keep the model-request naming they were written under.
//
// agent.response.completed is still written by OpenCode's hook, for the session completion that
// carries the turn's usage; its row's category is that writer's, session, so EventKind reads a
// completion with no text as the session's. netproxy's lines wrote their own category, agent, and
// keep it.
var actionClasses = map[string]actionClass{
	"agent.message":            {category: "agent", kind: EventKindAgentMessage},
	"agent.reasoning":          {category: "agent", kind: EventKindAgentReasoning},
	"agent.response":           {category: "agent", kind: EventKindAgentMessage, alias: true},
	"agent.response.completed": {category: "session", kind: EventKindAgentMessage, alias: true},
	"agent.plan":               {category: "agent", kind: EventKindAgentMessage, alias: true},
	"assistant.message":        {category: "agent", kind: EventKindAgentMessage, alias: true},
	"agent.detected":           {kind: eventKindNoise},
	"session.activity":         {category: "session", kind: eventKindNoise},
	"session.idle":             {category: "session", kind: eventKindNoise},
	"session.status":           {category: "session", kind: eventKindNoise},
	"session.lock":             {category: "session", kind: eventKindNoise},
	"mcp.tool_listed":          {category: "mcp", kind: eventKindNoise},
}

// actionFamilies are the action families by prefix: every action of a family not named in
// actionClasses. The agent's own work comes first, then the session around it and what it cost,
// then Beacon's own telemetry, which carries the category its writer names (inventory, health,
// telemetry, validation) and is noise to every reader of the agent's work.
var actionFamilies = []struct {
	prefix string
	class  actionClass
}{
	{"prompt.", actionClass{category: "prompt", kind: EventKindUserMessage}},
	{"agent.", actionClass{category: "agent"}},
	{"assistant.", actionClass{category: "agent"}},
	{"tool.", actionClass{category: "tool", kind: EventKindTool}},
	{"command.", actionClass{category: "command"}},
	{"file.", actionClass{category: "file"}},
	{"mcp.", actionClass{category: "mcp"}},
	{"approval.", actionClass{category: "approval", kind: EventKindApproval}},
	{"policy.", actionClass{category: "approval", kind: EventKindApproval}},
	{"session.", actionClass{category: "session"}},
	{"subagent.", actionClass{category: "session"}},
	{"model.", actionClass{category: "session"}},
	{"token.", actionClass{category: "metric"}},
	{"cost.", actionClass{category: "metric"}},
	{"metric.", actionClass{category: "metric"}},
	{"endpoint.", actionClass{kind: eventKindNoise}},
	{"telemetry.", actionClass{kind: eventKindNoise}},
	{"inventory.", actionClass{kind: eventKindNoise}},
	{"destination.", actionClass{kind: eventKindNoise}},
	{"health.", actionClass{kind: eventKindNoise}},
	{"validation.", actionClass{kind: eventKindNoise}},
}

// classOf is what action says of its event (actionClasses), matched with case and surrounding
// space ignored; the zero class for an action the table does not know.
func classOf(action string) actionClass {
	action = strings.ToLower(strings.TrimSpace(action))
	if class, ok := actionClasses[action]; ok {
		return class
	}
	for _, family := range actionFamilies {
		if strings.HasPrefix(action, family.prefix) {
			return family.class
		}
	}
	return actionClass{}
}

// InferEventCategory is the event.category action implies (actionClasses), or "" for an action the
// table does not know. A writer that leaves the category empty gets this one when the line is
// written (PrepareEventForWrite), and a reader fills an older line's empty category from it
// (NormalizeTraceEvent), so one action has one category whichever path wrote it.
func InferEventCategory(action string) string {
	return classOf(action).category
}

// replyAction reports an action that reports what a model request said: its text or its
// reasoning, under the spelling a writer writes today. Its text and reasoning arrive in blocks or
// chunks that all carry the request's id -- a Claude transcript writes one record per content
// block, a Copilot reply streams in chunks -- so the request id names a report of them only where
// every path reports a request's reply whole (actionContract.replies), and then as the reply, never
// as the request's usage.
func replyAction(action string) bool {
	class := classOf(action)
	return !class.alias && (class.kind == EventKindAgentMessage || class.kind == EventKindAgentReasoning)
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
		parts := []string{session, id}
		// A message queued into a running prompt shares its prompt id and is a prompt of its own.
		if contract.promptMessageIDs {
			if message := jsonFieldString(event.Prompt.MessageID); message != "" {
				parts = append(parts, "message\x00"+message)
			}
		}
		return newAction(ActionKindPrompt, harness, account, parts...)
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
	if readOffTheWire(&event) {
		return nil
	}
	if replyAction(action) {
		if !contract.replies || !strings.EqualFold(action, "agent.message") || event.GenAI == nil || event.GenAI.Response == nil {
			return nil
		}
		if request := jsonFieldString(event.GenAI.Response.ID); request != "" {
			// Named without its session, as the request is: a fork's copy is the same reply.
			return newAction(ActionKindReply, harness, account, request)
		}
		return nil
	}
	if !contract.requestIDs || event.GenAI == nil || event.GenAI.Response == nil || event.GenAI.Usage == nil {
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
// OpenAI-compatible provider may give it to more than one reply: it names no request and no reply,
// so such a line never folds distinct requests into one. The tool call ids on the wire are the ones
// the model minted and the runtime records, so they still name the call.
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

// ReplayMark reports a block that marks a copied record without naming its action: the copy of a
// call or approval of a runtime whose call ids repeat, which no uid names (StampReplay). Its kind
// and replay_of say what it is a copy of; a reader names it from the session it was copied from,
// counting the copy's calls as that session's (ActionGrouper).
func (a *ActionInfo) ReplayMark() bool {
	return a != nil && strings.TrimSpace(a.ID) == "" && ValidActionKind(a.Kind) && strings.TrimSpace(a.ReplayOf) != ""
}

// stampedAction is the action a writer records on event's line: ActionOf's, unless its id does not
// name one action. Where a runtime issues one tool call id to several calls (callIDsReused), the
// id names all of them, and only a reader that follows the log in order tells them apart
// (ActionGrouper); a field on the line would claim every call of the id is one action. A line
// whose uid names its call or approval (callNeedsOccurrence) names one.
func stampedAction(event Event) *ActionInfo {
	action := ActionOf(event)
	if action != nil && (action.Kind == ActionKindToolCall || action.Kind == ActionKindApproval) && callNeedsOccurrence(&event) {
		return nil
	}
	return action
}

// LineAction is the action event's line names, as a reader takes it: what a writer would stamp on
// it today (StampAction, or StampReplay under the origin its replay mark names), nil for a line that
// names no one action -- and a mark for a copied record that names none (ReplayMark). A writer
// stamps a line before sanitizing it (PrepareEventForWrite), under the key contract of its day.
// Where the line's identifiers were redacted or cut on the way to the log, its stamp stands, since
// only its writer saw them whole, and a line without one names nothing: a damaged id names every
// call whose id damages alike. A line its writer cut down to fit (field_truncated) keeps its stamp
// too, since a line cut to its minimal form loses its prompt and a call's uid without a mark of
// either (FitEventLine); one written before writers stamped is named from what it still holds.
// Every other stamp gives way to what today's contract names, so a contract narrowed since (request
// ids a runtime was once trusted with) no longer merges what it no longer trusts, and an action is
// named alike under every spelling of its runtime.
func LineAction(event Event) *ActionInfo {
	stamped := event.Action.Valid() || event.Action.ReplayMark()
	if identifiersDamaged(&event) || (event.Truncated && stamped) {
		if stamped {
			return event.Action
		}
		return nil
	}
	origin, wroteReply := "", false
	if event.Action != nil {
		origin = strings.TrimSpace(event.Action.ReplayOf)
		wroteReply = event.Action.Valid() && event.Action.Kind == ActionKindReply
	}
	event.Action = nil
	if origin != "" {
		StampReplay(&event, origin)
		return event.Action
	}
	action := stampedAction(event)
	// A reply is named only on a line whose writer named it. A writer from before replies were
	// named wrote a request's text blocks as replies of their own, each under the request's id, and
	// naming them alike now would merge them and keep one block's text.
	if action != nil && action.Kind == ActionKindReply && !wroteReply {
		return nil
	}
	return action
}

// identifiersDamaged reports a line one of whose action identifiers -- its session, prompt, call
// and uid, the argument a call was split by, or its request -- the sanitizer redacted or cut on the
// way to the log (Cleaned).
func identifiersDamaged(event *Event) bool {
	ids := []string{jsonFieldString(ToolCallID(event)), jsonFieldString(ToolCallUID(event))}
	if event.Session != nil {
		ids = append(ids, event.Session.ID)
	}
	if event.Prompt != nil {
		ids = append(ids, jsonFieldString(event.Prompt.ID))
	}
	if event.Tool != nil {
		ids = append(ids, jsonFieldString(event.Tool.Argument))
	}
	if event.GenAI != nil && event.GenAI.Response != nil {
		ids = append(ids, jsonFieldString(event.GenAI.Response.ID))
	}
	for _, id := range ids {
		if Cleaned(id) {
			return true
		}
	}
	return false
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
func nestedString(root map[string]interface{}, keys ...string) string {
	if value, ok := nestedValue(root, keys...).(string); ok {
		return jsonFieldString(value)
	}
	return ""
}

func identityEvent(event map[string]interface{}) Event {
	stub := Event{
		Event:   EventInfo{Action: nestedString(event, "event", "action")},
		Harness: HarnessInfo{Name: nestedString(event, "harness", "name"), CollectionMethod: nestedString(event, "harness", "collection_method")},
		User:    UserInfo{UID: nestedIdentifier(event, "user", "uid")},
		Session: &SessionInfo{ID: nestedIdentifier(event, "session", "id")},
		Prompt:  &PromptInfo{ID: nestedIdentifier(event, "prompt", "id"), MessageID: nestedIdentifier(event, "prompt", "message_id")},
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
// original. A copied call or approval of a runtime whose call ids repeat, which no uid names, gets
// a mark without an id (ReplayMark): its id names every call of the id, and a reader counts the
// copy's calls as its origin's. A report whose session is origin, or that names no action, is left
// alone. Collectors call it before writing, where they can tell a copied record from a new one.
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
	} else if action := ActionOf(original); action != nil {
		event.Action = &ActionInfo{Kind: action.Kind, ReplayOf: origin}
	}
}

// RederiveAction replaces event's action with the one a writer derives from the event itself, for
// a line whose sender is not trusted to name actions: a restricted-mode socket peer, which could
// otherwise merge its report into an action another account's reports name. A replay mark
// survives only when the session it names derives the action the sent block claimed, as
// StampReplay derives it -- what a session sync legitimately sends for a fork's copied record.
func RederiveAction(event *Event) {
	if event == nil {
		return
	}
	sent := event.Action
	event.Action = nil
	if sent != nil {
		if origin := strings.TrimSpace(sent.ReplayOf); origin != "" {
			copied := *event
			StampReplay(&copied, origin)
			if a := copied.Action; a != nil && a.ID == strings.TrimSpace(sent.ID) {
				event.Action = a
				return
			}
		}
	}
	StampAction(event)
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
