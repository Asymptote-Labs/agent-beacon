package asymptoteobserve

import (
	"strings"
)

// Event kinds (EventKind). A trace event's type is its kind, except that a tool's two phases are
// told apart there (TraceEventType: tool_call and tool_result).
const (
	EventKindUserMessage    = "user_message"
	EventKindAgentReasoning = "agent_reasoning"
	EventKindAgentMessage   = "agent_message"
	EventKindTool           = "tool"
	EventKindCommand        = "command"
	EventKindFile           = "file"
	EventKindMCP            = "mcp"
	EventKindApproval       = "approval"
	EventKindTokenUsage     = "token_usage"
	EventKindSession        = "session"
	EventKindError          = "error"
	EventKindOther          = "other"
)

// EventKind is what an endpoint event is, one kind each: the first of these that holds, in order.
// The trace projection types events by it, and the dashboard counts an event's kind by it, so an
// event counted as a command is shown as one. What the action itself says (actionClasses) decides
// first, then the category the writer gave the event, before the blocks it carries: an approval
// names the command or file it approved, and an MCP call the path it read, without becoming a
// command or a file event.
func EventKind(event Event) string {
	action := strings.ToLower(strings.TrimSpace(event.Event.Action))
	category := strings.ToLower(strings.TrimSpace(event.Event.Category))
	kind := classOf(action).kind
	switch {
	case category == "prompt" || kind == EventKindUserMessage:
		return EventKindUserMessage
	case kind == EventKindAgentReasoning:
		return EventKindAgentReasoning
	case action == "agent.response.completed" && category == "session" && RetainedOutputText(event.GenAI, GenAIPartTypeText) == "":
		// OpenCode reports the answer separately from its session completion's usage, which its
		// writer files under the session; a chat app's completion is its answer even with the text
		// left out.
		return EventKindSession
	case kind == EventKindAgentMessage:
		return EventKindAgentMessage
	case kind == EventKindTool || category == "tool":
		return EventKindTool
	case category == "command":
		return EventKindCommand
	case category == "file":
		return EventKindFile
	case category == "mcp":
		return EventKindMCP
	case category == "approval" || kind == EventKindApproval:
		return EventKindApproval
	case event.Command != nil:
		return EventKindCommand
	case event.File != nil:
		return EventKindFile
	case event.MCP != nil:
		return EventKindMCP
	case event.Approval != nil || event.Policy != nil:
		return EventKindApproval
	case category == "metric" && event.GenAI != nil && event.GenAI.Usage != nil:
		return EventKindTokenUsage
	case category == "session":
		return EventKindSession
	case strings.Contains(action, "error") || event.Error != nil:
		return EventKindError
	}
	return EventKindOther
}

// The turn-end marker: what a runtime's turn-end hook (Claude Code's Stop, Amp's agent end) writes
// when the agent finished answering. It is spelled as a tool's completion that names no call and
// carries no payload, which every reader recognizes (IsPayloadlessTurnEnd), so a log written before
// any of them knew the marker reads the same.
const (
	TurnEndAction  = "tool.completed"
	TurnEndMessage = "Agent response completed"
)

// NewTurnEndEvent is event as the turn-end marker: its session, run and turn kept, its action,
// category and message the marker's, and every block that would name a call or a payload dropped,
// so IsPayloadlessTurnEnd holds for it.
func NewTurnEndEvent(event Event) Event {
	event.Event.Action = TurnEndAction
	event.Event.Category = InferEventCategory(TurnEndAction)
	if event.Severity == "" {
		event.Severity = SeverityInfo
	}
	event.Message = TurnEndMessage
	event.Tool, event.Command, event.File, event.MCP, event.Skill = nil, nil, nil, nil, nil
	if event.GenAI != nil && event.GenAI.Tool != nil {
		genAI := *event.GenAI
		genAI.Tool = nil
		event.GenAI = &genAI
	}
	return event
}

// IsPayloadlessTurnEnd reports the turn-end marker (NewTurnEndEvent): a tool.completed that names
// no call -- no call id, no tool by name, command or path -- and carries no command, file or MCP
// payload. It ends the agent's turn and is no tool: shown as one it read as an empty "Used tool"
// with no output. A tool block that names nothing is no tool, as a writer that always attaches one
// leaves it.
func IsPayloadlessTurnEnd(event Event) bool {
	toolNamed := event.Tool != nil && (event.Tool.Name != "" || event.Tool.Command != "" || event.Tool.Path != "")
	if event.GenAI != nil && event.GenAI.Tool != nil && strings.TrimSpace(event.GenAI.Tool.Name) != "" {
		toolNamed = true
	}
	return payloadlessTurnEnd(event.Event.Action, ToolCallID(&event), toolNamed,
		event.Command != nil || event.File != nil || event.MCP != nil)
}

// traceTurnEnd is IsPayloadlessTurnEnd for an event already projected into a trace.
func traceTurnEnd(event TraceEventV1) bool {
	toolNamed := event.Tool != nil && (event.Tool.Name != "" || event.Tool.Command != "" || event.Tool.Path != "")
	return payloadlessTurnEnd(event.Action, event.ToolCallID, toolNamed,
		event.Command != nil || event.File != nil || event.MCP != nil)
}

func payloadlessTurnEnd(action, callID string, toolNamed, payload bool) bool {
	return strings.EqualFold(strings.TrimSpace(action), TurnEndAction) && strings.TrimSpace(callID) == "" && !toolNamed && !payload
}

// EventLabel is the one-line subject of an event: the prompt it submitted, the command it ran, the
// file it touched, the MCP server and tool it called, or the tool it used; "" for an event that
// names none of these. The trace projection titles an event with it, the session list names a
// session's latest artifact with it, and `beacon endpoint actions` summarizes an action with it,
// so they agree on what an event was about. Cutting it to a width is the reader's.
func EventLabel(event Event) string {
	switch {
	case event.Prompt != nil && strings.TrimSpace(event.Prompt.Text) != "":
		return event.Prompt.Text
	case event.Command != nil && event.Command.Command != "":
		return event.Command.Command
	case event.File != nil && event.File.Path != "":
		return event.File.Path
	case event.MCP != nil && event.MCP.Server != "" && event.MCP.Tool != "":
		return event.MCP.Server + " / " + event.MCP.Tool
	case event.MCP != nil && (event.MCP.Server != "" || event.MCP.Tool != ""):
		return event.MCP.Server + event.MCP.Tool
	case event.Tool != nil && event.Tool.Name != "":
		return event.Tool.Name
	}
	return ""
}

// PromptText is the text of the prompt event submitted, trimmed; "" for an event that is not a
// prompt (EventKind) or carries no text. A prompt's export written without its text is not a prompt
// that names a session: its message is a label ("claude_code.user_prompt"), not what the person
// typed. The trace projection's content of a user message is this text, so a trace event and the
// event it was projected from name one prompt.
func PromptText(event Event) string {
	if event.Prompt == nil || EventKind(event) != EventKindUserMessage {
		return ""
	}
	return strings.TrimSpace(event.Prompt.Text)
}

// FirstPrompt is the prompt that opened a session or a trace: the text (PromptText) of the
// earliest event that carries one, in event order (OrderKey: an untimed prompt names it only when
// no timed one does), and of two at one instant the one observed first. Every reader that names a
// session by its first prompt -- the session list and its recurrence groups, a trace's title, a
// shared trace's title, the handoff session list -- keeps one, so they name a session alike
// whatever order they read its events in. Cutting it to a line or a width is the reader's. The JSON
// form is how a caller that persists a fold keeps it.
type FirstPrompt struct {
	Text     string `json:"text,omitempty"`
	Time     int64  `json:"time,omitempty"`
	Sequence uint64 `json:"sequence,omitempty"`
}

// Observe takes event's prompt, when it is earlier than the one held.
func (p *FirstPrompt) Observe(event Event) {
	p.observe(PromptText(event), NewOrderKey(event.Timestamp, event.Sequence, 0))
}

// ObserveTraceEvent is Observe for an event already projected into a trace: a user message's
// content is its PromptText.
func (p *FirstPrompt) ObserveTraceEvent(event TraceEventV1) {
	if event.Type != EventKindUserMessage || event.Content == nil {
		return
	}
	p.observe(strings.TrimSpace(event.Content.Text), NewOrderKey(event.Timestamp, 0, 0))
}

func (p *FirstPrompt) observe(text string, key OrderKey) {
	if text == "" {
		return
	}
	if p.Text == "" || key.Compare(OrderKey{Time: p.Time, Sequence: p.Sequence}) < 0 {
		*p = FirstPrompt{Text: text, Time: key.Time, Sequence: key.Sequence}
	}
}

// RefMethods is the capture paths that made reports, each once, in CanonicalMethods' order: the
// paths a phase lists as having reported it, wherever its reports are named by their refs.
func RefMethods(refs []ReportRef) []string {
	methods := make([]string, len(refs))
	for i, ref := range refs {
		methods[i] = ref.CollectionMethod
	}
	return CanonicalMethods(methods)
}
