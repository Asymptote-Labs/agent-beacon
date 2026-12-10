package crushsession

import (
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// costEpsilonUSD is the smallest cost growth recorded. Crush sums float costs, so a session that
// did not grow can still differ from the recorded cost in its last bits.
const costEpsilonUSD = 1e-9

// mapSession converts one session into endpoint events and reports whether its newest
// non-summary message is an unfinished reply that needs another sweep. Older unfinished replies
// are skipped: Crush has moved on, and we never record partial reply text.
//
// It still reads messages the cursor has passed, because a tool result names its call only by id.
func mapSession(data SessionData, opts MapOptions) (events []MappedEvent, heldBack bool) {
	m := &mapper{data: data, opts: opts, calls: map[string]ToolCallPart{}}
	m.emitStart()
	last := len(data.Messages) - 1
	for last >= 0 && data.Messages[last].Summary {
		last--
	}
	for i := 0; i <= last; i++ {
		message := data.Messages[i]
		if message.Summary {
			continue
		}
		if message.Role == RoleAssistant && !message.Finished {
			heldBack = i == last
			continue
		}
		m.consume(message)
	}
	m.emitCost()
	return m.out, heldBack
}

type mapper struct {
	data SessionData
	opts MapOptions
	out  []MappedEvent
	// calls are the tool calls read so far, by id, for the results that follow them.
	calls map[string]ToolCallPart
	// model is the latest assistant message's model, carried on the cost event.
	model string
	// message and ordinal number the events mapped from one message (see eventID).
	message string
	ordinal int
}

func (m *mapper) consume(message Message) {
	switch message.Role {
	case RoleUser:
		m.prompt(message)
	case RoleAssistant:
		m.reply(message)
	case RoleTool:
		for _, part := range message.Parts.Parts {
			if part.Kind != PartToolResult {
				continue
			}
			result := part.Result
			call, ok := m.calls[result.ToolCallID]
			if !ok {
				// A result whose call is not in this session (it cannot be classified or given
				// its arguments) is still a completed tool.
				call = ToolCallPart{ID: result.ToolCallID, Name: result.Name}
			}
			m.append(m.toolResultEvent(message, call, result), message)
		}
	}
}

// reply maps an assistant message's parts in the order Crush stored them. Its visible text is one
// agent.message, placed at its first text part, because the hooks' TurnEnd carries the reply as one
// text. A tool call the model never finished sending was never run and is not recorded.
func (m *mapper) reply(message Message) {
	if message.Model != "" {
		m.model = message.Model
	}
	textEmitted := false
	for _, part := range message.Parts.Parts {
		switch part.Kind {
		case PartReasoning:
			thinking := part.Reasoning.Thinking
			if strings.TrimSpace(thinking) == "" {
				continue
			}
			ev := m.base(message, "agent.reasoning", "agent", "Crush agent reasoning")
			ev.GenAI = &schema.GenAIInfo{Output: &schema.GenAIOutputInfo{Messages: asymptoteobserve.ReasoningOutputMessages(thinking)}}
			ev.Content = asymptoteobserve.RetainedContent(thinking, 0)
			m.append(ev, message)
		case PartText:
			if textEmitted {
				continue
			}
			text := message.Parts.visibleText()
			if text == "" {
				continue
			}
			textEmitted = true
			ev := m.base(message, "agent.message", "agent", "Crush agent message")
			ev.GenAI = &schema.GenAIInfo{Output: &schema.GenAIOutputInfo{Messages: asymptoteobserve.TextOutputMessages(text)}}
			ev.Content = asymptoteobserve.RetainedContent(text, 0)
			m.append(ev, message)
		case PartToolCall:
			if !part.Call.Finished {
				continue
			}
			m.calls[part.Call.ID] = part.Call
			m.append(m.toolCallEvent(message, part.Call), message)
		}
	}
}

// prompt records a user message's visible text. Crush stores injected instructions as hidden
// text, and system reminders in a text part's context field, which is not read.
func (m *mapper) prompt(message Message) {
	text := message.Parts.visibleText()
	if text == "" {
		return
	}
	ev := m.base(message, "prompt.submitted", "prompt", "Crush prompt submitted")
	ev.Prompt = &schema.PromptInfo{Text: text}
	ev.GenAI = &schema.GenAIInfo{Input: &schema.GenAIInputInfo{Messages: asymptoteobserve.TextInputMessages(text)}}
	ev.Content = asymptoteobserve.RetainedContent(text, 0)
	m.append(ev, message)
	if info, ok := asymptoteobserve.ParseHandoffMarker(text); ok {
		link := m.base(message, "session.handoff", "session", "Session continued from a "+info.SourceHarness+" session")
		link.Handoff = &info
		m.append(link, message)
	}
}

// joinNonBlank joins the texts that are not blank, a blank line between each.
func joinNonBlank(texts []string) string {
	var kept []string
	for _, text := range texts {
		if strings.TrimSpace(text) != "" {
			kept = append(kept, text)
		}
	}
	return strings.Join(kept, "\n\n")
}

// emitStart writes session.started at the session's creation. Crush sessions are resumable and
// Crush records no end, so none is invented.
func (m *mapper) emitStart() {
	if m.opts.SkipStarted {
		return
	}
	ref := m.data.Ref
	ev := m.event("session.started", "session", "Crush session started", ref.CreatedAtMS)
	detail := map[string]interface{}{}
	if ref.Title != "" {
		detail["title"] = ref.Title
	}
	if ref.ParentSessionID != "" {
		detail["parent_session_id"] = ref.ParentSessionID
	}
	if len(detail) > 0 {
		ev.Raw = map[string]interface{}{"crush": detail}
	}
	ev.Event.ID = crushEventID(ref.ID + ":session.started")
	m.out = append(m.out, MappedEvent{Event: ev, SourceKind: SourceSession, TimestampMS: ref.CreatedAtMS})
}

// emitCost records the growth of the session's running cost since the cursor, as a token.usage
// carrying cost only. Crush keeps no per-call usage and overwrites its token counters with the
// latest call's, so no token count is recorded. A cost that went down is a new baseline for the
// cursor and records nothing.
func (m *mapper) emitCost() {
	ref := m.data.Ref
	if ref.ParentSessionID != "" {
		// Crush rolls subagent spend into the parent's total. Reporting it here would count it twice.
		return
	}
	growth := ref.CostUSD - m.opts.CostSeenUSD
	if growth <= costEpsilonUSD {
		if ref.CostUSD < m.opts.CostSeenUSD {
			m.out = append(m.out, MappedEvent{SourceKind: SourceCost, CostUSD: ref.CostUSD})
		}
		return
	}
	ev := m.event("token.usage", "metric", "Crush session cost observed", ref.UpdatedAtMS)
	ev.GenAI = &schema.GenAIInfo{Usage: &schema.GenAIUsageInfo{CostUSD: &growth}}
	if m.model != "" {
		ev.Model = m.model
		ev.GenAI.Request = &schema.GenAIRequestInfo{Model: m.model}
	}
	ev.Event.ID = crushEventID(fmt.Sprintf("%s:cost:%.9f", ref.ID, ref.CostUSD))
	m.out = append(m.out, MappedEvent{Event: ev, SourceKind: SourceCost, CostUSD: ref.CostUSD, TimestampMS: ref.UpdatedAtMS})
}

func (m *mapper) toolCallEvent(message Message, call ToolCallPart) schema.Event {
	ev := m.base(message, "tool.invoked", "tool", "Crush tool invoked")
	arguments := decodeArguments(call.Input)
	applyTool(&ev, call.Name, arguments, "tool.invoked")
	ev.GenAI = &schema.GenAIInfo{Tool: &schema.GenAIToolInfo{
		Name: call.Name,
		Call: &schema.GenAIToolCallInfo{ID: call.ID, Arguments: arguments},
	}}
	return ev
}

// toolResultEvent records a finished call under the action the hook adapter gives the same call.
// A failed result (an error, or a permission the person denied) is tool.failed, as on the hook
// path, and is never read as an approval decision. A shell result gets no exit code, because
// Crush's "Exit code N" text cannot be told from a command that prints it.
func (m *mapper) toolResultEvent(message Message, call ToolCallPart, result ToolResultPart) schema.Event {
	action := actionForResult(call.Name, result.IsError)
	ev := m.base(message, action, categoryForAction(action), "Crush tool completed")
	arguments := decodeArguments(call.Input)
	applyTool(&ev, call.Name, arguments, action)
	if action == "command.executed" {
		ev.Command.Output = result.Content
		ev.Content = asymptoteobserve.RetainedContent(result.Content, 0)
	}
	ev.GenAI = &schema.GenAIInfo{Tool: &schema.GenAIToolInfo{
		Name: call.Name,
		Call: &schema.GenAIToolCallInfo{ID: call.ID, Arguments: arguments, Result: result.Content},
	}}
	return ev
}

func actionForResult(toolName string, failed bool) string {
	if failed {
		return "tool.failed"
	}
	switch asymptoteobserve.CrushToolKindFor(toolName) {
	case asymptoteobserve.CrushToolShell:
		return "command.executed"
	case asymptoteobserve.CrushToolRead:
		return "file.read"
	case asymptoteobserve.CrushToolModify, asymptoteobserve.CrushToolCreate:
		return "file.modified"
	case asymptoteobserve.CrushToolMCP:
		return "mcp.tool_invoked"
	}
	return "tool.completed"
}

func categoryForAction(action string) string {
	switch {
	case strings.HasPrefix(action, "command."):
		return "command"
	case strings.HasPrefix(action, "file."):
		return "file"
	case strings.HasPrefix(action, "mcp."):
		return "mcp"
	}
	return "tool"
}

// applyTool fills the tool, command, file and MCP blocks from a call's name and arguments, the
// fields the hook adapter fills for the same call.
func applyTool(ev *schema.Event, name string, arguments map[string]interface{}, action string) {
	ev.Tool = &schema.ToolInfo{Name: name}
	kind := asymptoteobserve.CrushToolKindFor(name)
	switch kind {
	case asymptoteobserve.CrushToolShell:
		command := asymptoteobserve.ToolCommandLine(name, arguments)
		ev.Tool.Command = command
		if action == "command.executed" {
			ev.Command = &schema.CommandInfo{Command: command}
		}
	case asymptoteobserve.CrushToolRead, asymptoteobserve.CrushToolModify, asymptoteobserve.CrushToolCreate:
		path, _ := arguments["file_path"].(string)
		ev.Tool.Path = path
		if path != "" && strings.HasPrefix(action, "file.") {
			ev.File = &schema.FileInfo{Path: path, Operation: fileOperation(kind)}
		}
	case asymptoteobserve.CrushToolMCP:
		server, tool, _ := asymptoteobserve.CrushMCPName(name)
		ev.MCP = &schema.MCPInfo{Server: server, Tool: tool}
	}
}

func fileOperation(kind asymptoteobserve.CrushToolKind) string {
	switch kind {
	case asymptoteobserve.CrushToolRead:
		return "read"
	case asymptoteobserve.CrushToolCreate:
		return "create"
	}
	return "modify"
}

// decodeArguments decodes a call's JSON arguments. Arguments that are not a JSON object (a model
// can send anything) are kept whole under "input" rather than dropped.
func decodeArguments(input string) map[string]interface{} {
	if strings.TrimSpace(input) == "" {
		return nil
	}
	var arguments map[string]interface{}
	if err := json.Unmarshal([]byte(input), &arguments); err != nil {
		return map[string]interface{}{"input": input}
	}
	return arguments
}

// event builds an event of this session at timestampMS.
func (m *mapper) event(action, category, message string, timestampMS int64) schema.Event {
	ev := schema.NewEvent(schema.NewEventOptions{
		Action:   action,
		Category: category,
		Severity: schema.SeverityInfo,
		Fidelity: schema.FidelityObserved,
		Message:  message,
		Origin:   schema.OriginLocal,
		Harness: schema.HarnessInfo{
			Name:             Harness,
			CollectionMethod: schema.CollectionMethodPoll,
		},
	})
	if timestampMS > 0 {
		ev.Timestamp = schema.FormatTimestamp(time.UnixMilli(timestampMS))
	}
	ev.Session = &schema.SessionInfo{ID: m.data.Ref.ID, WorkingDirectory: m.data.Ref.Database.ProjectPath}
	return ev
}

func (m *mapper) base(message Message, action, category, text string) schema.Event {
	ev := m.event(action, category, text, message.CreatedAt*1000)
	if message.Role == RoleAssistant {
		ev.Model = message.Model
	}
	return ev
}

// append records an event mapped from message unless the cursor has passed the message, and
// names it by where it was read.
func (m *mapper) append(ev schema.Event, message Message) {
	ev.Event.ID = m.eventID(ev, message)
	if message.RowID <= m.opts.AfterRowID {
		return
	}
	m.out = append(m.out, MappedEvent{Event: ev, SourceKind: SourceMessage, SourceRowID: message.RowID, TimestampMS: message.CreatedAt * 1000})
}

// eventID names an event by its session, its message's id and its place among that message's
// events. Message ids are Crush's own and never change, so a sync resent after it stopped partway
// names what it already wrote the same way.
func (m *mapper) eventID(ev schema.Event, message Message) string {
	if message.ID != m.message {
		m.message, m.ordinal = message.ID, 0
	}
	m.ordinal++
	return crushEventID(fmt.Sprintf("%s:%s:%d:%s", m.data.Ref.ID, message.ID, m.ordinal, ev.Event.Action))
}

var crushIDNamespace = [16]byte{
	0x6b, 0x2e, 0x91, 0x0c, 0x37, 0xd4, 0x4a, 0x58,
	0x8f, 0x13, 0xc6, 0x7a, 0x25, 0xe0, 0x4d, 0x9b,
}

// crushEventID is a version 5 UUID of coordinate under crushIDNamespace.
func crushEventID(coordinate string) string {
	digest := sha1.New()
	digest.Write(crushIDNamespace[:])
	io.WriteString(digest, coordinate)
	var id [16]byte
	copy(id[:], digest.Sum(nil))
	id[6] = (id[6] & 0x0f) | 0x50
	id[8] = (id[8] & 0x3f) | 0x80
	out := make([]byte, 32)
	hex.Encode(out, id[:])
	return fmt.Sprintf("%s-%s-%s-%s-%s", out[0:8], out[8:12], out[12:16], out[16:20], out[20:32])
}
