package opencodesession

import (
	"fmt"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/jsonmap"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/toolclass"
)

const Harness = asymptoteobserve.HarnessOpenCode

// HarnessKilo is the harness name the poll path writes for Kilo Code sessions. Kilo forked
// OpenCode's core, so its session store has the same shape; only the attribution changes.
const HarnessKilo = "kilo_code"

type MappedEvent struct {
	DedupID     string
	SourceOrder int
	Event       schema.Event
}

// MapOptions carries the harness a trace is mapped under. It is deliberately not a filter: a trace
// is mapped whole on every read and the collector decides what is new by event id. Filtering here by
// how far the last sweep read would reintroduce exactly what that dedup exists to avoid -- see
// collectTrace. Empty means opencode.
type MapOptions struct {
	Harness string
}

func MapTrace(ref TraceRef, records []Record, opts MapOptions) []MappedEvent {
	m := &mapper{ref: ref, opts: opts}
	if m.opts.Harness == "" {
		m.opts.Harness = Harness
	}
	for i := range records {
		m.consume(records[i])
	}
	return m.out
}

type mapper struct {
	ref  TraceRef
	opts MapOptions
	out  []MappedEvent
}

// label is the word the human-readable messages name: the platform, not the canonical harness name.
func (m *mapper) label() string {
	if m.opts.Harness == HarnessKilo {
		return "kilo"
	}
	return "opencode"
}

// rawKey is the key the raw record is nested under: "opencode" for OpenCode, "kilo" for Kilo.
func (m *mapper) rawKey() string {
	return m.label()
}

// eventID derives the event id under this harness's namespace, so a Kilo session and an OpenCode
// session with the same records never share an event id.
func (m *mapper) eventID(dedupID string) string {
	if m.opts.Harness == HarnessKilo {
		return asymptoteobserve.NamespacedUUID(kiloIDNamespace, dedupID)
	}
	return opencodeEventID(dedupID)
}

func (m *mapper) consume(record Record) {
	switch record.Type {
	case "user_message":
		m.emitPrompt(record)
	case "assistant_text":
		m.emitAgentMessage(record)
	case "agent_reasoning":
		m.emitReasoning(record)
	case "tool_call":
		m.emitToolCall(record)
	case "tool_result":
		m.emitToolResult(record)
	case "compaction":
		m.emitCompaction(record)
	case "error":
		m.emitError(record)
	case "token_usage":
		m.emitUsage(record)
	}
}

func (m *mapper) base(record Record, action string, severity schema.Severity, message string) schema.Event {
	ev := schema.NewEvent(schema.NewEventOptions{
		Action:   action,
		Severity: severity,
		Fidelity: schema.FidelityObserved,
		Message:  message,
		Origin:   schema.OriginLocal,
		Harness: schema.HarnessInfo{
			Name:             m.opts.Harness,
			CollectionMethod: schema.CollectionMethodPoll,
		},
	})
	if record.TimestampMS > 0 {
		ev.Timestamp = schema.FormatTimestamp(time.UnixMilli(record.TimestampMS))
	} else if m.ref.UpdatedAtUnixMS > 0 {
		ev.Timestamp = schema.FormatTimestamp(time.UnixMilli(m.ref.UpdatedAtUnixMS))
	}
	ev.Session = &schema.SessionInfo{ID: m.ref.ID, WorkingDirectory: m.ref.Directory}
	if record.ModelID != "" {
		ev.Model = asymptoteobserve.NormalizeModelName(record.ModelID)
	}
	return ev
}

func (m *mapper) emitPrompt(record Record) {
	text := strings.TrimSpace(record.Content)
	if text == "" {
		return
	}
	ev := m.base(record, "prompt.submitted", schema.SeverityInfo, m.label()+" prompt submitted")
	ev.Prompt = &schema.PromptInfo{ID: record.MessageID, Text: text}
	ev.Content = asymptoteobserve.ContentMarker(text)
	ev.GenAI = &schema.GenAIInfo{Input: &schema.GenAIInputInfo{Messages: asymptoteobserve.TextInputMessages(text)}}
	m.append(record, "prompt", ev)
	if link, ok := asymptoteobserve.HandoffLink(ev, text); ok {
		m.append(record, "handoff", link)
	}
}

func (m *mapper) emitAgentMessage(record Record) {
	text := strings.TrimSpace(record.Content)
	if text == "" {
		return
	}
	ev := m.base(record, "agent.message", schema.SeverityInfo, m.label()+" agent message")
	ev.GenAI = &schema.GenAIInfo{Output: &schema.GenAIOutputInfo{Messages: asymptoteobserve.TextOutputMessages(text)}}
	ev.Content = asymptoteobserve.ContentMarker(text)
	m.append(record, "assistant", ev)
}

func (m *mapper) emitReasoning(record Record) {
	text := strings.TrimSpace(record.Content)
	if text == "" {
		return
	}
	ev := m.base(record, "agent.reasoning", schema.SeverityInfo, m.label()+" agent reasoning")
	ev.GenAI = &schema.GenAIInfo{Output: &schema.GenAIOutputInfo{Messages: asymptoteobserve.ReasoningOutputMessages(text)}}
	ev.Content = asymptoteobserve.ContentMarker(text)
	m.append(record, "reasoning", ev)
}

func (m *mapper) emitToolCall(record Record) {
	name := asymptoteobserve.FirstNonEmpty(record.ToolName, "unknown")
	ev := m.base(record, "tool.invoked", schema.SeverityInfo, m.label()+" tool invoked")
	applyToolCall(&ev, name, record)
	ev.Tool = toolBlock(name, record.Args)
	ev.Raw = mergeRawFor(ev.Raw, record.Raw, m.rawKey())
	m.append(record, "tool.call", ev)
}

func (m *mapper) emitToolResult(record Record) {
	name := asymptoteobserve.FirstNonEmpty(record.ToolName, "unknown")
	class := toolclass.OpenCode.As(m.label()).Classify(toolclass.Call{Name: name, Failed: record.Status == "error"})
	ev := m.base(record, class.Action, class.Severity, class.Message)
	applyToolCall(&ev, name, record)
	output, metadata := splitToolOutput(record.Output)
	ApplyToolPart(&ev, class, name, record.Args, output, metadata)
	ev.Raw = mergeRawFor(ev.Raw, record.Raw, m.rawKey())
	m.append(record, "tool.result", ev)
}

func (m *mapper) emitCompaction(record Record) {
	ev := m.base(record, "session.compacting", schema.SeverityInfo, m.label()+" compacted session history")
	ev.Raw = mergeRawFor(ev.Raw, record.Raw, m.rawKey())
	m.append(record, "compaction", ev)
}

func (m *mapper) emitError(record Record) {
	ev := m.base(record, "session.error", schema.SeverityHigh, m.label()+" session error")
	ev.Error = &schema.ErrorInfo{Type: asymptoteobserve.FirstNonEmpty(record.Content, "session_error")}
	ev.Raw = mergeRawFor(ev.Raw, record.Raw, m.rawKey())
	m.append(record, "error", ev)
}

func (m *mapper) emitUsage(record Record) {
	if record.Tokens == nil {
		return
	}
	t := record.Tokens
	// A stored message: a 1.x message with no total predates v1.1.57 and keeps reasoning inside
	// output, and the store gives a 2.x row a total that says it does not (sessionMessageUsage).
	usage := asymptoteobserve.OpenCodeUsage(asymptoteobserve.OpenCodeTokens{
		Input: t.Input, Output: t.Output, Reasoning: t.Reasoning, CacheRead: t.CacheRead, CacheWrite: t.CacheWrite, Total: t.Total,
	}, t.CostUSD, true)
	if usage == nil {
		return
	}
	ev := m.base(record, "token.usage", schema.SeverityInfo, m.label()+" token usage")
	ev.GenAI = &schema.GenAIInfo{Usage: usage}
	// The assistant message is the model request: the plugin names its report of the request by
	// the same id.
	if record.MessageID != "" {
		ev.GenAI.Response = &schema.GenAIResponseInfo{ID: record.MessageID}
	}
	m.append(record, "usage", ev)
}

// applyToolCall fills the GenAI tool-call block of a tool event.
func applyToolCall(ev *schema.Event, name string, record Record) {
	call := &schema.GenAIToolCallInfo{ID: record.CallID}
	if len(record.Args) > 0 {
		call.Arguments = record.Args
	}
	if record.Output != nil && record.Type == "tool_result" {
		call.Result = record.Output
	}
	ev.GenAI = &schema.GenAIInfo{
		Operation: &schema.GenAIOperationInfo{Name: "execute_tool"},
		Tool:      &schema.GenAIToolInfo{Name: name, Call: call},
	}
}

// append names the event by the record's own identity rather than by where the record happened to
// sit in this read. Order is recomputed on every sweep and is only assigned to records that map, so
// a part that becomes mappable later -- an assistant text part still streaming in, say -- renumbers
// every record after it. With the position in the id, that renumbering renamed events the log had
// already seen, and the collector's dedup could neither recognise them nor place the completion of
// a tool call beside its invocation.
func (m *mapper) append(record Record, suffix string, ev schema.Event) {
	dedupID := fmt.Sprintf("%s:%s:%s:%s", m.ref.Kind, m.ref.ID, record.NativeID, suffix)
	ev.Event.ID = m.eventID(dedupID)
	m.out = append(m.out, MappedEvent{DedupID: dedupID, SourceOrder: record.Order, Event: ev})
}

var opencodeIDNamespace = [16]byte{
	0x7d, 0xa2, 0x3e, 0x0c, 0x5b, 0x7a, 0x4f, 0x22,
	0xa6, 0x5a, 0x31, 0xc2, 0x85, 0xf9, 0x11, 0x6e,
}

func opencodeEventID(dedupID string) string {
	return asymptoteobserve.NamespacedUUID(opencodeIDNamespace, dedupID)
}

// kiloIDNamespace is the event-id namespace for Kilo Code sessions: distinct from OpenCode's, so
// a Kilo session and an OpenCode session holding the same records never share an event id and the
// collector never mistakes one for the other.
var kiloIDNamespace = [16]byte{
	0xbb, 0xb5, 0x2e, 0xc1, 0x31, 0x09, 0x4b, 0xbe,
	0xb5, 0x8e, 0x84, 0x61, 0x13, 0x22, 0x4f, 0x0f,
}

// mergeRawFor merges fields into the event's block of raw named key: the runtime's own key
// (mapper.rawKey), so a Kilo record's fields sit under raw.kilo and an OpenCode one's under
// raw.opencode.
func mergeRawFor(existing map[string]interface{}, fields map[string]interface{}, key string) map[string]interface{} {
	return jsonmap.MergeRaw(existing, key, fields)
}
