package clinesession

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/jsonmap"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/toolclass"
)

type MappedEvent struct {
	SourceOrder int
	Event       schema.Event
}

type MapOptions struct {
	MinOrder    int
	SkipStarted bool
}

func MapTrace(ref TraceRef, records []Record, opts MapOptions) []MappedEvent {
	m := &mapper{ref: ref, opts: opts}
	if !opts.SkipStarted {
		m.emitSessionStarted()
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

func (m *mapper) consume(record Record) {
	if record.Order <= m.opts.MinOrder {
		return
	}
	switch record.Type {
	case "user_message":
		m.emitPrompt(record)
	case "agent_text":
		m.emitAgentMessage(record)
	case "agent_reasoning":
		m.emitReasoning(record)
	case "tool_call":
		m.emitToolCall(record)
	case "tool_result":
		m.emitToolResult(record)
	}
}

func (m *mapper) base(record Record, action string, severity schema.Severity, message string) schema.Event {
	ev := schema.NewEvent(schema.NewEventOptions{
		Action:   action,
		Severity: severity,
		Fidelity: schema.FidelityObserved,
		Message:  message,
		Origin:   schema.OriginLocal,
		Harness:  schema.HarnessInfo{Name: Harness, CollectionMethod: schema.CollectionMethodPoll},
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

func (m *mapper) emitSessionStarted() {
	record := Record{Order: 0, TimestampMS: m.ref.UpdatedAtUnixMS}
	ev := m.base(record, "session.started", schema.SeverityInfo, "Cline session discovered")
	ev.Raw = map[string]interface{}{"cline": map[string]interface{}{"source_path": m.ref.SourcePath, "source_kind": m.ref.Kind}}
	if m.ref.RelatedTo != "" {
		ev.Raw["cline"].(map[string]interface{})["related_to"] = m.ref.RelatedTo
	}
	m.append(record, "session.started", ev)
}

func (m *mapper) emitPrompt(record Record) {
	text := strings.TrimSpace(record.Content)
	if text == "" {
		return
	}
	ev := m.base(record, "prompt.submitted", schema.SeverityInfo, "Cline prompt submitted")
	ev.Prompt = &schema.PromptInfo{Text: text}
	ev.Content = asymptoteobserve.ContentMarker(text)
	ev.GenAI = &schema.GenAIInfo{Input: &schema.GenAIInputInfo{Messages: asymptoteobserve.TextInputMessages(text)}}
	ev.Raw = m.raw(record)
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
	ev := m.base(record, "agent.message", schema.SeverityInfo, "Cline agent message")
	ev.Content = asymptoteobserve.ContentMarker(text)
	ev.GenAI = &schema.GenAIInfo{Output: &schema.GenAIOutputInfo{Messages: asymptoteobserve.TextOutputMessages(text)}}
	applyUsage(&ev, record.Tokens)
	ev.Raw = m.raw(record)
	m.append(record, "assistant", ev)
}

func (m *mapper) emitReasoning(record Record) {
	text := strings.TrimSpace(record.Content)
	if text == "" {
		return
	}
	ev := m.base(record, "agent.reasoning", schema.SeverityInfo, "Cline agent reasoning")
	ev.Content = asymptoteobserve.ContentMarker(text)
	ev.GenAI = &schema.GenAIInfo{Output: &schema.GenAIOutputInfo{Messages: asymptoteobserve.ReasoningOutputMessages(text)}}
	applyUsage(&ev, record.Tokens)
	ev.Raw = m.raw(record)
	m.append(record, "reasoning", ev)
}

func (m *mapper) emitToolCall(record Record) {
	name := asymptoteobserve.FirstNonEmpty(record.ToolName, "unknown")
	ev := m.base(record, "tool.invoked", schema.SeverityInfo, "Cline tool invoked")
	ev.Tool = &schema.ToolInfo{Name: name}
	applyToolCall(&ev, name, record)
	applyUsage(&ev, record.Tokens)
	ev.Raw = m.raw(record)
	m.append(record, "tool.call", ev)
}

func (m *mapper) emitToolResult(record Record) {
	name := asymptoteobserve.FirstNonEmpty(record.ToolName, "unknown")
	class := toolclass.Cline.Classify(toolclass.Call{Name: name, Failed: record.Status == "error"})
	ev := m.base(record, class.Action, class.Severity, class.Message)
	ev.Tool = &schema.ToolInfo{Name: name}
	applyToolCall(&ev, name, record)
	switch {
	case class.Kind == toolclass.Command:
		applyCommand(&ev, record)
	case class.Kind.IsFile():
		applyFile(&ev, class.Kind.FileOperation(), record, m.ref.Directory)
	case class.Kind == toolclass.MCP:
		ev.MCP = class.MCP(name)
	}
	if record.Status == "error" {
		ev.Error = &schema.ErrorInfo{Type: "tool_error"}
	}
	ev.Raw = m.raw(record)
	m.append(record, "tool.result", ev)
}

func applyToolCall(ev *schema.Event, name string, record Record) {
	call := &schema.GenAIToolCallInfo{ID: record.CallID}
	if len(record.Args) > 0 {
		call.Arguments = record.Args
	}
	if record.Type == "tool_result" {
		if record.Output != nil {
			call.Result = record.Output
		} else if record.OutputText != "" {
			call.Result = record.OutputText
		}
	}
	ev.GenAI = ensureGenAI(ev.GenAI)
	ev.GenAI.Operation = &schema.GenAIOperationInfo{Name: "execute_tool"}
	ev.GenAI.Tool = &schema.GenAIToolInfo{Name: name, Call: call}
	if path := asymptoteobserve.ToolPath(record.Args, "path", "file_path", "filePath", "target_file", "targetFile"); path != "" {
		ev.Tool.Path = path
	}
	if command := asymptoteobserve.ToolCommandLine(name, record.Args); command != "" {
		ev.Tool.Command = command
	}
}

func applyCommand(ev *schema.Event, record Record) {
	command := ""
	if ev.Tool != nil {
		command = ev.Tool.Command
	}
	info := &schema.CommandInfo{Command: command}
	if out := strings.TrimSpace(record.OutputText); out != "" {
		info.Output = out
		ev.Content = asymptoteobserve.ContentMarker(out)
	}
	ev.Command = info
}

func applyFile(ev *schema.Event, operation string, record Record, root string) {
	pathValue := ""
	if ev.Tool != nil {
		pathValue = ev.Tool.Path
	}
	if pathValue == "" {
		return
	}
	pathValue = asymptoteobserve.WorkspacePath(pathValue, root)
	ev.File = &schema.FileInfo{Path: pathValue, Operation: operation, Language: jsonmap.Language(pathValue)}
	if ev.Tool != nil {
		ev.Tool.Path = pathValue
	}
}

func applyUsage(ev *schema.Event, usage *TokenUsage) {
	if usage == nil {
		return
	}
	info := asymptoteobserve.NewUsage(usage.Input, usage.Output, usage.CacheRead, usage.CacheWrite, usage.Reasoning, usage.CostUSD)
	if info == nil {
		return
	}
	ev.GenAI = ensureGenAI(ev.GenAI)
	ev.GenAI.Usage = info
}

func (m *mapper) append(record Record, suffix string, ev schema.Event) {
	ev.Event.ID = deterministicEventID(m.ref, record.Order, suffix)
	m.out = append(m.out, MappedEvent{SourceOrder: record.Order, Event: ev})
}

func (m *mapper) raw(record Record) map[string]interface{} {
	return map[string]interface{}{"cline": map[string]interface{}{
		"source_path": m.ref.SourcePath,
		"source_kind": m.ref.Kind,
		"record":      record.Raw,
	}}
}

// clineIDNamespace is the namespace Cline event ids are derived under. It is a contract: changing it
// renames every event the collector writes.
var clineIDNamespace = [16]byte{
	0x7d, 0xed, 0x89, 0x65, 0x43, 0x83, 0x34, 0x62,
	0x72, 0xa7, 0xac, 0xd8, 0x94, 0x6e, 0xc1, 0x8d,
}

// deterministicEventID names an event by the trace it was read from and its place there. It is a
// version 5 UUID, the form event.id has for every runtime. Cline events written by earlier releases
// carry the bare SHA-1 of the same coordinate instead, 40 hex digits.
func deterministicEventID(ref TraceRef, order int, suffix string) string {
	return asymptoteobserve.NamespacedUUID(clineIDNamespace, fmt.Sprintf("cline:%s:%s:%d:%s", ref.Kind, ref.ID, order, suffix))
}

func ensureGenAI(info *schema.GenAIInfo) *schema.GenAIInfo {
	if info != nil {
		return info
	}
	return &schema.GenAIInfo{}
}

func outputString(value interface{}) string {
	if text := stringValue(value); text != "" {
		return text
	}
	data, err := json.Marshal(value)
	if err != nil || len(data) == 0 || string(data) == "null" {
		return ""
	}
	return string(data)
}
