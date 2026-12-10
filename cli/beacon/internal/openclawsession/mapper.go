package openclawsession

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/diff"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/jsonmap"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/toolclass"
)

type MappedEvent struct {
	DedupID     string
	SourceOrder int
	Event       schema.Event
}

type MapOptions struct {
	MinOrder int
}

func MapTrace(ref TraceRef, records []Record, opts MapOptions) []MappedEvent {
	m := &mapper{ref: ref, opts: opts}
	for _, record := range records {
		m.consume(record)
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
	case "session_started":
		m.emitSessionStarted(record)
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
	case "context_injection":
		m.emitContext(record)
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
	ev.Raw = mergeRaw(ev.Raw, map[string]any{"profile": m.ref.Profile, "source_path": m.ref.SourcePath})
	return ev
}

func (m *mapper) emitSessionStarted(record Record) {
	ev := m.base(record, "session.started", schema.SeverityInfo, "OpenClaw session started")
	ev.Raw = mergeRaw(ev.Raw, record.Raw)
	m.append(record, "session.started", ev)
}

func (m *mapper) emitPrompt(record Record) {
	text := strings.TrimSpace(record.Content)
	if text == "" {
		return
	}
	ev := m.base(record, "prompt.submitted", schema.SeverityInfo, "OpenClaw prompt submitted")
	ev.Prompt = &schema.PromptInfo{Text: text}
	ev.Content = asymptoteobserve.ContentMarker(text)
	ev.GenAI = &schema.GenAIInfo{Input: &schema.GenAIInputInfo{Messages: asymptoteobserve.TextInputMessages(text)}}
	ev.Raw = mergeRaw(ev.Raw, record.Raw)
	m.append(record, "prompt", ev)
	if link, ok := asymptoteobserve.HandoffLink(ev, text); ok {
		m.append(record, "prompt.handoff", link)
	}
}

func (m *mapper) emitAgentMessage(record Record) {
	text := strings.TrimSpace(record.Content)
	if text == "" {
		return
	}
	ev := m.base(record, "agent.message", schema.SeverityInfo, "OpenClaw agent message")
	ev.GenAI = &schema.GenAIInfo{Output: &schema.GenAIOutputInfo{Messages: asymptoteobserve.TextOutputMessages(text)}}
	ev.Content = asymptoteobserve.ContentMarker(text)
	ev.Raw = mergeRaw(ev.Raw, record.Raw)
	m.append(record, "assistant", ev)
}

func (m *mapper) emitReasoning(record Record) {
	text := strings.TrimSpace(record.Content)
	if text == "" {
		return
	}
	ev := m.base(record, "agent.reasoning", schema.SeverityInfo, "OpenClaw agent reasoning")
	ev.GenAI = &schema.GenAIInfo{Output: &schema.GenAIOutputInfo{Messages: asymptoteobserve.ReasoningOutputMessages(text)}}
	ev.Content = asymptoteobserve.ContentMarker(text)
	ev.Raw = mergeRaw(ev.Raw, record.Raw)
	m.append(record, "reasoning", ev)
}

func (m *mapper) emitToolCall(record Record) {
	name := asymptoteobserve.FirstNonEmpty(record.ToolName, "unknown")
	ev := m.base(record, "tool.invoked", schema.SeverityInfo, "OpenClaw tool invoked")
	ev.Tool = &schema.ToolInfo{Name: name}
	applyToolCall(&ev, name, record)
	ev.Raw = mergeRaw(ev.Raw, record.Raw)
	m.append(record, "tool.call", ev)
}

func (m *mapper) emitToolResult(record Record) {
	name := asymptoteobserve.FirstNonEmpty(record.ToolName, "unknown")
	class := toolclass.OpenClaw.Classify(toolclass.Call{Name: name, Failed: record.Status == "error" || record.Status == "failed" || record.Status == "failure"})
	ev := m.base(record, class.Action, class.Severity, class.Message)
	ev.Tool = &schema.ToolInfo{Name: name}
	applyToolCall(&ev, name, record)
	switch {
	case class.Kind == toolclass.Command:
		applyCommand(&ev, record)
	case class.Kind.IsFile():
		applyFile(&ev, name, record, class)
	case class.Kind == toolclass.MCP:
		ev.MCP = class.MCP(name)
	}
	if record.Status == "error" || record.Status == "failed" || record.Status == "failure" {
		ev.Error = &schema.ErrorInfo{Type: "tool_error"}
	}
	ev.Raw = mergeRaw(ev.Raw, record.Raw)
	m.append(record, "tool.result", ev)
}

func (m *mapper) emitContext(record Record) {
	ev := m.base(record, "session.context", schema.SeverityInfo, "OpenClaw runtime context injected")
	ev.Raw = mergeRaw(ev.Raw, record.Raw)
	m.append(record, "context", ev)
}

func (m *mapper) emitError(record Record) {
	ev := m.base(record, "session.error", schema.SeverityHigh, "OpenClaw session error")
	ev.Error = &schema.ErrorInfo{Type: asymptoteobserve.FirstNonEmpty(record.Content, "session_error")}
	ev.Raw = mergeRaw(ev.Raw, record.Raw)
	m.append(record, "error", ev)
}

func (m *mapper) emitUsage(record Record) {
	if record.Tokens == nil {
		return
	}
	usage := record.Tokens.genAI()
	if usage == nil {
		return
	}
	ev := m.base(record, "token.usage", schema.SeverityInfo, "OpenClaw token usage")
	ev.GenAI = &schema.GenAIInfo{Usage: usage}
	ev.Raw = mergeRaw(ev.Raw, record.Raw)
	m.append(record, "usage", ev)
}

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
	if ev.Tool == nil {
		ev.Tool = &schema.ToolInfo{Name: name}
	}
	if path := asymptoteobserve.ToolPath(record.Args, "path", "file_path", "filePath", "target", "destination"); path != "" {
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
	if out := outputString(record.Output); out != "" {
		info.Output = out
		ev.Content = asymptoteobserve.ContentMarker(out)
	}
	if code, ok := exitCode(record.Output); ok {
		info.ExitCode = &code
	}
	ev.Command = info
}

// applyFile fills a file tool's file block. A call that failed changed nothing, so it carries no
// diff.
func applyFile(ev *schema.Event, name string, record Record, class toolclass.Class) {
	path := ""
	if ev.Tool != nil {
		path = ev.Tool.Path
	}
	file := &schema.FileInfo{Path: path, Operation: class.Kind.FileOperation(), Language: jsonmap.Language(path)}
	if text := diffText(name, path, record); text != "" && !class.Failed {
		file.Diff = text
		ev.Content, file.DiffHash, file.DiffBytes = asymptoteobserve.DiffMarker(text)
	}
	ev.File = file
}

// diffText is the diff of an OpenClaw file call, built as the OpenClaw hook builds it so both
// report one diff_hash for one call: apply_patch carries its patch, edit's oldText/newText pair is
// a fragment of the file (diff.FromEditFragments), and write's whole content is a creation.
func diffText(name, path string, record Record) string {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "apply_patch":
		return jsonmap.FirstString(record.Args, "diff", "patch", "input")
	case "edit":
		return diff.FromEditFragments(path,
			jsonmap.FirstString(record.Args, "oldText", "old_string", "oldString"),
			jsonmap.FirstString(record.Args, "newText", "new_string", "newString"))
	case "write":
		return diff.FromContentChange(path, "", jsonmap.FirstString(record.Args, "content"))
	}
	return ""
}

func (m *mapper) append(record Record, suffix string, ev schema.Event) {
	dedupID := fmt.Sprintf("%s:%s:%d:%s:%s", m.ref.Profile, m.ref.ID, record.Order, record.NativeID, suffix)
	ev.Event.ID = openClawEventID(dedupID)
	m.out = append(m.out, MappedEvent{DedupID: dedupID, SourceOrder: record.Order, Event: ev})
}

var openClawIDNamespace = [16]byte{
	0xb2, 0x10, 0x5c, 0xde, 0x15, 0x31, 0x42, 0x8f,
	0x94, 0x4c, 0x70, 0xa4, 0xe1, 0x0f, 0xc8, 0x42,
}

func openClawEventID(dedupID string) string {
	return asymptoteobserve.NamespacedUUID(openClawIDNamespace, dedupID)
}

// mergeRaw merges fields into the event's openclaw block of raw.
func mergeRaw(existing map[string]any, fields map[string]any) map[string]any {
	return jsonmap.MergeRaw(existing, "openclaw", fields)
}

func outputString(value any) string {
	if s := textFromAny(value); s != "" {
		return s
	}
	if data, err := json.Marshal(value); err == nil {
		return string(data)
	}
	return ""
}

func exitCode(value any) (int, bool) {
	m, ok := value.(map[string]any)
	if !ok {
		return 0, false
	}
	for _, key := range []string{"exitCode", "exit_code", "code"} {
		switch v := m[key].(type) {
		case float64:
			return int(v), true
		case int:
			return v, true
		}
	}
	if details, ok := m["details"].(map[string]any); ok {
		return exitCode(details)
	}
	return 0, false
}

func firstNonZero(values ...int64) int64 {
	for _, value := range values {
		if value != 0 {
			return value
		}
	}
	return 0
}
