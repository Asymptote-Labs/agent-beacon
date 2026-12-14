package dshsession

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

func MapSession(ref SessionRef, records []Record, opts MapOptions) []MappedEvent {
	m := &mapper{
		ref:      ref,
		opts:     opts,
		session:  sessionMetaFromRef(ref),
		calls:    map[string]toolCall{},
		lastTime: ref.ModTimeUnixMS,
	}
	seedCut := inheritedSeedCut(records)
	for _, record := range records {
		m.consumeContext(record)
		if record.Line <= opts.MinLine {
			continue
		}
		if record.Line <= seedCut && record.Kind != "session" {
			// Inherited history: the parent session's own records, already collected under the
			// parent. Read for context only, so a fork does not re-emit them as its own activity.
			continue
		}
		m.consume(record)
	}
	return m.out
}

// inheritedSeedCut returns the line of a fork's inherited-prefix marker, or zero for a session that
// inherited nothing. A fork child copies its parent's history verbatim and closes it with one
// `session/end-seed {inherited: true}` marker; untagged `session/end-seed` markers only separate
// restored settings from live work and inherit no history. The last tagged marker is the cut.
func inheritedSeedCut(records []Record) int {
	cut := 0
	for _, record := range records {
		if record.Kind == "session/end-seed" && boolValue(record.Data["inherited"]) {
			cut = record.Line
		}
	}
	return cut
}

type mapper struct {
	ref      SessionRef
	opts     MapOptions
	session  SessionMeta
	model    string
	calls    map[string]toolCall
	out      []MappedEvent
	lastTime int64
}

type toolCall struct {
	ID        string
	Name      string
	Arguments map[string]interface{}
	Line      int
}

func sessionMetaFromRef(ref SessionRef) SessionMeta {
	if ref.Meta != nil {
		return *ref.Meta
	}
	return SessionMeta{ID: ref.ID}
}

func (m *mapper) consumeContext(record Record) {
	if record.TimeMS > 0 {
		m.lastTime = record.TimeMS
	}
	switch record.Kind {
	case "session":
		if id := jsonmap.FirstText(record.Data, "id", "sessionId", "session_id"); id != "" {
			m.session.ID = id
		}
		if cwd := jsonmap.FirstText(record.Data, "cwd", "workingDirectory", "working_directory"); cwd != "" {
			m.session.CWD = cwd
		}
		if parent := jsonmap.FirstText(record.Data, "parentSession", "parent_session", "parentSessionId"); parent != "" {
			m.session.ParentSessionID = parent
		}
	case "request/header":
		if model := requestHeaderModel(record.Data); model != "" {
			m.model = model
			m.session.Model = model
		}
	case "session/title":
		if title := jsonmap.FirstText(record.Data, "title"); title != "" {
			m.session.Title = title
		}
	case "assistant/message":
		if model := assistantModel(record.Data); model != "" {
			m.model = model
		}
	case "tool/call", "tool/code-dispatch-start", "tool/ptc-dispatch-start":
		call := parseToolCall(record)
		if call.ID != "" {
			m.calls[call.ID] = call
		}
	}
}

func (m *mapper) consume(record Record) {
	m.consumeContext(record)
	if record.SurfaceReplace {
		// A compaction rewrite of history already collected (see Record.SurfaceReplace).
		return
	}
	switch record.Kind {
	case "session":
		if !m.opts.SkipSessionStarted {
			m.emitSessionStarted(record)
		}
	case "user/message":
		m.emitPrompt(record)
	case "assistant/message":
		m.emitAssistant(record)
	case "compaction/summary":
		m.emitCompactionUsage(record)
	// run_code (programmatic tool calling) dispatches nested tool calls through the same guarded
	// pipeline; DSH logs them as tool/ptc-dispatch-start and tool/ptc-dispatch, keyed by subCallId.
	// tool/code-dispatch* is the earlier spelling.
	case "tool/call", "tool/code-dispatch-start", "tool/ptc-dispatch-start":
		m.emitToolCall(record)
	case "tool/result", "tool/code-dispatch", "tool/ptc-dispatch":
		m.emitToolResult(record)
	case "turn/end":
		m.emitTurnEnd(record)
	}
}

func (m *mapper) emitSessionStarted(record Record) {
	ev := m.base(record, "session.started", schema.SeverityInfo, "DeepSeek Harness session started")
	ev.Raw = m.rawDsh(record, map[string]interface{}{"source_path": m.ref.Path})
	m.append(record, "session.started", ev)
}

func (m *mapper) emitPrompt(record Record) {
	if !userMessageFromPerson(record.Data) {
		return
	}
	text := userMessageText(record.Data)
	if text == "" {
		return
	}
	ev := m.base(record, "prompt.submitted", schema.SeverityInfo, "DeepSeek prompt submitted")
	ev.Prompt = &schema.PromptInfo{Text: text}
	ev.Content = asymptoteobserve.ContentMarker(text)
	ev.GenAI = jsonmap.WithGenAI(ev.GenAI, func(genAI *schema.GenAIInfo) {
		genAI.Input = &schema.GenAIInputInfo{Messages: asymptoteobserve.TextInputMessages(text)}
	})
	ev.Raw = m.rawDsh(record, nil)
	m.append(record, "prompt.submitted", ev)
	if link, ok := asymptoteobserve.HandoffLink(ev, text); ok {
		m.append(record, "prompt.submitted.handoff", link)
	}
}

func (m *mapper) emitAssistant(record Record) {
	model := asymptoteobserve.FirstNonEmpty(assistantModel(record.Data), m.model, m.session.Model)
	for i, part := range assistantParts(record.Data) {
		switch part.kind {
		case "reasoning":
			ev := m.base(record, "agent.reasoning", schema.SeverityInfo, "DeepSeek assistant reasoning")
			ev.Model = model
			ev.GenAI = jsonmap.WithGenAI(ev.GenAI, func(genAI *schema.GenAIInfo) {
				genAI.Output = &schema.GenAIOutputInfo{Messages: asymptoteobserve.ReasoningOutputMessages(part.text)}
			})
			ev.Content = asymptoteobserve.ContentMarker(part.text)
			ev.Raw = m.rawDsh(record, nil)
			m.append(record, fmt.Sprintf("assistant.reasoning.%d", i), ev)
		case "text":
			ev := m.base(record, "agent.message", schema.SeverityInfo, "DeepSeek assistant message")
			ev.Model = model
			ev.GenAI = jsonmap.WithGenAI(ev.GenAI, func(genAI *schema.GenAIInfo) {
				genAI.Output = &schema.GenAIOutputInfo{Messages: asymptoteobserve.TextOutputMessages(part.text)}
			})
			ev.Content = asymptoteobserve.ContentMarker(part.text)
			ev.Raw = m.rawDsh(record, nil)
			m.append(record, fmt.Sprintf("assistant.text.%d", i), ev)
		}
	}
	m.emitUsage(record)
}

func (m *mapper) emitToolCall(record Record) {
	call := parseToolCall(record)
	if call.ID != "" {
		m.calls[call.ID] = call
	}
	if call.Name == "" {
		return
	}
	ev := m.base(record, "tool.invoked", schema.SeverityInfo, "DeepSeek tool invoked")
	ev.Tool = &schema.ToolInfo{Name: call.Name}
	applyCall(&ev, call)
	ev.Raw = m.rawDsh(record, nil)
	m.append(record, "tool.call", ev)
}

func (m *mapper) emitToolResult(record Record) {
	result := parseToolResult(record)
	call := m.calls[result.CallID]
	if result.Name != "" {
		call.Name = result.Name
	}
	if call.ID == "" {
		call.ID = result.CallID
	}
	if call.Name == "" {
		return
	}
	class := toolclass.DeepSeek.Classify(toolclass.Call{Name: call.Name, Failed: result.IsError, Args: call.Arguments})
	ev := m.base(record, class.Action, class.Severity, class.Message)
	ev.Tool = &schema.ToolInfo{Name: call.Name}
	applyCall(&ev, call)
	switch {
	case class.Kind == toolclass.Command:
		applyCommand(&ev, call, result)
	case class.Kind.IsFile():
		applyFile(&ev, call, result, class.Kind)
	case class.Kind == toolclass.MCP:
		ev.MCP = class.MCP(call.Name)
	}
	if result.IsError {
		ev.Error = &schema.ErrorInfo{Type: "tool_execution_failed"}
	}
	ev.Raw = m.rawDsh(record, map[string]interface{}{"tool_result": result.Raw})
	m.append(record, "tool.result", ev)
}

func (m *mapper) emitTurnEnd(record Record) {
	reason := childMap(record.Data, "reason")
	kind := jsonmap.FirstText(reason, "kind", "type")
	if kind != "error" && kind != "interrupted" {
		return
	}
	ev := m.base(record, "agent.error", schema.SeverityHigh, "DeepSeek turn ended with error")
	ev.Error = &schema.ErrorInfo{Type: kind}
	ev.Raw = m.rawDsh(record, nil)
	m.append(record, "turn.end."+kind, ev)
}

func (m *mapper) emitUsage(record Record) {
	usage := usageFromAssistant(record.Data)
	if usage == nil {
		return
	}
	ev := m.base(record, "token.usage", schema.SeverityInfo, "DeepSeek token usage")
	ev.GenAI = jsonmap.WithGenAI(ev.GenAI, func(genAI *schema.GenAIInfo) { genAI.Usage = usage })
	ev.Model = asymptoteobserve.FirstNonEmpty(assistantModel(record.Data), m.model, m.session.Model)
	ev.Raw = m.rawDsh(record, map[string]interface{}{"token_source": "assistant_message"})
	m.append(record, "usage", ev)
}

// emitCompactionUsage records the tokens of the model call DSH makes to summarize history. That
// call is not an assistant/message, so its usage would otherwise be missing from the session total.
func (m *mapper) emitCompactionUsage(record Record) {
	usage := usageFromAssistant(record.Data)
	if usage == nil {
		return
	}
	ev := m.base(record, "token.usage", schema.SeverityInfo, "DeepSeek compaction token usage")
	ev.GenAI = jsonmap.WithGenAI(ev.GenAI, func(genAI *schema.GenAIInfo) { genAI.Usage = usage })
	ev.Model = asymptoteobserve.FirstNonEmpty(jsonmap.FirstText(record.Data, "model"), m.model, m.session.Model)
	ev.Raw = m.rawDsh(record, map[string]interface{}{"token_source": "compaction_summary"})
	m.append(record, "usage", ev)
}

func (m *mapper) base(record Record, action string, severity schema.Severity, message string) schema.Event {
	ts := m.lastTime
	if record.TimeMS > 0 {
		ts = record.TimeMS
	}
	if ts <= 0 {
		ts = m.ref.ModTimeUnixMS
	}
	ev := schema.NewEvent(schema.NewEventOptions{
		Action:   action,
		Severity: severity,
		Harness: schema.HarnessInfo{
			Name:             Harness,
			CollectionMethod: schema.CollectionMethodPoll,
		},
		Origin:   schema.OriginLocal,
		Fidelity: schema.FidelityObserved,
		Message:  message,
	})
	if ts > 0 {
		ev.Timestamp = schema.FormatTimestamp(time.UnixMilli(ts))
	}
	ev.Session = &schema.SessionInfo{ID: asymptoteobserve.FirstNonEmpty(m.session.ID, m.ref.ID), WorkingDirectory: m.session.CWD}
	if model := asymptoteobserve.FirstNonEmpty(m.model, m.session.Model); model != "" {
		ev.Model = model
	}
	return ev
}

func (m *mapper) append(record Record, suffix string, ev schema.Event) {
	dedupID := fmt.Sprintf("%s:%s:%d:%s", m.ref.Path, asymptoteobserve.FirstNonEmpty(m.session.ID, m.ref.ID), record.Line, suffix)
	ev.Event.ID = dshEventID(dedupID)
	if m.session.ParentSessionID != "" {
		ev.Raw = jsonmap.MergeRaw(ev.Raw, "dsh", map[string]interface{}{"parent_session": m.session.ParentSessionID})
	}
	m.out = append(m.out, MappedEvent{SourceLine: record.Line, DedupID: dedupID, Event: ev})
}

type assistantPart struct {
	kind string
	text string
}

type toolResult struct {
	CallID  string
	Name    string
	Text    string
	IsError bool
	Raw     interface{}
}

func parseToolCall(record Record) toolCall {
	data := unwrap(record.Data, "call", "toolCall", "tool_call")
	args := argumentsFrom(data)
	return toolCall{
		// subCallId names a call run_code dispatched; its parentCallId is the run_code call.
		ID:        jsonmap.FirstText(data, "callId", "callID", "subCallId", "id", "tool_call_id", "tool_use_id"),
		Name:      jsonmap.FirstText(data, "name", "toolName", "tool_name"),
		Arguments: args,
		Line:      record.Line,
	}
}

func parseToolResult(record Record) toolResult {
	data := unwrap(record.Data, "result", "toolResult", "tool_result")
	// Since session format v4 a tool/result carries the model-facing ToolResultMessage under
	// `message`: the call id as `toolCallId` (and `source.callId`), the output as content blocks,
	// and the failure flag as `isError`. A failure's identity sits beside it as `error`
	// ({name, code, reason}), which is an object, not a flag.
	if msg := childMap(data, "message"); jsonmap.FirstText(msg, "toolCallId") != "" || jsonmap.FirstText(msg, "role") == "tool" {
		callID := asymptoteobserve.FirstNonEmpty(jsonmap.FirstText(msg, "toolCallId"), jsonmap.FirstText(childMap(msg, "source"), "callId"))
		isError := boolValue(msg["isError"]) || len(childMap(data, "error")) > 0
		return toolResult{CallID: callID, Name: jsonmap.FirstText(data, "name", "toolName"), Text: resultText(msg), IsError: isError, Raw: data}
	}
	callID := jsonmap.FirstText(data, "callId", "callID", "subCallId", "id", "tool_call_id", "toolUseId", "tool_use_id")
	name := jsonmap.FirstText(data, "name", "toolName", "tool_name")
	isError := boolValue(data["isError"]) || boolValue(data["is_error"]) || boolValue(data["error"])
	text := resultText(data)
	return toolResult{CallID: callID, Name: name, Text: text, IsError: isError, Raw: data}
}

func applyCall(ev *schema.Event, call toolCall) {
	ev.GenAI = jsonmap.WithGenAI(ev.GenAI, func(genAI *schema.GenAIInfo) {
		genAI.Operation = &schema.GenAIOperationInfo{Name: "execute_tool"}
		genAI.Tool = &schema.GenAIToolInfo{
			Name: call.Name,
			Call: &schema.GenAIToolCallInfo{
				ID:        call.ID,
				Arguments: call.Arguments,
			},
		}
	})
	if path := asymptoteobserve.ToolPath(call.Arguments, "path", "file_path", "target_path"); path != "" {
		ev.Tool.Path = path
	}
	if command := commandFromCall(call); command != "" {
		ev.Tool.Command = command
	}
}

func applyCommand(ev *schema.Event, call toolCall, result toolResult) {
	info := &schema.CommandInfo{Command: commandFromCall(call)}
	if result.Text != "" {
		info.Output = result.Text
		ev.Content = asymptoteobserve.ContentMarker(result.Text)
	}
	if code, ok := toolclass.DeepSeekExitCode(result.Text); ok {
		info.ExitCode = &code
	}
	ev.Command = info
}

func applyFile(ev *schema.Event, call toolCall, result toolResult, kind toolclass.Kind) {
	path := asymptoteobserve.ToolPath(call.Arguments, "file_path", "path")
	info := &schema.FileInfo{Path: path, Operation: kind.FileOperation()}
	if path != "" {
		info.Language = jsonmap.Language(path)
	}
	if text := diffFromCall(call); text != "" && kind.WritesFile() && !result.IsError {
		info.Diff = text
		ev.Content, info.DiffHash, info.DiffBytes = asymptoteobserve.DiffMarker(text)
	}
	ev.File = info
}

// diffFromCall renders the change an edit call made from its arguments, with the builders the hook
// adapter uses for the same call, so both reports of it carry one diff. str_replace_editor is the
// Anthropic text-editor shape, its `command` naming the operation; write and edit use the
// ecosystem's argument names.
func diffFromCall(call toolCall) string {
	name := strings.ToLower(strings.TrimSpace(call.Name))
	if name == "str_replace_editor" {
		operation := strings.ToLower(jsonmap.FirstText(call.Arguments, "command"))
		return diff.FromEditorCommandWrite(operation, name, call.Arguments, nil)
	}
	return diff.FromToolResponse(name, call.Arguments, nil)
}

func userMessageText(data map[string]interface{}) string {
	data = unwrap(data, "message")
	return jsonmap.Text(jsonmap.FirstPresent(data, "text", "content", "message"))
}

// userMessageFromPerson reports whether a user/message is something a person sent. DSH records
// every user-role message the model sees as user/message: the person's prompt has
// `source.kind: "user"`, while agent instructions, time and runtime snapshots, skill catalogs,
// messages relayed from other agents, job and subagent notices, goal continuations and compaction
// checkpoints each name their own producer. A message with no source predates the field and is
// read as a prompt, as before.
func userMessageFromPerson(data map[string]interface{}) bool {
	source := childMap(unwrap(data, "message"), "source")
	kind := jsonmap.FirstText(source, "kind")
	return kind == "" || kind == "user"
}

func assistantParts(data map[string]interface{}) []assistantPart {
	msg := unwrap(data, "message")
	raw := jsonmap.FirstPresent(msg, "content", "parts")
	var out []assistantPart
	switch v := raw.(type) {
	case []interface{}:
		for _, item := range v {
			m, _ := item.(map[string]interface{})
			kind := asymptoteobserve.FirstNonEmpty(jsonmap.FirstText(m, "type"), "text")
			if kind == "tool-call" || kind == "tool_call" {
				continue
			}
			text := jsonmap.Text(jsonmap.FirstPresent(m, "text", "content"))
			if text != "" {
				out = append(out, assistantPart{kind: normalizePartKind(kind), text: text})
			}
		}
	default:
		if text := jsonmap.Text(raw); text != "" {
			out = append(out, assistantPart{kind: "text", text: text})
		}
	}
	if reasoning := jsonmap.FirstText(msg, "reasoning", "reasoningText", "reasoning_content"); reasoning != "" {
		out = append([]assistantPart{{kind: "reasoning", text: reasoning}}, out...)
	}
	return out
}

func usageFromAssistant(data map[string]interface{}) *schema.GenAIUsageInfo {
	msg := unwrap(data, "message")
	u := childMap(jsonmap.FirstMap(msg, "usage"), "usage")
	if len(u) == 0 {
		u = jsonmap.FirstMap(msg, "usage")
	}
	if len(u) == 0 {
		u = jsonmap.FirstMap(data, "usage")
	}
	count := func(keys ...string) int64 {
		n, _ := jsonmap.Count(jsonmap.FirstPresent(u, keys...))
		return n
	}
	return asymptoteobserve.NewUsage(
		count("inputTokens", "input_tokens", "promptTokens"),
		count("outputTokens", "output_tokens", "completionTokens"),
		count("cacheReadTokens", "cache_read_tokens"),
		count("cacheWriteTokens", "cache_write_tokens"),
		count("reasoningTokens", "reasoning_tokens"),
		0,
	)
}

func requestHeaderModel(data map[string]interface{}) string {
	header := childMap(data, "header")
	config := childMap(header, "config")
	return jsonmap.FirstText(config, "model")
}

func assistantModel(data map[string]interface{}) string {
	msg := unwrap(data, "message")
	source := childMap(msg, "source")
	return asymptoteobserve.FirstNonEmpty(jsonmap.FirstText(source, "model"), jsonmap.FirstText(msg, "model"))
}

func (m *mapper) rawDsh(record Record, extra map[string]interface{}) map[string]interface{} {
	raw := map[string]interface{}{}
	if len(record.Raw) > 0 {
		var decoded map[string]interface{}
		if json.Unmarshal(record.Raw, &decoded) == nil {
			raw["record"] = decoded
		}
	}
	if m.session.ParentSessionID != "" {
		raw["parent_session"] = m.session.ParentSessionID
	}
	for k, v := range extra {
		raw[k] = v
	}
	return map[string]interface{}{"dsh": raw}
}

func unwrap(data map[string]interface{}, keys ...string) map[string]interface{} {
	for _, key := range keys {
		if child, ok := data[key].(map[string]interface{}); ok {
			return child
		}
	}
	return data
}

func argumentsFrom(data map[string]interface{}) map[string]interface{} {
	if args := jsonmap.FirstMap(data, "arguments", "args", "input", "tool_input"); len(args) > 0 {
		return args
	}
	// A tool/call stores `arguments` as the raw JSON string the model produced, unparsed; nested
	// run_code dispatches and older records carry an object, handled above.
	if text := jsonmap.FirstTextRaw(data, "arguments", "argumentsJson", "arguments_json"); strings.TrimSpace(text) != "" {
		var args map[string]interface{}
		if json.Unmarshal([]byte(text), &args) == nil && args != nil {
			return args
		}
		return map[string]interface{}{"value": text}
	}
	return map[string]interface{}{}
}

func resultText(data map[string]interface{}) string {
	return jsonmap.Text(jsonmap.FirstPresent(data, "text", "output", "content", "result"))
}

func childMap(data map[string]interface{}, key string) map[string]interface{} {
	child, _ := data[key].(map[string]interface{})
	if child == nil {
		return map[string]interface{}{}
	}
	return child
}

func boolValue(value interface{}) bool {
	switch v := value.(type) {
	case bool:
		return v
	case string:
		return strings.EqualFold(v, "true") || strings.EqualFold(v, "error")
	default:
		return false
	}
}

func normalizePartKind(kind string) string {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "reasoning", "thinking":
		return "reasoning"
	default:
		return "text"
	}
}

var dshIDNamespace = [16]byte{
	0x4d, 0x73, 0x68, 0x21, 0x18, 0xa5, 0x4e, 0x6f,
	0x99, 0x0a, 0xdf, 0x82, 0x33, 0x52, 0x1c, 0x0d,
}

func dshEventID(dedupID string) string {
	return asymptoteobserve.NamespacedUUID(dshIDNamespace, dedupID)
}
