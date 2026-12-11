package piformat

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionsync"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// The record types a tool call and a tool result have been written as, at the top level of a
// transcript and inside an assistant message, across the format's versions and forks.
var toolCallKinds = map[string]bool{
	"tool_call":     true,
	"tool_use":      true,
	"function_call": true,
	"toolcall":      true,
}

var toolResultKinds = map[string]bool{
	"tool_result":          true,
	"tool_output":          true,
	"function_call_output": true,
	"toolresult":           true,
}

type MappedEvent struct {
	SourceLine int
	Event      schema.Event
}

type MapOptions struct {
	MinLine     int
	SkipStarted bool
	// SubagentOf is the session that spawned this one, recorded on every event's raw fields.
	SubagentOf string
	// Copies is the session each line a fork or branch copied was first written in (Store.copies):
	// its events are replays of that session's.
	Copies map[int]string
}

// MapSession maps a transcript's entries onto events, emitting those after opts.MinLine.
func (r Runtime) MapSession(ref SessionRef, entries []Entry, opts MapOptions) []MappedEvent {
	m := &mapper{
		rt:    r,
		ref:   ref,
		opts:  opts,
		model: asymptoteobserve.FirstNonEmpty(stringValue(ref.Header["model"]), stringValue(ref.Header["modelId"])),
		calls: map[string]toolCallState{},
	}
	m.sessionID = asymptoteobserve.FirstNonEmpty(stringValue(ref.Header["id"]), ref.ID)
	m.cwd = stringValue(ref.Header["cwd"])
	if git, ok := ref.Header["git"].(map[string]interface{}); ok {
		m.repository = stringValue(git["repoUrl"])
		m.branch = stringValue(git["branch"])
	}
	if !opts.SkipStarted {
		m.emitSessionStarted()
	}
	for i := range entries {
		m.consume(entries[i])
	}
	return m.out
}

type toolCallState struct {
	ID        string
	Name      string
	Args      map[string]interface{}
	Timestamp time.Time
}

type mapper struct {
	rt   Runtime
	ref  SessionRef
	opts MapOptions
	out  []MappedEvent

	sessionID  string
	cwd        string
	model      string
	repository string
	branch     string
	calls      map[string]toolCallState
	// origin is the session the entry being read was copied from, "" for the session's own.
	origin string
}

func (m *mapper) consume(entry Entry) {
	data := entry.Data
	typ := strings.ToLower(stringValue(data["type"]))
	timestamp := timestampValue(firstNonNil(data["timestamp"], refTimestamp(m.ref)))
	emit := entry.Line > m.opts.MinLine
	m.origin = m.opts.Copies[entry.Line]

	switch {
	case typ == "session":
		if id := stringValue(data["id"]); id != "" {
			m.sessionID = id
		}
		if cwd := stringValue(data["cwd"]); cwd != "" {
			m.cwd = cwd
		}
	case typ == "model_change":
		if model := asymptoteobserve.FirstNonEmpty(stringValue(data["modelId"]), stringValue(data["model"])); model != "" {
			m.model = model
			if emit {
				ev := m.base(timestamp, "session.context", "session", schema.SeverityInfo, m.rt.Name+" model changed")
				ev.Raw = m.raw(map[string]interface{}{"change": "model_change", "model_id": model})
				m.append(entry.Line, "model_change", ev)
			}
		}
	case typ == "compaction":
		if emit {
			ev := m.base(timestamp, "session.compacting", "session", schema.SeverityInfo, m.rt.Name+" compacted session history")
			ev.Raw = m.raw(compactionRaw(data))
			m.append(entry.Line, "compaction", ev)
		}
	case typ == "custom":
		if emit {
			m.consumeCustom(entry.Line, data, timestamp)
		}
	case typ == "custom_message":
		if emit {
			ev := m.base(timestamp, "agent.message", "session", schema.SeverityInfo, m.rt.Name+" custom message")
			ev.Raw = m.raw(map[string]interface{}{"custom_message": data})
			m.append(entry.Line, "custom_message", ev)
		}
	case typ == "message":
		message, _ := data["message"].(map[string]interface{})
		if message == nil {
			return
		}
		m.consumeMessage(entry.Line, message, timestamp, emit)
	case toolCallKinds[typ]:
		state := m.toolCallFrom(entry.Line, 0, data, timestamp)
		m.calls[state.ID] = state
		if emit {
			ev := m.base(timestamp, "tool.invoked", "tool", schema.SeverityInfo, m.rt.Name+" tool invoked")
			m.applyToolCall(&ev, state.dispatched())
			m.append(entry.Line, "tool_call", ev)
		}
	case toolResultKinds[typ]:
		if emit {
			callID := asymptoteobserve.FirstNonEmpty(stringValue(data["toolCallId"]), stringValue(data["callId"]), stringValue(data["id"]), fmt.Sprintf("line-%d", entry.Line))
			m.emitToolResult(entry.Line, timestamp, callID, data)
		}
	case typ == "error":
		if emit {
			m.emitError(entry.Line, timestamp, data)
		}
	}
}

// consumeCustom maps the custom entries an extension or the runtime writes that are activity: Pi's
// skill loads, and Prime Agent's refinement state. Every other custom entry is an extension's own
// bookkeeping.
func (m *mapper) consumeCustom(line int, data map[string]interface{}, timestamp time.Time) {
	customType := stringValue(data["customType"])
	switch customType {
	case "context:skill_loaded":
		payload, _ := data["data"].(map[string]interface{})
		name := stringValue(payload["name"])
		if name == "" {
			return
		}
		path := stringValue(payload["path"])
		callID := asymptoteobserve.FirstNonEmpty(stringValue(data["id"]), fmt.Sprintf("line-%d-skill", line))
		args := map[string]interface{}{"name": name, "source_format": "pi-skill-loaded"}
		if path != "" {
			args["path"] = path
		}
		state := toolCallState{ID: callID, Name: "skill", Args: args, Timestamp: timestamp}
		call := m.base(timestamp, "tool.invoked", "tool", schema.SeverityInfo, m.rt.Name+" skill loaded")
		m.applyToolCall(&call, state)
		m.append(line, "skill.loaded.call", call)

		result := m.base(timestamp, "tool.completed", "tool", schema.SeverityInfo, m.rt.Name+" skill load completed")
		m.applyToolCall(&result, state)
		result.Raw = m.raw(map[string]interface{}{"custom_type": customType, "data": data["data"]})
		m.append(line, "skill.loaded.result", result)
	case "prime-agent.refinement":
		ev := m.base(timestamp, "session.context", "session", schema.SeverityInfo, m.rt.Name+" refinement state updated")
		ev.Raw = m.raw(map[string]interface{}{"custom_type": customType, "data": data["data"]})
		m.append(line, "refinement", ev)
	}
}

func (m *mapper) consumeMessage(line int, message map[string]interface{}, fallback time.Time, emit bool) {
	role := strings.ToLower(stringValue(message["role"]))
	timestamp := timestampValue(firstNonNil(message["timestamp"], fallback))
	switch role {
	case "user":
		for i, text := range texts(message["content"]) {
			if emit {
				m.emitPrompt(line, i, timestamp, text)
			}
		}
	case "assistant":
		if model := asymptoteobserve.FirstNonEmpty(stringValue(message["model"]), stringValue(message["modelId"])); model != "" {
			m.model = model
		}
		content, _ := message["content"].([]interface{})
		for i, part := range content {
			m.consumeAssistantPart(line, i, timestamp, part, emit)
		}
		if emit {
			m.emitUsage(line, timestamp, message)
		}
	case "toolresult", "tool_result", "tool":
		callID := asymptoteobserve.FirstNonEmpty(stringValue(message["toolCallId"]), stringValue(message["callId"]), fmt.Sprintf("line-%d", line))
		if emit {
			m.emitToolResult(line, timestamp, callID, message)
		}
	case "bashexecution":
		if emit {
			m.emitBashExecution(line, timestamp, message)
		}
	case "error":
		if emit {
			m.emitError(line, timestamp, message)
		}
	}
}

func (m *mapper) consumeAssistantPart(line, index int, timestamp time.Time, part interface{}, emit bool) {
	item, _ := part.(map[string]interface{})
	if item == nil {
		return
	}
	kind := strings.ToLower(stringValue(item["type"]))
	switch {
	case kind == "thinking":
		text := asymptoteobserve.FirstNonEmpty(stringValue(item["thinking"]), stringValue(item["text"]), stringValue(item["content"]))
		if emit && text != "" {
			ev := m.base(timestamp, "agent.reasoning", "reasoning", schema.SeverityInfo, m.rt.Name+" reasoning")
			ev.GenAI = ensureGenAI(ev.GenAI)
			ev.GenAI.Output = &schema.GenAIOutputInfo{Messages: []interface{}{map[string]interface{}{
				"role":  "assistant",
				"parts": []interface{}{map[string]interface{}{"type": "reasoning", "content": text}},
			}}}
			ev.Content = asymptoteobserve.RetainedContent(text, asymptoteobserve.DefaultStringLimit)
			m.append(line, fmt.Sprintf("assistant.%d.thinking", index), ev)
		}
	case kind == "text":
		text := asymptoteobserve.FirstNonEmpty(stringValue(item["text"]), stringValue(item["content"]))
		if emit && text != "" {
			ev := m.base(timestamp, "agent.message", "session", schema.SeverityInfo, m.rt.Name+" agent message")
			ev.GenAI = ensureGenAI(ev.GenAI)
			ev.GenAI.Output = &schema.GenAIOutputInfo{Messages: asymptoteobserve.TextOutputMessages(text)}
			ev.Content = asymptoteobserve.RetainedContent(text, asymptoteobserve.DefaultStringLimit)
			m.append(line, fmt.Sprintf("assistant.%d.text", index), ev)
		}
	case toolCallKinds[kind]:
		state := m.toolCallFrom(line, index, item, timestamp)
		m.calls[state.ID] = state
		if emit {
			ev := m.base(timestamp, "tool.invoked", "tool", schema.SeverityInfo, m.rt.Name+" tool invoked")
			m.applyToolCall(&ev, state.dispatched())
			m.append(line, fmt.Sprintf("assistant.%d.tool_call", index), ev)
		}
	case toolResultKinds[kind]:
		callID := asymptoteobserve.FirstNonEmpty(stringValue(item["callId"]), stringValue(item["toolCallId"]), stringValue(item["id"]), fmt.Sprintf("line-%d-call-%d", line, index))
		if emit {
			m.emitToolResult(line, timestamp, callID, item)
		}
	}
}

func (m *mapper) toolCallFrom(line, index int, item map[string]interface{}, timestamp time.Time) toolCallState {
	nested := firstMap(item["toolCall"], item["functionCall"])
	callID := asymptoteobserve.FirstNonEmpty(
		stringValue(item["callId"]),
		stringValue(item["toolCallId"]),
		stringValue(nested["callId"]),
		stringValue(nested["id"]),
		stringValue(item["id"]),
		fmt.Sprintf("line-%d-call-%d", line, index),
	)
	name := asymptoteobserve.FirstNonEmpty(
		stringValue(item["name"]),
		stringValue(item["toolName"]),
		stringValue(nested["name"]),
		stringValue(nested["toolName"]),
		"unknown",
	)
	args := parseArgs(firstNonNil(item["args"], item["input"], item["arguments"], nested["args"], nested["input"], nested["arguments"]))
	return toolCallState{ID: callID, Name: name, Args: args, Timestamp: timestamp}
}

func (m *mapper) emitSessionStarted() {
	ts := timestampValue(firstNonNil(m.ref.Header["timestamp"], refTimestamp(m.ref)))
	ev := m.base(ts, "session.started", "session", schema.SeverityInfo, m.rt.Name+" session started")
	raw := map[string]interface{}{"source_path": m.ref.Path}
	if m.ref.Kind != "" {
		raw["source_kind"] = m.ref.Kind
	}
	if parent := stringValue(m.ref.Header["parentSession"]); parent != "" {
		raw["parent_session"] = parent
	}
	ev.Raw = m.raw(raw)
	m.append(0, "session.started", ev)
}

func (m *mapper) emitPrompt(line, index int, timestamp time.Time, text string) {
	ev := m.base(timestamp, "prompt.submitted", "prompt", schema.SeverityInfo, m.rt.Name+" prompt submitted")
	ev.Prompt = &schema.PromptInfo{Text: text}
	ev.Content = asymptoteobserve.RetainedContent(text, asymptoteobserve.DefaultStringLimit)
	ev.GenAI = ensureGenAI(ev.GenAI)
	ev.GenAI.Input = &schema.GenAIInputInfo{Messages: asymptoteobserve.TextInputMessages(text)}
	m.append(line, fmt.Sprintf("user.%d", index), ev)
	if info, ok := asymptoteobserve.ParseHandoffMarker(text); ok {
		link := m.base(timestamp, "session.handoff", "session", schema.SeverityInfo, "Session continued from a "+info.SourceHarness+" session")
		link.Handoff = &info
		m.append(line, fmt.Sprintf("user.%d.handoff", index), link)
	}
}

// emitToolResult records a finished call as asymptoteobserve.ClassifyPiToolResult decides, the
// rule the live hook applies to the same call, so the two records agree and merge.
func (m *mapper) emitToolResult(line int, timestamp time.Time, callID string, message map[string]interface{}) {
	state := m.calls[callID]
	if state.ID == "" {
		state = toolCallState{
			ID:   callID,
			Name: asymptoteobserve.FirstNonEmpty(stringValue(message["toolName"]), stringValue(message["name"]), "unknown"),
			Args: parseArgs(firstNonNil(message["args"], message["input"], message["arguments"])),
		}
	}
	details := childMap(message["details"])
	if device, ok := asymptoteobserve.OMPDeviceCall(state.Name, state.Args, details); ok {
		state.Name, state.Args, details = device.Name, device.Args, childMap(device.Details)
	}
	output := extractTextContent(firstNonNil(message["output"], message["result"], message["content"], childMap(message["toolResult"])["output"]))
	outcome := asymptoteobserve.ClassifyPiToolResult(asymptoteobserve.PiToolResult{
		Name:     state.Name,
		Args:     state.Args,
		Details:  details,
		Result:   message,
		FilePath: filePath(state.Args),
	})
	ev := m.base(timestamp, outcome.Action, outcome.Category, outcome.Severity, m.rt.Name+" tool result")
	if outcome.Failed {
		ev.Error = &schema.ErrorInfo{Type: "tool_error"}
	}
	m.applyToolCall(&ev, state)
	if mcp := mcpInfo(outcome.MCPServer, outcome.MCPTool, outcome.MCPResourceURI); mcp != nil {
		ev.MCP = mcp
	}
	switch outcome.Category {
	case "command":
		ev.Command = &schema.CommandInfo{Command: asymptoteobserve.PiToolCommand(state.Name, state.Args)}
	case "file":
		m.applyFileResult(&ev, state.Name, message)
	}
	if output != "" {
		if ev.Command != nil {
			ev.Command.Output = output
		}
		if ev.Content == nil {
			ev.Content = asymptoteobserve.RetainedContent(output, asymptoteobserve.DefaultStringLimit)
		}
	}
	raw := map[string]interface{}{"tool_result": message}
	if isPython(state.Name) {
		raw["python"] = true
	}
	ev.Raw = m.raw(raw)
	m.append(line, "tool_result", ev)

	for i, attachment := range attachments(message) {
		fileEvent := m.base(timestamp, "file.read", "file", schema.SeverityInfo, m.rt.Name+" context attachment")
		fileEvent.File = &schema.FileInfo{Path: attachment.path, Operation: "read", Language: strings.TrimPrefix(filepath.Ext(attachment.path), ".")}
		fileEvent.Raw = m.raw(map[string]interface{}{"attachment_mime_type": attachment.mimeType, "tool_call_id": callID})
		m.append(line, fmt.Sprintf("attachment.%d", i), fileEvent)
	}
}

func (m *mapper) emitBashExecution(line int, timestamp time.Time, message map[string]interface{}) {
	command := stringValue(message["command"])
	if command == "" {
		return
	}
	callID := fmt.Sprintf("line-%d-bash", line)
	state := toolCallState{ID: callID, Name: "bash", Args: map[string]interface{}{"command": command}, Timestamp: timestamp}
	output := extractTextContent(message["output"])
	ev := m.base(timestamp, "command.executed", "command", schema.SeverityInfo, m.rt.Name+" bash command executed")
	m.applyToolCall(&ev, state)
	ev.Command = &schema.CommandInfo{Command: command, Output: output}
	if exitCode, ok := intValue(message["exitCode"]); ok {
		ev.Command.ExitCode = &exitCode
	}
	if boolValue(message["cancelled"]) || (ev.Command.ExitCode != nil && *ev.Command.ExitCode != 0) {
		ev.Error = &schema.ErrorInfo{Type: "command_failed"}
	}
	if output != "" {
		ev.Content = asymptoteobserve.RetainedContent(output, asymptoteobserve.DefaultStringLimit)
	}
	ev.Raw = m.raw(map[string]interface{}{"bash_execution": message})
	m.append(line, "bash_execution", ev)
}

func (m *mapper) emitError(line int, timestamp time.Time, data map[string]interface{}) {
	text := asymptoteobserve.FirstNonEmpty(stringValue(data["errorMessage"]), stringValue(data["message"]), strings.Join(texts(data["content"]), "\n"), "Unknown error")
	ev := m.base(timestamp, "agent.error", "session", schema.SeverityHigh, m.rt.Name+" error")
	ev.Error = &schema.ErrorInfo{Type: "runtime_error"}
	ev.Content = asymptoteobserve.RetainedContent(text, asymptoteobserve.DefaultStringLimit)
	ev.Raw = m.raw(map[string]interface{}{"error_message": text})
	m.append(line, "error", ev)
}

// emitUsage records what one assistant message's model request used, as a token.usage of its own
// named by the provider's responseId, which the extension's message_end carries too: one request,
// whichever path reported it, and the same request in a fork's copy.
func (m *mapper) emitUsage(line int, timestamp time.Time, message map[string]interface{}) {
	usage := asymptoteobserve.PiUsage(childMap(message["usage"]))
	if usage == nil {
		return
	}
	ev := m.base(timestamp, "token.usage", "metric", schema.SeverityInfo, m.rt.Name+" token usage")
	ev.GenAI = ensureGenAI(ev.GenAI)
	ev.GenAI.Usage = usage
	if id := stringValue(message["responseId"]); id != "" {
		ev.GenAI.Response = &schema.GenAIResponseInfo{ID: id, Model: m.model}
	}
	m.append(line, "usage", ev)
}

// applyToolCall records what a call was asked to do: the tool, the command bash or ipython ran,
// the path it was given, and the MCP server and tool its name names. Only bash and ipython have a
// command, as in asymptoteobserve.ClassifyPiToolResult: a custom tool's `command` argument means
// whatever its author decided.
func (m *mapper) applyToolCall(ev *schema.Event, call toolCallState) {
	ev.Tool = &schema.ToolInfo{Name: call.Name}
	if command := asymptoteobserve.PiToolCommand(call.Name, call.Args); command != "" {
		ev.Tool.Command = command
		ev.Command = &schema.CommandInfo{Command: command}
		ev.Content = asymptoteobserve.RetainedContent(command, asymptoteobserve.DefaultStringLimit)
	}
	uri := asymptoteobserve.PiMCPResourceURI(call.Name, call.Args)
	if path := toolPath(call.Args); path != "" {
		ev.Tool.Path = path
		// A `read mcp://<uri>` reads an MCP resource, not a file, and neither does any other URI
		// but `file://`.
		if file := filePath(call.Args); file != "" && uri == "" {
			ev.File = &schema.FileInfo{Path: file, Operation: asymptoteobserve.PiFileOperation(call.Name), Language: strings.TrimPrefix(filepath.Ext(file), ".")}
		}
	}
	server, tool, _ := asymptoteobserve.PiMCPServerTool(call.Name, nil)
	ev.MCP = mcpInfo(server, tool, uri)
	if isPython(call.Name) {
		ev.Raw = m.raw(map[string]interface{}{"python": true})
	}
	ev.GenAI = ensureGenAI(ev.GenAI)
	ev.GenAI.Operation = &schema.GenAIOperationInfo{Name: "execute_tool"}
	ev.GenAI.Tool = &schema.GenAIToolInfo{Name: call.Name, Call: &schema.GenAIToolCallInfo{ID: call.ID, Arguments: call.Args}}
}

func (m *mapper) applyFileResult(ev *schema.Event, name string, message map[string]interface{}) {
	if ev.File == nil {
		ev.File = &schema.FileInfo{Operation: asymptoteobserve.PiFileOperation(name)}
	}
	details := childMap(message["details"])
	diff := asymptoteobserve.FirstNonEmpty(stringValue(details["patch"]), stringValue(details["diff"]))
	if diff != "" {
		ev.File.Diff = diff
		ev.Content, ev.File.DiffHash, ev.File.DiffBytes = asymptoteobserve.RetainedDiff(diff, asymptoteobserve.DefaultStringLimit)
	}
}

// mcpInfo is the MCP block for a call that reached a named server and tool, or read a resource,
// and nil for one that did neither.
func mcpInfo(server, tool, resourceURI string) *schema.MCPInfo {
	if server == "" && tool == "" && resourceURI == "" {
		return nil
	}
	info := &schema.MCPInfo{Server: server, Tool: tool}
	if resourceURI != "" {
		info.Method = &schema.MCPMethodInfo{Name: "resources/read"}
		info.Resource = &schema.MCPResourceInfo{URI: resourceURI}
	}
	return info
}

func (m *mapper) base(timestamp time.Time, action, category string, severity schema.Severity, message string) schema.Event {
	ev := schema.NewEvent(schema.NewEventOptions{
		Action:   action,
		Category: category,
		Severity: severity,
		Fidelity: schema.FidelityObserved,
		Message:  message,
		Origin:   schema.OriginLocal,
		Harness: schema.HarnessInfo{
			Name:             m.rt.Harness,
			CollectionMethod: schema.CollectionMethodPoll,
		},
	})
	ev.Timestamp = schema.FormatTimestamp(timestamp)
	ev.Session = &schema.SessionInfo{ID: m.sessionID, WorkingDirectory: m.cwd}
	if m.model != "" {
		ev.Model = asymptoteobserve.NormalizeModelName(m.model)
	}
	if m.repository != "" {
		ev.Repository = m.repository
	}
	if m.branch != "" {
		ev.Branch = m.branch
	}
	return ev
}

func (m *mapper) raw(fields map[string]interface{}) map[string]interface{} {
	if fields == nil {
		fields = map[string]interface{}{}
	}
	if m.ref.Path != "" {
		fields["source_path"] = m.ref.Path
	}
	if m.opts.SubagentOf != "" {
		fields["parent_session"] = m.opts.SubagentOf
	}
	return map[string]interface{}{m.rt.RawKey: fields}
}

// append names the event by its place in the session -- never by the transcript's path, so a
// store that moves keeps its ids -- marks it a replay when its entry is a copy, and adds it to the
// output.
func (m *mapper) append(line int, suffix string, ev schema.Event) {
	if line > 0 {
		asymptoteobserve.StampReplay(&ev, m.origin)
	}
	ev.Event.ID = asymptoteobserve.NamespacedUUID(m.rt.IDNamespace, sessionsync.EventCoordinate(m.sessionID, line, suffix))
	m.out = append(m.out, MappedEvent{SourceLine: line, Event: ev})
}

func toolPath(args map[string]interface{}) string {
	return stringArg(args, "path", "file_path", "target_path")
}

// filePath is the filesystem path a call's target names, or "" when the target is a URI that is
// not a file -- the rule the live hook applies (asymptoteobserve.PiFilePath).
func filePath(args map[string]interface{}) string {
	return asymptoteobserve.PiFilePath(toolPath(args), runtime.GOOS)
}

// dispatched is the call a tool_call names, with an Oh My Pi `write xd://<tool>` resolved into the
// device call it carries (asymptoteobserve.OMPDeviceCall), as the hook records it. The state kept
// for the call stays the write, so the result resolves it again with the details it reports.
func (s toolCallState) dispatched() toolCallState {
	if device, ok := asymptoteobserve.OMPDeviceCall(s.Name, s.Args, nil); ok {
		s.Name, s.Args = device.Name, device.Args
	}
	return s
}

// isPython reports whether a tool is Prime Agent's ipython, whose code is recorded as a command
// and marked as Python so a reader does not take it for a shell line.
func isPython(name string) bool {
	return strings.EqualFold(name, "ipython")
}

type attachment struct {
	path     string
	mimeType string
}

// attachments are the files a tool result put into the model's context, as Prime Agent reports
// them in its details.
func attachments(message map[string]interface{}) []attachment {
	raw, _ := childMap(message["details"])["attachments"].([]interface{})
	var out []attachment
	for _, item := range raw {
		m, _ := item.(map[string]interface{})
		path := stringValue(m["path"])
		if path == "" {
			continue
		}
		out = append(out, attachment{path: path, mimeType: stringValue(m["mimeType"])})
	}
	return out
}

func ensureGenAI(genAI *schema.GenAIInfo) *schema.GenAIInfo {
	if genAI == nil {
		return &schema.GenAIInfo{}
	}
	return genAI
}

func compactionRaw(data map[string]interface{}) map[string]interface{} {
	out := map[string]interface{}{"source_event_type": "compaction"}
	for _, key := range []string{"summary", "firstKeptEntryId", "tokensBefore", "details", "fromHook"} {
		if value, ok := data[key]; ok {
			out[key] = value
		}
	}
	return out
}

func texts(value interface{}) []string {
	switch v := value.(type) {
	case string:
		if strings.TrimSpace(v) == "" {
			return nil
		}
		return []string{v}
	case []interface{}:
		var out []string
		for _, item := range v {
			if s, ok := item.(string); ok {
				if strings.TrimSpace(s) != "" {
					out = append(out, s)
				}
				continue
			}
			m, _ := item.(map[string]interface{})
			if text := asymptoteobserve.FirstNonEmpty(stringValue(m["text"]), stringValue(m["content"]), stringValue(m["output"])); text != "" {
				out = append(out, text)
			}
		}
		return out
	default:
		return nil
	}
}

func extractTextContent(value interface{}) string {
	if value == nil {
		return ""
	}
	if text := strings.Join(texts(value), "\n"); text != "" {
		return text
	}
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return fmt.Sprint(value)
	}
	if string(data) == "null" {
		return ""
	}
	return string(data)
}

func childMap(value interface{}) map[string]interface{} {
	m, _ := value.(map[string]interface{})
	if m == nil {
		return map[string]interface{}{}
	}
	return m
}

func firstMap(values ...interface{}) map[string]interface{} {
	for _, value := range values {
		if m := childMap(value); len(m) > 0 {
			return m
		}
	}
	return map[string]interface{}{}
}

func parseArgs(value interface{}) map[string]interface{} {
	if m := childMap(value); len(m) > 0 {
		return m
	}
	if text := stringValue(value); text != "" {
		var out map[string]interface{}
		if err := json.Unmarshal([]byte(text), &out); err == nil && out != nil {
			return out
		}
		return map[string]interface{}{"raw": text}
	}
	if value == nil {
		return map[string]interface{}{}
	}
	return map[string]interface{}{"raw": value}
}

func stringArg(args map[string]interface{}, keys ...string) string {
	for _, key := range keys {
		if value := stringValue(args[key]); value != "" {
			return value
		}
	}
	return ""
}

func firstNonNil(values ...interface{}) interface{} {
	for _, value := range values {
		if value != nil {
			return value
		}
	}
	return nil
}

func stringValue(value interface{}) string {
	text, _ := value.(string)
	return strings.TrimSpace(text)
}

func boolValue(value interface{}) bool {
	v, _ := value.(bool)
	return v
}

func intValue(value interface{}) (int, bool) {
	switch v := value.(type) {
	case int:
		return v, true
	case int64:
		return int(v), true
	case float64:
		return int(v), true
	default:
		return 0, false
	}
}

func timestampValue(value interface{}) time.Time {
	switch v := value.(type) {
	case time.Time:
		return v
	case float64:
		if v > 1_000_000_000_000 {
			return time.UnixMilli(int64(v)).UTC()
		}
		return time.Unix(int64(v), 0).UTC()
	case int64:
		if v > 1_000_000_000_000 {
			return time.UnixMilli(v).UTC()
		}
		return time.Unix(v, 0).UTC()
	case string:
		if n, ok := floatValueFromString(v); ok {
			if n > 1_000_000_000_000 {
				return time.UnixMilli(int64(n)).UTC()
			}
			return time.Unix(int64(n), 0).UTC()
		}
		if t, err := time.Parse(time.RFC3339Nano, v); err == nil {
			return t.UTC()
		}
		if t, err := schema.ParseTimestamp(v); err == nil {
			return t.UTC()
		}
	}
	return time.Now().UTC()
}

// floatValueFromString reads a timestamp written as a number in a string. The whole string must be
// the number: a scan that stops at the first character it cannot read took an RFC 3339 time's year
// for a count of seconds, and dated the event 1970.
func floatValueFromString(value string) (float64, bool) {
	out, err := strconv.ParseFloat(strings.TrimSpace(value), 64)
	return out, err == nil
}

func refTimestamp(ref SessionRef) time.Time {
	if ref.ModTimeMS > 0 {
		return time.UnixMilli(ref.ModTimeMS).UTC()
	}
	return time.Now().UTC()
}
