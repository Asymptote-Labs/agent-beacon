package warpsession

import (
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"io"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// QuietPeriod is how long a conversation must go unmodified before Beacon maps what the agent is
// still in the middle of writing. Warp persists a conversation while a response streams, so an
// agent output or a tool call can be written partly and rewritten in place; a request's messages
// are mapped once the server's account of the request says it finished, once a later request has
// started in the same task, or once the conversation has been quiet this long.
var QuietPeriod = 2 * time.Minute

// MapOptions configures one mapping.
type MapOptions struct {
	// Now is when the conversation was read, which the quiet period is measured from; zero is the
	// current time.
	Now time.Time
}

// MapSession converts one conversation into endpoint events.
//
// It always maps the whole conversation -- a tool result is only meaningful next to the call it
// answers, which can be in an earlier request -- and names every event by the message it was mapped
// from (see eventID), so the collector tells a new event from one already written by its id.
func MapSession(data SessionData, opts MapOptions) []MappedEvent {
	if len(data.Tasks) == 0 {
		return nil
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	m := &mapper{
		ref:      data.Ref,
		calls:    map[string]*ToolCall{},
		meta:     map[string]*RequestMetadata{},
		models:   map[string]string{},
		running:  map[string]*ToolCall{},
		finished: map[string]bool{},
		moved:    map[string]bool{},
	}
	if mod := data.Ref.ModTimeUnixMS; mod <= 0 || now.Sub(time.UnixMilli(mod)) >= QuietPeriod {
		m.quiet = true
	}
	entries := flatten(data.Tasks)
	m.index(entries)
	if len(entries) > 0 {
		m.emitStart(entries)
	}
	for _, e := range entries {
		m.consume(e)
	}
	return m.out
}

// entry is one message in reading order, with the task it belongs to.
type entry struct {
	msg  Message
	task *Task
	// root says the task is a conversation's own, not a subagent's.
	root bool
}

// flatten orders a conversation's messages for reading: each root task's messages in order, with a
// subagent's task read right after the call that started it, and any task no call names after its
// parent's messages. A task is read once even if the parent links form a cycle.
func flatten(tasks []Task) []entry {
	byID := map[string]*Task{}
	for i := range tasks {
		if tasks[i].ID != "" {
			if _, dup := byID[tasks[i].ID]; !dup {
				byID[tasks[i].ID] = &tasks[i]
			}
		}
	}
	children := map[string][]*Task{}
	for i := range tasks {
		t := &tasks[i]
		if t.ParentTaskID != "" && byID[t.ParentTaskID] != nil && t.ParentTaskID != t.ID {
			children[t.ParentTaskID] = append(children[t.ParentTaskID], t)
		}
	}
	visited := map[*Task]bool{}
	var out []entry
	var walk func(t *Task, root bool)
	walk = func(t *Task, root bool) {
		if visited[t] {
			return
		}
		visited[t] = true
		for _, msg := range t.Messages {
			out = append(out, entry{msg: msg, task: t, root: root})
			if msg.ToolCall != nil && msg.ToolCall.SubagentTaskID != "" {
				if child := byID[msg.ToolCall.SubagentTaskID]; child != nil {
					walk(child, false)
				}
			}
		}
		for _, child := range children[t.ID] {
			walk(child, false)
		}
	}
	for i := range tasks {
		t := &tasks[i]
		if t.ParentTaskID == "" || byID[t.ParentTaskID] == nil {
			walk(t, true)
		}
	}
	for i := range tasks {
		walk(&tasks[i], false)
	}
	return out
}

type mapper struct {
	ref   SessionRef
	quiet bool
	out   []MappedEvent

	calls  map[string]*ToolCall
	meta   map[string]*RequestMetadata
	models map[string]string
	// moved holds the requests a later request in the same task has followed.
	moved map[string]bool
	// running is the run_shell_command calls whose command was still running when it reported, by
	// the command id later results name; finished is the command ids already reported finished.
	running  map[string]*ToolCall
	finished map[string]bool

	promptID string
	pwd      string
	lastTime time.Time
}

func (m *mapper) index(entries []entry) {
	lastRequest := map[*Task]string{}
	for _, e := range entries {
		msg := e.msg
		if msg.ToolCall != nil && msg.ToolCall.ID != "" {
			if _, dup := m.calls[msg.ToolCall.ID]; !dup {
				m.calls[msg.ToolCall.ID] = msg.ToolCall
			}
		}
		if msg.Metadata != nil && msg.RequestID != "" {
			m.meta[msg.RequestID] = msg.Metadata
		}
		if msg.Kind == KindModelUsed && msg.RequestID != "" && msg.ModelID != "" {
			m.models[msg.RequestID] = msg.ModelID
		}
		if msg.RequestID != "" {
			if prev := lastRequest[e.task]; prev != "" && prev != msg.RequestID {
				m.moved[prev] = true
			}
			lastRequest[e.task] = msg.RequestID
		}
	}
}

// settled reports whether a message the server streams has reached its final form (see
// QuietPeriod).
func (m *mapper) settled(msg Message) bool {
	if m.quiet {
		return true
	}
	if msg.RequestID == "" {
		return false
	}
	if meta := m.meta[msg.RequestID]; meta != nil && !meta.Incomplete {
		return true
	}
	return m.moved[msg.RequestID]
}

func (m *mapper) consume(e entry) {
	msg := e.msg
	if !msg.Time.IsZero() {
		m.lastTime = msg.Time
	}
	switch msg.Kind {
	case KindUserQuery:
		m.promptID = msg.ID
		if pwd := strings.TrimSpace(msg.QueryPwd); pwd != "" {
			m.pwd = pwd
		}
		text := strings.TrimSpace(msg.Query)
		if text == "" {
			return
		}
		ev := m.base(e, "prompt.submitted", "prompt", "Warp prompt submitted")
		ev.Prompt = &schema.PromptInfo{ID: m.promptID, Text: text}
		ev.GenAI = &schema.GenAIInfo{Input: &schema.GenAIInputInfo{Messages: asymptoteobserve.TextInputMessages(text)}}
		ev.Content = asymptoteobserve.RetainedContent(text, 0)
		m.append(e, "prompt", ev)
		if info, ok := asymptoteobserve.ParseHandoffMarker(text); ok {
			link := m.base(e, "session.handoff", "session", "Session continued from a "+info.SourceHarness+" session")
			link.Handoff = &info
			m.append(e, "handoff", link)
		}
	case KindAgentOutput:
		text := strings.TrimSpace(msg.Text)
		if text == "" || !m.settled(msg) {
			return
		}
		ev := m.base(e, "agent.message", "agent", "Warp agent message")
		ev.GenAI = &schema.GenAIInfo{Output: &schema.GenAIOutputInfo{Messages: asymptoteobserve.TextOutputMessages(text)}}
		ev.Content = asymptoteobserve.RetainedContent(text, 0)
		m.append(e, "message", ev)
	case KindAgentReasoning:
		text := strings.TrimSpace(msg.Text)
		if text == "" || !m.settled(msg) {
			return
		}
		ev := m.base(e, "agent.reasoning", "agent", "Warp agent reasoning")
		ev.GenAI = &schema.GenAIInfo{Output: &schema.GenAIOutputInfo{Messages: asymptoteobserve.ReasoningOutputMessages(text)}}
		ev.Content = asymptoteobserve.RetainedContent(text, 0)
		m.append(e, "reasoning", ev)
	case KindSummarization:
		if !m.settled(msg) {
			return
		}
		ev := m.base(e, "session.compacting", "session", "Warp summarized conversation history")
		m.append(e, "compaction", ev)
	case KindToolCall:
		if msg.ToolCall == nil || msg.ToolCall.Name == "" || !m.settled(msg) {
			return
		}
		m.emitCall(e, msg.ToolCall)
	case KindToolCallResult:
		if msg.ToolResult != nil {
			m.emitResult(e, msg.ToolResult)
		}
	case KindRequestMetadata:
		// Usage and the outcome are written while the request streams too, and an event's id does
		// not change when Warp fills them in, so they wait like the rest of the request.
		if !m.settled(msg) {
			return
		}
		m.emitRequest(e, msg)
	}
}

// emitStart writes session.started at the conversation's first message. Warp writes no record of a
// conversation ending -- it can be resumed at any time -- so none is invented.
func (m *mapper) emitStart(entries []entry) {
	first := entries[0]
	ev := m.base(first, "session.started", "session", "Warp session started")
	ev.Prompt = nil
	ev.Model = ""
	detail := map[string]interface{}{}
	if title := strings.TrimSpace(m.ref.Summary.Title); title != "" {
		detail["title"] = title
	}
	if m.ref.Data.ParentConversationID != "" {
		detail["parent_conversation_id"] = m.ref.Data.ParentConversationID
	}
	if m.ref.Data.AgentName != "" {
		detail["agent_name"] = m.ref.Data.AgentName
	}
	if m.ref.Data.RunID != "" {
		detail["run_id"] = m.ref.Data.RunID
	}
	if surface := m.surface(); surface != "" {
		detail["surface"] = surface
	}
	if len(detail) > 0 {
		ev.Raw = map[string]interface{}{"warp": detail}
	}
	ev.Event.ID = warpEventID(m.ref.ID + ":session.started")
	m.out = append(m.out, MappedEvent{Event: ev})
}

// surface says which Warp client wrote the database: the agent CLI keeps its own under tui/.
func (m *mapper) surface() string {
	if m.ref.DBPath == "" {
		return ""
	}
	if filepath.Base(filepath.Dir(m.ref.DBPath)) == "tui" {
		return "cli"
	}
	return "app"
}

func (m *mapper) emitCall(e entry, call *ToolCall) {
	ev := m.base(e, "tool.invoked", "tool", "Warp tool invoked")
	m.applyTool(&ev, call)
	ev.GenAI = &schema.GenAIInfo{
		Operation: &schema.GenAIOperationInfo{Name: "execute_tool"},
		Tool:      &schema.GenAIToolInfo{Name: call.Name, Call: &schema.GenAIToolCallInfo{ID: call.ID, Arguments: argsOrNil(call.Args)}},
	}
	m.append(e, "call", ev)
}

// emitResult maps a tool result to the action the call performed. One call can touch several files,
// so a read or an edit is one event per file.
func (m *mapper) emitResult(e entry, result *ToolResult) {
	call := m.calls[result.CallID]
	if call == nil {
		call = &ToolCall{ID: result.CallID, Name: result.Name}
	}
	if result.Failure != "" {
		ev := m.base(e, "tool.failed", "tool", "Warp tool failed")
		ev.Severity = schema.SeverityHigh
		m.applyTool(&ev, call)
		ev.Error = &schema.ErrorInfo{Type: result.Failure}
		ev.GenAI = m.toolGenAI(call, result.Reason)
		m.append(e, "result", ev)
		return
	}
	switch call.Name {
	case "run_shell_command":
		m.emitShellResult(e, call, result)
	case "write_to_long_running_shell_command", "read_shell_command_output", "transfer_shell_command_control_to_user":
		if result.Finished && result.CommandID != "" {
			if origin := m.running[result.CommandID]; origin != nil && !m.finished[result.CommandID] {
				m.emitShellResult(e, origin, result)
				return
			}
		}
		m.emitTool(e, call, result)
	case "read_files":
		paths := call.Paths
		if len(paths) == 0 {
			paths = result.Files
		}
		m.emitFiles(e, call, result, "file.read", paths, nil)
	case "grep", "file_glob", "file_glob_v2", "search_codebase":
		m.emitFiles(e, call, result, "file.read", call.Paths, nil)
	case "apply_file_diffs":
		m.emitFiles(e, call, result, "", nil, call.Edits)
	case "call_mcp_tool", "read_mcp_resource":
		ev := m.base(e, "mcp.tool_invoked", "mcp", "Warp MCP tool invoked")
		m.applyTool(&ev, call)
		ev.MCP = &schema.MCPInfo{Server: call.MCPServer, Tool: call.MCPTool}
		if call.Resource != "" {
			ev.MCP.Resource = &schema.MCPResourceInfo{URI: call.Resource}
		}
		ev.GenAI = m.toolGenAI(call, result.Text)
		m.append(e, "result", ev)
	default:
		m.emitTool(e, call, result)
	}
}

func (m *mapper) emitTool(e entry, call *ToolCall, result *ToolResult) {
	ev := m.base(e, "tool.completed", "tool", "Warp tool completed")
	m.applyTool(&ev, call)
	ev.GenAI = m.toolGenAI(call, result.Text)
	m.append(e, "result", ev)
}

// emitShellResult records a shell command once it has finished. A command still running when it
// first reported is remembered by its command id and recorded when a later result reports it
// finished; one that never does is left as the tool.invoked of its call.
func (m *mapper) emitShellResult(e entry, call *ToolCall, result *ToolResult) {
	if !result.Finished {
		if result.Running && result.CommandID != "" {
			if _, seen := m.running[result.CommandID]; !seen {
				m.running[result.CommandID] = call
			}
		}
		return
	}
	if result.CommandID != "" {
		if m.finished[result.CommandID] {
			return
		}
		m.finished[result.CommandID] = true
	}
	ev := m.base(e, "command.executed", "command", "Warp command executed")
	m.applyTool(&ev, call)
	command := firstNonEmpty(result.Command, call.Command)
	ev.Tool.Command = command
	code := result.ExitCode
	ev.Command = &schema.CommandInfo{Command: command, ExitCode: &code, Output: result.Output}
	if !result.Started.IsZero() && !result.Ended.IsZero() && result.Ended.After(result.Started) {
		ev.Command.DurationMS = result.Ended.Sub(result.Started).Milliseconds()
	}
	ev.Content = asymptoteobserve.RetainedContent(result.Output, asymptoteobserve.DefaultStringLimit)
	ev.GenAI = m.toolGenAI(call, result.Output)
	m.append(e, "result", ev)
}

// emitFiles records one event per file a read or an edit touched. A read or search that names no
// file is recorded as the tool's completion.
func (m *mapper) emitFiles(e entry, call *ToolCall, result *ToolResult, action string, paths []string, edits []FileEdit) {
	if len(edits) == 0 && len(paths) == 0 {
		m.emitTool(e, call, result)
		return
	}
	if len(edits) > 0 {
		for i, edit := range edits {
			act := "file.modified"
			switch edit.Operation {
			case "create":
				act = "file.created"
			case "delete":
				act = "file.deleted"
			}
			ev := m.base(e, act, "file", "Warp file "+strings.TrimPrefix(act, "file."))
			m.applyTool(&ev, call)
			ev.Tool.Path = edit.Path
			ev.File = &schema.FileInfo{Path: edit.Path, Operation: edit.Operation, Language: language(edit.Path)}
			if edit.Diff != "" {
				var content *schema.ContentInfo
				content, ev.File.DiffHash, ev.File.DiffBytes = asymptoteobserve.RetainedDiff(edit.Diff, asymptoteobserve.DefaultStringLimit)
				ev.File.Diff = edit.Diff
				ev.Content = content
			}
			ev.GenAI = m.toolGenAI(call, nil)
			m.append(e, "result."+strconv.Itoa(i), ev)
		}
		return
	}
	for i, path := range paths {
		ev := m.base(e, action, "file", "Warp file read")
		m.applyTool(&ev, call)
		ev.Tool.Path = path
		ev.File = &schema.FileInfo{Path: path, Operation: "read", Language: language(path)}
		var output interface{}
		if i == 0 && result.Text != "" {
			output = result.Text
		}
		ev.GenAI = m.toolGenAI(call, output)
		m.append(e, "result."+strconv.Itoa(i), ev)
	}
}

// emitRequest records what the server reported about one request: the tokens each model consumed,
// and an error when the request failed.
func (m *mapper) emitRequest(e entry, msg Message) {
	meta := msg.Metadata
	if meta == nil {
		return
	}
	for _, usage := range meta.Usage {
		info := usageInfo(usage)
		if info == nil {
			continue
		}
		ev := m.base(e, "token.usage", "metric", "Warp token usage observed")
		ev.GenAI = &schema.GenAIInfo{Usage: info}
		if usage.Model != "" {
			ev.GenAI.Request = &schema.GenAIRequestInfo{Model: usage.Model}
			ev.Model = asymptoteobserve.NormalizeModelName(usage.Model)
		}
		m.append(e, "usage."+usage.Model, ev)
	}
	if meta.Outcome == 3 {
		ev := m.base(e, "session.error", "session", "Warp agent request failed")
		ev.Severity = schema.SeverityHigh
		ev.Error = &schema.ErrorInfo{Type: "request_errored"}
		m.append(e, "error", ev)
	}
}

// usageInfo is one model's usage in gen_ai.usage form. Warp reports input, output, cache read and
// cache write separately, which is the disjoint form gen_ai.usage keeps, so the counts are recorded
// as reported. cost_usd is set only from the charge Warp reported, never from its list-price
// estimate.
func usageInfo(u ModelUsage) *schema.GenAIUsageInfo {
	if u.Input == 0 && u.Output == 0 && u.CacheRead == 0 && u.CacheWrite == 0 && !u.HasCost {
		return nil
	}
	info := &schema.GenAIUsageInfo{}
	if u.Input > 0 {
		v := int64(u.Input)
		info.InputTokens = &v
	}
	if u.Output > 0 {
		v := int64(u.Output)
		info.OutputTokens = &v
	}
	if u.CacheRead > 0 {
		v := int64(u.CacheRead)
		info.CacheRead = &schema.GenAIUsageCacheReadInfo{InputTokens: &v}
	}
	if u.CacheWrite > 0 {
		v := int64(u.CacheWrite)
		info.CacheCreation = asymptoteobserve.NewCacheCreationUsage(v, nil)
	}
	if u.HasCost && u.CostCents > 0 {
		v := u.CostCents / 100
		info.CostUSD = &v
	}
	if info.InputTokens == nil && info.OutputTokens == nil && info.CacheRead == nil && info.CacheCreation == nil && info.CostUSD == nil {
		return nil
	}
	return info
}

// applyTool fills the tool block, and the command, file or MCP block a call's arguments name.
func (m *mapper) applyTool(ev *schema.Event, call *ToolCall) {
	ev.Tool = &schema.ToolInfo{Name: call.Name}
	if call.Command != "" {
		ev.Tool.Command = call.Command
	}
	if len(call.Paths) > 0 {
		ev.Tool.Path = call.Paths[0]
	}
	if call.Name == "call_mcp_tool" || call.Name == "read_mcp_resource" {
		ev.MCP = &schema.MCPInfo{Server: call.MCPServer, Tool: call.MCPTool}
	}
}

func (m *mapper) toolGenAI(call *ToolCall, result interface{}) *schema.GenAIInfo {
	info := &schema.GenAIToolCallInfo{ID: call.ID, Arguments: argsOrNil(call.Args)}
	if s, ok := result.(string); ok {
		if s != "" {
			info.Result = s
		}
	} else if result != nil {
		info.Result = result
	}
	return &schema.GenAIInfo{
		Operation: &schema.GenAIOperationInfo{Name: "execute_tool"},
		Tool:      &schema.GenAIToolInfo{Name: call.Name, Call: info},
	}
}

func argsOrNil(args map[string]interface{}) interface{} {
	if len(args) == 0 {
		return nil
	}
	return args
}

func (m *mapper) base(e entry, action, category, message string) schema.Event {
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
	ev.Timestamp = schema.FormatTimestamp(m.timeOf(e.msg))
	ev.Session = &schema.SessionInfo{ID: m.ref.ID, WorkingDirectory: firstNonEmpty(m.pwd, m.ref.WorkingDirectory)}
	if m.promptID != "" {
		ev.Prompt = &schema.PromptInfo{ID: m.promptID}
	}
	if model := m.models[e.msg.RequestID]; model != "" {
		ev.Model = asymptoteobserve.NormalizeModelName(model)
	}
	if !e.root && e.task != nil && e.task.ID != "" {
		ev.Raw = map[string]interface{}{"warp": map[string]interface{}{"task_id": e.task.ID}}
	}
	return ev
}

// timeOf is when a message happened: its own timestamp, else the last one read before it, else when
// the conversation's first prompt was submitted, else when the conversation was last modified.
func (m *mapper) timeOf(msg Message) time.Time {
	if !msg.Time.IsZero() {
		return msg.Time
	}
	if !m.lastTime.IsZero() {
		return m.lastTime
	}
	for _, q := range m.ref.Queries {
		if !q.Time.IsZero() {
			return q.Time
		}
	}
	if m.ref.ModTimeUnixMS > 0 {
		return time.UnixMilli(m.ref.ModTimeUnixMS).UTC()
	}
	return time.Now().UTC()
}

// append names an event by the message it was mapped from and records it.
func (m *mapper) append(e entry, suffix string, ev schema.Event) {
	ev.Event.ID = eventID(m.ref.ID, e.msg.ID, suffix)
	m.out = append(m.out, MappedEvent{Event: ev, MessageID: e.msg.ID, TaskID: e.task.ID})
}

// eventID names an event by the conversation, the message and which of that message's events it
// is. Warp gives every message a globally unique id that does not change when the conversation is
// rewritten around it, so the same action has the same id on every sweep.
func eventID(conversationID, messageID, suffix string) string {
	return warpEventID(conversationID + ":" + messageID + ":" + suffix)
}

func language(path string) string {
	return strings.TrimPrefix(filepath.Ext(path), ".")
}

var warpIDNamespace = [16]byte{
	0x5e, 0x1b, 0x93, 0x0a, 0x7c, 0x42, 0x4d, 0x8e,
	0xb1, 0x6f, 0x2a, 0xd4, 0x08, 0x95, 0xc3, 0x77,
}

// warpEventID is a version 5 UUID of coordinate under warpIDNamespace.
func warpEventID(coordinate string) string {
	digest := sha1.New()
	digest.Write(warpIDNamespace[:])
	io.WriteString(digest, coordinate)
	var id [16]byte
	copy(id[:], digest.Sum(nil))
	id[6] = (id[6] & 0x0f) | 0x50
	id[8] = (id[8] & 0x3f) | 0x80
	out := make([]byte, 32)
	hex.Encode(out, id[:])
	return fmt.Sprintf("%s-%s-%s-%s-%s", out[0:8], out[8:12], out[12:16], out[16:20], out[20:32])
}
