package opencodesession

import (
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

const Harness = "opencode"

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
		return eventIDWithNamespace(dedupID, kiloIDNamespace)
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

func (m *mapper) base(record Record, action, category string, severity schema.Severity, message string) schema.Event {
	ev := schema.NewEvent(schema.NewEventOptions{
		Action:   action,
		Category: category,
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
	ev := m.base(record, "prompt.submitted", "prompt", schema.SeverityInfo, m.label()+" prompt submitted")
	ev.Prompt = &schema.PromptInfo{ID: record.MessageID, Text: text}
	ev.Content = asymptoteobserve.RetainedContent(text, asymptoteobserve.DefaultStringLimit)
	ev.GenAI = &schema.GenAIInfo{Input: &schema.GenAIInputInfo{Messages: asymptoteobserve.TextInputMessages(text)}}
	m.append(record, "prompt", ev)
	if info, ok := asymptoteobserve.ParseHandoffMarker(text); ok {
		link := m.base(record, "session.handoff", "session", schema.SeverityInfo, "Session continued from a "+info.SourceHarness+" session")
		link.Handoff = &info
		m.append(record, "handoff", link)
	}
}

func (m *mapper) emitAgentMessage(record Record) {
	text := strings.TrimSpace(record.Content)
	if text == "" {
		return
	}
	ev := m.base(record, "agent.message", "session", schema.SeverityInfo, m.label()+" agent message")
	ev.GenAI = &schema.GenAIInfo{Output: &schema.GenAIOutputInfo{Messages: asymptoteobserve.TextOutputMessages(text)}}
	ev.Content = asymptoteobserve.RetainedContent(text, asymptoteobserve.DefaultRawStringLimit)
	m.append(record, "assistant", ev)
}

func (m *mapper) emitReasoning(record Record) {
	text := strings.TrimSpace(record.Content)
	if text == "" {
		return
	}
	ev := m.base(record, "agent.reasoning", "session", schema.SeverityInfo, m.label()+" agent reasoning")
	ev.GenAI = &schema.GenAIInfo{Output: &schema.GenAIOutputInfo{Messages: []interface{}{map[string]interface{}{
		"role": "assistant",
		"parts": []interface{}{map[string]interface{}{
			"type":    "reasoning",
			"content": text,
		}},
	}}}}
	ev.Content = asymptoteobserve.RetainedContent(text, asymptoteobserve.DefaultRawStringLimit)
	m.append(record, "reasoning", ev)
}

func (m *mapper) emitToolCall(record Record) {
	name := firstNonEmpty(record.ToolName, "unknown")
	ev := m.base(record, "tool.invoked", "tool", schema.SeverityInfo, m.label()+" tool invoked")
	ev.Tool = &schema.ToolInfo{Name: name}
	applyToolCall(&ev, name, record)
	ev.Raw = mergeRawFor(ev.Raw, record.Raw, m.rawKey())
	m.append(record, "tool.call", ev)
}

func (m *mapper) emitToolResult(record Record) {
	name := firstNonEmpty(record.ToolName, "unknown")
	action, category, severity, message := m.classifyTool(name, record)
	ev := m.base(record, action, category, severity, message)
	ev.Tool = &schema.ToolInfo{Name: name}
	applyToolCall(&ev, name, record)
	switch category {
	case "command":
		applyCommand(&ev, record)
	case "file":
		applyFile(&ev, name, record)
	case "mcp":
		ev.MCP = &schema.MCPInfo{Tool: name}
	}
	if record.Status == "error" {
		ev.Error = &schema.ErrorInfo{Type: "tool_error"}
	}
	ev.Raw = mergeRawFor(ev.Raw, record.Raw, m.rawKey())
	m.append(record, "tool.result", ev)
}

func (m *mapper) emitCompaction(record Record) {
	ev := m.base(record, "session.compacting", "session", schema.SeverityInfo, m.label()+" compacted session history")
	ev.Raw = mergeRawFor(ev.Raw, record.Raw, m.rawKey())
	m.append(record, "compaction", ev)
}

func (m *mapper) emitError(record Record) {
	ev := m.base(record, "session.error", "session", schema.SeverityHigh, m.label()+" session error")
	ev.Error = &schema.ErrorInfo{Type: firstNonEmpty(record.Content, "session_error")}
	ev.Raw = mergeRawFor(ev.Raw, record.Raw, m.rawKey())
	m.append(record, "error", ev)
}

func (m *mapper) emitUsage(record Record) {
	if record.Tokens == nil {
		return
	}
	usage := &schema.GenAIUsageInfo{}
	if record.Tokens.Input > 0 {
		value := record.Tokens.Input
		usage.InputTokens = &value
	}
	if value := record.Tokens.outputTokens(); value > 0 {
		usage.OutputTokens = &value
	}
	if record.Tokens.Reasoning > 0 {
		value := record.Tokens.Reasoning
		usage.Reasoning = &schema.GenAIUsageReasoningInfo{OutputTokens: &value}
	}
	if record.Tokens.CacheRead > 0 {
		value := record.Tokens.CacheRead
		usage.CacheRead = &schema.GenAIUsageCacheReadInfo{InputTokens: &value}
	}
	if record.Tokens.CacheWrite > 0 {
		value := record.Tokens.CacheWrite
		usage.CacheCreation = &schema.GenAIUsageCacheCreationInfo{InputTokens: &value}
	}
	if record.Tokens.CostUSD > 0 {
		value := record.Tokens.CostUSD
		usage.CostUSD = &value
	}
	if usage.InputTokens == nil && usage.OutputTokens == nil && usage.Reasoning == nil && usage.CacheRead == nil && usage.CacheCreation == nil && usage.CostUSD == nil {
		return
	}
	ev := m.base(record, "token.usage", "metric", schema.SeverityInfo, m.label()+" token usage")
	ev.GenAI = &schema.GenAIInfo{Usage: usage}
	// The assistant message is the model request: the plugin names its report of the request by
	// the same id.
	if record.MessageID != "" {
		ev.GenAI.Response = &schema.GenAIResponseInfo{ID: record.MessageID}
	}
	m.append(record, "usage", ev)
}

// outputTokens returns gen_ai output_tokens for a stored OpenCode message.
// gen_ai.usage counts reasoning inside output_tokens, with
// reasoning.output_tokens as the subset, and totals leave the subset out so
// it is counted once. OpenCode has stored output both ways. Since v1.3.16 its
// getUsage (packages/opencode/src/session/session.ts) sets output to the
// provider's outputTokens minus reasoningTokens, so reasoning has to be added
// back or it drops out of every total. Earlier releases, including every
// message in the legacy file store, stored outputTokens whole, which already
// holds reasoning, so adding it again would count it twice.
//
// Total settles which shape a message has: OpenCode copies the provider's
// total, which is the full input side plus every output token, so it reaches
// input + cache + output + reasoning only when output left reasoning out. A
// reasoning count above output can only mean the same. A 1.x message with no
// total predates v1.1.57, so it keeps its output. 2.x session_message rows
// carry no total either; sessionMessageRecords gives them one that covers
// reasoning.
// The live hook mapper (cli/beacon-hooks/cmd/opencode_event.go) makes the
// same call, except that it takes a missing total as a 2.x step event.
func (u TokenUsage) outputTokens() int64 {
	if u.Reasoning <= 0 {
		return u.Output
	}
	if u.Reasoning > u.Output {
		return u.Output + u.Reasoning
	}
	if u.Total > 0 && u.Total >= u.Input+u.CacheRead+u.CacheWrite+u.Output+u.Reasoning {
		return u.Output + u.Reasoning
	}
	return u.Output
}

func (m *mapper) classifyTool(name string, record Record) (action, category string, severity schema.Severity, message string) {
	lower := strings.ToLower(strings.TrimSpace(name))
	label := m.label()
	switch {
	case toolNameHasToken(lower, "mcp"):
		return "mcp.tool_invoked", "mcp", schema.SeverityInfo, label + " MCP tool invoked"
	case toolNameHasToken(lower, "bash") || toolNameHasToken(lower, "shell") || toolNameHasToken(lower, "terminal") || lower == "powershell":
		return "command.executed", "command", schema.SeverityInfo, label + " command executed"
	case toolNameHasToken(lower, "read") || toolNameHasToken(lower, "view") || toolNameHasToken(lower, "list") || toolNameHasToken(lower, "grep") || toolNameHasToken(lower, "glob"):
		return "file.read", "file", schema.SeverityInfo, label + " file read"
	case toolNameHasToken(lower, "write") || toolNameHasToken(lower, "create"):
		return "file.created", "file", schema.SeverityInfo, label + " file created"
	case toolNameHasToken(lower, "edit") || toolNameHasToken(lower, "patch") || lower == "applypatch" || lower == "multiedit":
		return "file.modified", "file", schema.SeverityInfo, label + " file modified"
	case record.Status == "error":
		return "tool.failed", "tool", schema.SeverityHigh, label + " tool failed"
	default:
		return "tool.completed", "tool", schema.SeverityInfo, label + " tool completed"
	}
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
	if path := argString(record.Args, "file_path", "filePath", "path", "target", "destination"); path != "" {
		ev.Tool.Path = path
	}
	if command := argString(record.Args, "command", "cmd"); command != "" {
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
		ev.Content = asymptoteobserve.RetainedContent(out, asymptoteobserve.DefaultStringLimit)
	}
	if metadata := mapFromAny(record.Output); len(metadata) > 0 {
		if inner := mapFromAny(metadata["metadata"]); len(inner) > 0 {
			if code, ok := exitCodeFromAny(firstMapValue(inner, "exit", "exit_code", "exitCode", "status")); ok {
				info.ExitCode = &code
			}
		}
	}
	ev.Command = info
}

func applyFile(ev *schema.Event, name string, record Record) {
	path := ""
	if ev.Tool != nil {
		path = ev.Tool.Path
	}
	if path == "" {
		path = argString(record.Args, "file_path", "filePath", "path", "target", "destination")
	}
	operation := "modify"
	action := ev.Event.Action
	switch action {
	case "file.read":
		operation = "read"
	case "file.created":
		operation = "create"
	}
	file := &schema.FileInfo{Path: path, Operation: operation}
	if path != "" {
		file.Language = strings.TrimPrefix(filepath.Ext(path), ".")
	}
	if diff := diffText(name, record); diff != "" {
		file.Diff = diff
		ev.Content, file.DiffHash, file.DiffBytes = asymptoteobserve.RetainedDiff(diff, asymptoteobserve.DefaultStringLimit)
	}
	ev.File = file
}

func diffText(name string, record Record) string {
	if value := argString(record.Args, "diff", "patch"); value != "" {
		return value
	}
	if value := argString(record.Args, "content", "new_string", "newString"); value != "" && classifyFileOperation(name) != "read" {
		return value
	}
	if out := mapFromAny(record.Output); len(out) > 0 {
		if value := stringFromAny(out["diff"]); value != "" {
			return value
		}
	}
	return ""
}

func classifyFileOperation(name string) string {
	lower := strings.ToLower(name)
	switch {
	case toolNameHasToken(lower, "read"), toolNameHasToken(lower, "view"), toolNameHasToken(lower, "list"):
		return "read"
	case toolNameHasToken(lower, "write"), toolNameHasToken(lower, "create"):
		return "create"
	default:
		return "modify"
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
	return eventIDWithNamespace(dedupID, opencodeIDNamespace)
}

// kiloIDNamespace is the event-id namespace for Kilo Code sessions: distinct from OpenCode's, so
// a Kilo session and an OpenCode session holding the same records never share an event id and the
// collector never mistakes one for the other.
var kiloIDNamespace = [16]byte{
	0xbb, 0xb5, 0x2e, 0xc1, 0x31, 0x09, 0x4b, 0xbe,
	0xb5, 0x8e, 0x84, 0x61, 0x13, 0x22, 0x4f, 0x0f,
}

func eventIDWithNamespace(dedupID string, namespace [16]byte) string {
	digest := sha1.New()
	digest.Write(namespace[:])
	io.WriteString(digest, dedupID)
	var id [16]byte
	copy(id[:], digest.Sum(nil))
	id[6] = (id[6] & 0x0f) | 0x50
	id[8] = (id[8] & 0x3f) | 0x80
	out := make([]byte, 32)
	hex.Encode(out, id[:])
	return fmt.Sprintf("%s-%s-%s-%s-%s", out[0:8], out[8:12], out[12:16], out[16:20], out[20:32])
}

func toolNameHasToken(name, token string) bool {
	for _, part := range strings.FieldsFunc(name, func(r rune) bool {
		return !(r >= 'a' && r <= 'z') && !(r >= '0' && r <= '9')
	}) {
		if part == token {
			return true
		}
	}
	return false
}

func mergeRawFor(existing map[string]interface{}, fields map[string]interface{}, key string) map[string]interface{} {
	if len(fields) == 0 {
		return existing
	}
	if existing == nil {
		existing = map[string]interface{}{}
	}
	nested, ok := existing[key].(map[string]interface{})
	if !ok {
		nested = map[string]interface{}{}
	}
	for k, value := range fields {
		nested[k] = value
	}
	existing[key] = nested
	return existing
}

func argString(args map[string]interface{}, keys ...string) string {
	for _, key := range keys {
		if value := stringFromAny(args[key]); value != "" {
			return value
		}
	}
	return ""
}

func outputString(value interface{}) string {
	if s := stringFromAny(value); s != "" {
		return s
	}
	if m := mapFromAny(value); len(m) > 0 {
		if s := stringFromAny(m["output"]); s != "" {
			return s
		}
		data, err := json.Marshal(m)
		if err == nil {
			return string(data)
		}
	}
	return ""
}
