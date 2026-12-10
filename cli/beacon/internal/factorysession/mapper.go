package factorysession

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

type MapOptions struct {
	MinLine            int
	SkipSessionStarted bool
	EmitSettingsUsage  bool
	// PreviousUsage is the cumulative settings usage already emitted for the session; the
	// token.usage event carries only what was added since. Nil emits the whole total, which is
	// the delta from zero.
	PreviousUsage *UsageTotals
}

func MapSession(ref SessionRef, records []Record, opts MapOptions) []MappedEvent {
	m := &mapper{
		ref:         ref,
		opts:        opts,
		model:       asymptoteobserve.NormalizeModelName(ref.Model),
		pendingTool: map[string]pendingCall{},
	}
	for i := range records {
		m.consume(&records[i])
	}
	if opts.EmitSettingsUsage && ref.Settings != nil {
		m.emitSettingsUsage(len(records) + 1)
	}
	return m.out
}

type mapper struct {
	ref         SessionRef
	opts        MapOptions
	out         []MappedEvent
	model       string
	pendingTool map[string]pendingCall
	order       uint64
}

// pendingCall is a tool_use block a later tool_result answers: its name and the arguments that say
// what command or file the result is about.
type pendingCall struct {
	name string
	args any
}

func (m *mapper) consume(record *Record) {
	emit := record.Line > m.opts.MinLine
	switch record.Type {
	case RecordSessionStart:
		if emit && !m.opts.SkipSessionStarted {
			ev := m.base(record, "session.started", schema.SeverityInfo, "Factory Droid session started")
			m.append(record, "session.started", ev)
		}
	case RecordTodoState:
		return
	case RecordCompactionState:
		if emit {
			ev := m.base(record, "session.compacted", schema.SeverityInfo, "Factory Droid context compacted")
			data := map[string]any{}
			if record.SummaryText != "" {
				data["summary"] = record.SummaryText
			}
			if record.SummaryTokens != nil {
				data["summary_tokens"] = *record.SummaryTokens
			}
			if record.AnchorMessage != nil && record.AnchorMessage.ID != "" {
				data["retained_from_id"] = record.AnchorMessage.ID
			}
			if len(data) > 0 {
				ev.Raw = map[string]any{"factory": data}
			}
			m.append(record, "session.compacted", ev)
		}
	case RecordMessage:
		if record.Message == nil {
			return
		}
		if record.Message.Model != "" {
			m.model = asymptoteobserve.NormalizeModelName(record.Message.Model)
		}
		if record.Message.Visibility == "user_only" {
			return
		}
		if record.Message.Visibility == "llm_only" {
			if emit {
				for _, text := range messageTexts(record.Message) {
					ev := m.base(record, "error.observed", schema.SeverityLow, "Factory Droid hidden message observed")
					// The action table knows no error.* family, so this writer names the category.
					ev.Event.Category = "error"
					ev.Error = &schema.ErrorInfo{Type: "llm_only_message"}
					ev.Content = asymptoteobserve.ContentMarker(text)
					ev.Raw = map[string]any{"factory_error_message": text}
					m.append(record, "llm_only.error", ev)
				}
			}
			return
		}
		if emit {
			m.emitMessage(record)
		} else {
			m.rememberToolCalls(record.Message)
		}
	}
}

func (m *mapper) emitMessage(record *Record) {
	msg := record.Message
	switch msg.Role {
	case RoleUser:
		for i, text := range messageTexts(msg) {
			ev := m.base(record, "prompt.submitted", schema.SeverityInfo, "Factory Droid prompt submitted")
			ev.Prompt = &schema.PromptInfo{Text: text}
			ev.Content = asymptoteobserve.ContentMarker(text)
			ev.GenAI = &schema.GenAIInfo{Input: &schema.GenAIInputInfo{Messages: asymptoteobserve.TextInputMessages(text)}}
			m.append(record, fmt.Sprintf("prompt.%d", i), ev)
			if link, ok := asymptoteobserve.HandoffLink(ev, text); ok {
				m.append(record, fmt.Sprintf("prompt.%d.handoff", i), link)
			}
		}
	case RoleAssistant:
		blocks := messageBlocks(msg)
		for i, block := range blocks {
			switch normalizedBlockType(block.Type) {
			case BlockThinking:
				text := asymptoteobserve.FirstNonEmpty(block.Thinking, block.Text, rawString(block.Content))
				if text == "" {
					continue
				}
				ev := m.base(record, "agent.reasoning", schema.SeverityInfo, "Factory Droid reasoning observed")
				ev.Content = asymptoteobserve.ContentMarker(text)
				ev.GenAI = &schema.GenAIInfo{Output: &schema.GenAIOutputInfo{Messages: asymptoteobserve.ReasoningOutputMessages(text)}}
				m.append(record, fmt.Sprintf("reasoning.%d", i), ev)
			case BlockToolUse:
				callID := asymptoteobserve.FirstNonEmpty(block.ID, fmt.Sprintf("%s:tool:%d", record.ID, i))
				name := asymptoteobserve.FirstNonEmpty(block.Name, "unknown")
				args := parseObject(block.Input)
				m.pendingTool[callID] = pendingCall{name: name, args: args}
				ev := m.base(record, "tool.invoked", schema.SeverityInfo, "Factory Droid tool invoked")
				ev.Tool = &schema.ToolInfo{Name: name}
				ev.GenAI = &schema.GenAIInfo{Tool: &schema.GenAIToolInfo{
					Name: name,
					Call: &schema.GenAIToolCallInfo{ID: callID, Arguments: args},
				}}
				ev.Raw = map[string]any{"factory_tool_input": args}
				m.append(record, fmt.Sprintf("tool.%s.invoked", callID), ev)
			case BlockToolResult:
				callID := asymptoteobserve.FirstNonEmpty(block.ToolUseID, block.ID, fmt.Sprintf("%s:tool:%d", record.ID, i))
				pending := m.pendingTool[callID]
				name := asymptoteobserve.FirstNonEmpty(pending.name, block.Name, "unknown")
				output := rawString(block.Content)
				command := asymptoteobserve.ToolCommandLine(name, pending.args)
				path := asymptoteobserve.ToolPath(pending.args)
				class := toolclass.Factory.Classify(toolclass.Call{Name: name, Failed: block.IsError, Command: command != "", Path: path != ""})
				ev := m.base(record, class.Action, class.Severity, class.Message)
				ev.Tool = &schema.ToolInfo{Name: name}
				ev.GenAI = &schema.GenAIInfo{Tool: &schema.GenAIToolInfo{
					Name: name,
					Call: &schema.GenAIToolCallInfo{ID: callID, Result: output},
				}}
				if output != "" {
					ev.Content = asymptoteobserve.ContentMarker(output)
				}
				switch {
				case class.Kind == toolclass.Command:
					ev.Tool.Command = command
					ev.Command = &schema.CommandInfo{Command: command, Output: output}
				case class.Kind.IsFile() && path != "":
					ev.Tool.Path = path
					ev.File = &schema.FileInfo{Path: path, Operation: class.Kind.FileOperation(), Language: jsonmap.Language(path)}
				case class.Kind == toolclass.MCP:
					ev.MCP = class.MCP(name)
				}
				m.append(record, fmt.Sprintf("tool.%s.result", callID), ev)
			default:
				text := asymptoteobserve.FirstNonEmpty(block.Text, rawString(block.Content))
				if text == "" {
					continue
				}
				ev := m.base(record, "agent.message", schema.SeverityInfo, "Factory Droid assistant message")
				ev.Content = asymptoteobserve.ContentMarker(text)
				ev.GenAI = &schema.GenAIInfo{Output: &schema.GenAIOutputInfo{Messages: asymptoteobserve.TextOutputMessages(text)}}
				m.append(record, fmt.Sprintf("assistant.%d", i), ev)
			}
		}
	case RoleTool:
		for i, text := range messageTexts(msg) {
			ev := m.base(record, "tool.completed", schema.SeverityInfo, "Factory Droid tool result")
			ev.Content = asymptoteobserve.ContentMarker(text)
			m.append(record, fmt.Sprintf("tool-message.%d", i), ev)
		}
	}
}

func (m *mapper) rememberToolCalls(msg *Message) {
	for i, block := range messageBlocks(msg) {
		if normalizedBlockType(block.Type) != BlockToolUse {
			continue
		}
		callID := asymptoteobserve.FirstNonEmpty(block.ID, fmt.Sprintf("skipped:tool:%d", i))
		m.pendingTool[callID] = pendingCall{name: asymptoteobserve.FirstNonEmpty(block.Name, "unknown"), args: parseObject(block.Input)}
	}
}

// emitSettingsUsage reports what the session's settings totals grew by since the totals Beacon
// last emitted. Factory rewrites <session-id>.settings.json with running session totals, not
// per-turn usage, so emitting the totals themselves counted everything spent so far again on
// every rewrite.
func (m *mapper) emitSettingsUsage(line int) {
	current := SettingsUsageTotals(m.ref.Settings)
	if current == nil {
		return
	}
	var previous UsageTotals
	if m.opts.PreviousUsage != nil {
		previous = *m.opts.PreviousUsage
	}
	delta := current.since(previous)
	if delta.empty() {
		return
	}
	record := &Record{Line: line, Type: "settings", Timestamp: unixMilliTimestamp(m.ref.SettingsUnixMS)}
	ev := m.base(record, "token.usage", schema.SeverityInfo, "Factory Droid token usage")
	ev.GenAI = &schema.GenAIInfo{Usage: usageInfo(delta)}
	raw := map[string]any{"token_source": "settings_totals_delta"}
	if m.ref.Settings.AssistantActiveTimeMs > 0 {
		raw["assistant_active_time_ms"] = m.ref.Settings.AssistantActiveTimeMs
	}
	// Credits are Factory's own billing unit, not USD, so they stay in raw rather than
	// gen_ai.usage.cost_usd. The delta sums like the tokens beside it; the total is the session's
	// running figure as Factory stored it.
	if delta.FactoryCredits > 0 {
		raw["factory_credits_delta"] = delta.FactoryCredits
	}
	if current.FactoryCredits > 0 {
		raw["factory_credits_total"] = current.FactoryCredits
	}
	ev.Raw = raw
	// Keyed on the totals rather than the settings mtime: the same totals always name the same
	// event, however many times the file is rewritten around them.
	m.append(record, fmt.Sprintf("settings.usage.%d.%d.%d.%d.%d.%g",
		current.InputTokens, current.OutputTokens, current.CacheCreationTokens,
		current.CacheReadTokens, current.ThinkingTokens, current.FactoryCredits), ev)
}

func (m *mapper) base(record *Record, action string, severity schema.Severity, message string) schema.Event {
	ev := schema.NewEvent(schema.NewEventOptions{
		Action:   action,
		Severity: severity,
		Fidelity: schema.FidelityObserved,
		Message:  message,
		Origin:   schema.OriginLocal,
		Harness: schema.HarnessInfo{
			Name:             Harness,
			CollectionMethod: schema.CollectionMethodPoll,
		},
	})
	if ts, ok := asymptoteobserve.ParseAnyTimestamp(record.Timestamp); ok {
		ev.Timestamp = schema.FormatTimestamp(ts)
	}
	ev.Session = &schema.SessionInfo{ID: m.ref.ID, WorkingDirectory: m.ref.CWD}
	if m.model != "" {
		ev.Model = m.model
	}
	m.order++
	ev.Sequence = m.order
	return ev
}

func (m *mapper) append(record *Record, suffix string, ev schema.Event) {
	if ev.Raw == nil {
		ev.Raw = map[string]any{}
	}
	ev.Raw["source"] = "factory_session"
	ev.Raw["source_path"] = m.ref.Path
	ev.Raw["source_line"] = record.Line
	if record.ID != "" {
		ev.Raw["source_record_id"] = record.ID
	}
	dedupID := fmt.Sprintf("%s:%d:%s", m.ref.ID, record.Line, suffix)
	ev.Event.ID = factoryEventID(dedupID)
	m.out = append(m.out, MappedEvent{
		SourceLine: record.Line,
		DedupID:    dedupID,
		Event:      ev,
	})
}

// factoryIDNamespace is the fixed UUID namespace for Factory dedup-coordinate
// event IDs, distinct from both the content-based namespace in asymptoteobserve
// and the fx namespace so the derivations can never collide.
var factoryIDNamespace = [16]byte{
	0x5e, 0x2a, 0x3f, 0x8c, 0x9b, 0x61, 0x4b, 0x1f,
	0x6d, 0x7c, 0x0d, 0x5a, 0x14, 0x2c, 0x8e, 0x3a,
}

// factoryEventID derives a deterministic UUID v5 from a dedup coordinate so the
// same Factory record always produces the same event ID regardless of how many
// times it is read.
func factoryEventID(dedupID string) string {
	return asymptoteobserve.NamespacedUUID(factoryIDNamespace, dedupID)
}

func messageTexts(msg *Message) []string {
	blocks := messageBlocks(msg)
	var out []string
	for _, block := range blocks {
		if normalizedBlockType(block.Type) != BlockText {
			continue
		}
		text := asymptoteobserve.FirstNonEmpty(block.Text, rawString(block.Content))
		if strings.TrimSpace(text) != "" {
			out = append(out, stripUserQueryTags(text))
		}
	}
	if len(out) == 0 {
		if text := rawString(msg.Content); strings.TrimSpace(text) != "" {
			out = append(out, stripUserQueryTags(text))
		}
	}
	return out
}

func messageBlocks(msg *Message) []Block {
	if len(msg.Content) == 0 {
		return nil
	}
	if msg.Content[0] == '"' {
		var text string
		if json.Unmarshal(msg.Content, &text) == nil {
			return []Block{{Type: BlockText, Text: text}}
		}
	}
	var blocks []Block
	if json.Unmarshal(msg.Content, &blocks) == nil {
		return blocks
	}
	return nil
}

func normalizedBlockType(value string) string {
	value = strings.TrimSpace(strings.ToLower(value))
	if value == "" {
		return BlockText
	}
	return value
}

func parseObject(raw json.RawMessage) any {
	if len(raw) == 0 {
		return map[string]any{}
	}
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return map[string]any{"raw": string(raw)}
	}
	if v == nil {
		return map[string]any{}
	}
	return v
}

func rawString(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var text string
	if json.Unmarshal(raw, &text) == nil {
		return text
	}
	var parts []Block
	if json.Unmarshal(raw, &parts) == nil {
		var b strings.Builder
		for _, part := range parts {
			if normalizedBlockType(part.Type) != BlockText {
				continue
			}
			if part.Text != "" {
				if b.Len() > 0 {
					b.WriteByte('\n')
				}
				b.WriteString(part.Text)
			}
		}
		return b.String()
	}
	var v any
	if json.Unmarshal(raw, &v) == nil {
		data, _ := json.Marshal(v)
		return string(data)
	}
	return string(raw)
}

func usageInfo(usage UsageTotals) *schema.GenAIUsageInfo {
	return asymptoteobserve.NewUsage(usage.InputTokens, usage.OutputTokens, usage.CacheReadTokens, usage.CacheCreationTokens, usage.ThinkingTokens, 0)
}

// unixMilliTimestamp is ms in the event timestamp format (schema.FormatTimestamp), "" for none.
func unixMilliTimestamp(ms int64) string {
	if ms <= 0 {
		return ""
	}
	return schema.FormatTimestamp(time.UnixMilli(ms))
}

func stripUserQueryTags(text string) string {
	text = strings.TrimSpace(text)
	start := strings.Index(text, "<user_query>")
	end := strings.Index(text, "</user_query>")
	if start >= 0 && end > start {
		return strings.TrimSpace(text[start+len("<user_query>") : end])
	}
	return text
}
