package groksession

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// updates.jsonl is the session update stream Grok's shell route persists: one ACP session/update
// notification per line, or one of Grok's own _x.ai/session/update extensions, each with the time
// it was written. A prompt is a user_message_chunk, a reply agent_message_chunk lines, reasoning
// agent_thought_chunk lines, and a tool a tool_call followed by tool_call_update lines until one
// says it completed or failed. Grok's extensions add turn_completed, which ends a turn with its
// prompt id, stop reason and token usage, and hook_execution, the hook runs the live hooks report
// themselves.

// updateItem is one record of updates.jsonl to map: a run of chunk lines coalesced into the one
// message they stream, or a single line of another kind.
type updateItem struct {
	kind string
	// first and last are the record's physical lines; a single line is both.
	first, last int
	at          time.Time
	// text is a chunk run's coalesced text.
	text string
	// body is a single line's update.
	body UpdateBody
	// promptID and model are those of the turn the record belongs to.
	promptID string
	model    string
}

func isChunk(kind string) bool {
	switch kind {
	case "user_message_chunk", "agent_message_chunk", "agent_thought_chunk":
		return true
	}
	return false
}

// updateTime is when the line was written: timestamp_us, or failing that the agent's own time,
// or the whole second older versions wrote.
func updateTime(u Update) time.Time {
	switch {
	case u.TimestampUS > 0:
		return time.UnixMicro(u.TimestampUS)
	case u.Params.Meta.AgentTimestampMS > 0:
		return time.UnixMilli(u.Params.Meta.AgentTimestampMS)
	case u.Timestamp > 0:
		return time.Unix(u.Timestamp, 0)
	}
	return time.Time{}
}

// buildUpdateItems turns the session's update lines into the records to map.
//
// A turn starts at each run of user_message_chunk lines. Its prompt id is the one the live
// UserPromptSubmit hook reports, which Grok puts on that hook's hook_execution line just ahead of
// the prompt, on every reply chunk and tool update of the turn, and on turn_completed; the prompt
// line itself carries none, so the id is gathered from the turn before any record is built.
//
// Chunks are deltas, so a run of the same kind is one message. A run at the very end of the file
// is left for a later sweep: Grok may still be streaming it, and a message mapped now would be
// mapped again, whole, once the rest arrived. Grok always writes something after a reply -- the
// Stop hook's run, turn_completed -- so the next sweep finds the run closed.
func buildUpdateItems(updates []Update) []updateItem {
	turnOf := make([]int, len(updates))
	promptOf := map[int]string{}
	modelOf := map[int]string{}
	turn, pending := 0, ""
	for i, u := range updates {
		body := u.Params.Update
		if body.SessionUpdate == "user_message_chunk" && (i == 0 || updates[i-1].Params.Update.SessionUpdate != "user_message_chunk") {
			turn++
			if pending != "" {
				promptOf[turn], pending = pending, ""
			}
		}
		turnOf[i] = turn
		if body.SessionUpdate == "hook_execution" && body.EventName == "user_prompt_submit" && body.PromptID != "" {
			pending = body.PromptID
			continue
		}
		if id := firstNonEmpty(u.Params.Meta.PromptID, body.PromptID); id != "" && turn > 0 && promptOf[turn] == "" {
			promptOf[turn] = id
		}
		if body.Meta.ModelID != "" && modelOf[turn] == "" {
			modelOf[turn] = body.Meta.ModelID
		}
	}

	var items []updateItem
	for i := 0; i < len(updates); i++ {
		u := updates[i]
		body := u.Params.Update
		item := updateItem{kind: body.SessionUpdate, first: u.Index, last: u.Index, at: updateTime(u), promptID: promptOf[turnOf[i]], model: modelOf[turnOf[i]]}
		switch {
		case isChunk(body.SessionUpdate):
			j := i
			var text strings.Builder
			for ; j < len(updates) && sameRun(updates[i], updates[j]); j++ {
				text.WriteString(acpText(updates[j].Params.Update.Content))
			}
			if j == len(updates) {
				return items
			}
			item.text, item.last = text.String(), updates[j-1].Index
			items = append(items, item)
			i = j - 1
		case body.SessionUpdate == "tool_call", body.SessionUpdate == "tool_call_update", body.SessionUpdate == "plan", body.SessionUpdate == "turn_completed":
			item.body = body
			items = append(items, item)
		}
	}
	return items
}

// sameRun reports whether next continues the chunk run first starts: the same kind of chunk, and,
// where both name one, the same prompt.
func sameRun(first, next Update) bool {
	if next.Params.Update.SessionUpdate != first.Params.Update.SessionUpdate {
		return false
	}
	a, b := first.Params.Meta.PromptID, next.Params.Meta.PromptID
	return a == "" || b == "" || a == b
}

func (m *mapper) consumeUpdate(item updateItem) {
	ts := ""
	if !item.at.IsZero() {
		ts = item.at.UTC().Format(time.RFC3339Nano)
	}
	model := firstNonEmpty(item.model, m.summary().CurrentModelID)
	switch item.kind {
	case "user_message_chunk":
		text := strings.TrimSpace(item.text)
		if text == "" {
			return
		}
		ev := m.base(ts, "prompt.submitted", "prompt", schema.SeverityInfo, schema.FidelityObserved, "Grok prompt submitted")
		ev.Prompt = &schema.PromptInfo{Text: text, ID: item.promptID}
		ev.Content = contentMarker(text)
		m.append(ev, SourceUpdates, item.last)
		if info, ok := asymptoteobserve.ParseHandoffMarker(text); ok {
			link := m.base(ts, "session.handoff", "session", schema.SeverityInfo, schema.FidelityObserved, "Session continued from a "+info.SourceHarness+" session")
			link.Handoff = &info
			link.Event.ID = grokEventID(m.updatesRewriteKey(fmt.Sprintf("%s:%s:updates:%d:handoff", m.data.Ref.ID, m.data.Ref.SourcePath, item.last)))
			m.append(link, SourceUpdates, item.last)
		}
	case "agent_thought_chunk":
		if item.text == "" {
			return
		}
		ev := m.base(ts, "agent.reasoning", "agent", schema.SeverityInfo, schema.FidelityObserved, "Grok assistant reasoning")
		ev.Model = model
		ev.GenAI = &schema.GenAIInfo{Output: &schema.GenAIOutputInfo{Messages: []map[string]interface{}{{
			"role":    "assistant",
			"content": []map[string]string{{"type": "reasoning", "text": item.text}},
		}}}}
		ev.Content = contentMarker(item.text)
		m.append(ev, SourceUpdates, item.last)
	case "agent_message_chunk":
		if item.text == "" {
			return
		}
		ev := m.base(ts, "agent.message", "agent", schema.SeverityInfo, schema.FidelityObserved, "Grok assistant message")
		ev.Model = model
		ev.GenAI = &schema.GenAIInfo{Output: &schema.GenAIOutputInfo{Messages: []map[string]interface{}{{"role": "assistant", "content": item.text}}}}
		ev.Content = contentMarker(item.text)
		m.append(ev, SourceUpdates, item.last)
	case "tool_call":
		// rawInput is the model's arguments; the tool_call_update lines that follow restate them in
		// Grok's own shape ({"variant":"Bash",...}), so the call keeps these.
		call := ToolCall{ID: item.body.ToolCallID, Name: firstNonEmpty(item.body.Meta.Tool.Name, item.body.Title), Arguments: item.body.RawInput}
		m.toolByID[call.ID] = call
		ev := m.toolCallEvent(ts, call)
		ev.Model = model
		m.append(ev, SourceUpdates, item.last)
	case "tool_call_update":
		m.consumeToolUpdate(ts, item)
	case "plan":
		var entries interface{}
		if json.Unmarshal(item.body.Entries, &entries) != nil {
			return
		}
		ev := m.base(ts, "session.context", "session", schema.SeverityInfo, schema.FidelityObserved, "Grok plan updated")
		ev.Raw = map[string]interface{}{"grok": map[string]interface{}{"lifecycle": "plan", "entries": entries}}
		m.append(ev, SourceUpdates, item.last)
	case "turn_completed":
		// The same session.context the events.jsonl turn_ended row maps to, for the same reason: a
		// turn is not a session, and the next prompt continues it.
		ev := m.base(ts, "session.context", "session", schema.SeverityInfo, schema.FidelityObserved, "Grok turn ended")
		detail := map[string]interface{}{"lifecycle": "turn_ended"}
		if item.body.StopReason != "" {
			detail["stop_reason"] = item.body.StopReason
		}
		if item.body.ElapsedMS > 0 {
			detail["elapsed_ms"] = item.body.ElapsedMS
		}
		if item.promptID != "" {
			detail["prompt_id"] = item.promptID
		}
		ev.Raw = map[string]interface{}{"grok": detail}
		m.append(ev, SourceUpdates, item.last)
		if usage, ok := m.turnTokenUsage(ts, item); ok {
			m.append(usage, SourceUpdates, item.last)
		}
	}
}

// consumeToolUpdate maps the tool_call_update that finishes a call. The ones before it carry
// progress (a title, the arguments in Grok's shape) and map to nothing.
func (m *mapper) consumeToolUpdate(ts string, item updateItem) {
	status := strings.ToLower(item.body.Status)
	if status != "completed" && status != "failed" {
		return
	}
	id := item.body.ToolCallID
	call, ok := m.toolByID[id]
	if !ok {
		call = ToolCall{ID: id, Name: firstNonEmpty(item.body.Meta.Tool.Name, item.body.Title)}
	}
	output := acpText(item.body.Content)
	if log := m.data.TerminalLogs[id]; log != "" {
		output = log
	}
	m.toolOutput[id] = output
	ev := m.toolResultEvent(ts, call, id, output)
	if ev.Command != nil {
		var result struct {
			ExitCode *int `json:"exit_code"`
		}
		if json.Unmarshal(item.body.RawOutput, &result) == nil {
			ev.Command.ExitCode = result.ExitCode
		}
	}
	if status == "failed" {
		ev.Event.Action, ev.Event.Category = "tool.failed", "tool"
		ev.Severity, ev.Message = schema.SeverityHigh, "Grok tool failed"
	}
	m.append(ev, SourceUpdates, item.last)
}

// turnTokenUsage is the token.usage event for the turn turn_completed ends, in the fields the
// agent-host sync fills (tokenUsageGenAI). It rides on the turn_completed line, so the line cursor
// reports each turn once however many sweeps read it.
func (m *mapper) turnTokenUsage(ts string, item updateItem) (schema.Event, bool) {
	u := item.body.Usage
	if u == nil || (u.InputTokens == 0 && u.OutputTokens == 0 && u.CachedReadTokens == 0 && u.CacheCreationTokens == 0 && u.ReasoningTokens == 0) {
		return schema.Event{}, false
	}
	ev := m.base(ts, "token.usage", "metric", schema.SeverityInfo, schema.FidelityObserved, "Grok token usage observed")
	model := item.model
	if len(u.ModelUsage) == 1 {
		for name := range u.ModelUsage {
			model = name
		}
	}
	if model != "" {
		ev.Model = asymptoteobserve.NormalizeModelName(model)
	}
	if item.promptID != "" {
		ev.Prompt = &schema.PromptInfo{ID: item.promptID}
	}
	ev.GenAI = tokenUsageGenAI(m.data.Ref.ID, u.InputTokens, u.CachedReadTokens, u.CacheCreationTokens, u.OutputTokens, u.ReasoningTokens)
	models := make([]string, 0, len(u.ModelUsage))
	for name := range u.ModelUsage {
		models = append(models, name)
	}
	sort.Strings(models)
	detail := map[string]interface{}{
		"source":       "session_updates",
		"model_calls":  u.ModelCalls,
		"total_tokens": u.TotalTokens,
	}
	if len(models) > 1 {
		detail["models"] = models
	}
	ev.Raw = map[string]interface{}{"grok": detail}
	return ev, true
}

// updatesEventID names an event mapped from updates.jsonl by where it was read, as chatEventID
// does for chat_history.jsonl. The line's time would make the writer's id stable too, but not
// unique: one line can yield several events (turn_completed is a session.context and a
// token.usage), and Grok's own eventId repeats across resumes, its counter starting again in every
// process that opens the session.
func (m *mapper) updatesEventID(ev schema.Event, line int) string {
	if line != m.updatesLine {
		m.updatesLine, m.updatesOrdinal = line, 0
	}
	m.updatesOrdinal++
	return grokEventID(m.updatesRewriteKey(fmt.Sprintf("%s:%s:updates:%d:%d:%s", m.data.Ref.ID, m.data.Ref.SourcePath, line, m.updatesOrdinal, ev.Event.Action)))
}

// updatesRewriteKey is rewriteKey for updates.jsonl: once the file has been rewritten, the count
// of rewrites is part of every id named by one of its lines.
func (m *mapper) updatesRewriteKey(key string) string {
	if m.opts.UpdatesRewrites > 0 {
		key += fmt.Sprintf(":rewrite:%d", m.opts.UpdatesRewrites)
	}
	return key
}

// acpText is the text of an ACP content value: a content block ({"type":"text","text":...}), a
// tool call's content entry ({"type":"content","content":<block>}), a list of either, or a string.
func acpText(raw json.RawMessage) string {
	if len(raw) == 0 || string(raw) == "null" {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var list []json.RawMessage
	if json.Unmarshal(raw, &list) == nil {
		var parts []string
		for _, entry := range list {
			if text := acpText(entry); text != "" {
				parts = append(parts, text)
			}
		}
		return strings.Join(parts, "\n")
	}
	var block struct {
		Text    *string         `json:"text"`
		Content json.RawMessage `json:"content"`
	}
	if json.Unmarshal(raw, &block) != nil {
		return ""
	}
	if block.Text != nil {
		return *block.Text
	}
	return acpText(block.Content)
}
