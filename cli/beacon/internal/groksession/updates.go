package groksession

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionsync"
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
// is left for a later sweep (held) while Grok may still be streaming it, since a message mapped
// now would be mapped again, whole, once the rest arrived. Grok always writes something after a
// reply -- the Stop hook's run, turn_completed -- so a later sweep finds the run closed; once the
// session has gone unwritten for pendingTurnSettle (settled), Grok was stopped mid-reply and the
// run is mapped as it stands.
func buildUpdateItems(updates []Update, settled bool) (items []updateItem, held bool) {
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
		if id := asymptoteobserve.FirstNonEmpty(u.Params.Meta.PromptID, body.PromptID); id != "" && turn > 0 && promptOf[turn] == "" {
			promptOf[turn] = id
		}
		if body.Meta.ModelID != "" && modelOf[turn] == "" {
			modelOf[turn] = body.Meta.ModelID
		}
	}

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
			if j == len(updates) && !settled {
				return items, true
			}
			item.text, item.last = text.String(), updates[j-1].Index
			items = append(items, item)
			i = j - 1
		case body.SessionUpdate == "tool_call", body.SessionUpdate == "tool_call_update", body.SessionUpdate == "plan", body.SessionUpdate == "turn_completed":
			item.body = body
			items = append(items, item)
		}
	}
	return items, false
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
	model := asymptoteobserve.FirstNonEmpty(item.model, m.summary().CurrentModelID)
	switch item.kind {
	case "user_message_chunk":
		text := strings.TrimSpace(item.text)
		if text == "" {
			return
		}
		ev := m.base(ts, "prompt.submitted", "prompt", schema.SeverityInfo, schema.FidelityObserved, "Grok prompt submitted")
		ev.Prompt = &schema.PromptInfo{Text: text, ID: item.promptID}
		ev.Content = contentMarker(text)
		m.appendUpdate(ev, item)
		if info, ok := asymptoteobserve.ParseHandoffMarker(text); ok {
			link := m.base(ts, "session.handoff", "session", schema.SeverityInfo, schema.FidelityObserved, "Session continued from a "+info.SourceHarness+" session")
			link.Handoff = &info
			link.Event.ID = grokEventID(m.updatesRewriteKey(fmt.Sprintf("%s:%s:updates:%d:handoff", m.data.Ref.ID, m.data.Ref.SourcePath, item.last)))
			m.appendUpdate(link, item)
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
		m.appendUpdate(ev, item)
	case "agent_message_chunk":
		if item.text == "" {
			return
		}
		ev := m.base(ts, "agent.message", "agent", schema.SeverityInfo, schema.FidelityObserved, "Grok assistant message")
		ev.Model = model
		ev.GenAI = &schema.GenAIInfo{Output: &schema.GenAIOutputInfo{Messages: []map[string]interface{}{{"role": "assistant", "content": item.text}}}}
		ev.Content = contentMarker(item.text)
		m.appendUpdate(ev, item)
	case "tool_call":
		// rawInput is the model's arguments; the tool_call_update lines that follow restate them in
		// Grok's own shape ({"variant":"Bash",...}), so the call keeps these.
		call := ToolCall{ID: item.body.ToolCallID, Name: asymptoteobserve.FirstNonEmpty(item.body.Meta.Tool.Name, item.body.Title), Arguments: item.body.RawInput}
		m.toolByID[call.ID] = call
		ev := m.toolCallEvent(ts, call)
		ev.Model = model
		m.appendUpdate(ev, item)
	case "tool_call_update":
		m.consumeToolUpdate(ts, item)
	case "plan":
		var entries interface{}
		if json.Unmarshal(item.body.Entries, &entries) != nil {
			return
		}
		ev := m.base(ts, "session.context", "session", schema.SeverityInfo, schema.FidelityObserved, "Grok plan updated")
		ev.Raw = map[string]interface{}{"grok": map[string]interface{}{"lifecycle": "plan", "entries": entries}}
		m.appendUpdate(ev, item)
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
		m.appendUpdate(ev, item)
		key := turnKey(item)
		if m.turnReported(key, item.at) {
			return
		}
		if usage, ok := m.turnTokenUsage(ts, item); ok {
			n := len(m.out)
			m.appendUpdate(usage, item)
			if len(m.out) > n {
				m.out[n].TurnKey, m.out[n].TurnAt = key, item.at
			}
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
		call = ToolCall{ID: id, Name: asymptoteobserve.FirstNonEmpty(item.body.Meta.Tool.Name, item.body.Title)}
	}
	output := acpText(item.body.Content)
	if log := m.data.TerminalLogs[id]; log != "" {
		output = log
	}
	m.toolOutput[id] = output
	ev := m.toolResultEvent(ts, call, id, output)
	if ev.Command != nil {
		ev.Command.ExitCode = item.body.RawOutput.ExitCode
	}
	if status == "failed" {
		// A failure does not change what kind of action the call was: a command that ran and failed
		// is still command.executed, and a failed read still file.read, so every rule that matches
		// them still sees it. The failure is marked on the event, as the other session mappers do;
		// only a tool that is neither becomes tool.failed.
		if ev.Event.Action == "tool.completed" {
			ev.Event.Action, ev.Event.Category = "tool.failed", "tool"
		}
		ev.Severity, ev.Message = schema.SeverityHigh, "Grok tool failed"
		ev.Error = &schema.ErrorInfo{Type: asymptoteobserve.ToolFailedErrorType}
		ev.Raw = map[string]interface{}{"grok": map[string]interface{}{"outcome": "failed"}}
	}
	m.appendUpdate(ev, item)
}

// appendUpdate records an event mapped from an updates.jsonl record, under the prompt id of the
// turn the record belongs to.
func (m *mapper) appendUpdate(ev schema.Event, item updateItem) {
	asymptoteobserve.SetPromptID(&ev, item.promptID)
	m.append(ev, SourceUpdates, item.last)
}

// turnKey names the turn a turn_completed line ends, as the collector records the turns whose
// token usage it has written: its prompt id, or failing that the time the line was written. Both
// survive a rewrite of updates.jsonl that keeps the line, where its position does not.
func turnKey(item updateItem) string {
	if id := asymptoteobserve.FirstNonEmpty(item.body.PromptID, item.promptID); id != "" {
		return id
	}
	if !item.at.IsZero() {
		return "at:" + strconv.FormatInt(item.at.UnixMicro(), 10)
	}
	return ""
}

// turnReported reports whether the token usage of the turn named key, ended at at, has been written
// (MapOptions.ReportedTurns, MapOptions.ReportedUntil).
func (m *mapper) turnReported(key string, at time.Time) bool {
	if key != "" && m.opts.ReportedTurns[key] {
		return true
	}
	return !at.IsZero() && !m.opts.ReportedUntil.IsZero() && !at.After(m.opts.ReportedUntil)
}

// sessionSettled reports whether the session has gone unwritten long enough (pendingTurnSettle)
// that Grok is no longer writing the turn it was in -- it was stopped mid-turn -- or the reader
// takes it as it stands (MapOptions.Settled).
func sessionSettled(data SessionData, opts MapOptions) bool {
	return opts.Settled || (!opts.Now.IsZero() && opts.Now.Sub(time.UnixMilli(data.Ref.ModTimeUnixMS)) >= pendingTurnSettle)
}

// rowPlan is what lifecycleRows decides of a session's events.jsonl rows.
type rowPlan struct {
	// skip holds the rows left out because updates.jsonl reports the same thing.
	skip map[int]bool
	// heldFrom is the first row that cannot be decided yet (0: none); it and every row after it
	// wait for a later read. heldAt is that row's time.
	heldFrom int
	heldAt   time.Time
	// retry is set when the held rows wait for their turn to end, so the session must be read
	// again even if nothing in it changes.
	retry bool
}

// lifecycleRows decides which events.jsonl rows are mapped for a session whose conversation is
// read from updates.jsonl.
//
// A row that says what updates.jsonl also reports is left out (skip): a tool_completed row for a
// call a failed tool_call_update reports, and a turn_ended row of an ordinary outcome for a turn
// with a turn_completed line, which carries the turn's prompt id and usage the row lacks. Every
// other row is mapped as for a session read from chat_history.jsonl: a call cancelled, denied or
// cut off without a failed update, and a turn cancelled or interrupted, are reported by their rows
// alone.
//
// Which it is can be told only once updates.jsonl holds what it will say of the row, since Grok
// writes a row before the update that reports the same thing. A tool_completed row can be told
// once its turn has ended -- events.jsonl has the turn's turn_ended row, which Grok writes after
// every tool update of the turn, or updates.jsonl its turn_completed -- and an ordinary turn_ended
// row once its turn_completed is there; either, once a later turn has begun or the session has
// settled. The first row that cannot be told yet holds back every row from it on (heldFrom) until
// it can, and the session is read again until then (retry). While updates.jsonl reads as empty
// nothing can be told, and the rows wait for it to have lines again.
//
// A row's turn runs from a turn_started row to the next, and is matched to turn_completed by time:
// both files are written by the one Grok process, and a count of turns would drift once Grok
// compacts updates.jsonl and not events.jsonl.
func lifecycleRows(data SessionData, settled bool) rowPlan {
	failed := map[string]bool{}
	var completed []time.Time
	for _, u := range data.Updates {
		body := u.Params.Update
		switch body.SessionUpdate {
		case "tool_call_update":
			if body.ToolCallID != "" && strings.EqualFold(body.Status, "failed") {
				failed[body.ToolCallID] = true
			}
		case "turn_completed":
			if at := updateTime(u); !at.IsZero() {
				completed = append(completed, at)
			}
		}
	}
	sort.Slice(completed, func(i, j int) bool { return completed[i].Before(completed[j]) })

	type turn struct {
		start time.Time
		// completed: updates.jsonl has its turn_completed. ended: events.jsonl has its turn_ended.
		// over: a later turn has begun, or the session has settled.
		completed, ended, over bool
	}
	turns := []turn{{}} // rows before the first turn_started belong to a turn with no start
	turnOf := make([]int, len(data.Lifecycle))
	for i, ev := range data.Lifecycle {
		if ev.Type == "turn_started" {
			turns = append(turns, turn{start: parseTime(ev.TS)})
		}
		turnOf[i] = len(turns) - 1
		if ev.Type == "turn_ended" {
			turns[turnOf[i]].ended = true
		}
	}
	for i := range turns {
		var next time.Time
		if i+1 < len(turns) {
			next = turns[i+1].start
		}
		at := sort.Search(len(completed), func(j int) bool { return !completed[j].Before(turns[i].start) })
		turns[i].completed = at < len(completed) && (next.IsZero() || completed[at].Before(next))
		turns[i].over = i+1 < len(turns) || settled
	}

	plan := rowPlan{skip: map[int]bool{}}
	for i, ev := range data.Lifecycle {
		t := turns[turnOf[i]]
		var reported, decided bool
		switch {
		case ev.Type == "tool_completed" && !strings.EqualFold(ev.Outcome, "success"):
			reported, decided = failed[ev.ToolCallID], t.completed || t.ended || t.over
		case ev.Type == "turn_ended" && ordinaryTurnEnd(ev):
			reported, decided = t.completed, t.completed || t.over
		default:
			continue
		}
		switch {
		case data.UpdatesLines == 0:
		case reported:
			plan.skip[ev.Index] = true
			continue
		case decided:
			continue
		default:
			plan.retry = true
		}
		plan.heldFrom, plan.heldAt = ev.Index, parseTime(ev.TS)
		return plan
	}
	return plan
}

// ordinaryTurnEnd reports a turn_ended row of a turn that ran to its end, which says nothing a
// turn_completed line for the turn does not.
func ordinaryTurnEnd(ev LifecycleEvent) bool {
	switch strings.ToLower(strings.TrimSpace(ev.Outcome)) {
	case "", "completed", "success":
		return ev.CancellationCategory == ""
	}
	return false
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
	return grokEventID(m.updatesRewriteKey(sessionsync.EventCoordinate(m.data.Ref.ID, line, "updates:"+strconv.Itoa(m.updatesOrdinal)+":"+ev.Event.Action)))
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
