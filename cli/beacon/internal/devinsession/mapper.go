package devinsession

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/jsonmap"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/toolclass"
)

// internalModelLabels are values metadata.generation_model takes on rows the compactor wrote,
// not models a turn ran on. Events derived from them carry no model, the label stays in raw,
// and they never become the session's LastModel.
var internalModelLabels = map[string]bool{"compactor": true, "summarizer": true}

// mapper converts one session's rows into events. It holds the session's cursor and mutates it
// as it works (LastModel, the Recent ring, PendingCalls); the collector journals each row's
// changes and rolls them back when that row's events fail to write, so the cursor never
// describes rows the log does not hold.
type mapper struct {
	session Session
	cursor  *Cursor
	out     []MappedEvent
	// recent is the membership view of cursor.Recent, rebuilt per mapper.
	recent map[string]bool
	// journal is the current row's undo record; see rowJournal.
	journal *rowJournal
}

// beginRow starts a journal for the row about to be mapped.
func (m *mapper) beginRow() *rowJournal {
	m.journal = &rowJournal{
		lastModel: m.cursor.LastModel,
		promptID:  m.cursor.PromptID,
		recentLen: len(m.cursor.Recent),
	}
	return m.journal
}

// rollbackRow undoes everything mapping the current row changed in the cursor, so a row whose
// events did not all reach the log is retried from exactly the state it began with.
func (m *mapper) rollbackRow(j *rowJournal) {
	m.journal = nil
	m.cursor.LastModel = j.lastModel
	m.cursor.PromptID = j.promptID
	// The ring only ever appends and evicts from the front, so the row's changes undo as:
	// drop the appended tail, put the evicted head back.
	base := m.cursor.Recent[:len(m.cursor.Recent)-len(j.recentAdded)]
	restored := make([]string, 0, j.recentLen)
	restored = append(restored, j.recentEvicted...)
	restored = append(restored, base...)
	m.cursor.Recent = restored
	for _, digest := range j.recentAdded {
		delete(m.recent, digest)
	}
	for _, digest := range j.recentEvicted {
		m.recent[digest] = true
	}
	for _, id := range j.pendingAdded {
		delete(m.cursor.PendingCalls, id)
	}
	for id, call := range j.pendingRemoved {
		m.cursor.PendingCalls[id] = call
	}
}

func newMapper(session Session, cursor *Cursor) *mapper {
	m := &mapper{session: session, cursor: cursor, recent: map[string]bool{}}
	for _, id := range cursor.Recent {
		m.recent[id] = true
	}
	if m.cursor.PendingCalls == nil {
		m.cursor.PendingCalls = map[string]PendingCall{}
	}
	return m
}

// mapSessionStarted is the one event that precedes the rows: it is not tied to a row, so its
// SourceRowID is 0 and collecting it does not move LastRowID.
func (m *mapper) mapSessionStarted(timestampMS int64) MappedEvent {
	ev := m.base(timestampMS, "session.started", schema.SeverityInfo, "Devin CLI session started", m.fallbackModel())
	raw := map[string]interface{}{
		"title":        m.session.Title,
		"agent_mode":   m.session.AgentMode,
		"backend_type": m.session.BackendType,
		"hidden":       m.session.Hidden,
	}
	for key, field := range map[string]string{"total_acu_cost": "total_acu_cost", "total_credit_cost": "total_credit_cost"} {
		if value, ok := jsonmap.Map(m.sessionMetadata())[key]; ok && value != nil {
			raw[field] = value
		}
	}
	ev.Raw = map[string]interface{}{"devin": raw}
	return m.append(0, timestampMS, "", "session.started", ev)
}

func (m *mapper) sessionMetadata() map[string]interface{} {
	return jsonmap.DecodeObject(m.session.Metadata)
}

// mapRow maps one row into its events, which the collector emits before advancing the cursor
// past the row. priorMessageIDs resolves the node ids the page's compaction copies point back
// at (extensions."compact/prior_node_ids"), which is what separates a resume copy re-inserting
// an old message -- same message_id as a node it names -- from a compaction summary carrying a
// new one.
func (m *mapper) mapRow(row Row, priorMessageIDs map[int64]string) []MappedEvent {
	m.out = nil
	msg := jsonmap.DecodeObject(row.ChatMessage)
	if len(msg) == 0 {
		return nil
	}
	// Devin re-inserts history in two shapes, and both dedupe on message identity rather than
	// row_id. Rows from before message_id existed collapse onto a content-derived id (see
	// messageIDOf), because old builds re-inserted those rows wholesale too.
	messageID := messageIDOf(msg)
	// A compaction copy names the nodes it was made from: it is a duplicate only when a node it
	// names carried the same message_id (a summary of new content names priors but keeps its own
	// id). Any other re-insert is caught by the ring of recently seen ids, which the cursor
	// persists so the check survives across sweeps.
	if priors := priorNodeIDs(row); len(priors) > 0 {
		duplicate := false
		for _, nodeID := range priors {
			if priorMessageIDs[nodeID] == messageID {
				duplicate = true
				break
			}
		}
		m.recordMessageID(messageID)
		if duplicate {
			return nil
		}
	} else if m.seenMessageID(messageID) {
		return nil
	}

	role := strings.ToLower(strings.TrimSpace(jsonmap.String(msg["role"])))
	// A third re-insert shape: an assistant row rewritten with a NEW message_id but the same
	// request_id (real data carries groups of them, usage included, so missing this double-counts
	// token.usage). The request id joins the same ring under a "req:" marker, and the message id
	// is still recorded so a later copy of exactly this row is caught either way.
	if role == "assistant" {
		if requestID := jsonmap.String(jsonmap.Map(msg["metadata"])["request_id"]); requestID != "" {
			if m.seenMessageID("req:" + requestID) {
				m.recordMessageID(messageID)
				return nil
			}
			m.recordMessageID("req:" + requestID)
		}
	}
	switch role {
	case "user":
		m.mapUser(row, msg)
	case "assistant":
		m.mapAssistant(row, msg)
	case "tool":
		m.mapToolResult(row, msg)
	case "system":
		m.mapSystem(row, msg)
	}
	// Conversation rows and system context rows both join the ring: Devin re-inserts the same
	// system-prefix rows (rules, skills, MCP servers, subagent profiles, custom agent prompts)
	// across turns with the same message_id, so recording their id deduplicates them across turns
	// and sweeps.
	switch role {
	case "user", "assistant", "tool", "system":
		m.recordMessageID(messageID)
	}
	return m.out
}

// mapUser emits a prompt for an operator's own input (and a session.context event when Devin
// expanded a slash command into content while keeping the typed command in
// chisel/acp-content-blocks). Non-input user rows are skipped except hook feedback notes such as a
// Stop hook block reason.
func (m *mapper) mapUser(row Row, msg map[string]interface{}) {
	meta := jsonmap.Map(msg["metadata"])
	if isUserInput, _ := meta["is_user_input"].(bool); !isUserInput {
		m.mapNonInputUser(row, msg)
		return
	}
	text := strings.TrimSpace(jsonmap.String(msg["content"]))
	if text == "" {
		return
	}
	messageID := messageIDOf(msg)
	isSubagentTask := strings.ToLower(strings.TrimSpace(jsonmap.String(jsonmap.Map(meta["telemetry"])["source"]))) == "subagent_task"
	if !isSubagentTask {
		m.cursor.PromptID = messageID
	}
	ts := rowTimestampMS(row, meta)
	ev := m.base(ts, "prompt.submitted", schema.SeverityInfo, "Devin CLI prompt submitted", m.fallbackModel())
	// A subagent_task row is a distinct prompt in the trace: reusing the parent's prompt.id would
	// make traceMessageBuilder.samePrompt treat it as a duplicate of the parent prompt and drop
	// the task text. Give it its own message_id while keeping m.cursor.PromptID on the parent turn.
	promptID := m.cursor.PromptID
	if isSubagentTask {
		promptID = messageID
	}
	ev.Prompt = &schema.PromptInfo{ID: promptID, Text: text}
	ev.Content = asymptoteobserve.ContentMarker(text)
	m.append(row.RowID, ts, messageID, "prompt.submitted", ev)
	m.mapCommandExpansion(row, msg, ts, text)
	if link, ok := asymptoteobserve.HandoffLink(ev, text); ok {
		m.append(row.RowID, ts, messageID, "prompt.submitted.handoff", link)
	}
}

func (m *mapper) mapAssistant(row Row, msg map[string]interface{}) {
	meta := jsonmap.Map(msg["metadata"])
	ext := jsonmap.Map(meta["extensions"])
	ts := rowTimestampMS(row, meta)
	messageID := messageIDOf(msg)
	genModel := strings.TrimSpace(jsonmap.String(meta["generation_model"]))

	// Rows the compactor itself produced are bookkeeping, not a reply: their content is the
	// summary text the following devin-rs/summary system row then carries. Reporting it as
	// agent.message would show a summary as something the agent said, so these rows contribute
	// only their token metrics -- with no model, since the label is not one.
	if internalModelLabels[strings.ToLower(genModel)] {
		m.mapUsage(row, msg, ts, "")
		return
	}

	subRaw := subagentRaw(ext)

	// The per-turn model is the point of reading this store: sessions.model only names the
	// latest one. A change between real generation_models is recorded as session.context before
	// the row's other events, so the context event precedes the turn it describes.
	rowModel := m.fallbackModel()
	if realModel := realGenerationModel(genModel); realModel != "" {
		rowModel = realModel
		if m.cursor.LastModel != "" && m.cursor.LastModel != realModel {
			ev := m.base(ts, "session.context", schema.SeverityInfo, "Devin CLI session model changed", realModel)
			ev.Raw = map[string]interface{}{"devin": map[string]interface{}{
				"change": "model_change",
				"from":   m.cursor.LastModel,
				"to":     realModel,
			}}
			m.append(row.RowID, ts, messageID, "model_change", ev)
		}
		m.cursor.LastModel = realModel
	} else if subModel := asymptoteobserve.NormalizeModelName(jsonmap.String(ext["subagent/model"])); subModel != "" {
		// A subagent row without its own generation_model runs on the subagent's profile model.
		rowModel = subModel
	}

	if thinking := strings.TrimSpace(jsonmap.String(jsonmap.Map(msg["thinking"])["thinking"])); thinking != "" {
		ev := m.base(ts, "agent.reasoning", schema.SeverityInfo, "Devin CLI agent reasoning", rowModel)
		ev.Content = asymptoteobserve.ContentMarker(thinking)
		ev.GenAI = jsonmap.WithGenAI(ev.GenAI, func(genAI *schema.GenAIInfo) {
			genAI.Output = &schema.GenAIOutputInfo{Messages: asymptoteobserve.ReasoningOutputMessages(thinking)}
		})
		ev.Raw = jsonmap.MergeRaw(ev.Raw, "devin", subRaw)
		m.append(row.RowID, ts, messageID, "reasoning", ev)
	}

	if text := strings.TrimSpace(jsonmap.String(msg["content"])); text != "" {
		ev := m.base(ts, "agent.message", schema.SeverityInfo, "Devin CLI assistant message", rowModel)
		ev.Content = asymptoteobserve.ContentMarker(text)
		ev.GenAI = jsonmap.WithGenAI(ev.GenAI, func(genAI *schema.GenAIInfo) {
			genAI.Output = &schema.GenAIOutputInfo{Messages: asymptoteobserve.TextOutputMessages(text)}
		})
		ev.Raw = jsonmap.MergeRaw(ev.Raw, "devin", subRaw)
		if finish := jsonmap.String(meta["finish_reason"]); finish != "" {
			ev.Raw = jsonmap.MergeRaw(ev.Raw, "devin", map[string]interface{}{"finish_reason": finish})
		}
		m.append(row.RowID, ts, messageID, "agent.message", ev)
	}

	for idx, call := range toolCallsOf(msg) {
		m.mapToolCall(row, msg, ts, call, idx, rowModel, subRaw)
	}

	m.mapUsage(row, msg, ts, rowModel)
}

func (m *mapper) mapToolCall(row Row, msg map[string]interface{}, ts int64, call toolCall, idx int, rowModel string, subRaw map[string]interface{}) {
	messageID := messageIDOf(msg)
	server, tool := mcpForCall(call)
	action, message := "tool.invoked", "Devin CLI tool invoked"
	isMCP := server != "" || tool != "" || toolclass.Devin.Classify(toolclass.Call{Name: call.Name}).Kind == toolclass.MCP
	if isMCP {
		action, message = "mcp.tool_invoked", "Devin CLI MCP tool invoked"
	}
	ev := m.base(ts, action, schema.SeverityInfo, message, rowModel)
	ev.Tool = &schema.ToolInfo{Name: call.Name, Command: call.Command, Path: call.Path}
	ev.GenAI = jsonmap.WithGenAI(ev.GenAI, func(genAI *schema.GenAIInfo) {
		genAI.Operation = &schema.GenAIOperationInfo{Name: "execute_tool"}
		genAI.Tool = &schema.GenAIToolInfo{
			Name: call.Name,
			Call: &schema.GenAIToolCallInfo{ID: call.ID, Arguments: call.Arguments},
		}
	})
	if isMCP {
		ev.MCP = &schema.MCPInfo{Server: server, Tool: asymptoteobserve.FirstNonEmpty(tool, strings.TrimSpace(call.Name))}
	}
	if call.ID != "" {
		// Only the fields a later result needs are persisted -- arguments can be hundreds of
		// kilobytes for an edit or write.
		if old, ok := m.cursor.PendingCalls[call.ID]; ok {
			m.journalPendingRemoved(call.ID, old)
		} else {
			m.journal.pendingAdded = append(m.journal.pendingAdded, call.ID)
		}
		m.cursor.PendingCalls[call.ID] = PendingCall{
			ID:        call.ID,
			Name:      call.Name,
			Model:     rowModel,
			Command:   call.Command,
			Path:      call.Path,
			MCPServer: server,
			MCPTool:   tool,
		}
	}
	suffix := "tool_call." + call.ID
	if call.ID == "" {
		suffix = fmt.Sprintf("tool_call.%d", idx)
	}
	ev.Raw = jsonmap.MergeRaw(ev.Raw, "devin", subRaw)
	m.append(row.RowID, ts, messageID, suffix, ev)
}

func (m *mapper) mapUsage(row Row, msg map[string]interface{}, ts int64, model string) {
	meta := jsonmap.Map(msg["metadata"])
	metrics := jsonmap.Map(meta["metrics"])
	field := func(key string) int64 {
		v, _ := numberField(metrics, key)
		return v
	}
	// Devin's input count excludes cache reads and writes, the same additive shape gen_ai.usage
	// uses.
	usage := asymptoteobserve.NewUsage(field("input_tokens"), field("output_tokens"), field("cache_read_tokens"), field("cache_creation_tokens"), 0, 0)
	if usage == nil {
		return
	}
	ev := m.base(ts, "token.usage", schema.SeverityInfo, "Devin CLI token usage", model)
	ev.GenAI = jsonmap.WithGenAI(ev.GenAI, func(genAI *schema.GenAIInfo) { genAI.Usage = usage })
	raw := subagentRaw(jsonmap.Map(meta["extensions"]))
	raw["generation_model"] = jsonmap.String(meta["generation_model"])
	if requestID := jsonmap.String(meta["request_id"]); requestID != "" {
		raw["request_id"] = requestID
	}
	ev.Raw = jsonmap.MergeRaw(ev.Raw, "devin", raw)
	m.append(row.RowID, ts, messageIDOf(msg), "usage", ev)
}

func (m *mapper) mapToolResult(row Row, msg map[string]interface{}) {
	meta := jsonmap.Map(msg["metadata"])
	ext := jsonmap.Map(meta["extensions"])
	ts := rowTimestampMS(row, meta)
	messageID := messageIDOf(msg)
	callID := jsonmap.String(msg["tool_call_id"])

	// The call id is how a result finds its invocation, but it is not trusted as unique: some
	// models mint ids like "read_12" or "functions.read:3" and reuse them inside a session for
	// genuinely different calls. Sequential use still resolves correctly -- a result deletes the
	// pending entry it answers -- and only genuinely unknown ids fall through to the row's own
	// telemetry for a name.
	call, known := m.cursor.PendingCalls[callID]
	if !known {
		call = PendingCall{ID: callID}
	} else {
		m.journalPendingRemoved(callID, call)
	}
	delete(m.cursor.PendingCalls, callID)
	if call.Name == "" {
		// Calls the pending map never saw (invoked before Beacon's cursor, or an id collision)
		// still carry the tool's own name in telemetry.operation.
		call.Name = jsonmap.String(jsonmap.Map(meta["telemetry"])["operation"])
	}
	model := call.Model
	if model == "" {
		model = m.fallbackModel()
	}

	resultMeta := jsonmap.Map(ext["chisel/tool_result_meta"])
	terminal := jsonmap.Map(ext["chisel/terminal_output"])
	kind := strings.ToLower(strings.TrimSpace(jsonmap.String(resultMeta["kind"])))
	failure := failureReason(resultMeta["failure_reason"])

	success := true
	if value, ok := resultMeta["success"]; ok {
		success = truthy(value)
	} else if failure.present {
		success = false
	}
	exitCode, hasExit := jsonmap.ExitCode(jsonmap.Map(terminal["exit"])["exit_code"])
	// The runtime's own success flag says whether the call failed; a command that ran and exited
	// non-zero is still a command, marked with the error its exit code names.
	failed := !success || (hasExit && exitCode != 0)

	content := jsonmap.String(msg["content"])
	// Only a call whose recorded arguments carry the command is a command event: Devin's
	// execute-kind tools (get_output and friends) have no command argument, so classifying by
	// kind or name alone produced command.executed events with an empty command on real data.
	class := toolclass.Devin.Classify(toolclass.Call{Name: call.Name, Command: call.Command != "", Result: resultMeta})
	isMCP := class.Kind == toolclass.MCP || call.MCPServer != "" || call.MCPTool != ""
	if class.Kind == toolclass.MCP {
		// The call's own event recorded the MCP invocation (mapToolCall); its result reports that
		// the call finished, and an mcp.tool_invoked here would name the same call twice.
		class = toolclass.Devin.Of(toolclass.Tool, false)
	}
	var exitCodeEvidence *int
	if hasExit {
		exitCodeEvidence = &exitCode
	}
	class = toolclass.Devin.Outcome(class.Kind, !success, exitCodeEvidence, errorType(call, failure, hasExit, exitCode))
	ev := m.base(ts, class.Action, class.Severity, class.Message, model)
	if class.Failed {
		ev.Error = &schema.ErrorInfo{Type: class.ErrorType}
	} else if failed {
		ev.Error = &schema.ErrorInfo{Type: errorType(call, failure, hasExit, exitCode)}
	}
	switch {
	case class.Kind == toolclass.Command:
		ev.Command = &schema.CommandInfo{Command: call.Command, Output: content}
		// chisel/terminal_output.exit is a terminal record, not text parsed from the model-visible
		// result. Keep it even when a runtime label (for example Canceled) makes the call
		// tool.failed: the process ran and its real exit status remains useful evidence.
		if hasExit {
			ev.Command.ExitCode = &exitCode
		}
		ev.Tool = &schema.ToolInfo{Name: call.Name, Command: call.Command}
	case class.Kind.IsFile():
		ev.File = &schema.FileInfo{Path: call.Path, Operation: class.Kind.FileOperation(), Language: jsonmap.Language(call.Path)}
		ev.Tool = &schema.ToolInfo{Name: call.Name, Path: call.Path}
	default:
		if isMCP {
			ev.MCP = &schema.MCPInfo{Server: call.MCPServer, Tool: asymptoteobserve.FirstNonEmpty(call.MCPTool, strings.TrimSpace(call.Name))}
		}
		ev.Tool = &schema.ToolInfo{Name: call.Name, Command: call.Command, Path: call.Path}
	}
	ev.GenAI = jsonmap.WithGenAI(ev.GenAI, func(genAI *schema.GenAIInfo) {
		genAI.Tool = &schema.GenAIToolInfo{Name: call.Name, Call: &schema.GenAIToolCallInfo{ID: callID, Result: content}}
	})
	ev.Content = asymptoteobserve.ContentMarker(content)
	ev.Raw = jsonmap.MergeRaw(ev.Raw, "devin", m.resultRaw(kind, resultMeta, terminal, ext, hasExit, exitCode))
	m.append(row.RowID, ts, messageID, "tool_result", ev)

	// A PostToolUse hook that rewrote the tool's output leaves the original output in
	// chisel/terminal_output.text while content holds what the model actually received.
	m.mapReplacedToolOutput(row, ts, messageID, call, callID, model, content, terminal)

	// An operator's rejection of the call is a second fact the tool result alone does not
	// carry, so it gets its own event the way a denied approval does on the hook path.
	if failure.rejected {
		ev := m.base(ts, asymptoteobserve.ApprovalAction(asymptoteobserve.ApprovalDecisionDeny), schema.SeverityMedium, "Devin CLI tool call rejected", model)
		reason := strings.TrimSpace(content)
		if reason == "" {
			reason = "rejected without prompting"
			if failure.interactive {
				reason = "operator rejected the tool call"
			}
		}
		ev.Approval = &schema.ApprovalInfo{Required: true, Decision: asymptoteobserve.ApprovalDecisionDeny, Reason: reason}
		ev.Tool = &schema.ToolInfo{Name: call.Name}
		ev.GenAI = jsonmap.WithGenAI(ev.GenAI, func(genAI *schema.GenAIInfo) {
			genAI.Tool = &schema.GenAIToolInfo{Name: call.Name, Call: &schema.GenAIToolCallInfo{ID: callID, Result: content}}
		})
		if content != "" {
			ev.Content = asymptoteobserve.ContentMarker(content)
		}
		ev.Raw = map[string]interface{}{"devin": map[string]interface{}{"rejected_interactive": failure.interactive}}
		m.append(row.RowID, ts, messageID, "approval", ev)
	}
}

// mapSystem maps a compaction summary row (extensions["devin-rs/summary"]) to session.compacted
// and delegates runtime-injected context rows (rules, skills, hooks, MCP instructions, subagent
// profiles and custom subagent prompts) to mapSystemContext.
func (m *mapper) mapSystem(row Row, msg map[string]interface{}) {
	meta := jsonmap.Map(msg["metadata"])
	ext := jsonmap.Map(meta["extensions"])
	summary := jsonmap.Map(ext["devin-rs/summary"])
	if len(summary) == 0 {
		m.mapSystemContext(row, msg)
		return
	}
	ts := rowTimestampMS(row, meta)
	text := strings.TrimSpace(jsonmap.String(msg["content"]))
	ev := m.base(ts, "session.compacted", schema.SeverityInfo, "Devin CLI session compacted", m.fallbackModel())
	ev.Content = asymptoteobserve.ContentMarker(text)
	raw := map[string]interface{}{"summary_source": jsonmap.String(summary["source"])}
	if text != "" {
		// The content marker is only a marker; the summary text itself goes in raw, as the
		// other collectors do for summaries.
		raw["summary"] = text
	}
	if summarized, ok := numberField(nodeMetadata(row), "summarized_from"); ok {
		raw["summarized_from"] = summarized
	}
	ev.Raw = map[string]interface{}{"devin": raw}
	m.append(row.RowID, ts, messageIDOf(msg), "compacted", ev)
}

func (m *mapper) base(timestampMS int64, action string, severity schema.Severity, message, model string) schema.Event {
	ev := schema.NewEvent(schema.NewEventOptions{
		Action:   action,
		Severity: severity,
		Message:  message,
		Origin:   schema.OriginLocal,
		Fidelity: schema.FidelityObserved,
		Harness: schema.HarnessInfo{
			Name:             Harness,
			CollectionMethod: schema.CollectionMethodPoll,
		},
	})
	if timestampMS > 0 {
		ev.Timestamp = schema.FormatTimestamp(time.UnixMilli(timestampMS))
	}
	ev.Session = &schema.SessionInfo{ID: m.session.ID, WorkingDirectory: m.session.WorkingDirectory}
	if action != "session.started" {
		asymptoteobserve.SetPromptID(&ev, m.cursor.PromptID)
	}
	if model != "" {
		ev.Model = model
		ev.GenAI = jsonmap.WithGenAI(ev.GenAI, func(genAI *schema.GenAIInfo) {
			genAI.Request = &schema.GenAIRequestInfo{Model: model}
		})
	}
	return ev
}

func (m *mapper) append(sourceRowID int64, timestampMS int64, messageID, suffix string, ev schema.Event) MappedEvent {
	// The id is keyed on message_id, not row_id: Devin's resume and compaction copies reuse the
	// message's own id, so a retried sweep and a re-inserted row produce the same event id.
	// Determinism is what the consumers rely on -- the Beacon ingest side and `beacon share`
	// re-uploads treat equal ids as one event; the local writer's own heuristic (matching tool
	// call ids, or near-identical timing across capture paths) is a separate check.
	ev.Event.ID = devinEventID(fmt.Sprintf("%s:%s:%s", m.session.ID, messageID, suffix))
	item := MappedEvent{SourceRowID: sourceRowID, TimestampMS: timestampMS, Event: ev}
	m.out = append(m.out, item)
	return item
}

// fallbackModel is the model for events that carry none of their own: the last real
// generation_model the session produced, else the model the session row advertises.
func (m *mapper) fallbackModel() string {
	if m.cursor.LastModel != "" {
		return m.cursor.LastModel
	}
	return asymptoteobserve.NormalizeModelName(m.session.Model)
}

// subagentRaw is the provenance a subagent's own row carries: which subagent produced it and
// under which profile.
func subagentRaw(ext map[string]interface{}) map[string]interface{} {
	raw := map[string]interface{}{}
	if id := jsonmap.String(ext["subagent/agent_id"]); id != "" {
		raw["subagent_id"] = id
	}
	if profile := jsonmap.String(ext["subagent/profile_name"]); profile != "" {
		raw["subagent_profile"] = profile
	}
	return raw
}

func (m *mapper) resultRaw(kind string, resultMeta, terminal, ext map[string]interface{}, hasExit bool, exitCode int) map[string]interface{} {
	raw := map[string]interface{}{}
	if kind != "" {
		raw["kind"] = kind
	}
	if failure, present := resultMeta["failure_reason"]; present && failure != nil {
		raw["failure_reason"] = failure
	}
	if hasExit {
		raw["exit_code"] = exitCode
	}
	if approved := jsonmap.String(ext["chisel/approved_by"]); approved != "" {
		raw["approved_by"] = approved
	}
	if cwd := jsonmap.String(terminal["cwd"]); cwd != "" {
		raw["cwd"] = cwd
	}
	return raw
}

// messageIDDigest is what the ring stores: 16 hex chars of sha256, which is what the cursor's
// recent_message_ids entries are.
func messageIDDigest(messageID string) string {
	sum := sha256.Sum256([]byte(messageID))
	return hex.EncodeToString(sum[:])[:16]
}

func (m *mapper) seenMessageID(messageID string) bool {
	return m.recent[messageIDDigest(messageID)]
}

func (m *mapper) recordMessageID(messageID string) {
	if messageID == "" {
		return
	}
	digest := messageIDDigest(messageID)
	if m.recent[digest] {
		return
	}
	m.recent[digest] = true
	if m.journal != nil {
		m.journal.recentAdded = append(m.journal.recentAdded, digest)
	}
	m.cursor.Recent = append(m.cursor.Recent, digest)
	if len(m.cursor.Recent) > recentMessageIDLimit {
		for _, dropped := range m.cursor.Recent[:len(m.cursor.Recent)-recentMessageIDLimit] {
			delete(m.recent, dropped)
			if m.journal != nil {
				m.journal.recentEvicted = append(m.journal.recentEvicted, dropped)
			}
		}
		m.cursor.Recent = append([]string(nil), m.cursor.Recent[len(m.cursor.Recent)-recentMessageIDLimit:]...)
	}
}

// journalPendingRemoved remembers a pending call the current row took out of the map -- either
// a result resolving its call or an invocation overwriting one -- so a rollback can restore it.
func (m *mapper) journalPendingRemoved(id string, call PendingCall) {
	if m.journal == nil {
		return
	}
	if m.journal.pendingRemoved == nil {
		m.journal.pendingRemoved = map[string]PendingCall{}
	}
	if _, recorded := m.journal.pendingRemoved[id]; !recorded {
		m.journal.pendingRemoved[id] = call
	}
}

// realGenerationModel is the normalized model a row's generation_model names, or empty when it
// is absent or an internal label rather than a model.
func realGenerationModel(genModel string) string {
	if genModel == "" || internalModelLabels[strings.ToLower(genModel)] {
		return ""
	}
	return asymptoteobserve.NormalizeModelName(genModel)
}

// toolCall is one entry of a chat_message's tool_calls array.
type toolCall struct {
	ID        string
	Name      string
	Arguments map[string]interface{}
	Command   string
	Path      string
}

func toolCallsOf(msg map[string]interface{}) []toolCall {
	raw, ok := msg["tool_calls"].([]interface{})
	if !ok {
		return nil
	}
	out := make([]toolCall, 0, len(raw))
	for _, item := range raw {
		entry := jsonmap.Map(item)
		if len(entry) == 0 {
			continue
		}
		args := decodeArguments(entry["arguments"])
		name := asymptoteobserve.FirstNonEmpty(jsonmap.String(entry["name"]), jsonmap.String(jsonmap.Map(entry["function"])["name"]))
		call := toolCall{
			ID:        asymptoteobserve.FirstNonEmpty(jsonmap.String(entry["id"]), jsonmap.String(entry["tool_call_id"])),
			Name:      name,
			Arguments: args,
			Command:   asymptoteobserve.ToolCommandLine(name, args),
			Path:      asymptoteobserve.ToolPath(args, "file_path", "path"),
		}
		out = append(out, call)
	}
	return out
}

// mcpForCall names the MCP server and tool a call reaches: either a native mcp__server__tool
// name or the mcp_call_tool adapter carrying them in its arguments.
func mcpForCall(call toolCall) (server, tool string) {
	if call.Name == "mcp_call_tool" {
		return jsonmap.String(call.Arguments["server_name"]), jsonmap.String(call.Arguments["tool_name"])
	}
	server, tool, _ = asymptoteobserve.SplitMCPToolName(call.Name)
	return server, tool
}

// failureReason is a decoded chisel/tool_result_meta failure_reason: either a plain label
// ("ToolError", "ValidationError", "Canceled") or the rejection object {"Rejected":{"interactive":…}}.
type failureInfo struct {
	present     bool
	label       string
	rejected    bool
	interactive bool
}

func failureReason(value interface{}) failureInfo {
	switch typed := value.(type) {
	case nil:
		return failureInfo{}
	case string:
		return failureInfo{present: true, label: typed}
	default:
		rejected := jsonmap.Map(jsonmap.Map(typed)["Rejected"])
		if rejected == nil {
			return failureInfo{present: true}
		}
		interactive, _ := rejected["interactive"].(bool)
		return failureInfo{present: true, rejected: true, interactive: interactive}
	}
}

// errorType is the error.type a failed tool result carries: a command's nonzero exit is the
// command failing, an operator rejection is a rejection, the runtime's own label snakes down,
// and anything else is a generic tool error.
func errorType(call PendingCall, failure failureInfo, hasExit bool, exitCode int) string {
	if failure.rejected {
		return "rejected"
	}
	if failure.label != "" {
		return snakeCase(failure.label)
	}
	if hasExit && exitCode != 0 && call.Command != "" {
		return "command_failed"
	}
	return "tool_error"
}

func snakeCase(label string) string {
	var out strings.Builder
	for i, r := range label {
		if r >= 'A' && r <= 'Z' {
			if i > 0 {
				out.WriteByte('_')
			}
			out.WriteRune(r - 'A' + 'a')
		} else {
			out.WriteRune(r)
		}
	}
	return out.String()
}

// rowTimestampMS prefers the message's own metadata.created_at (ISO-8601 with microseconds, when
// the runtime recorded the turn) and falls back to the node's created_at seconds.
func rowTimestampMS(row Row, meta map[string]interface{}) int64 {
	if value := strings.TrimSpace(jsonmap.String(meta["created_at"])); value != "" {
		if ts, ok := asymptoteobserve.ParseAnyTimestamp(value); ok {
			return ts.UnixMilli()
		}
	}
	return row.CreatedAtMS
}

// messageIDOf is the row's dedupe identity. Rows written before message_id existed get a
// content-derived id instead: old builds re-inserted those rows wholesale, so content is the
// right identity -- the same row re-read anywhere is the same row, and two different rows are
// different.
func messageIDOf(msg map[string]interface{}) string {
	if id := jsonmap.String(msg["message_id"]); id != "" {
		return id
	}
	digest := sha256.New()
	for _, part := range []interface{}{
		msg["role"],
		msg["content"],
		msg["tool_call_id"],
		msg["tool_calls"],
		jsonmap.Map(msg["thinking"])["thinking"],
	} {
		switch typed := part.(type) {
		case string:
			io.WriteString(digest, typed)
		default:
			data, _ := json.Marshal(part)
			digest.Write(data)
		}
		digest.Write([]byte{0})
	}
	return "legacy-" + hex.EncodeToString(digest.Sum(nil))[:16]
}

// nodeMetadata decodes the row's node metadata column, which may be SQL NULL or the literal
// string "null".
func nodeMetadata(row Row) map[string]interface{} {
	raw := strings.TrimSpace(row.NodeMetadata)
	if raw == "" || raw == "null" {
		return nil
	}
	return jsonmap.DecodeObject(raw)
}

// priorNodeIDs reads the compaction linkage out of a row's node metadata.
func priorNodeIDs(row Row) []int64 {
	ext := jsonmap.Map(nodeMetadata(row)["extensions"])
	list, _ := ext["compact/prior_node_ids"].([]interface{})
	if len(list) == 0 {
		return nil
	}
	out := make([]int64, 0, len(list))
	for _, item := range list {
		if id, ok := jsonmap.Int64(item); ok {
			out = append(out, id)
		}
	}
	return out
}

// collectPriorNodeIDs gathers the node ids a page's rows point back at, deduped, for one batched
// priorMessageIDs lookup instead of a query per row.
func collectPriorNodeIDs(rows []Row) []int64 {
	seen := map[int64]bool{}
	var out []int64
	for _, row := range rows {
		for _, id := range priorNodeIDs(row) {
			if !seen[id] {
				seen[id] = true
				out = append(out, id)
			}
		}
	}
	return out
}

func decodeArguments(value interface{}) map[string]interface{} {
	switch typed := value.(type) {
	case string:
		return jsonmap.DecodeObject(typed)
	case map[string]interface{}:
		return typed
	default:
		return nil
	}
}

func truthy(value interface{}) bool {
	switch typed := value.(type) {
	case bool:
		return typed
	case float64:
		return typed != 0
	case string:
		return typed == "true" || typed == "1"
	}
	return false
}

// numberField returns a JSON number from an object while telling "absent" and "null" from a
// present zero: Devin's metrics may carry null fields, and a present zero is a real count.
func numberField(m map[string]interface{}, key string) (int64, bool) {
	value, ok := m[key]
	if !ok || value == nil {
		return 0, false
	}
	return jsonmap.Int64(value)
}

var devinIDNamespace = [16]byte{
	0xfd, 0xee, 0x9b, 0x63, 0xfb, 0x48, 0xa9, 0x7b,
	0xbe, 0x30, 0x30, 0x22, 0xe2, 0xb2, 0xa5, 0xd1,
}

// devinEventID derives the deterministic, UUIDv5-shaped event id every poll event carries: a
// namespaced SHA-1 over the dedup coordinate, like hermesEventID but with its own namespace so a
// Devin id can never collide with another collector's.
func devinEventID(dedupID string) string {
	return asymptoteobserve.NamespacedUUID(devinIDNamespace, dedupID)
}
