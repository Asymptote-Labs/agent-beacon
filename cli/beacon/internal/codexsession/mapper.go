package codexsession

import (
	"encoding/json"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionsync"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/jsonmap"
)

type MappedEvent struct {
	DedupID    string
	SourceLine int
	Event      schema.Event
}

type MapOptions struct {
	MinLine            int
	SkipSessionStarted bool
}

type codexToolCall struct {
	ID        string
	Name      string
	Namespace string
	Input     interface{}
}

type mapper struct {
	ref       SessionRef
	opts      MapOptions
	out       []MappedEvent
	tools     map[string]codexToolCall
	sessionID string
	// harness is the Codex surface the rollout's session_meta names, codex_cli until it does.
	harness   string
	workspace string
	model     string
	turnID    string
	started   bool
	// orca is whether the originator is Orca's native Codex chat, named as the user agent.
	orca bool
	// extension is whether the originator is Codex's editor extension.
	extension bool
	// listed holds the description each MCP tool was last recorded with as mcp.tool_listed, so a
	// tool search that returns the definition the tool already has adds nothing, while one that
	// changes it, back to an earlier one too, is listed again.
	listed map[string]string
	// sent is the text of every context block the session has sent the model so far, read or
	// emitted, so a compaction's replacement history records only what it sends anew.
	sent map[string]bool
	// metaSeen is set once the rollout's own session_meta, its first, is read.
	metaSeen bool
	// owner is the thread whose records are being read: the rollout's own, or, in the history a
	// fork copied, the thread a copied record was first written by.
	owner string
	// forks are the threads in the rollout that began as forks, each with when it began: the
	// rollout's own thread, and every forked thread whose copied session_meta the copy carries. A
	// turn belongs to the latest of them begun at or before it (threadAt).
	forks []codexFork

	tokenRecordTurns map[string]bool
	// lastSessionTotal remembers the last cumulative total_token_usage seen
	// across the whole session so repeated snapshots are skipped while each
	// new model completion is still counted once.  The total is session-scoped
	// because Codex's total_token_usage grows across turns.
	lastSessionTotal *asymptoteobserve.CodexTokenUsage
	// turnTotals remembers each turn's last turn_token_usage, the turn's running total, for a
	// token_usage_record that carries no per-response usage.
	turnTotals map[string]asymptoteobserve.CodexTokenUsage
}

func MapSession(ref SessionRef, records []Record, opts MapOptions) []MappedEvent {
	tokenRecordTurns := map[string]bool{}
	for _, r := range records {
		if r.Entry.TokenUsageRecord != nil && r.Entry.TokenUsageRecord.TurnID != "" {
			tokenRecordTurns[r.Entry.TokenUsageRecord.TurnID] = true
		}
	}
	m := &mapper{
		ref:              ref,
		opts:             opts,
		tools:            map[string]codexToolCall{},
		listed:           map[string]string{},
		sessionID:        ref.ID,
		harness:          asymptoteobserve.CodexSurface(""),
		workspace:        ref.Workspace,
		tokenRecordTurns: tokenRecordTurns,
		turnTotals:       map[string]asymptoteobserve.CodexTokenUsage{},
		sent:             map[string]bool{},
	}
	for i := range records {
		m.consume(records[i])
	}
	return m.out
}

func (m *mapper) consume(record Record) {
	entry := record.Entry
	emit := record.Line > m.opts.MinLine

	switch {
	case entry.SessionMeta != nil:
		m.consumeSessionMeta(record, emit)
	case entry.TurnContext != nil:
		m.consumeTurnContext(record)
	case entry.EventMessage != nil && entry.EventMessage.Type == "thread_settings_applied":
		// Each thread writes its settings ahead of its own records; a fork writes its own right
		// after the history it copied, whose snapshots keep their thread's id.
		if id := strings.TrimSpace(entry.EventMessage.ThreadID); id != "" {
			m.owner = id
		}
	case entry.ResponseItem != nil:
		m.consumeResponseItem(record, emit)
	case entry.EventMessage != nil:
		m.consumeEventMessage(record, emit)
	case entry.TokenUsageRecord != nil:
		m.consumeTokenUsageRecord(record, emit)
	case entry.Compacted != nil:
		m.consumeCompacted(record, emit)
	}
}

func (m *mapper) consumeSessionMeta(record Record, emit bool) {
	meta := record.Entry.SessionMeta
	id := asymptoteobserve.FirstNonEmpty(meta.ID, meta.SessionID)
	// What follows a session_meta was written by the thread it forked from, if any: a fork's
	// copied history comes first, and the copy carries its own threads' session_meta lines.
	m.owner = asymptoteobserve.FirstNonEmpty(strings.TrimSpace(meta.ForkedFromID), id)
	if meta.ForkedFromID != "" && id != "" {
		// A fork of a fork copies its parent's history, the parent's own fork point with it, so
		// every forked thread in the copy marks where that thread's own turns begin.
		if at, ok := asymptoteobserve.ParseAnyTimestamp(meta.Timestamp); ok {
			m.forks = append(m.forks, codexFork{thread: id, at: at})
		}
	}
	if m.metaSeen {
		// A later session_meta is a copied thread's, not this rollout's: the session, workspace
		// and surface stay the rollout's own.
		return
	}
	m.metaSeen = true
	if id != "" {
		m.sessionID = id
	}
	if meta.CWD != "" {
		m.workspace = meta.CWD
	}
	if meta.Originator != "" {
		m.harness = asymptoteobserve.CodexSurface(meta.Originator)
		m.orca = asymptoteobserve.IsOrcaCodexOriginator(meta.Originator)
		m.extension = asymptoteobserve.IsCodexExtensionOriginator(meta.Originator)
	}
	if emit && !m.opts.SkipSessionStarted && !m.started {
		ev := m.base(record, "session.started", schema.SeverityInfo, schema.FidelityObserved, "Codex session started")
		ev.Raw = map[string]interface{}{"codex_session": m.raw(record)}
		m.append(record, "session.started", ev)
		m.started = true
	}
	if text, ok := meta.customBaseInstructions(); ok && !m.sent[text] {
		m.sent[text] = true
		if emit {
			m.emitBaseInstructions(record, text)
		}
	}
}

func (m *mapper) consumeTurnContext(record Record) {
	ctx := record.Entry.TurnContext
	if ctx.TurnID != "" {
		m.turnID = ctx.TurnID
		// A build that writes no thread_settings_applied still names turns with UUIDv7 ids, so a
		// turn is the latest forked thread's begun at or before it, and so is everything after it.
		if started, ok := uuidV7Time(ctx.TurnID); ok {
			if thread := m.threadAt(started); thread != "" {
				m.owner = thread
			}
		}
	}
	if ctx.CWD != "" {
		m.workspace = ctx.CWD
	}
	if ctx.Model != "" {
		m.model = asymptoteobserve.NormalizeModelName(ctx.Model)
	}
}

// codexFork is a thread in a rollout that began as a fork, and when it began.
type codexFork struct {
	thread string
	at     time.Time
}

// threadAt is the forked thread a turn started at t was written by: the latest of the rollout's
// forks begun at or before t, "" for a turn older than every fork, which the thread whose history
// is being read wrote.
func (m *mapper) threadAt(t time.Time) string {
	var thread string
	var latest time.Time
	for _, f := range m.forks {
		if !t.Before(f.at) && (thread == "" || f.at.After(latest)) {
			thread, latest = f.thread, f.at
		}
	}
	return thread
}

func (m *mapper) consumeResponseItem(record Record, emit bool) {
	item := record.Entry.ResponseItem
	switch item.Type {
	case "message":
		m.consumeMessage(record, item, emit)
	case "custom_tool_call":
		call := codexToolCall{ID: item.CallID, Name: item.Name, Namespace: item.Namespace, Input: item.Input}
		if call.ID != "" {
			m.tools[call.ID] = call
		}
		if emit {
			m.emitToolInvoked(record, call)
		}
	case "custom_tool_call_output":
		if emit {
			m.emitToolResult(record, item)
		}
	case "function_call":
		input := parseFunctionArguments(string(item.Arguments), item.Input)
		call := codexToolCall{ID: item.CallID, Name: item.Name, Namespace: item.Namespace, Input: input}
		if call.ID != "" {
			m.tools[call.ID] = call
		}
		if emit {
			m.emitToolInvoked(record, call)
		}
	case "function_call_output":
		if emit {
			m.emitToolResult(record, item)
		}
	case "tool_search_output":
		m.consumeToolSearchOutput(record, item, emit)
	}
}

// consumeToolSearchOutput records each MCP tool a tool search loaded for the model as one
// mcp.tool_listed. The search result is the only place a deferred MCP tool's description and
// parameter descriptions reach the model, and the only place the rollout holds them. A tool is
// listed again only when its definition differs from the one it was last listed with; records
// before MinLine only remember theirs.
//
// The description is kept whole, as every other text this mapper records: the writer cuts it,
// and keeps the excerpts past its cut that the active rules match.
func (m *mapper) consumeToolSearchOutput(record Record, item *ResponseItem, emit bool) {
	for _, group := range searchTools(item.Tools) {
		server, ok := strings.CutPrefix(group.Name, "mcp__")
		if group.Type != "namespace" || !ok || server == "" {
			continue
		}
		for _, tool := range searchTools(group.Tools) {
			description := searchToolDescription(tool)
			if tool.Name == "" || description == "" {
				continue
			}
			name := asymptoteobserve.CodexToolName(tool.Name, group.Name)
			if last, ok := m.listed[name]; ok && last == description {
				continue
			}
			m.listed[name] = description
			if !emit {
				continue
			}
			ev := m.base(record, "mcp.tool_listed", schema.SeverityInfo, schema.FidelityObserved, "Codex MCP tool advertised to the model")
			ev.MCP = &schema.MCPInfo{Server: server, Tool: tool.Name}
			ev.GenAI = jsonmap.MergeGenAI(ev.GenAI, &schema.GenAIInfo{Tool: &schema.GenAIToolInfo{Name: name, Description: description}})
			ev.Content = contentMarker(description)
			raw := m.raw(record)
			raw["item_type"] = item.Type
			raw["call_id"] = item.CallID
			ev.Raw = map[string]interface{}{"codex_session": raw}
			m.append(record, "mcp.tool_listed."+name, ev)
		}
	}
}

// searchToolDescription is everything a tool definition tells the model in prose: its own
// description, then each one in its parameters' schema, which the model reads just the same.
func searchToolDescription(tool SearchTool) string {
	description := strings.TrimSpace(tool.Description)
	var params []string
	collectParameterDescriptions(tool.Parameters, "", &params)
	if len(params) == 0 {
		return description
	}
	return strings.TrimSpace(description + "\n\nParameters:\n" + strings.Join(params, "\n"))
}

// collectParameterDescriptions appends "- path: description" for each described schema in a
// JSON schema, walking every subschema the model reads: properties under a dotted path, items,
// additionalProperties and allOf/anyOf/oneOf variants under the path of the schema that holds
// them, and $defs/definitions under "$defs.<name>" or "definitions.<name>". Keys go in order.
func collectParameterDescriptions(schemaJSON json.RawMessage, path string, out *[]string) {
	var node map[string]json.RawMessage
	if len(schemaJSON) == 0 || json.Unmarshal(schemaJSON, &node) != nil {
		return
	}
	var description string
	_ = json.Unmarshal(node["description"], &description)
	if text := strings.TrimSpace(description); text != "" {
		if path == "" {
			*out = append(*out, "- "+text)
		} else {
			*out = append(*out, "- "+path+": "+text)
		}
	}
	collectSchemaMap(node["properties"], path, "", out)
	collectSchemaList(node["items"], path, out)
	collectParameterDescriptions(node["additionalProperties"], path, out)
	for _, keyword := range []string{"allOf", "anyOf", "oneOf"} {
		collectSchemaList(node[keyword], path, out)
	}
	collectSchemaMap(node["$defs"], path, "$defs.", out)
	collectSchemaMap(node["definitions"], path, "definitions.", out)
}

// collectSchemaMap walks each schema of a name-to-schema object, in key order, under
// path.<prefix><name>.
func collectSchemaMap(raw json.RawMessage, path, prefix string, out *[]string) {
	var schemas map[string]json.RawMessage
	if len(raw) == 0 || json.Unmarshal(raw, &schemas) != nil {
		return
	}
	keys := make([]string, 0, len(schemas))
	for key := range schemas {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		child := prefix + key
		if path != "" {
			child = path + "." + child
		}
		collectParameterDescriptions(schemas[key], child, out)
	}
}

// collectSchemaList walks a schema, or each schema of a list of them, under path.
func collectSchemaList(raw json.RawMessage, path string, out *[]string) {
	var schemas []json.RawMessage
	if len(raw) == 0 || json.Unmarshal(raw, &schemas) != nil {
		collectParameterDescriptions(raw, path, out)
		return
	}
	for _, item := range schemas {
		collectParameterDescriptions(item, path, out)
	}
}

func (m *mapper) consumeMessage(record Record, item *ResponseItem, emit bool) {
	switch strings.ToLower(item.Role) {
	case "user":
		typed, injected := splitUserMessage(item)
		m.emitContextBlocks(record, "user", "session.context.", injected, emit)
		if !emit {
			return
		}
		m.emitAttachedImages(record, item)
		if text := textFromContent(typed); text != "" {
			m.emitPrompt(record, text)
		}
	case "assistant":
		if !emit {
			return
		}
		if text := strings.TrimSpace(textFromContent(item.Content)); text != "" {
			m.emitAgentMessage(record, text, item.ID)
		}
	case "developer":
		m.emitContextBlocks(record, "developer", "session.context.", messageBlocks(item), emit)
	}
}

// injectedContextPrefixes open the user-role messages Codex writes itself at the start of a
// session or turn: the environment it runs in, the repository's AGENTS.md, and the person's
// configured instructions. None of them is something the person typed.
var injectedContextPrefixes = []string{
	"<environment_context>",
	"<user_instructions>",
	"# AGENTS.md instructions for",
}

func injectedContext(text string) bool {
	text = strings.TrimSpace(text)
	for _, prefix := range injectedContextPrefixes {
		if strings.HasPrefix(text, prefix) {
			return true
		}
	}
	return false
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func (m *mapper) consumeEventMessage(record Record, emit bool) {
	msg := record.Entry.EventMessage
	if msg.TurnID != "" {
		m.turnID = msg.TurnID
	}
	if msg.Type == "token_count" {
		// Handled before the emit guard so the cumulative totals of records
		// already collected still inform the next sweep's deduplication.
		m.consumeTokenCount(record, msg, emit)
		return
	}
	if !emit {
		return
	}
	switch msg.Type {
	case "task_complete":
		ev := m.base(record, "session.status", schema.SeverityInfo, schema.FidelityObserved, "Codex task completed")
		ev.Raw = map[string]interface{}{
			"codex_session": map[string]interface{}{
				"source_path":            recordSourcePath(m.ref),
				"line":                   record.Line,
				"payload_type":           msg.Type,
				"turn_id":                msg.TurnID,
				"duration_ms":            msg.DurationMS,
				"time_to_first_token_ms": msg.TimeToFirstTokenMS,
			},
		}
		m.append(record, "task.complete", ev)
	}
}

func (m *mapper) consumeTokenCount(record Record, msg *EventMessage, emit bool) {
	if msg.Info == nil {
		return
	}
	turnID := asymptoteobserve.FirstNonEmpty(msg.TurnID, m.turnID)
	total := msg.Info.TotalTokenUsage
	hadPrevious := m.lastSessionTotal != nil
	var previous asymptoteobserve.CodexTokenUsage
	if hadPrevious {
		previous = *m.lastSessionTotal
	}
	if total != nil {
		if hadPrevious && previous == *total {
			// Codex re-emits token_count without a new model completion (a
			// rate-limit refresh, for example); nothing was spent since the
			// last snapshot.
			return
		}
		t := *total
		m.lastSessionTotal = &t
	}
	if turnID != "" && m.tokenRecordTurns[turnID] {
		// token_usage_record carries the authoritative per-turn total.
		return
	}
	if !emit {
		return
	}
	snapshot := msg.Info.LastTokenUsage
	if snapshot == nil && total != nil {
		// Without the per-completion snapshot, report what the cumulative
		// total grew by rather than the running total itself.
		delta := *total
		if hadPrevious {
			delta = asymptoteobserve.CodexUsageDelta(*total, previous)
		}
		snapshot = &delta
	}
	usage := usageFromCodex(snapshot)
	if usage == nil {
		return
	}
	ev := m.base(record, "token.usage", schema.SeverityInfo, schema.FidelityObserved, "Codex token usage observed")
	ev.GenAI = jsonmap.MergeGenAI(ev.GenAI, &schema.GenAIInfo{Usage: usage})
	if ev.GenAI == nil {
		ev.GenAI = &schema.GenAIInfo{}
	}
	ev.GenAI.Conversation = &schema.GenAIConversationInfo{ID: m.sessionID}
	ev.Raw = map[string]interface{}{
		"codex_session": map[string]interface{}{
			"source_path": recordSourcePath(m.ref),
			"line":        record.Line,
			"turn_id":     msg.TurnID,
			"source":      "codex_session_token_count",
		},
	}
	m.append(record, "usage.token_count."+asymptoteobserve.FirstNonEmpty(msg.TurnID, strconv.Itoa(record.Line)), ev)
}

func (m *mapper) consumeTokenUsageRecord(record Record, emit bool) {
	usageRecord := record.Entry.TokenUsageRecord
	if usageRecord.TurnID != "" {
		m.turnID = usageRecord.TurnID
	}
	// The rollout's session is its own session_meta's; a record copied into a fork keeps its
	// thread's ids, so they only name who wrote what follows, as thread_settings_applied does.
	if id := strings.TrimSpace(asymptoteobserve.FirstNonEmpty(usageRecord.ThreadID, usageRecord.SessionID)); id != "" {
		m.owner = id
		if !m.metaSeen {
			m.sessionID = id
		}
	}
	// Codex writes one record per completed response: usage is that response's, and
	// turn_token_usage and thread_token_usage are the turn's and the thread's running totals, so
	// adding up turn_token_usage over a turn's records counts every earlier response again. A
	// record without usage reports what the turn's total grew by since its previous record. The
	// totals are kept before the emit guard, so a sweep that resumes mid-turn knows them.
	// A record without its own turn_id belongs to the turn the rollout is in.
	var previousTurn *asymptoteobserve.CodexTokenUsage
	if turn, turnID := usageRecord.TurnTokenUsage, asymptoteobserve.FirstNonEmpty(usageRecord.TurnID, m.turnID); turn != nil && turnID != "" {
		if prev, ok := m.turnTotals[turnID]; ok {
			previousTurn = &prev
		}
		m.turnTotals[turnID] = *turn
	}
	if !emit {
		return
	}
	snapshot := usageRecord.Usage
	isTurnTotal := snapshot == nil && usageRecord.TurnTokenUsage != nil
	if isTurnTotal {
		delta := *usageRecord.TurnTokenUsage
		if previousTurn != nil {
			delta = asymptoteobserve.CodexUsageDelta(delta, *previousTurn)
		}
		snapshot = &delta
	}
	usage := usageFromCodex(snapshot)
	if usage == nil {
		return
	}
	ev := m.base(record, "token.usage", schema.SeverityInfo, schema.FidelityObserved, "Codex token usage observed")
	ev.GenAI = jsonmap.MergeGenAI(ev.GenAI, &schema.GenAIInfo{Usage: usage})
	if ev.GenAI == nil {
		ev.GenAI = &schema.GenAIInfo{}
	}
	ev.GenAI.Conversation = &schema.GenAIConversationInfo{ID: m.sessionID}
	// Only per-response usage names a single completion's response id; usage worked out from
	// turn_token_usage may cover several completions, so attaching response_id would make them
	// look like a single model call to per-call cost/token threat rules.
	if usageRecord.ResponseID != "" && !isTurnTotal {
		ev.GenAI.Response = &schema.GenAIResponseInfo{ID: usageRecord.ResponseID, Model: m.model}
	} else if m.model != "" {
		ev.GenAI.Response = &schema.GenAIResponseInfo{Model: m.model}
	}
	ev.Raw = map[string]interface{}{
		"codex_session": map[string]interface{}{
			"source_path": recordSourcePath(m.ref),
			"line":        record.Line,
			"turn_id":     usageRecord.TurnID,
			"source":      "codex_session_token_usage_record",
		},
	}
	m.append(record, "usage."+asymptoteobserve.FirstNonEmpty(usageRecord.TurnID, strconv.Itoa(record.Line)), ev)
}

func (m *mapper) emitPrompt(record Record, text string) {
	ev := m.base(record, "prompt.submitted", schema.SeverityInfo, schema.FidelityObserved, "Prompt submitted to Codex")
	ev.Prompt = &schema.PromptInfo{ID: m.turnID, Text: text}
	ev.Content = contentMarker(text)
	ev.GenAI = jsonmap.MergeGenAI(ev.GenAI, &schema.GenAIInfo{Input: &schema.GenAIInputInfo{Messages: asymptoteobserve.TextInputMessages(text)}})
	m.append(record, "prompt", ev)
	if link, ok := asymptoteobserve.HandoffLink(ev, text); ok {
		m.append(record, "handoff", link)
	}
}

func (m *mapper) emitAgentMessage(record Record, text, responseID string) {
	ev := m.base(record, "agent.message", schema.SeverityInfo, schema.FidelityObserved, "Codex assistant message")
	ev.Content = contentMarker(text)
	ev.GenAI = jsonmap.MergeGenAI(ev.GenAI, &schema.GenAIInfo{Output: &schema.GenAIOutputInfo{Messages: asymptoteobserve.TextOutputMessages(text)}})
	if responseID != "" {
		ev.GenAI = jsonmap.MergeGenAI(ev.GenAI, &schema.GenAIInfo{Response: &schema.GenAIResponseInfo{ID: responseID, Model: m.model}})
	}
	m.append(record, "agent.message", ev)
}

func (m *mapper) emitToolInvoked(record Record, call codexToolCall) {
	if call.Name == "" {
		return
	}
	ev := m.base(record, "tool.invoked", schema.SeverityInfo, schema.FidelityObserved, "Codex tool invocation observed")
	name := asymptoteobserve.CodexToolName(call.Name, call.Namespace)
	ev.Tool = &schema.ToolInfo{Name: name}
	ev.GenAI = jsonmap.MergeGenAI(ev.GenAI, &schema.GenAIInfo{Tool: &schema.GenAIToolInfo{Name: name, Call: &schema.GenAIToolCallInfo{ID: call.ID, Arguments: call.Input}}})
	if command := commandFromTool(call); command != "" {
		ev.Tool.Command = command
	}
	m.append(record, "tool.invoked."+asymptoteobserve.FirstNonEmpty(call.ID, strconv.Itoa(record.Line)), ev)
}

// emitToolResult records a tool call's result as asymptoteobserve.NormalizeCodexToolResult defines
// it, the definition the live collector applies to the same call's codex.tool_result record.
func (m *mapper) emitToolResult(record Record, item *ResponseItem) {
	call := m.tools[item.CallID]
	if call.ID == "" {
		call.ID = item.CallID
	}
	if call.Name == "" {
		call.Name, call.Namespace = item.Name, item.Namespace
	}
	output, media := toolOutput(item.Output)
	fields := asymptoteobserve.NormalizeCodexToolResult(asymptoteobserve.CodexToolResult{
		Name:            call.Name,
		Namespace:       call.Namespace,
		CallID:          call.ID,
		Arguments:       call.Input,
		Output:          output,
		Failed:          isErrorStatus(item.Status),
		SuccessReported: item.Status == "completed",
	})
	ev := m.base(record, fields.Action, fields.Severity, schema.FidelityObserved, fields.Message)
	ev.Tool = fields.Tool
	ev.File = fields.File
	ev.Command = fields.Command
	ev.MCP = fields.MCP
	ev.Content = fields.Content
	ev.GenAI = jsonmap.MergeGenAI(ev.GenAI, &schema.GenAIInfo{Tool: fields.GenAITool})
	if len(media) > 0 {
		summaries := make([]interface{}, len(media))
		for i, item := range media {
			summaries[i] = item.Summary()
		}
		ev.Raw = map[string]interface{}{"codex_session": m.raw(record), "codex_media": summaries}
	}
	m.append(record, "tool.result."+asymptoteobserve.FirstNonEmpty(call.ID, strconv.Itoa(record.Line)), ev)
}

func (m *mapper) base(record Record, action string, severity schema.Severity, fidelity, message string) schema.Event {
	ev := schema.NewEvent(schema.NewEventOptions{
		Action:   action,
		Severity: severity,
		Fidelity: fidelity,
		Message:  message,
		Origin:   schema.OriginLocal,
		Harness:  schema.HarnessInfo{Name: m.harness, CollectionMethod: schema.CollectionMethodPoll},
	})
	if ts := eventTimestamp(record.Entry); ts != "" {
		ev.Timestamp = ts
	}
	ev.Session = &schema.SessionInfo{ID: asymptoteobserve.FirstNonEmpty(m.sessionID, m.ref.ID), WorkingDirectory: m.workspace}
	if m.workspace != "" {
		ev.Repository = m.workspace
	}
	if m.model != "" {
		ev.Model = m.model
	}
	if m.orca {
		ev.UserAgent = &asymptoteobserve.UserAgentInfo{Name: asymptoteobserve.OrcaUserAgentName}
	}
	if m.extension {
		ev.Harness.LaunchSurface = asymptoteobserve.LaunchSurfaceIDEExtension
	}
	// Codex brackets each turn with TurnStarted and TurnComplete, both carrying turn_id, and
	// records the user's message inside the bracket, so the turn being read is the prompt every
	// event here belongs to.
	asymptoteobserve.SetPromptID(&ev, m.turnID)
	return ev
}

func (m *mapper) append(record Record, suffix string, ev schema.Event) {
	coordinate := sessionsync.EventCoordinate(asymptoteobserve.FirstNonEmpty(m.sessionID, m.ref.ID, m.ref.Path), record.Line, suffix)
	ev.Event.ID = codexEventID(coordinate)
	// A record of a fork's copied history reports its original thread's action.
	asymptoteobserve.StampReplay(&ev, m.owner)
	m.out = append(m.out, MappedEvent{DedupID: ev.Event.ID, SourceLine: record.Line, Event: ev})
}

// uuidV7Time is the creation time a version 7 UUID carries in its first 48 bits.
func uuidV7Time(id string) (time.Time, bool) {
	digits := strings.ReplaceAll(strings.TrimSpace(id), "-", "")
	if len(digits) != 32 || digits[12] != '7' {
		return time.Time{}, false
	}
	ms, err := strconv.ParseInt(digits[:12], 16, 64)
	if err != nil {
		return time.Time{}, false
	}
	return time.UnixMilli(ms), true
}

func (m *mapper) raw(record Record) map[string]interface{} {
	raw := map[string]interface{}{
		"source_path": recordSourcePath(m.ref),
		"line":        record.Line,
		"entry_type":  record.Entry.Type,
	}
	if record.Entry.SessionMeta != nil {
		raw["cli_version"] = record.Entry.SessionMeta.CLIVersion
		raw["originator"] = record.Entry.SessionMeta.Originator
		raw["source"] = record.Entry.SessionMeta.Source
	}
	return raw
}

func eventTimestamp(entry Entry) string {
	for _, value := range []string{entry.Timestamp, sessionMetaTimestamp(entry)} {
		if ts, ok := asymptoteobserve.ParseAnyTimestamp(value); ok {
			return schema.FormatTimestamp(ts)
		}
	}
	return ""
}

func sessionMetaTimestamp(entry Entry) string {
	if entry.SessionMeta == nil {
		return ""
	}
	return entry.SessionMeta.Timestamp
}

func contentMarker(text string) *schema.ContentInfo {
	return asymptoteobserve.ContentMarker(text)
}

func textFromContent(value interface{}) string {
	switch v := value.(type) {
	case string:
		return strings.TrimSpace(v)
	case []interface{}:
		var parts []string
		for _, raw := range v {
			block, ok := raw.(map[string]interface{})
			if !ok {
				continue
			}
			switch jsonmap.String(block["type"]) {
			case "input_text", "output_text", "text", "summary_text":
				if text := strings.TrimSpace(jsonmap.FirstString(block, "text", "content")); text != "" {
					parts = append(parts, text)
				}
			case "reasoning", "reasoning_text":
				if text := strings.TrimSpace(jsonmap.FirstString(block, "text", "summary")); text != "" {
					parts = append(parts, text)
				}
			}
		}
		return strings.TrimSpace(strings.Join(parts, "\n"))
	default:
		return ""
	}
}

// toolOutput reads a tool's output as the text Codex gave the model, and the images among it. An
// image (view_image's result, an MCP tool's image) is an input_image item holding a base64 data
// URL; it contributes the text it carries (asymptoteobserve.MediaText), not its bytes, and is
// returned so its size and digest can be kept.
func toolOutput(value interface{}) (string, []asymptoteobserve.Media) {
	switch v := value.(type) {
	case string:
		return v, nil
	case []interface{}:
		var parts []string
		var media []asymptoteobserve.Media
		for _, raw := range v {
			if block, ok := raw.(map[string]interface{}); ok {
				if text := strings.TrimSpace(jsonmap.FirstString(block, "text", "content", "output")); text != "" {
					parts = append(parts, text)
				} else if jsonmap.String(block["type"]) == "input_image" {
					if image, ok := asymptoteobserve.DecodeDataURLMedia(jsonmap.String(block["image_url"])); ok {
						media = append(media, image)
						if image.Text != "" {
							parts = append(parts, image.Text)
						}
					}
				}
				continue
			}
			if s, ok := raw.(string); ok && strings.TrimSpace(s) != "" {
				parts = append(parts, s)
			}
		}
		return strings.TrimSpace(strings.Join(parts, "\n")), media
	default:
		if value == nil {
			return "", nil
		}
		data, _ := json.Marshal(value)
		return string(data), nil
	}
}

func parseFunctionArguments(args string, fallback interface{}) interface{} {
	args = strings.TrimSpace(args)
	if args == "" {
		return fallback
	}
	var parsed interface{}
	if err := json.Unmarshal([]byte(args), &parsed); err != nil {
		return args
	}
	return parsed
}

func commandFromTool(call codexToolCall) string {
	switch v := call.Input.(type) {
	case string:
		return strings.TrimSpace(v)
	case map[string]interface{}:
		return asymptoteobserve.ToolCommandLine(call.Name, v)
	default:
		if call.Input == nil {
			return ""
		}
		data, _ := json.Marshal(call.Input)
		return string(data)
	}
}

// usageFromCodex is gen_ai.usage of a decoded Codex usage record, nil when the record is absent or
// reports nothing.
func usageFromCodex(raw *asymptoteobserve.CodexTokenUsage) *schema.GenAIUsageInfo {
	if raw == nil {
		return nil
	}
	return asymptoteobserve.CodexUsage(*raw)
}

func isErrorStatus(status string) bool {
	switch strings.ToLower(status) {
	case "failed", "failure", "error":
		return true
	default:
		return false
	}
}

func recordSourcePath(ref SessionRef) string {
	return ref.Path
}

var codexIDNamespace = [16]byte{
	0xb6, 0xa8, 0x4d, 0x69, 0x26, 0xa6, 0x45, 0x9d,
	0x8a, 0x89, 0x1b, 0xe6, 0x65, 0x2d, 0x14, 0x5c,
}

func codexEventID(dedupID string) string {
	return asymptoteobserve.NamespacedUUID(codexIDNamespace, dedupID)
}
