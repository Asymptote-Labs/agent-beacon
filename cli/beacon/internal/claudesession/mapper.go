package claudesession

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

type MappedEvent struct {
	DedupID    string
	SourceLine int
	Event      schema.Event
	// RetryFrom, when set, is the earliest source line this event accounts for. A sweep that
	// stops before writing it must not leave its cursor at or past that line, or the next sweep
	// would treat what the event counts as already counted. Only token.usage events set it: one
	// response's usage event can account for block lines before its own (see usage.go).
	RetryFrom int
}

type MapOptions struct {
	MinLine            int
	SkipSessionStarted bool
	// Sweep says the map is one sweep of a file Claude Code may still be writing, read from MinLine
	// on by the sweeps after it: a request still last in the file is left to the next sweep
	// (planReplies). A reader that maps the file once reads it as it stands.
	Sweep bool
	// responses is what this sweep has already counted for each API response across the files
	// it read before this one. Nil maps the file on its own.
	responses responseLedger
}

type toolCall struct {
	ID    string
	Name  string
	Input map[string]interface{}
}

type mapper struct {
	ref   SessionRef
	opts  MapOptions
	out   []MappedEvent
	tools map[string]toolCall
	// results is the content of each tool_result by its tool_use_id: what the model was given for
	// the call, after any PostToolUse hook rewrote it. Claude Code writes the hook's attachment
	// after the result, so the attachment reads the result from here.
	results map[string]interface{}
	usage   map[int]usagePlan
	// promptID is the prompt the records being read belong to. Claude Code stamps promptId on a
	// prompt and on every tool result that follows it, but not on assistant entries, which belong
	// to the same prompt by their place in the file. The whole file is read on every sync, so the
	// value is right even for the first record past the cursor.
	promptID string
	// command is the slash command the person typed in the user entry just read, whose expanded
	// body Claude Code writes next as an isMeta entry (see consumeExpansion). That entry, or any
	// other user or assistant entry, clears it, so only the body right after the command is
	// attributed to it.
	command *typedCommand
	// fallbackTimestamp stamps records that carry no timestamp of their own (see fallbackTimestamp).
	fallbackTimestamp string
	// replayedCalls is the origin session of each tool call a replayed assistant record opened. A
	// fork copies a call's result with no marker of its own, so the call it answers is the marker.
	replayedCalls map[string]string
	// copiedPrompts is the origin session of each prompt a fork copied (see copiedPrompts).
	copiedPrompts map[string]string
	// promptMessages are the prompt ids a user message has been read under: a later message under
	// one is queued into its running turn (userMessage).
	promptMessages map[string]bool
	// replies are the replies each record line completes (planReplies).
	replies map[int][]plannedReply
}

func MapSession(ref SessionRef, records []Record, opts MapOptions) []MappedEvent {
	m := &mapper{ref: ref, opts: opts, tools: map[string]toolCall{}, results: map[string]interface{}{}, replayedCalls: map[string]string{}, promptMessages: map[string]bool{}}
	m.fallbackTimestamp = fallbackTimestamp(ref, records, opts.MinLine)
	m.usage = planUsage(ref, records, opts.MinLine, opts.responses)
	var unfinished []plannedReply
	m.replies, unfinished = planReplies(records)
	m.copiedPrompts = copiedPrompts(records)
	for i := range records {
		m.consume(records[i])
	}
	// A reader that maps the file once reads a request still last in it as it stands; a sweep
	// leaves it to the sweep that reads the record after it (planReplies).
	if !opts.Sweep {
		for _, reply := range unfinished {
			if reply.first.Line > opts.MinLine {
				m.emitAgentMessage(reply.first, reply.text)
			}
		}
	}
	return m.out
}

func (m *mapper) consume(record Record) {
	entry := record.Entry
	emit := record.Line > m.opts.MinLine
	if emit && !m.opts.SkipSessionStarted && len(m.out) == 0 && entry.SessionID != "" {
		m.emitSessionStarted(record)
	}
	if id := strings.TrimSpace(entry.PromptID); id != "" {
		m.promptID = id
	}
	if emit {
		m.emitCompletedReplies(record)
	}

	switch entry.Type {
	case "user":
		m.consumeUser(record, emit)
	case "assistant":
		m.consumeAssistant(record, emit)
	case "attachment":
		if emit {
			m.consumeAttachment(record, entry.Attachment)
		}
	case "summary":
		if emit {
			m.emitSummary(record)
		}
	}
}

func (m *mapper) consumeUser(record Record, emit bool) {
	entry := record.Entry
	if entry.IsMeta {
		if emit {
			m.consumeExpansion(record)
		}
		m.command = nil
		return
	}
	content := entry.Message["content"]
	// A typed command's entry is its tags, which cleanUserText drops; it is recorded with the body
	// that follows it.
	m.command = parseTypedCommand(content)
	if text, ok := content.(string); ok {
		m.userMessage(record, cleanUserText(text), emit)
		return
	}
	blocks, ok := content.([]interface{})
	if !ok {
		return
	}
	var textParts []string
	for i, raw := range blocks {
		block, ok := raw.(map[string]interface{})
		if !ok {
			continue
		}
		switch stringValue(block["type"]) {
		case "text":
			if text := cleanUserText(stringValue(block["text"])); text != "" {
				textParts = append(textParts, text)
			}
		case "tool_result":
			if id := stringValue(block["tool_use_id"]); id != "" {
				m.results[id] = block["content"]
			}
			if emit {
				m.emitToolResult(record, i, block)
			}
		case "image", "document":
			if emit {
				m.emitAttachedMedia(record, i, block)
			}
		}
	}
	m.userMessage(record, strings.TrimSpace(strings.Join(textParts, "\n")), emit)
}

// userMessage is a message the user typed: the first under its prompt id is the prompt, and any
// later one under the same id is a message the user queued while the turn ran, which Claude Code
// gives the running turn's promptId. Such a message is told apart by its record uuid, the
// message.uuid its OTLP user_prompt carries (PromptInfo.MessageID). Every message is noted,
// written or not, so a sync resumed past a prompt still knows its later messages are queued.
//
// A user record Claude Code writes itself is no message (claudeWroteUserText): it is neither a
// prompt nor a queued message, and does not make the next message under its prompt id a queued one.
func (m *mapper) userMessage(record Record, text string, emit bool) {
	if text == "" || claudeWroteUserText(record.Entry, text) {
		return
	}
	messageID := ""
	if m.promptID != "" {
		if m.promptMessages[m.promptID] {
			messageID = strings.TrimSpace(record.Entry.UUID)
		}
		m.promptMessages[m.promptID] = true
	}
	if emit {
		m.emitPrompt(record, text, messageID)
	}
}

// claudeWroteUserText reports a user record Claude Code writes itself rather than one the user
// typed: the marker it writes when the user interrupts a turn ("[Request interrupted by user]", or
// "... for tool use" when they rejected a tool call), and the summary a compacted conversation
// continues from (isCompactSummary). Both carry the running turn's promptId.
func claudeWroteUserText(entry Entry, text string) bool {
	return entry.IsCompactSummary || strings.HasPrefix(text, "[Request interrupted by user")
}

func (m *mapper) consumeAssistant(record Record, emit bool) {
	entry := record.Entry
	m.command = nil
	blocks, _ := entry.Message["content"].([]interface{})
	var reasoningParts []string
	for i, raw := range blocks {
		block, ok := raw.(map[string]interface{})
		if !ok {
			continue
		}
		switch stringValue(block["type"]) {
		case "thinking":
			if text := strings.TrimSpace(firstString(block, "thinking", "text")); text != "" {
				reasoningParts = append(reasoningParts, text)
			}
		case "tool_use":
			call := toolCall{
				ID:    stringValue(block["id"]),
				Name:  stringValue(block["name"]),
				Input: mapValue(block["input"]),
			}
			if call.ID != "" {
				m.tools[call.ID] = call
				if origin := replayOrigin(entry); origin != "" {
					m.replayedCalls[call.ID] = origin
				}
			}
			if emit {
				m.emitToolInvoked(record, i, call)
			}
		}
	}
	if emit {
		for _, reply := range m.replies[record.Line] {
			if reply.first.Line == record.Line {
				m.emitAgentMessage(record, reply.text)
			}
		}
		if text := strings.TrimSpace(strings.Join(reasoningParts, "\n")); text != "" {
			m.emitAgentReasoning(record, text)
		}
		if plan, ok := m.usage[record.Line]; ok {
			m.emitUsage(record, plan)
		}
	}
}

// emitCompletedReplies writes the replies of the requests record completes (planReplies): each on
// the request's first text record, under that record's event id, and placed at record's line, so
// the sweep that first reads record writes it, once, and a sweep that stops before it writes it
// again.
func (m *mapper) emitCompletedReplies(record Record) {
	for _, reply := range m.replies[record.Line] {
		if reply.first.Line == record.Line {
			continue
		}
		m.emitAgentMessage(reply.first, reply.text)
		m.out[len(m.out)-1].SourceLine = record.Line
	}
}

// plannedReply is one reply: the request's first text record, and every text block of it joined.
type plannedReply struct {
	first Record
	text  string
}

// planReplies decides, before any record is mapped, which replies there are and the record line
// that completes each.
//
// Claude Code writes a response's content blocks as records of their own, all sharing its
// requestId, and names the request by that id on its OTLP assistant_response, which carries the
// whole reply. So a request's text blocks are joined into one agent.message, a reply the export's
// report of the request names alike (asymptoteobserve.ActionKindReply), on the request's first
// text record under that record's event id, the id a reply of one block has always had. A record
// that names no response is a reply of its own, complete on its own line.
//
// Each block is its own append, and a sweep can land between two of them. A reply written then
// would hold only the blocks before it, and a later sweep could not add the rest to a reply already
// written. So a request's reply is complete only once a record that is not one of the request's
// follows them -- the tool result its call returns, the next request, the system record Claude Code
// writes when the turn stops -- and is written by the sweep that reads that record. unfinished are
// the replies of the requests still last in the file, in order, which a sweep leaves to the next.
func planReplies(records []Record) (replies map[int][]plannedReply, unfinished []plannedReply) {
	replies = map[int][]plannedReply{}
	open := map[string]*plannedReply{}
	var order []string
	for _, record := range records {
		key := ""
		if record.Entry.Type == "assistant" {
			key = responseKey(record.Entry)
		}
		if _, ours := open[key]; !ours || key == "" {
			for _, k := range order {
				replies[record.Line] = append(replies[record.Line], *open[k])
				delete(open, k)
			}
			order = order[:0]
		}
		if record.Entry.Type != "assistant" {
			continue
		}
		text := assistantText(record.Entry)
		if text == "" {
			continue
		}
		if key == "" {
			replies[record.Line] = append(replies[record.Line], plannedReply{first: record, text: text})
			continue
		}
		if reply, ok := open[key]; ok {
			reply.text += "\n" + text
			continue
		}
		open[key] = &plannedReply{first: record, text: text}
		order = append(order, key)
	}
	for _, key := range order {
		unfinished = append(unfinished, *open[key])
	}
	return replies, unfinished
}

// assistantText is the text blocks of an assistant record, joined.
func assistantText(entry Entry) string {
	blocks, _ := entry.Message["content"].([]interface{})
	var parts []string
	for _, raw := range blocks {
		block, ok := raw.(map[string]interface{})
		if !ok || stringValue(block["type"]) != "text" {
			continue
		}
		if text := strings.TrimSpace(stringValue(block["text"])); text != "" {
			parts = append(parts, text)
		}
	}
	return strings.Join(parts, "\n")
}

func (m *mapper) emitSessionStarted(record Record) {
	ev := m.base(record, "session.started", "session", schema.SeverityInfo, schema.FidelityObserved, "Claude Code session started")
	ev.Raw = map[string]interface{}{"claude_session": m.raw(record)}
	m.append(record, "session.started", ev)
}

// emitSkillListing records the skill index Claude Code showed the model. The attachment's names are
// the skills it listed, which is what splits the index into one entry per skill. isInitial and
// skillCount are kept as provenance: an attachment that is not the initial one may list only the
// skills added since, which the index text alone does not say.
func (m *mapper) emitSkillListing(record Record, attachment map[string]interface{}) {
	var names []string
	listed, _ := attachment["names"].([]interface{})
	for _, name := range listed {
		names = append(names, stringValue(name))
	}
	listing := asymptoteobserve.ParseSkillListing(asymptoteobserve.SystemContextSourceTranscript, toolResultText(attachment["content"]), names)
	if len(listing.Entries) == 0 {
		return
	}
	ev := m.base(record, "session.context", "session", schema.SeverityInfo, schema.FidelityObserved, "Claude Code skill listing exposed to the model")
	listing.Apply(&ev, asymptoteobserve.DefaultRawStringLimit)
	provenance := map[string]interface{}{"type": "skill_listing"}
	for key, field := range map[string]string{"isInitial": "is_initial", "skillCount": "skill_count"} {
		if value, ok := attachment[key]; ok {
			provenance[field] = value
		}
	}
	ev.Raw = map[string]interface{}{"claude_session": m.raw(record), "claude_attachment": provenance}
	m.append(record, "session.context:skill_listing", ev)
}

func (m *mapper) emitPrompt(record Record, text, messageID string) {
	ev := m.base(record, "prompt.submitted", "prompt", schema.SeverityInfo, schema.FidelityObserved, "Prompt submitted to Claude Code")
	ev.Prompt = &schema.PromptInfo{ID: m.promptID, Text: text, MessageID: messageID}
	ev.Content = contentMarker(text)
	ev.GenAI = mergeGenAI(ev.GenAI, &schema.GenAIInfo{Input: &schema.GenAIInputInfo{Messages: asymptoteobserve.TextInputMessages(text)}})
	m.append(record, "prompt", ev)
	if info, ok := asymptoteobserve.ParseHandoffMarker(text); ok {
		link := m.base(record, "session.handoff", "session", schema.SeverityInfo, schema.FidelityObserved, "Session continued from a "+info.SourceHarness+" session")
		link.Handoff = &info
		m.append(record, "handoff", link)
	}
}

func (m *mapper) emitAgentMessage(record Record, text string) {
	ev := m.base(record, "agent.message", "agent", schema.SeverityInfo, schema.FidelityObserved, "Claude Code assistant message")
	ev.Content = contentMarker(text)
	ev.GenAI = mergeGenAI(ev.GenAI, &schema.GenAIInfo{Output: &schema.GenAIOutputInfo{Messages: asymptoteobserve.TextOutputMessages(text)}})
	m.applyResponse(&ev, record.Entry)
	m.append(record, "agent.message", ev)
}

func (m *mapper) emitAgentReasoning(record Record, text string) {
	ev := m.base(record, "agent.reasoning", "agent", schema.SeverityInfo, schema.FidelityObserved, "Claude Code reasoning observed")
	ev.Content = contentMarker(text)
	ev.GenAI = mergeGenAI(ev.GenAI, &schema.GenAIInfo{Output: &schema.GenAIOutputInfo{Messages: asymptoteobserve.ReasoningOutputMessages(text)}})
	m.applyResponse(&ev, record.Entry)
	m.append(record, "agent.reasoning", ev)
}

func (m *mapper) emitToolInvoked(record Record, block int, call toolCall) {
	if call.Name == "" {
		return
	}
	action, category := "tool.invoked", "tool"
	ev := m.base(record, action, category, schema.SeverityInfo, schema.FidelityObserved, "Claude Code tool invocation observed")
	ev.Tool = &schema.ToolInfo{Name: call.Name}
	ev.GenAI = mergeGenAI(ev.GenAI, &schema.GenAIInfo{Tool: &schema.GenAIToolInfo{Name: call.Name, Call: &schema.GenAIToolCallInfo{ID: call.ID, Arguments: call.Input}}})
	if command := asymptoteobserve.ToolCommandLine(call.Name, call.Input); command != "" {
		ev.Tool.Command = command
	}
	if path := pathFromTool(call); path != "" {
		ev.Tool.Path = path
	}
	// A call in the mcp__ namespace is MCP activity even when its name cannot say which server.
	if asymptoteobserve.IsMCPToolName(call.Name) {
		ev.Event.Action = "mcp.tool_invoked"
		ev.Event.Category = "mcp"
		if server, tool, ok := asymptoteobserve.SplitMCPToolName(call.Name); ok {
			ev.MCP = &schema.MCPInfo{Server: server, Tool: tool}
		}
	}
	m.append(record, "tool.invoked."+itoa(block), ev)
}

func (m *mapper) emitToolResult(record Record, block int, result map[string]interface{}) {
	callID := stringValue(result["tool_use_id"])
	call := m.tools[callID]
	if call.ID == "" {
		call.ID = callID
	}
	content := toolResultText(result["content"])
	isError, _ := result["is_error"].(bool)
	switch {
	case asymptoteobserve.IsShellCommandTool(call.Name):
		command := asymptoteobserve.ToolCommandLine(call.Name, call.Input)
		ev := m.base(record, "command.executed", "command", severityForError(isError), schema.FidelityObserved, "Claude Code command completed")
		ev.Command = &schema.CommandInfo{Command: command, Output: content}
		ev.Tool = &schema.ToolInfo{Name: call.Name, Command: command}
		ev.GenAI = toolResultGenAI(call, content)
		m.append(record, "tool.result."+itoa(block), ev)
	case isFileTool(call):
		ev := m.base(record, fileAction(call), "file", severityForError(isError), schema.FidelityObserved, "Claude Code file activity observed")
		ev.File = &schema.FileInfo{Path: pathFromTool(call), Operation: fileOperation(call), Language: languageForPath(pathFromTool(call))}
		ev.Tool = &schema.ToolInfo{Name: call.Name, Path: pathFromTool(call)}
		ev.GenAI = toolResultGenAI(call, content)
		m.append(record, "tool.result."+itoa(block), ev)
	default:
		action := "tool.completed"
		if isError {
			action = "tool.failed"
		}
		ev := m.base(record, action, "tool", severityForError(isError), schema.FidelityObserved, "Claude Code tool completed")
		ev.Tool = &schema.ToolInfo{Name: call.Name}
		ev.GenAI = toolResultGenAI(call, content)
		m.append(record, "tool.result."+itoa(block), ev)
	}
}

func (m *mapper) emitUsage(record Record, plan usagePlan) {
	ev := m.base(record, "token.usage", "metric", schema.SeverityInfo, schema.FidelityObserved, "Claude Code token usage observed")
	ev.GenAI = mergeGenAI(ev.GenAI, &schema.GenAIInfo{Usage: plan.usage})
	m.applyResponse(&ev, record.Entry)
	m.emit(record, plan.coordinate, plan.retryFrom, ev)
}

func (m *mapper) emitSummary(record Record) {
	summary := firstString(record.Entry.Message, "summary", "content")
	if summary == "" {
		return
	}
	ev := m.base(record, "session.summary", "session", schema.SeverityInfo, schema.FidelityObserved, "Claude Code session summary observed")
	ev.Content = contentMarker(summary)
	ev.Raw = map[string]interface{}{"claude_session": map[string]interface{}{"summary": summary}}
	m.append(record, "summary", ev)
}

func (m *mapper) base(record Record, action, category string, severity schema.Severity, fidelity, message string) schema.Event {
	entry := record.Entry
	ev := schema.NewEvent(schema.NewEventOptions{
		Action:   action,
		Category: category,
		Severity: severity,
		Fidelity: fidelity,
		Message:  message,
		Origin:   schema.OriginLocal,
		Harness:  schema.HarnessInfo{Name: Harness, CollectionMethod: schema.CollectionMethodPoll},
	})
	if ts := parseTimestamp(entry.Timestamp); ts != "" {
		ev.Timestamp = ts
	} else if m.fallbackTimestamp != "" {
		ev.Timestamp = m.fallbackTimestamp
	}
	sessionID := entry.SessionID
	if sessionID == "" {
		sessionID = m.ref.ID
	}
	workspace := entry.CWD
	if workspace == "" {
		workspace = m.ref.ProjectPath
	}
	ev.Session = &schema.SessionInfo{ID: sessionID, WorkingDirectory: workspace}
	if workspace != "" {
		ev.Repository = workspace
	}
	if branch := asymptoteobserve.FirstNonEmpty(entry.GitBranch, indexBranch(m.ref)); branch != "" {
		ev.Branch = branch
	}
	if model := stringValue(entry.Message["model"]); model != "" {
		ev.Model = asymptoteobserve.NormalizeModelName(model)
	}
	if entry.IsSidechain || m.ref.IsSidechain {
		ev.GenAI = mergeGenAI(ev.GenAI, &schema.GenAIInfo{Agent: m.agentInfo(entry)})
	}
	// Orca's native Claude chat runs Claude Code with CLAUDE_CODE_ENTRYPOINT=orca, which the
	// transcript records; its version is not there.
	if strings.EqualFold(strings.TrimSpace(entry.Entrypoint), "orca") {
		ev.UserAgent = &asymptoteobserve.UserAgentInfo{Name: asymptoteobserve.OrcaUserAgentName}
	}
	asymptoteobserve.SetPromptID(&ev, m.promptID)
	return ev
}

func (m *mapper) append(record Record, suffix string, ev schema.Event) {
	m.emit(record, recordCoordinate(m.ref, record)+":"+suffix, 0, ev)
}

// emit writes ev under the event id of coordinate, named as a replay when its record is a copy.
func (m *mapper) emit(record Record, coordinate string, retryFrom int, ev schema.Event) {
	ev.Event.ID = claudeEventID(coordinate)
	m.stampReplay(record, &ev)
	m.out = append(m.out, MappedEvent{DedupID: ev.Event.ID, SourceLine: record.Line, Event: ev, RetryFrom: retryFrom})
}

// stampReplay names a report of a record Claude Code copied into this session from another -- a
// fork's or branch's history -- as the original's action, so the copy is not counted as work
// done again. A fork marks only the assistant records it copies, so a user record is a copy when
// the call it answers was opened by a copied record, or when it belongs to a copied prompt.
func (m *mapper) stampReplay(record Record, ev *schema.Event) {
	origin := replayOrigin(record.Entry)
	if origin == "" && record.Entry.Type == "user" {
		origin = m.replayedCalls[asymptoteobserve.ToolCallID(ev)]
		if origin == "" {
			origin = m.copiedPrompts[asymptoteobserve.PromptID(ev)]
		}
	}
	asymptoteobserve.StampReplay(ev, origin)
}

// copiedPrompts is the origin session of each prompt a fork (--fork-session) copied into the file.
// The fork writes its copy of a prompt with no marker, but every assistant record of the reply it
// copies carries requestSessionId, and an assistant record belongs to the prompt before it. A
// prompt keeps its id in the copy, and a prompt the fork itself takes gets a new one, whose reply
// is the fork's own. It needs the whole file, which every sync reads.
func copiedPrompts(records []Record) map[string]string {
	out := map[string]string{}
	prompt := ""
	for _, record := range records {
		if id := strings.TrimSpace(record.Entry.PromptID); id != "" {
			prompt = id
		}
		if record.Entry.Type != "assistant" || prompt == "" {
			continue
		}
		if origin := replayOrigin(record.Entry); origin != "" {
			out[prompt] = origin
		}
	}
	return out
}

// replayOrigin is the session a record was copied from, or "" for a record written in its own
// session. requestSessionId leads back through every fork to where the record was first written;
// forkedFrom names only the session branched from.
func replayOrigin(entry Entry) string {
	origin := strings.TrimSpace(entry.RequestSessionID)
	if origin == "" && entry.ForkedFrom != nil {
		origin = strings.TrimSpace(entry.ForkedFrom.SessionID)
	}
	if origin == strings.TrimSpace(entry.SessionID) {
		return ""
	}
	return origin
}

func (m *mapper) raw(record Record) map[string]interface{} {
	raw := map[string]interface{}{
		"source_path":  recordSourcePath(m.ref),
		"line":         record.Line,
		"version":      record.Entry.Version,
		"entrypoint":   record.Entry.Entrypoint,
		"user_type":    record.Entry.UserType,
		"is_sidechain": record.Entry.IsSidechain || m.ref.IsSidechain,
	}
	if m.ref.ParentSessionID != "" {
		raw["parent_session_id"] = m.ref.ParentSessionID
	}
	return raw
}

func (m *mapper) agentInfo(entry Entry) *schema.GenAIAgentInfo {
	agent := &schema.GenAIAgentInfo{ID: asymptoteobserve.FirstNonEmpty(entry.AgentID, m.ref.ID)}
	if m.ref.Meta != nil {
		agent.Name = m.ref.Meta.AgentType
		agent.Description = m.ref.Meta.Description
	}
	if entry.AttributionAgent != "" && agent.Name == "" {
		agent.Name = entry.AttributionAgent
	}
	return agent
}

// applyResponse names the model request the record belongs to in gen_ai.response.id: its
// requestId, which Claude Code also reports as request_id on its OTLP api_request and
// assistant_response events, so the transcript's report of one request and the export's share it.
// A record from a build that wrote no requestId falls back to the API message id.
func (m *mapper) applyResponse(ev *schema.Event, entry Entry) {
	if ev.GenAI == nil {
		ev.GenAI = &schema.GenAIInfo{}
	}
	if id := asymptoteobserve.FirstNonEmpty(strings.TrimSpace(entry.RequestID), stringValue(entry.Message["id"])); id != "" {
		ev.GenAI.Response = &schema.GenAIResponseInfo{ID: id, Model: stringValue(entry.Message["model"])}
	}
}

func contentMarker(text string) *schema.ContentInfo {
	return asymptoteobserve.RetainedContent(text, asymptoteobserve.DefaultRawStringLimit)
}

func usageFromMessage(message map[string]interface{}) *schema.GenAIUsageInfo {
	raw := mapValue(message["usage"])
	if len(raw) == 0 {
		return nil
	}
	usage := &schema.GenAIUsageInfo{}
	if v, ok := int64Value(raw["input_tokens"]); ok {
		usage.InputTokens = &v
	}
	if v, ok := int64Value(raw["output_tokens"]); ok {
		usage.OutputTokens = &v
	}
	if v, ok := int64Value(firstValue(raw, "cache_creation_input_tokens", "cache_creation_tokens")); ok {
		// The API response breaks cache writes down by TTL under cache_creation. Only the
		// one-hour part is kept: it is billed at 2x input against 1.25x for five-minute writes,
		// and the five-minute part is the remainder. Builds that write no breakdown leave the
		// split absent rather than zero.
		var oneHour *int64
		if h, ok := int64Value(mapValue(raw["cache_creation"])["ephemeral_1h_input_tokens"]); ok {
			oneHour = &h
		}
		usage.CacheCreation = asymptoteobserve.NewCacheCreationUsage(v, oneHour)
	}
	if v, ok := int64Value(firstValue(raw, "cache_read_input_tokens", "cache_read_tokens")); ok {
		usage.CacheRead = &schema.GenAIUsageCacheReadInfo{InputTokens: &v}
	}
	if v, ok := int64Value(firstValue(raw, "reasoning_output_tokens")); ok {
		usage.Reasoning = &schema.GenAIUsageReasoningInfo{OutputTokens: &v}
	}
	if usage.InputTokens == nil && usage.OutputTokens == nil && usage.CacheCreation == nil && usage.CacheRead == nil && usage.Reasoning == nil {
		return nil
	}
	return usage
}

func toolResultGenAI(call toolCall, result string) *schema.GenAIInfo {
	return &schema.GenAIInfo{Tool: &schema.GenAIToolInfo{Name: call.Name, Call: &schema.GenAIToolCallInfo{ID: call.ID, Arguments: call.Input, Result: result}}}
}

func mergeGenAI(base, next *schema.GenAIInfo) *schema.GenAIInfo {
	if base == nil {
		return next
	}
	if next == nil {
		return base
	}
	if next.Agent != nil {
		base.Agent = next.Agent
	}
	if next.Input != nil {
		base.Input = next.Input
	}
	if next.Output != nil {
		base.Output = next.Output
	}
	if next.Response != nil {
		base.Response = next.Response
	}
	if next.Tool != nil {
		base.Tool = next.Tool
	}
	if next.Usage != nil {
		base.Usage = next.Usage
	}
	return base
}

func parseTimestamp(value string) string {
	if ts, ok := recordTime(value); ok {
		return schema.FormatTimestamp(ts)
	}
	return ""
}

func recordTime(value string) (time.Time, bool) {
	if strings.TrimSpace(value) == "" {
		return time.Time{}, false
	}
	ts, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		return time.Time{}, false
	}
	return ts.UTC(), true
}

// fallbackTimestamp is the time given to a record that has none of its own. Claude Code writes
// bookkeeping records (permission-mode, mode, last-prompt, ai-title, agent-name, summary) that
// carry a sessionId but no timestamp, and the first of them is often the record session.started
// is emitted for. Stamping those with the time of the sync made every backfilled session look as
// if it ran until the backfill. The earliest timestamp past the cursor is used, then the earliest
// in the file, then the file's modification time; only a file with none of these is left with
// the time of the sync.
func fallbackTimestamp(ref SessionRef, records []Record, minLine int) string {
	var earliest, earliestPastCursor time.Time
	for _, record := range records {
		ts, ok := recordTime(record.Entry.Timestamp)
		if !ok {
			continue
		}
		if earliest.IsZero() || ts.Before(earliest) {
			earliest = ts
		}
		if record.Line > minLine && (earliestPastCursor.IsZero() || ts.Before(earliestPastCursor)) {
			earliestPastCursor = ts
		}
	}
	switch {
	case !earliestPastCursor.IsZero():
		return schema.FormatTimestamp(earliestPastCursor)
	case !earliest.IsZero():
		return schema.FormatTimestamp(earliest)
	case ref.ModTimeUnixMS > 0:
		return schema.FormatTimestamp(time.UnixMilli(ref.ModTimeUnixMS).UTC())
	}
	return ""
}

func cleanUserText(text string) string {
	text = strings.TrimSpace(text)
	if strings.Contains(text, "<local-command-caveat>") || strings.Contains(text, "<command-name>") {
		return ""
	}
	return text
}

func toolResultText(value interface{}) string {
	switch v := value.(type) {
	case string:
		return v
	case []interface{}:
		var parts []string
		for _, raw := range v {
			block, ok := raw.(map[string]interface{})
			if !ok {
				continue
			}
			if text := firstString(block, "text", "content"); text != "" {
				parts = append(parts, text)
			} else if media, ok := blockMedia(block); ok && media.Text != "" {
				// An image or PDF a tool returned, such as a Read of one: its text, not its bytes.
				parts = append(parts, media.Text)
			}
		}
		return strings.TrimSpace(strings.Join(parts, "\n"))
	default:
		if value == nil {
			return ""
		}
		data, _ := json.Marshal(value)
		return string(data)
	}
}

func isFileTool(call toolCall) bool {
	switch strings.ToLower(call.Name) {
	case "read", "write", "edit", "multiedit", "notebookread", "notebookedit":
		return pathFromTool(call) != ""
	default:
		return false
	}
}

func pathFromTool(call toolCall) string {
	return firstString(call.Input, "file_path", "filePath", "path", "notebook_path")
}

func fileAction(call toolCall) string {
	if strings.EqualFold(call.Name, "Read") || strings.EqualFold(call.Name, "NotebookRead") {
		return "file.read"
	}
	return "file.modified"
}

func fileOperation(call toolCall) string {
	switch strings.ToLower(call.Name) {
	case "read", "notebookread":
		return "read"
	case "write":
		return "create"
	default:
		return "modify"
	}
}

func languageForPath(path string) string {
	ext := strings.TrimPrefix(filepath.Ext(path), ".")
	return ext
}

func severityForError(isError bool) schema.Severity {
	if isError {
		return schema.SeverityMedium
	}
	return schema.SeverityInfo
}

func recordSourcePath(ref SessionRef) string {
	if ref.Path == "" {
		return ""
	}
	return ref.Path
}

func indexBranch(ref SessionRef) string {
	if ref.Index == nil {
		return ""
	}
	return ref.Index.GitBranch
}

func mapValue(value interface{}) map[string]interface{} {
	if value == nil {
		return nil
	}
	if m, ok := value.(map[string]interface{}); ok {
		return m
	}
	return nil
}

func stringValue(value interface{}) string {
	if s, ok := value.(string); ok {
		return s
	}
	return ""
}

func firstString(m map[string]interface{}, keys ...string) string {
	for _, key := range keys {
		if value := stringValue(m[key]); value != "" {
			return value
		}
	}
	return ""
}

func firstValue(m map[string]interface{}, keys ...string) interface{} {
	for _, key := range keys {
		if value, ok := m[key]; ok {
			return value
		}
	}
	return nil
}

func int64Value(value interface{}) (int64, bool) {
	switch v := value.(type) {
	case int64:
		return v, true
	case int:
		return int64(v), true
	case float64:
		return int64(v), true
	case json.Number:
		n, err := v.Int64()
		return n, err == nil
	default:
		return 0, false
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	neg := n < 0
	if neg {
		n = -n
	}
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

var claudeIDNamespace = [16]byte{
	0x61, 0x2f, 0x2d, 0x8a, 0x09, 0x9f, 0x44, 0x6a,
	0x93, 0x31, 0x86, 0x17, 0x55, 0x28, 0xcd, 0x42,
}

func claudeEventID(dedupID string) string {
	return asymptoteobserve.NamespacedUUID(claudeIDNamespace, dedupID)
}
