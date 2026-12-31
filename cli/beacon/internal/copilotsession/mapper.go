package copilotsession

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/diff"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/jsonmap"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/toolclass"
)

type mapper struct {
	ref     SessionRef
	opts    MapOptions
	out     []MappedEvent
	calls   map[string]toolCall
	session sessionContext
	model   string

	lastUsage             map[string]usageTotals
	outputSinceLastTotals map[string]int64
	sentContext           map[string]bool

	// sessionStartMS decides whether the session is billed in AI credits;
	// lastNanoAiu is the cumulative totalNanoAiu of the last shutdown seen.
	sessionStartMS int64
	lastNanoAiu    int64
	// interaction is the interactionId of the user message the records being read belong to:
	// Copilot names a user message and every model call and tool run it led to by it, and its chat
	// span exports the same value (github.copilot.interaction_id).
	interaction string
}

type sessionContext struct {
	// Harness is the product the session ran in, and Label what its messages call it.
	Harness    string
	Label      string
	ID         string
	Workspace  string
	Repository string
	Branch     string
	Title      string
	Version    string
}

type toolCall struct {
	ID        string
	Name      string
	Arguments map[string]interface{}
	MCPServer string
	MCPTool   string
}

type toolResult struct {
	CallID    string
	Name      string
	Text      string
	Success   bool
	ErrorText string
	Raw       map[string]interface{}
}

type usageTotals struct {
	Input      int64
	Output     int64
	CacheRead  int64
	CacheWrite int64
	Reasoning  int64
}

func MapSession(ref SessionRef, records []Record, opts MapOptions) []MappedEvent {
	m := &mapper{
		ref:                   ref,
		opts:                  opts,
		calls:                 map[string]toolCall{},
		session:               sessionFromRef(ref),
		lastUsage:             map[string]usageTotals{},
		outputSinceLastTotals: map[string]int64{},
		sentContext:           map[string]bool{},
	}
	for _, record := range records {
		if id := jsonmap.FirstText(record.Data, "interactionId"); id != "" {
			m.interaction = id
		}
		// A checkpoint restates history, so it informs what follows -- the model, the workspace,
		// the calls still open -- but reports nothing that happened.
		if record.Line <= opts.MinLine || record.Checkpoint {
			m.consumeContext(record)
			continue
		}
		m.consume(record)
	}
	return m.out
}

func sessionFromRef(ref SessionRef) sessionContext {
	ctx := sessionContext{ID: ref.ID, Harness: Harness, Label: toolclass.Copilot.Runtime}
	if ref.Meta != nil {
		if strings.EqualFold(strings.TrimSpace(ref.Meta.ClientName), vscodeAgentHostClient) {
			ctx.Harness = asymptoteobserve.HarnessVSCodeCopilot
			ctx.Label = asymptoteobserve.HarnessDisplayName(ctx.Harness)
		}
		ctx.ID = asymptoteobserve.FirstNonEmpty(ref.Meta.ID, ctx.ID)
		ctx.Workspace = asymptoteobserve.FirstNonEmpty(ref.Meta.CWD, ref.Meta.GitRoot)
		ctx.Repository = ref.Meta.Repository
		ctx.Branch = ref.Meta.Branch
		ctx.Title = ref.Meta.Name
	}
	return ctx
}

func (m *mapper) consumeContext(record Record) {
	switch record.Type {
	case "session.start", "session.resume":
		if record.Type == "session.start" {
			m.noteSessionStart(record)
		}
		m.applySessionData(record.Data)
	case "session.model_change":
		if model := jsonmap.FirstText(record.Data, "newModel", "selectedModel"); model != "" {
			m.model = asymptoteobserve.NormalizeModelName(model)
		}
	case "assistant.message":
		if model := jsonmap.FirstText(record.Data, "model"); model != "" {
			m.model = asymptoteobserve.NormalizeModelName(model)
		}
		m.rememberAssistantOutput(record)
		for _, call := range toolRequests(record.Data) {
			if call.ID != "" {
				m.calls[call.ID] = call
			}
		}
	case "tool.execution_start":
		call := parseToolCall(record)
		if call.ID != "" {
			m.calls[call.ID] = call
		}
	case "system.message":
		m.consumeSystemMessage(record, false)
	case "hook.start":
		m.applyPostToolHookArgs(record)
		m.consumePostToolContext(record, false)
	case "session.shutdown":
		m.rememberShutdownTotals(record)
	}
}

func (m *mapper) consume(record Record) {
	switch record.Type {
	case "session.start":
		m.consumeContext(record)
		if !m.opts.SkipSessionStarted {
			m.emitSessionStarted(record)
		}
	case "session.resume":
		m.consumeContext(record)
		m.emitSessionContext(record, "resume", m.session.Label+" session resumed")
	case "session.model_change":
		m.consumeContext(record)
		m.emitSessionContext(record, "model_change", m.session.Label+" model changed")
	case "user.message":
		m.emitPrompt(record)
	case "system.message":
		m.consumeSystemMessage(record, true)
	case "skill.invoked":
		m.emitSkillInvoked(record)
	case "hook.start":
		m.applyPostToolHookArgs(record)
		m.consumePostToolContext(record, true)
	case "assistant.message":
		m.emitAssistant(record)
	case "tool.execution_start":
		m.emitToolCall(record)
	case "tool.execution_complete":
		m.emitToolResult(record)
	case "session.shutdown":
		m.emitShutdownUsage(record)
	case "abort":
		m.emitAbort(record)
	}
}

func (m *mapper) applySessionData(data map[string]interface{}) {
	if id := jsonmap.FirstText(data, "sessionId", "session_id", "id"); id != "" {
		m.session.ID = id
	}
	if version := jsonmap.FirstText(data, "copilotVersion", "version"); version != "" {
		m.session.Version = version
	}
	if model := jsonmap.FirstText(data, "selectedModel", "currentModel"); model != "" {
		m.model = asymptoteobserve.NormalizeModelName(model)
	}
	ctx := jsonmap.FirstMap(data, "context")
	if cwd := jsonmap.FirstText(ctx, "cwd", "workingDirectory", "git_root"); cwd != "" {
		m.session.Workspace = cwd
	}
	if repo := jsonmap.FirstText(ctx, "repository"); repo != "" {
		m.session.Repository = repo
	}
	if branch := jsonmap.FirstText(ctx, "branch"); branch != "" {
		m.session.Branch = branch
	}
}

func (m *mapper) base(record Record, action string, severity schema.Severity, message string) schema.Event {
	ev := schema.NewEvent(schema.NewEventOptions{
		Action:   action,
		Severity: severity,
		Harness: schema.HarnessInfo{
			Name:             m.session.Harness,
			Version:          m.session.Version,
			CollectionMethod: schema.CollectionMethodPoll,
		},
		Origin:   schema.OriginLocal,
		Fidelity: schema.FidelityObserved,
		Message:  message,
	})
	// A forwarded event happened at occurredAt; its envelope time is when it was copied here.
	at := record.Time
	if strings.TrimSpace(record.OccurredAt) != "" {
		at = record.OccurredAt
	}
	if ts := timestampMS(at, m.ref.ModTimeUnixMS); ts > 0 {
		ev.Timestamp = schema.FormatTimestamp(time.UnixMilli(ts))
	}
	ev.Session = &schema.SessionInfo{ID: m.recordSessionID(record), WorkingDirectory: m.session.Workspace}
	if model := asymptoteobserve.FirstNonEmpty(m.model); model != "" {
		ev.Model = model
	}
	// A session's own events, and the totals its shutdown reports, belong to no one prompt.
	if asymptoteobserve.InferEventCategory(action) != "session" && record.Type != "session.shutdown" {
		asymptoteobserve.SetPromptID(&ev, m.interaction)
	}
	return ev
}

func (m *mapper) emitSessionStarted(record Record) {
	m.applySessionData(record.Data)
	ev := m.base(record, "session.started", schema.SeverityInfo, m.session.Label+" session started")
	raw := map[string]interface{}{
		"source_path": recordSourcePath(m.ref),
		"line":        record.Line,
	}
	if m.session.Repository != "" {
		raw["repository"] = m.session.Repository
	}
	if m.session.Branch != "" {
		raw["branch"] = m.session.Branch
	}
	ev.Raw = map[string]interface{}{"copilot": raw}
	m.append(record, "session.started", ev)
}

func (m *mapper) emitSessionContext(record Record, change, message string) {
	ev := m.base(record, "session.context", schema.SeverityInfo, message)
	raw := map[string]interface{}{"change": change, "source_path": recordSourcePath(m.ref), "line": record.Line}
	if model := jsonmap.FirstText(record.Data, "newModel", "selectedModel", "currentModel"); model != "" {
		raw["model"] = model
	}
	if effort := jsonmap.FirstText(record.Data, "reasoningEffort"); effort != "" {
		raw["reasoning_effort"] = effort
	}
	ev.Raw = map[string]interface{}{"copilot": raw}
	m.append(record, change, ev)
}

func (m *mapper) emitPrompt(record Record) {
	// content is what the person typed and is recorded exactly, as the hook records it.
	// transformedContent is read only when content is missing, and then unwrapped to the typed text.
	text := jsonmap.FirstTextRaw(record.Data, "content")
	if text == "" {
		text = asymptoteobserve.CopilotPrompt(jsonmap.FirstTextRaw(record.Data, "transformedContent"))
	}
	if strings.TrimSpace(text) == "" {
		return
	}
	ev := m.base(record, "prompt.submitted", schema.SeverityInfo, m.session.Label+" prompt submitted")
	ev.Prompt = &schema.PromptInfo{ID: asymptoteobserve.PromptID(&ev), Text: text}
	ev.Content = asymptoteobserve.ContentMarker(text)
	ev.GenAI = jsonmap.WithGenAI(ev.GenAI, func(genAI *schema.GenAIInfo) {
		genAI.Input = &schema.GenAIInputInfo{Messages: asymptoteobserve.TextInputMessages(text)}
	})
	ev.Raw = m.raw(record, nil)
	m.append(record, "prompt.submitted", ev)
	if link, ok := asymptoteobserve.HandoffLink(ev, text); ok {
		m.append(record, "prompt.submitted.handoff", link)
	}
	m.emitPromptAttachments(record)
}

func (m *mapper) emitAssistant(record Record) {
	if model := jsonmap.FirstText(record.Data, "model"); model != "" {
		m.model = asymptoteobserve.NormalizeModelName(model)
	}
	m.rememberAssistantOutput(record)
	for _, call := range toolRequests(record.Data) {
		if call.ID != "" {
			m.calls[call.ID] = call
		}
	}
	if reasoning := jsonmap.FirstTextRaw(record.Data, "reasoningText"); strings.TrimSpace(reasoning) != "" {
		ev := m.base(record, "agent.reasoning", schema.SeverityInfo, m.session.Label+" assistant reasoning")
		ev.GenAI = jsonmap.WithGenAI(ev.GenAI, func(genAI *schema.GenAIInfo) {
			genAI.Output = &schema.GenAIOutputInfo{Messages: asymptoteobserve.ReasoningOutputMessages(reasoning)}
		})
		ev.Content = asymptoteobserve.ContentMarker(reasoning)
		ev.Raw = m.raw(record, nil)
		m.append(record, "assistant.reasoning", ev)
	}
	if text := jsonmap.FirstTextRaw(record.Data, "content"); strings.TrimSpace(text) != "" {
		ev := m.base(record, "agent.message", schema.SeverityInfo, m.session.Label+" assistant message")
		ev.GenAI = jsonmap.WithGenAI(ev.GenAI, func(genAI *schema.GenAIInfo) {
			genAI.Output = &schema.GenAIOutputInfo{Messages: asymptoteobserve.TextOutputMessages(text)}
			// apiCallId is the provider's response id, the value Copilot's chat span exports as
			// gen_ai.response.id. messageId and the request ids name Copilot's own records and
			// stay in the raw record.
			id, model := jsonmap.FirstText(record.Data, "apiCallId"), asymptoteobserve.FirstNonEmpty(m.model, jsonmap.FirstText(record.Data, "model"))
			if id != "" || model != "" {
				genAI.Response = &schema.GenAIResponseInfo{ID: id, Model: model}
			}
		})
		ev.Content = asymptoteobserve.ContentMarker(text)
		ev.Raw = m.raw(record, nil)
		m.append(record, "assistant.message", ev)
	}
	m.emitAssistantUsage(record)
}

func (m *mapper) emitToolCall(record Record) {
	call := parseToolCall(record)
	if call.ID != "" {
		m.calls[call.ID] = call
	}
	if call.Name == "" {
		return
	}
	ev := m.base(record, "tool.invoked", schema.SeverityInfo, m.session.Label+" tool invoked")
	ev.Tool = &schema.ToolInfo{Name: call.Name}
	if call.MCPServer != "" || call.MCPTool != "" {
		ev.MCP = &schema.MCPInfo{Server: call.MCPServer, Tool: asymptoteobserve.FirstNonEmpty(call.MCPTool, call.Name)}
	}
	applyCall(&ev, call)
	ev.Raw = m.raw(record, nil)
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
	var class toolclass.Class
	if call.MCPServer != "" || call.MCPTool != "" {
		class = toolclass.Copilot.As(m.session.Label).Of(toolclass.MCP, !result.Success)
	} else {
		class = toolclass.Copilot.As(m.session.Label).Classify(toolclass.Call{Name: call.Name, Failed: !result.Success})
	}
	ev := m.base(record, class.Action, class.Severity, class.Message)
	ev.Tool = &schema.ToolInfo{Name: call.Name}
	applyCall(&ev, call)
	mediaText, mediaSummaries := viewedMediaText(call, record)
	if mediaText != "" {
		if result.Text != "" {
			result.Text = result.Text + "\n" + mediaText
		} else {
			result.Text = mediaText
		}
	}
	switch {
	case class.Kind == toolclass.Command:
		applyCommand(&ev, call, result)
	case class.Kind.IsFile():
		applyFile(&ev, call, result, class)
	case class.Kind == toolclass.MCP:
		if call.MCPServer != "" || call.MCPTool != "" {
			ev.MCP = &schema.MCPInfo{Server: call.MCPServer, Tool: asymptoteobserve.FirstNonEmpty(call.MCPTool, call.Name)}
		} else {
			ev.MCP = class.MCP(call.Name)
		}
	}
	if !result.Success {
		ev.Error = &schema.ErrorInfo{Type: "tool_execution_failed"}
	}
	if result.Text != "" && asymptoteobserve.IngestedToolResult(ev) {
		ev.GenAI = jsonmap.WithGenAI(ev.GenAI, func(genAI *schema.GenAIInfo) {
			if genAI.Tool == nil {
				genAI.Tool = &schema.GenAIToolInfo{Name: call.Name}
			}
			if genAI.Tool.Call == nil {
				genAI.Tool.Call = &schema.GenAIToolCallInfo{ID: call.ID, Arguments: call.Arguments}
			}
			genAI.Tool.Call.Result = result.Text
		})
		if ev.Content == nil {
			ev.Content = asymptoteobserve.ContentMarker(result.Text)
		}
	}
	rawResult := result.Raw
	if class.Kind.WritesFile() {
		rawResult = stripEditDetailedContent(result.Raw)
	}
	extra := map[string]interface{}{"tool_result": rawResult}
	if len(mediaSummaries) > 0 {
		extra["media"] = mediaSummaries
	}
	ev.Raw = m.raw(record, extra)
	m.append(record, "tool.result", ev)
}

func (m *mapper) applyPostToolHookArgs(record Record) {
	if !strings.EqualFold(jsonmap.FirstText(record.Data, "hookType"), "postToolUse") {
		return
	}
	input := jsonmap.FirstMap(record.Data, "input")
	callID := jsonmap.FirstText(input, "toolCallId", "tool_call_id")
	if callID == "" {
		return
	}
	args := argumentsFrom(input["toolArgs"])
	if len(args) == 0 {
		return
	}
	if call, ok := m.calls[callID]; ok {
		call.Arguments = args
		m.calls[callID] = call
	}
}

func stripEditDetailedContent(raw map[string]interface{}) map[string]interface{} {
	res, ok := raw["result"].(map[string]interface{})
	if !ok {
		return raw
	}
	if _, has := res["detailedContent"]; !has {
		return raw
	}
	cleanRes := make(map[string]interface{}, len(res)-1)
	for k, v := range res {
		if k != "detailedContent" {
			cleanRes[k] = v
		}
	}
	out := make(map[string]interface{}, len(raw))
	for k, v := range raw {
		out[k] = v
	}
	out["result"] = cleanRes
	return out
}

func (m *mapper) emitAbort(record Record) {
	ev := m.base(record, "agent.error", schema.SeverityHigh, m.session.Label+" request interrupted")
	ev.Error = &schema.ErrorInfo{Type: asymptoteobserve.FirstNonEmpty(jsonmap.FirstText(record.Data, "reason"), "aborted")}
	ev.Raw = m.raw(record, nil)
	m.append(record, "abort", ev)
}

func (m *mapper) emitAssistantUsage(record Record) {
	output, ok := jsonmap.Count(record.Data["outputTokens"])
	if !ok || output <= 0 {
		return
	}
	ev := m.base(record, "token.usage", schema.SeverityInfo, m.session.Label+" assistant output token usage")
	// Keep poll usage on the parent session ID that live Copilot OTLP reports under so
	// preferLiveOverPoll suppresses subagent poll usage instead of double-counting it.
	ev.Session.ID = m.parentSessionID()
	ev.GenAI = jsonmap.WithGenAI(ev.GenAI, func(genAI *schema.GenAIInfo) {
		genAI.Usage = asymptoteobserve.NewUsage(0, output, 0, 0, 0, 0)
	})
	extra := map[string]interface{}{"token_source": "assistant_message_output_tokens"}
	if agentID := strings.TrimSpace(record.AgentID); agentID != "" {
		extra["agent_id"] = agentID
	}
	ev.Raw = m.raw(record, extra)
	m.append(record, "assistant.usage", ev)
}

func (m *mapper) rememberAssistantOutput(record Record) {
	output, ok := jsonmap.Count(record.Data["outputTokens"])
	if !ok || output <= 0 {
		return
	}
	model := asymptoteobserve.FirstNonEmpty(asymptoteobserve.NormalizeModelName(jsonmap.FirstText(record.Data, "model")), m.model, "_unknown")
	m.outputSinceLastTotals[model] += output
}

func (m *mapper) rememberShutdownTotals(record Record) {
	for model, total := range shutdownUsage(record.Data) {
		m.lastUsage[model] = total
		m.outputSinceLastTotals[model] = 0
	}
	m.shutdownCostDelta(record)
}

// emitShutdownUsage differences the shutdown's cumulative totals into usage
// events. Tokens are per model. Cost is not: totalNanoAiu is one session-wide
// total, so it is recorded once per shutdown and never copied onto each model.
// When the shutdown names a single model the cost rides that model's event,
// because the whole session total is then that model's; otherwise it goes on
// one dedicated usage event with no model, so the totals still sum exactly.
func (m *mapper) emitShutdownUsage(record Record) {
	models := shutdownUsage(record.Data)
	costNano, costOmitted := m.shutdownCostDelta(record)
	costRaw := func(raw map[string]interface{}) map[string]interface{} {
		if costNano > 0 {
			raw["cost_source"] = "session_shutdown_total_nano_aiu_delta"
			raw["nano_aiu_delta"] = costNano
		} else if costOmitted != "" {
			raw["cost_omitted"] = costOmitted
		}
		return raw
	}
	costOnModel := costNano > 0 && len(models) == 1
	for model, current := range models {
		previous := m.lastUsage[model]
		outputAlreadyReported := m.outputSinceLastTotals[model]
		var cost float64
		if costOnModel {
			cost = nanoAiuToUSD(costNano)
		}
		usage := asymptoteobserve.NewUsage(
			delta(current.Input, previous.Input),
			delta(current.Output, previous.Output)-outputAlreadyReported,
			delta(current.CacheRead, previous.CacheRead),
			delta(current.CacheWrite, previous.CacheWrite),
			delta(current.Reasoning, previous.Reasoning),
			cost,
		)
		m.lastUsage[model] = current
		m.outputSinceLastTotals[model] = 0
		if usage == nil {
			continue
		}
		ev := m.base(record, "token.usage", schema.SeverityInfo, m.session.Label+" shutdown token usage")
		ev.Session.ID = m.parentSessionID()
		ev.Model = model
		ev.GenAI = jsonmap.WithGenAI(ev.GenAI, func(genAI *schema.GenAIInfo) { genAI.Usage = usage })
		rawExtra := costRaw(map[string]interface{}{
			"token_source":                      "session_shutdown_model_metrics_delta",
			"output_tokens_already_reported":    outputAlreadyReported,
			"cumulative_total_premium_requests": numberValue(record.Data["totalPremiumRequests"]),
			"cumulative_total_nano_aiu":         numberValue(record.Data["totalNanoAiu"]),
		})
		if agentID := strings.TrimSpace(record.AgentID); agentID != "" {
			rawExtra["agent_id"] = agentID
		}
		ev.Raw = m.raw(record, rawExtra)
		m.append(record, "shutdown.usage."+model, ev)
	}
	if costNano <= 0 || costOnModel {
		return
	}
	cost := nanoAiuToUSD(costNano)
	ev := m.base(record, "token.usage", schema.SeverityInfo, m.session.Label+" session cost")
	ev.Session.ID = m.parentSessionID()
	ev.Model = ""
	ev.GenAI = jsonmap.WithGenAI(ev.GenAI, func(genAI *schema.GenAIInfo) {
		genAI.Usage = asymptoteobserve.NewUsage(0, 0, 0, 0, 0, cost)
	})
	costExtra := costRaw(map[string]interface{}{
		"cumulative_total_premium_requests": numberValue(record.Data["totalPremiumRequests"]),
		"cumulative_total_nano_aiu":         numberValue(record.Data["totalNanoAiu"]),
	})
	if agentID := strings.TrimSpace(record.AgentID); agentID != "" {
		costExtra["agent_id"] = agentID
	}
	ev.Raw = m.raw(record, costExtra)
	m.append(record, "shutdown.cost", ev)
}

func (m *mapper) append(record Record, suffix string, ev schema.Event) {
	dedupID := fmt.Sprintf("%s:%s:%d:%s", recordSourcePath(m.ref), m.parentSessionID(), record.Line, suffix)
	ev.Event.ID = copilotEventID(dedupID)
	m.out = append(m.out, MappedEvent{SourceLine: record.Line, DedupID: dedupID, Event: ev})
}

func parseToolCall(record Record) toolCall {
	return toolCall{
		ID:        jsonmap.FirstText(record.Data, "toolCallId", "tool_call_id", "id"),
		Name:      jsonmap.FirstText(record.Data, "toolName", "tool_name", "name"),
		Arguments: argumentsFrom(record.Data["arguments"]),
		MCPServer: jsonmap.FirstText(record.Data, "mcpServerName", "mcpConfigServerName"),
		MCPTool:   jsonmap.FirstText(record.Data, "mcpToolName"),
	}
}

func toolRequests(data map[string]interface{}) []toolCall {
	items, _ := data["toolRequests"].([]interface{})
	out := make([]toolCall, 0, len(items))
	for _, item := range items {
		m, _ := item.(map[string]interface{})
		if len(m) == 0 {
			continue
		}
		out = append(out, toolCall{
			ID:        jsonmap.FirstText(m, "toolCallId", "tool_call_id", "id"),
			Name:      jsonmap.FirstText(m, "name", "toolName", "tool_name"),
			Arguments: argumentsFrom(m["arguments"]),
		})
	}
	return out
}

func parseToolResult(record Record) toolResult {
	success := true
	if value, ok := record.Data["success"].(bool); ok {
		success = value
	}
	result := jsonmap.FirstMap(record.Data, "result")
	errObj := jsonmap.FirstMap(record.Data, "error")
	text := asymptoteobserve.FirstNonBlank(jsonmap.FirstTextRaw(result, "content", "detailedContent"), stringifyOutput(result))
	errText := asymptoteobserve.FirstNonBlank(jsonmap.FirstTextRaw(errObj, "message"), jsonmap.FirstTextRaw(record.Data, "message"))
	if !success && errText != "" {
		text = errText
	}
	return toolResult{
		CallID:    jsonmap.FirstText(record.Data, "toolCallId", "tool_call_id", "id"),
		Name:      jsonmap.FirstText(record.Data, "toolName", "tool_name", "name"),
		Text:      text,
		Success:   success,
		ErrorText: errText,
		Raw:       record.Data,
	}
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
	if path := pathFromCall(call); path != "" {
		ev.Tool.Path = path
	}
	if command := asymptoteobserve.ToolCommandLine(call.Name, call.Arguments); command != "" {
		ev.Tool.Command = command
	}
}

func applyCommand(ev *schema.Event, call toolCall, result toolResult) {
	info := &schema.CommandInfo{Command: asymptoteobserve.ToolCommandLine(call.Name, call.Arguments)}
	if result.Text != "" {
		info.Output = result.Text
		ev.Content = asymptoteobserve.ContentMarker(result.Text)
	}
	ev.Command = info
}

// applyFile fills a file tool's file block. A call that failed changed nothing, so it carries no
// diff; its result text is kept.
func applyFile(ev *schema.Event, call toolCall, result toolResult, class toolclass.Class) {
	path := pathFromCall(call)
	info := &schema.FileInfo{Path: path, Operation: class.Kind.FileOperation()}
	if path != "" {
		info.Language = jsonmap.Language(path)
	}
	if diff := diffFromCall(call, path, class.Kind == toolclass.FileCreated); diff != "" && class.Kind.WritesFile() && !class.Failed {
		info.Diff = diff
		ev.Content, info.DiffHash, info.DiffBytes = asymptoteobserve.DiffMarker(diff)
	} else if result.Text != "" {
		ev.Content = asymptoteobserve.ContentMarker(result.Text)
	}
	ev.File = info
}

func pathFromCall(call toolCall) string {
	if path := asymptoteobserve.ToolPath(call.Arguments, "path", "file_path", "target_path", "absolute_path"); path != "" {
		return path
	}
	if paths, ok := call.Arguments["paths"].([]interface{}); ok && len(paths) > 0 {
		if path, ok := paths[0].(string); ok {
			return path
		}
	}
	return asymptoteobserve.ToolPath(call.Arguments, "paths")
}

// diffFromCall renders the change a file call made with the shared diff builders, so the sync and
// the hook give one call one diff: a call that created the file has its whole content as the
// diff, an edit the text it replaced and the text it put there.
func diffFromCall(call toolCall, path string, created bool) string {
	if content := jsonmap.FirstTextRaw(call.Arguments, "content", "file_text"); created && content != "" {
		return diff.FromContentChange(path, "", content)
	}
	return diff.FromEditFragments(path,
		jsonmap.FirstTextRaw(call.Arguments, "old_string", "old_str"),
		jsonmap.FirstTextRaw(call.Arguments, "new_string", "new_str", "insert"))
}

func shutdownUsage(data map[string]interface{}) map[string]usageTotals {
	metrics := jsonmap.FirstMap(data, "modelMetrics")
	out := map[string]usageTotals{}
	for model, value := range metrics {
		modelData, _ := value.(map[string]interface{})
		usageData := jsonmap.FirstMap(modelData, "usage")
		if len(usageData) == 0 {
			continue
		}
		out[asymptoteobserve.NormalizeModelName(model)] = usageTotals{
			Input:      int64OrZero(jsonmap.FirstPresent(usageData, "inputTokens", "input_tokens")),
			Output:     int64OrZero(jsonmap.FirstPresent(usageData, "outputTokens", "output_tokens")),
			CacheRead:  int64OrZero(jsonmap.FirstPresent(usageData, "cacheReadTokens", "cache_read_tokens")),
			CacheWrite: int64OrZero(jsonmap.FirstPresent(usageData, "cacheWriteTokens", "cache_write_tokens")),
			Reasoning:  int64OrZero(jsonmap.FirstPresent(usageData, "reasoningTokens", "reasoning_tokens")),
		}
	}
	return out
}

func delta(current, previous int64) int64 {
	if current <= previous {
		return 0
	}
	return current - previous
}

func (m *mapper) raw(record Record, extra map[string]interface{}) map[string]interface{} {
	raw := map[string]interface{}{
		"source_path": recordSourcePath(m.ref),
		"line":        record.Line,
		"type":        record.Type,
	}
	if record.ID != "" {
		raw["record_id"] = record.ID
	}
	for k, v := range extra {
		raw[k] = v
	}
	return map[string]interface{}{"copilot": raw}
}

func argumentsFrom(value interface{}) map[string]interface{} {
	if m, ok := value.(map[string]interface{}); ok {
		return m
	}
	if text, ok := value.(string); ok {
		var args map[string]interface{}
		if json.Unmarshal([]byte(text), &args) == nil {
			return args
		}
		return map[string]interface{}{"raw": text}
	}
	return map[string]interface{}{}
}

func stringifyOutput(value interface{}) string {
	if value == nil {
		return ""
	}
	switch v := value.(type) {
	case string:
		return v
	case map[string]interface{}:
		if len(v) == 0 {
			return ""
		}
	}
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return fmt.Sprint(value)
	}
	return string(data)
}

func int64OrZero(value interface{}) int64 {
	n, _ := jsonmap.Count(value)
	return n
}

func numberValue(value interface{}) interface{} {
	switch v := value.(type) {
	case nil:
		return nil
	case float64, int64, int, json.Number:
		return v
	case string:
		if n, err := strconv.ParseFloat(strings.TrimSpace(v), 64); err == nil {
			return n
		}
	}
	return nil
}

// timestampMS is value as Unix milliseconds, read by the shared rule (ParseAnyTimestamp), or
// fallback when it names no instant.
func timestampMS(value interface{}, fallback int64) int64 {
	if ts, ok := asymptoteobserve.ParseAnyTimestamp(value); ok {
		return ts.UnixMilli()
	}
	return fallback
}

func recordSourcePath(ref SessionRef) string {
	if ref.Path != "" {
		return ref.Path
	}
	return filepath.Join(ref.Dir, EventsFile)
}

var copilotIDNamespace = [16]byte{
	0x91, 0x35, 0x6c, 0x20, 0x2f, 0x43, 0x4f, 0xb8,
	0xa7, 0x8e, 0xb2, 0x59, 0x15, 0x2c, 0x71, 0x09,
}

func copilotEventID(dedupID string) string {
	return asymptoteobserve.NamespacedUUID(copilotIDNamespace, dedupID)
}
