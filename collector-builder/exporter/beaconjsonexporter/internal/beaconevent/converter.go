package beaconevent

import (
	"encoding/json"
	"fmt"
	"math"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/jsonmap"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/toolclass"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/pdata/ptrace"
)

const (
	CodexConversationStarts = "codex.conversation_starts"
	CodexUserPrompt         = "codex.user_prompt"
	CodexToolDecision       = "codex.tool_decision"
	CodexToolResult         = "codex.tool_result"
	ClaudeAssistantResponse = "claude_code.assistant_response"
	ClaudeAPIRequest        = "claude_code.api_request"
	ClaudeToolDecision      = "claude_code.tool_decision"
	ClaudeToolResult        = "claude_code.tool_result"
	// ClaudeMCPServerConnection is Claude Code's MCP connect/disconnect record. It
	// is classified mcp.connection by the table below, but it names its server in
	// `server_name`, which no mcp.* alias read -- so the event arrived actioned as
	// MCP with no mcp object on it, and every rule that gates on e.mcp.server saw
	// nothing.
	ClaudeMCPServerConnection = "claude_code.mcp_server_connection"
)

type eventClassification struct {
	action   string
	category string
}

var claudeLogEventClassifications = map[string]eventClassification{
	"claude_code.user_prompt":             {action: "prompt.submitted", category: "prompt"},
	ClaudeAssistantResponse:               {action: "agent.message", category: "agent"},
	ClaudeToolResult:                      {},
	ClaudeAPIRequest:                      {action: "session.activity", category: "session"},
	"claude_code.api_error":               {action: "session.error", category: "session"},
	"claude_code.api_refusal":             {action: "session.status", category: "session"},
	ClaudeAPIRequestBody:                  {action: "session.activity", category: "session"},
	ClaudeAPIResponseBody:                 {action: "session.activity", category: "session"},
	ClaudeToolDecision:                    {},
	"claude_code.permission_mode_changed": {action: "session.status", category: "session"},
	"claude_code.auth":                    {action: "session.activity", category: "session"},
	"claude_code.mcp_server_connection":   {action: "mcp.connection", category: "mcp"},
	"claude_code.internal_error":          {action: "session.error", category: "session"},
	"claude_code.plugin_installed":        {action: "session.activity", category: "session"},
	"claude_code.plugin_loaded":           {action: "session.activity", category: "session"},
	"claude_code.skill_activated":         {action: "session.activity", category: "session"},
	"claude_code.at_mention":              {action: "session.activity", category: "session"},
	"claude_code.api_retries_exhausted":   {action: "session.error", category: "session"},
	"claude_code.hook_registered":         {action: "session.activity", category: "session"},
	"claude_code.hook_execution_start":    {action: "session.activity", category: "session"},
	"claude_code.hook_execution_complete": {action: "session.activity", category: "session"},
	"claude_code.hook_plugin_metrics":     {action: "session.activity", category: "session"},
	"claude_code.compaction":              {action: "session.activity", category: "session"},
	"claude_code.feedback_survey":         {action: "session.activity", category: "session"},
}

var allowedCodexLogEvents = map[string]struct{}{
	CodexConversationStarts: {},
	CodexUserPrompt:         {},
	CodexToolDecision:       {},
	CodexToolResult:         {},
}

var allowedVSCodeCopilotLogEvents = map[string]struct{}{
	"copilot_chat.tool.call":            {},
	"copilot_chat.edit.feedback":        {},
	"copilot_chat.edit.hunk.action":     {},
	"copilot_chat.inline.done":          {},
	"copilot_chat.cloud.session.invoke": {},
}

var noisyCodexLogMessages = []string{
	"runtime metrics reset skipped",
	"flushing otel metrics",
}

type Options struct {
	IncludeRuntimeMetrics bool
	IncludeCodexSpans     bool
	// CaptureModelContext keeps what Beacon records from Claude Code's API bodies. Off, every body
	// event is dropped; see takeClaudeAPIBody.
	CaptureModelContext bool
	// CodexSurfaces remembers which Codex surface (CLI or desktop app) each conversation runs in,
	// for records that don't say (see codex_surface.go). Nil places each record on its own.
	CodexSurfaces *CodexSurfaces
	// PeerUser takes each event's user from the PeerUIDAttribute and PeerUserAttribute resource
	// attributes. Only a collector whose pipeline runs the beacon_peer processor sets it: that
	// processor removes whatever a sender put under those names and writes the account the kernel
	// says owns the sending socket, so without it the attributes are only what the sender claimed.
	PeerUser bool
	// Excerpts finds the excerpts past the cut of a Claude Code API body's page or MCP tool
	// description, when no claude_api_body processor cut it first; nil keeps none.
	Excerpts *asymptoteobserve.Excerpter
}

const (
	// PeerUIDAttribute and PeerUserAttribute are the resource attributes the beacon_peer processor
	// writes: the account id that owns the client socket an export arrived on, and its name.
	PeerUIDAttribute  = "beacon.peer.uid"
	PeerUserAttribute = "beacon.peer.user"
)

type Converter struct {
	opts Options
}

func NewConverter(opts Options) Converter {
	return Converter{opts: opts}
}

func (c Converter) EventsFromLogs(logs plog.Logs) []Event {
	var events []Event
	for i := 0; i < logs.ResourceLogs().Len(); i++ {
		resourceLogs := logs.ResourceLogs().At(i)
		resourceAttrs := AttrsToMap(resourceLogs.Resource().Attributes())
		for j := 0; j < resourceLogs.ScopeLogs().Len(); j++ {
			scopeLogs := resourceLogs.ScopeLogs().At(j)
			for k := 0; k < scopeLogs.LogRecords().Len(); k++ {
				record := scopeLogs.LogRecords().At(k)
				if ShouldDropLog(resourceAttrs, record) {
					continue
				}
				event, keep, listings := c.eventFromLog(resourceAttrs, record)
				events = append(events, listings...)
				if keep {
					events = append(events, event)
				}
			}
		}
	}
	return events
}

func (c Converter) EventsFromTraces(traces ptrace.Traces) []Event {
	var events []Event
	for i := 0; i < traces.ResourceSpans().Len(); i++ {
		resourceSpans := traces.ResourceSpans().At(i)
		resourceAttrs := AttrsToMap(resourceSpans.Resource().Attributes())
		for j := 0; j < resourceSpans.ScopeSpans().Len(); j++ {
			scopeSpans := resourceSpans.ScopeSpans().At(j)
			for k := 0; k < scopeSpans.Spans().Len(); k++ {
				span := scopeSpans.Spans().At(k)
				if c.ShouldDropSpan(resourceAttrs, span) {
					continue
				}
				ev := c.EventFromSpan(resourceAttrs, span)
				events = append(events, ev)
				events = append(events, c.copilotToolDefinitionEvents(span, ev)...)
			}
		}
	}
	return events
}

func (c Converter) EventsFromMetrics(metrics pmetric.Metrics) []Event {
	var events []Event
	for i := 0; i < metrics.ResourceMetrics().Len(); i++ {
		resourceMetrics := metrics.ResourceMetrics().At(i)
		resourceAttrs := AttrsToMap(resourceMetrics.Resource().Attributes())
		for j := 0; j < resourceMetrics.ScopeMetrics().Len(); j++ {
			scopeMetrics := resourceMetrics.ScopeMetrics().At(j)
			for k := 0; k < scopeMetrics.Metrics().Len(); k++ {
				metric := scopeMetrics.Metrics().At(k)
				if ShouldDropMetric(resourceAttrs, metric.Name(), c.opts.IncludeRuntimeMetrics) {
					continue
				}
				events = append(events, c.EventsFromMetric(resourceAttrs, metric)...)
			}
		}
	}
	return events
}

func ShouldDropLog(resourceAttrs map[string]interface{}, record plog.LogRecord) bool {
	attrs := mergeSignalAttrs(resourceAttrs, AttrsToMap(record.Attributes()))
	if name := ClaudeLogEventName(attrs, record.Body().AsString()); isClaudeAPIBody(name) {
		// A request body is decided once it is parsed, in eventFromLog: it is kept for a WebFetch
		// page or for the MCP tools it advertised. Nothing is kept from a response body.
		return name != ClaudeAPIRequestBody
	}
	harness := HarnessName(attrs, record.Body().AsString())
	if isCodexHarness(harness) {
		return isNoisyCodexLog(attrs, record.Body().AsString())
	}
	switch harness {
	case asymptoteobserve.HarnessVSCodeCopilot:
		return isNoisyVSCodeCopilotLog(attrs, record.Body().AsString())
	default:
		return false
	}
}

func isNoisyCodexLog(attrs map[string]interface{}, body string) bool {
	eventName := CodexLogEventName(attrs)
	if eventName == "" {
		message := strings.ToLower(asymptoteobserve.FirstNonBlank(body, FirstString(attrs, "message", "log.message")))
		for _, noisy := range noisyCodexLogMessages {
			if strings.Contains(message, noisy) {
				return true
			}
		}
		return false
	}
	if _, ok := allowedCodexLogEvents[eventName]; ok {
		return false
	}
	return strings.HasPrefix(eventName, "codex.")
}

func isNoisyVSCodeCopilotLog(attrs map[string]interface{}, body string) bool {
	eventName := FirstString(attrs, "event.name", "name")
	if eventName == "" {
		eventName = strings.TrimSpace(body)
	}
	if _, ok := allowedVSCodeCopilotLogEvents[eventName]; ok {
		return false
	}
	return true
}

func ShouldDropMetric(resourceAttrs map[string]interface{}, name string, includeRuntimeMetrics bool) bool {
	if shouldDropCodexMetric(resourceAttrs, name) {
		return true
	}
	if shouldDropVSCodeCopilotMetric(resourceAttrs, name, includeRuntimeMetrics) {
		return true
	}
	if shouldDropOpenClawMetric(resourceAttrs, name, includeRuntimeMetrics) {
		return true
	}
	if shouldDropCopilotMetric(resourceAttrs, name, includeRuntimeMetrics) {
		return true
	}
	if !includeRuntimeMetrics && shouldDropRuntimeMetric(name) {
		return true
	}
	return false
}

func shouldDropRuntimeMetric(name string) bool {
	normalized := strings.ToLower(strings.TrimSpace(name))
	if normalized == "" {
		return false
	}
	dropPrefixes := []string{"process.", "nodejs.", "runtime.nodejs.", "v8js."}
	for _, prefix := range dropPrefixes {
		if strings.HasPrefix(normalized, prefix) {
			return true
		}
	}
	return false
}

func shouldDropCodexMetric(resourceAttrs map[string]interface{}, name string) bool {
	if !isCodexHarness(HarnessName(resourceAttrs, name)) {
		return false
	}
	normalized := strings.ToLower(strings.TrimSpace(name))
	if normalized == "codex.turn.token_usage" {
		// Codex reports per-turn token usage only on this metric, so keep it for
		// gen_ai.usage normalization. Other codex.* metrics (including the memory
		// *.token_usage phases) stay dropped as high-volume runtime noise.
		return false
	}
	return strings.HasPrefix(normalized, "codex.")
}

func shouldDropOpenClawMetric(resourceAttrs map[string]interface{}, name string, includeRuntimeMetrics bool) bool {
	if includeRuntimeMetrics {
		return false
	}
	normalized := strings.ToLower(strings.TrimSpace(name))
	if normalized == "" {
		return false
	}
	if HarnessName(resourceAttrs, name) != asymptoteobserve.HarnessOpenClawGateway {
		return false
	}
	return true
}

func shouldDropVSCodeCopilotMetric(resourceAttrs map[string]interface{}, name string, includeRuntimeMetrics bool) bool {
	if includeRuntimeMetrics {
		return false
	}
	if HarnessName(resourceAttrs, name) != asymptoteobserve.HarnessVSCodeCopilot {
		return false
	}
	return true
}

func isVSCodeAgentHost(attrs map[string]interface{}) bool {
	return strings.EqualFold(strings.TrimSpace(FirstString(attrs, "service.namespace")), "vscode.agent-host")
}

func isAllowedVSCodeAgentHostSpanName(spanName string) bool {
	name := strings.ToLower(strings.TrimSpace(spanName))
	for _, allowed := range []string{"permission", "invoke_agent", "execute_tool", "execute_hook", "hook"} {
		if name == allowed || strings.HasPrefix(name, allowed+" ") {
			return true
		}
	}
	return false
}

func shouldDropVSCodeCopilotSpan(attrs map[string]interface{}, spanName string, includeRuntimeMetrics bool) bool {
	if includeRuntimeMetrics {
		return false
	}
	operation := strings.ToLower(strings.TrimSpace(FirstString(attrs, "gen_ai.operation.name")))
	if isVSCodeAgentHost(attrs) {
		switch operation {
		case "":
			return !isAllowedVSCodeAgentHostSpanName(spanName)
		case "embeddings":
			return true
		default:
			return false
		}
	}
	name := strings.ToLower(spanName)
	switch operation {
	case "invoke_agent", "execute_tool", "execute_hook":
		return false
	case "chat", "embeddings":
		return true
	}
	if strings.Contains(name, "invoke_agent") || strings.Contains(name, "execute_tool") || strings.Contains(name, "execute_hook") {
		return false
	}
	return true
}

func shouldDropCopilotMetric(resourceAttrs map[string]interface{}, name string, includeRuntimeMetrics bool) bool {
	if includeRuntimeMetrics {
		return false
	}
	if HarnessName(resourceAttrs, name) != asymptoteobserve.HarnessCopilotCLI {
		return false
	}
	normalized := strings.ToLower(strings.TrimSpace(name))
	if normalized == "" {
		return false
	}
	return true
}

func shouldDropCopilotCLISpan(attrs map[string]interface{}, spanName string, includeRuntimeMetrics bool) bool {
	if includeRuntimeMetrics {
		return false
	}
	if strings.TrimSpace(FirstString(attrs, "gen_ai.operation.name")) != "" {
		return false
	}
	name := strings.ToLower(strings.TrimSpace(spanName))
	return strings.HasPrefix(name, "session.timing.") ||
		name == "session.provisioning" ||
		name == "session.first_turn" ||
		name == "session.mcp_startup_wait"
}

// statedActionKeys and categoryKeys are the attributes a sender states an event's action and
// category under, on every signal. One list each, so a log, a span and a metric believe the same
// statement, and the Claude normalizer keeps exactly what the converter took as stated.
var (
	statedActionKeys = []string{"beacon.event.action", "event.action", "gen_ai.agent.action", "ai.agent.action"}
	categoryKeys     = []string{"beacon.event.category", "event.category", "category"}
)

// statedAction is the first action the attributes state, unless it is one only Beacon itself
// writes (asymptoteobserve.IsBeaconOnlyAction). Anything that can reach the loopback OTLP
// receiver can state an action, so one of those arriving over OTLP is not believed and the action
// is inferred as if none were stated.
func statedAction(attrs map[string]interface{}) string {
	action := FirstString(attrs, statedActionKeys...)
	if asymptoteobserve.IsBeaconOnlyAction(action) {
		return ""
	}
	return action
}

// statedCategory is the category the attributes state, or "".
func statedCategory(attrs map[string]interface{}) string {
	return FirstString(attrs, categoryKeys...)
}

// eventCategory is the category the attributes state, or else the one action has on every
// capture path (asymptoteobserve.InferEventCategory).
func eventCategory(action string, attrs map[string]interface{}) string {
	return asymptoteobserve.FirstNonEmpty(statedCategory(attrs), asymptoteobserve.InferEventCategory(action))
}

func (c Converter) EventFromLog(resourceAttrs map[string]interface{}, record plog.LogRecord) Event {
	event, _, _ := c.eventFromLog(resourceAttrs, record)
	return event
}

// eventFromLog converts a log record, and reports whether the event is worth keeping: it is not
// for a Claude Code API body event that leaves no page text behind once its body is removed.
// listings are the events for the context a Claude Code request body carried -- an mcp.tool_listed
// per MCP tool it advertised, and a session.context for its system prompt and for Claude Code's own
// tools -- which are kept in its place.
func (c Converter) eventFromLog(resourceAttrs map[string]interface{}, record plog.LogRecord) (event Event, keep bool, listings []Event) {
	attrs := mergeSignalAttrs(resourceAttrs, AttrsToMap(record.Attributes()))
	body := record.Body().AsString()
	kept, isAPIBody := takeClaudeAPIBody(attrs, ClaudeLogEventName(attrs, body), c.opts.CaptureModelContext, c.opts.Excerpts)
	ts := LogRecordTime(record, attrs)
	// An action the record states outright is observed by definition; only the fallback has to
	// account for how it got there.
	action := statedAction(attrs)
	fidelity := asymptoteobserve.FidelityObserved
	if action == "" {
		action, fidelity = InferActionWithFidelity(attrs, body)
	}
	message := asymptoteobserve.FirstNonBlank(body, FirstString(attrs, "message", "log.message", "event.name"))
	event = NewEvent(action, eventCategory(action, attrs), Severity(record.SeverityText(), record.SeverityNumber().String()), HarnessName(attrs, message), ts)
	event.Event.Fidelity = fidelity
	event.Message = message
	c.PopulateCommon(&event, attrs)
	if !record.TraceID().IsEmpty() {
		event.Trace = &TraceInfo{ID: record.TraceID().String()}
		if !record.SpanID().IsEmpty() {
			event.Trace.SpanID = record.SpanID().String()
		}
	}
	event.Raw = c.RawPayload(attrs, map[string]interface{}{
		"otel_signal": "logs",
		"severity":    record.SeverityText(),
	})
	c.NormalizeCodexLogEvent(&event, attrs)
	c.NormalizeClaudeLogEvent(&event, attrs, body)
	NormalizeGeminiLogEvent(&event, attrs)
	normalizeClaudeWebFetchInput(&event, kept.webFetch)
	// Last, so it sees the action and category the normalizers settled on rather
	// than the ones InferAction guessed.
	c.PromoteRetainedContent(&event, attrs, body)
	c.opts.CodexSurfaces.settle(&event, attrs)
	return event, !isAPIBody || kept.webFetch.text != "", append(c.claudeMCPToolListings(attrs, record, kept.mcpTools), c.claudeRequestContextEvents(attrs, record, kept.context)...)
}

func (c Converter) EventFromSpan(resourceAttrs map[string]interface{}, span ptrace.Span) Event {
	attrs := mergeSignalAttrs(resourceAttrs, AttrsToMap(span.Attributes()))
	codexTurnUsage := IsCodexTurnUsageSpan(attrs, span.Name())
	action := statedAction(attrs)
	fidelity := asymptoteobserve.FidelityObserved
	if action == "" {
		action, fidelity = InferActionWithFidelity(attrs, span.Name())
	}
	message := asymptoteobserve.FirstNonBlank(FirstString(attrs, "message", "gen_ai.prompt", "gen_ai.response"), span.Name())
	eventTime := span.StartTimestamp().AsTime()
	if codexTurnUsage && span.EndTimestamp() != 0 {
		eventTime = span.EndTimestamp().AsTime()
	}
	event := NewEvent(action, eventCategory(action, attrs), SpanSeverity(span.Status().Code().String()), HarnessName(attrs, message, span.Name()), Timestamp(eventTime))
	event.Event.Fidelity = fidelity
	event.Message = message
	c.PopulateCommon(&event, attrs)
	if !span.TraceID().IsEmpty() {
		event.Trace = &TraceInfo{ID: span.TraceID().String()}
		if !span.SpanID().IsEmpty() {
			event.Trace.SpanID = span.SpanID().String()
		}
		if !span.ParentSpanID().IsEmpty() {
			event.Trace.ParentSpanID = span.ParentSpanID().String()
		}
	}
	rawExtra := map[string]interface{}{
		"otel_signal": "traces",
		"span_name":   span.Name(),
		"span_kind":   span.Kind().String(),
		"status":      span.Status().Code().String(),
	}
	if codexTurnUsage {
		rawExtra["source"] = "codex_turn_span"
		rawExtra["turn_id"] = FirstString(attrs, "turn.id", "turn_id")
		if span.StartTimestamp() != 0 {
			rawExtra["turn_start_timestamp"] = asymptoteobserve.FormatTimestamp(span.StartTimestamp().AsTime())
		}
		NormalizeCodexTurnUsageSpan(&event, attrs)
	}
	event.Raw = c.RawPayload(attrs, rawExtra)
	c.PromoteRetainedContent(&event, attrs, span.Name())
	c.opts.CodexSurfaces.settle(&event, attrs)
	return event
}

func (c Converter) ShouldDropSpan(resourceAttrs map[string]interface{}, span ptrace.Span) bool {
	attrs := mergeSignalAttrs(resourceAttrs, AttrsToMap(span.Attributes()))
	harness := HarnessName(attrs, span.Name())
	if isCodexHarness(harness) {
		return !c.opts.IncludeCodexSpans && !IsCodexTurnUsageSpan(attrs, span.Name())
	}
	switch harness {
	case asymptoteobserve.HarnessVSCodeCopilot:
		return shouldDropVSCodeCopilotSpan(attrs, span.Name(), c.opts.IncludeRuntimeMetrics)
	case asymptoteobserve.HarnessCopilotCLI:
		return shouldDropCopilotCLISpan(attrs, span.Name(), c.opts.IncludeRuntimeMetrics)
	default:
		return false
	}
}

// IsCodexTurnUsageSpan identifies the single completed-turn span that carries
// Codex's session-attributable token totals. The span name alone is not enough:
// unfinished turns and some older builds can emit the same span with no usage.
func IsCodexTurnUsageSpan(attrs map[string]interface{}, spanName string) bool {
	if !isCodexHarness(HarnessName(attrs, spanName)) {
		return false
	}
	for _, key := range []string{
		"codex.turn.token_usage.input_tokens",
		"codex.turn.token_usage.cached_input_tokens",
		"codex.turn.token_usage.cache_write_input_tokens",
		"codex.turn.token_usage.output_tokens",
		"codex.turn.token_usage.reasoning_output_tokens",
		"codex.turn.token_usage.total_tokens",
	} {
		if HasAttr(attrs, key) {
			return true
		}
	}
	return false
}

// NormalizeCodexTurnUsageSpan maps Codex's completed-turn trace attributes to
// Beacon's canonical, disjoint gen_ai.usage representation.
func NormalizeCodexTurnUsageSpan(event *Event, attrs map[string]interface{}) {
	if event == nil {
		return
	}
	event.Event.Action = "token.usage"
	event.Event.Category = "metric"
	event.Event.Fidelity = asymptoteobserve.FidelityObserved
	event.Message = "codex.turn.token_usage"

	sessionID := FirstString(attrs, asymptoteobserve.SessionIDKeys...)
	if sessionID != "" {
		workingDirectory := ""
		if event.Session != nil {
			workingDirectory = event.Session.WorkingDirectory
		}
		event.Session = &SessionInfo{ID: sessionID, WorkingDirectory: workingDirectory}
		if event.GenAI == nil {
			event.GenAI = &GenAIInfo{}
		}
		event.GenAI.Conversation = &GenAIConversationInfo{ID: sessionID}
	}
	if event.GenAI == nil {
		event.GenAI = &GenAIInfo{}
	}
	usage := &GenAIUsageInfo{}
	hasUsage := false

	inputTotal, hasInput := Int64Attr(attrs, "codex.turn.token_usage.input_tokens")
	cached, hasCached := Int64Attr(attrs, "codex.turn.token_usage.cached_input_tokens")
	cacheWrite, hasCacheWrite := Int64Attr(attrs, "codex.turn.token_usage.cache_write_input_tokens")
	if !hasInput {
		if nonCached, ok := Int64Attr(attrs, "codex.turn.token_usage.non_cached_input_tokens"); ok {
			inputTotal = nonCached + cached
			hasInput = true
		}
	}
	if hasInput || hasCached || hasCacheWrite {
		// Codex's input counts its cache reads and writes (asymptoteobserve.DisjointInput).
		uncached := asymptoteobserve.DisjointInput(inputTotal, cached, cacheWrite)
		usage.InputTokens = &uncached
		hasUsage = true
	}
	if hasCached {
		if cached < 0 {
			cached = 0
		}
		usage.CacheRead = &GenAIUsageCacheReadInfo{InputTokens: &cached}
		hasUsage = true
	}
	if hasCacheWrite {
		if cacheWrite < 0 {
			cacheWrite = 0
		}
		usage.CacheCreation = &GenAIUsageCacheCreationInfo{InputTokens: &cacheWrite}
		hasUsage = true
	}
	if output, ok := Int64Attr(attrs, "codex.turn.token_usage.output_tokens"); ok {
		if output < 0 {
			output = 0
		}
		usage.OutputTokens = &output
		hasUsage = true
	}
	if reasoning, ok := Int64Attr(attrs, "codex.turn.token_usage.reasoning_output_tokens"); ok {
		if reasoning < 0 {
			reasoning = 0
		}
		usage.Reasoning = &GenAIUsageReasoningInfo{OutputTokens: &reasoning}
		hasUsage = true
	}
	if hasUsage {
		event.GenAI.Usage = usage
	}
}

func (c Converter) NormalizeCodexLogEvent(event *Event, attrs map[string]interface{}) {
	if event == nil || !isCodexHarness(event.Harness.Name) {
		return
	}
	name := CodexLogEventName(attrs)
	switch name {
	case CodexConversationStarts, CodexUserPrompt, CodexToolDecision, CodexToolResult:
		// Every arm below is selected by an exact match on Codex's own `event.name`, so whatever
		// InferAction guessed from the record body is superseded by something the source stated.
		// Without this upgrade Codex's best telemetry -- the events it names explicitly -- would
		// keep the fidelity of the guess that got overwritten. Names this switch does not know
		// fall through untouched and keep theirs, which is the correct answer for them.
		event.Event.Fidelity = asymptoteobserve.FidelityObserved
	}
	switch name {
	case CodexConversationStarts:
		event.Event.Action = "session.started"
		event.Event.Category = "session"
		event.Message = "Codex session started"
	case CodexUserPrompt:
		event.Event.Action = "prompt.submitted"
		event.Event.Category = "prompt"
		event.Message = "Codex prompt submitted"
	case CodexToolDecision:
		decision := FirstString(attrs, "decision")
		// Codex's ReviewDecision: approved and approved_for_session allow the call, denied and
		// abort refuse it.
		event.Event.Action = asymptoteobserve.ApprovalAction(decision)
		event.Event.Category = "approval"
		event.Message = "Codex tool decision"
		if event.Approval == nil {
			event.Approval = &ApprovalInfo{}
		}
		event.Approval.Required = true
		event.Approval.Decision = decision
		event.Approval.Reason = FirstString(attrs, "source", "approval_mode", "active_approval_mode")
	case CodexToolResult:
		NormalizeCodexToolResult(event, attrs)
	}
}

func CodexLogEventName(attrs map[string]interface{}) string {
	return strings.ToLower(FirstString(attrs, "event.name"))
}

// NormalizeCodexToolResult applies asymptoteobserve.NormalizeCodexToolResult to a
// `codex.tool_result` record, the definition `beacon endpoint codex sync` applies to the same call
// read from the rollout.
//
// `output` is read verbatim rather than through FirstString, which trims: it is the text Codex gave
// the model, and the content hash describes it exactly as the rollout's copy does.
func NormalizeCodexToolResult(event *Event, attrs map[string]interface{}) {
	output, _ := attrs["output"].(string)
	truncated, _ := BoolAttr(attrs, "output_truncated")
	success, reported := BoolAttr(attrs, "success")
	duration, durationReported := Int64Attr(attrs, "duration_ms")
	var args interface{}
	if text := FirstString(attrs, "arguments", "function_args"); text != "" {
		args = text
	}
	fields := asymptoteobserve.NormalizeCodexToolResult(asymptoteobserve.CodexToolResult{
		Name:             asymptoteobserve.FirstNonBlank(FirstString(attrs, asymptoteobserve.ToolNameKeys...), FirstString(attrs, "tool")),
		Namespace:        FirstString(attrs, "tool_namespace"),
		CallID:           asymptoteobserve.ToolCallIDFrom(attrs),
		Arguments:        args,
		Output:           output,
		OutputTruncated:  truncated,
		Failed:           reported && !success,
		SuccessReported:  reported,
		DurationMS:       duration,
		DurationReported: durationReported,
	})
	event.Event.Action = fields.Action
	event.Event.Category = fields.Category
	event.Message = fields.Message
	event.Severity = fields.Severity
	event.Tool = fields.Tool
	event.Command = fields.Command
	if fields.MCP != nil {
		event.MCP = fields.MCP
	}
	if fields.File != nil {
		event.File = fields.File
	}
	event.Content = fields.Content
	if event.GenAI == nil {
		event.GenAI = &GenAIInfo{}
	}
	event.GenAI.Tool = fields.GenAITool
}

// isClaudeOTelLogHarness reports whether name is Claude Code or Claude Cowork: Cowork is a runtime
// of its own, but its OTLP logs carry Claude Code's event names and key contract, so one normalizer
// reads both.
func isClaudeOTelLogHarness(name string) bool {
	h := asymptoteobserve.NormalizeHarnessName(name)
	return h == asymptoteobserve.HarnessClaudeCode || h == asymptoteobserve.HarnessClaudeCowork
}

func (c Converter) NormalizeClaudeLogEvent(event *Event, attrs map[string]interface{}, body string) {
	if event == nil || !isClaudeOTelLogHarness(event.Harness.Name) {
		return
	}
	normalizeClaudeCoworkContext(event, attrs, c.opts.PeerUser)
	originalAction := event.Event.Action
	originalCategory := event.Event.Category
	preserveAction := statedAction(attrs) != ""
	preserveCategory := preserveAction || statedCategory(attrs) != ""

	originalFidelity := event.Event.Fidelity

	eventName := ClaudeLogEventName(attrs, body)
	switch eventName {
	case ClaudeToolDecision:
		// A decision Claude Code reported, read out of its `decision` attribute.
		event.Event.Fidelity = asymptoteobserve.FidelityObserved
		NormalizeClaudeToolDecision(event, attrs)
	case ClaudeToolResult:
		event.Event.Fidelity = asymptoteobserve.FidelityObserved
		NormalizeClaudeToolResult(event, attrs)
	case ClaudeMCPServerConnection:
		event.Event.Fidelity = asymptoteobserve.FidelityObserved
		event.Event.Action = "mcp.connection"
		event.Event.Category = "mcp"
		normalizeClaudeMCPConnection(event, attrs)
	case "":
		return
	default:
		classification, ok := claudeLogEventClassifications[eventName]
		if !ok {
			// A `claude_code.*` event this build has never heard of. The name is real but its
			// meaning is not known here, and session.activity is a placeholder chosen so the
			// event is not dropped -- the one arm in this function that is a guess, and the
			// case that makes an unrecognized event distinguishable from a classified one
			// instead of both arriving as session.activity with nothing to tell them apart.
			classification = eventClassification{action: "session.activity", category: "session"}
			event.Event.Fidelity = asymptoteobserve.FidelityInferred
		} else {
			event.Event.Fidelity = asymptoteobserve.FidelityObserved
		}
		event.Event.Action = classification.action
		event.Event.Category = classification.category
	}
	if preserveAction {
		// The action came back from an explicit attribute, so its fidelity has to come back too;
		// otherwise the event would carry this function's verdict about an action it no longer has.
		event.Event.Action = originalAction
		event.Event.Fidelity = originalFidelity
	}
	if preserveCategory {
		event.Event.Category = originalCategory
	}
	promoteClaudeRequestID(event, attrs, eventName)
}

// promoteClaudeRequestID puts the id of the model request an api_request or assistant_response
// event reports into gen_ai.response.id. Claude Code writes the same value as requestId on every
// transcript record of that response, so the OTLP report and the transcript's report of one
// request share it (asymptoteobserve.ActionOf). Claude's own llm_request span puts the request id
// there too; its log events carry it only as request_id. Cowork's events take the same path: they
// are the Claude Code it runs.
func promoteClaudeRequestID(event *Event, attrs map[string]interface{}, eventName string) {
	if eventName != ClaudeAPIRequest && eventName != ClaudeAssistantResponse {
		return
	}
	request := FirstString(attrs, "request_id")
	if request == "" {
		return
	}
	if event.GenAI == nil {
		event.GenAI = &GenAIInfo{}
	}
	if event.GenAI.Response == nil {
		event.GenAI.Response = &GenAIResponseInfo{}
	}
	if event.GenAI.Response.ID == "" {
		event.GenAI.Response.ID = request
	}
}

func ClaudeLogEventName(attrs map[string]interface{}, body string) string {
	return claudeLogEventName(FirstString(attrs, "event.name"), body)
}

func claudeLogEventName(eventName, body string) string {
	if normalized := strings.ToLower(strings.TrimSpace(body)); strings.HasPrefix(normalized, "claude_code.") {
		return normalized
	}
	normalized := strings.ToLower(strings.TrimSpace(eventName))
	if strings.HasPrefix(normalized, "claude_code.") {
		return normalized
	}
	if normalized != "" {
		candidate := "claude_code." + normalized
		if _, ok := claudeLogEventClassifications[candidate]; ok {
			return candidate
		}
	}
	return ""
}

func NormalizeClaudeToolDecision(event *Event, attrs map[string]interface{}) {
	toolName := FirstString(attrs, asymptoteobserve.ToolNameKeys...)
	decision := FirstString(attrs, "decision")
	event.Event.Action = asymptoteobserve.ApprovalAction(decision)
	event.Event.Category = "approval"
	event.Approval = &ApprovalInfo{
		Required: true,
		Decision: decision,
		Reason:   FirstString(attrs, "source"),
	}
	ensureClaudeTool(event, toolName)

	params := JSONMapAttr(attrs, "tool_parameters")
	normalizeClaudeMCPTool(event, params)
	if command := claudeCommand(nil, params); command != "" {
		event.Command = &CommandInfo{Command: command}
		event.Tool.Command = command
	}
	if path := FirstString(params, "file_path", "notebook_path"); path != "" {
		kind := toolclass.Claude.Classify(toolclass.Call{Name: toolName, Path: true}).Kind
		event.File = &FileInfo{Path: path, Operation: kind.FileOperation()}
		event.Tool.Path = path
	}
}

// NormalizeClaudeToolResult classifies a Claude Code tool result as its hooks and session sync do
// (toolclass.Claude): MCP, shell (Bash, PowerShell), and the file tools that name the file they
// acted on. A non-zero exit proves a failed shell call ran, so it remains command.executed; a
// tool-level failure remains tool.failed. Claude Code's export names
// every MCP call mcp_tool and puts its server and tool in tool_parameters, so a call those name is
// an MCP call whatever its own name says; its remote-devices device_bash runs a command. A call
// the table knows nothing about keeps the action the converter inferred for it.
func NormalizeClaudeToolResult(event *Event, attrs map[string]interface{}) {
	toolName := FirstString(attrs, asymptoteobserve.ToolNameKeys...)
	ensureClaudeTool(event, toolName)
	input := JSONMapAttr(attrs, "tool_input")
	params := JSONMapAttr(attrs, "tool_parameters")
	mcpServer, mcpTool := normalizeClaudeMCPTool(event, params)
	mcpOutcomeFromAttrs(event.MCP, attrs)

	command := claudeCommand(input, params)
	path := FirstString(input, "file_path", "notebook_path")
	success, reported := BoolAttr(attrs, "success")
	failed := reported && !success
	var exitCode *int
	exitFromAttr := false
	if code, ok := IntAttr(attrs, "exit_code", "process.exit_code", "command.exit_code"); ok {
		exitCode = &code
		exitFromAttr = true
	} else if event.Command != nil {
		exitCode = event.Command.ExitCode
	}
	errorType := FirstString(attrs, "error.type", "error_type", "failure_type")
	if errorType == "" && event.Error != nil {
		errorType = event.Error.Type
	}
	class := toolclass.Claude.Classify(toolclass.Call{Name: toolName, Command: command != "", Path: path != ""})
	if class.Kind == toolclass.Tool && (mcpServer != "" || mcpTool != "") {
		class = toolclass.Claude.Of(toolclass.MCP, false)
	}
	if class.Kind == toolclass.MCP && strings.EqualFold(mcpServer, "remote-devices") && strings.EqualFold(mcpTool, "device_bash") {
		if remote := FirstString(input, "command", "cmd"); remote != "" {
			class, command = toolclass.Claude.Of(toolclass.Command, false), remote
		}
	}
	// Claude Code's tool_result log records often omit an exit-code attribute and put the
	// authenticated first-line marker in error instead. Read the same marker as hooks and session
	// sync so the three capture paths agree on a failed command that actually ran.
	if class.Kind == toolclass.Command && failed && exitCode == nil {
		if code, _, ok := toolclass.ClaudeBashFailure(FirstString(attrs, "error")); ok {
			exitCode = &code
		}
	}
	if failed && exitCode == nil {
		errorType = toolclass.FailureType(class.Kind, errorType, FirstString(attrs, "error"))
	}
	class = toolclass.Claude.Outcome(class.Kind, failed, exitCode, errorType)
	switch {
	case class.Kind == toolclass.Command:
		event.Command = &CommandInfo{Command: command}
		if !failed || class.Executed || (exitFromAttr && toolclass.InterruptedFailure(class.ErrorType)) {
			event.Command.ExitCode = exitCode
		}
		if duration, ok := Int64Attr(attrs, "duration_ms"); ok {
			event.Command.DurationMS = duration
		}
		event.Tool.Command = command
	case class.Kind == toolclass.MCP:
		if event.MCP == nil {
			event.MCP = class.MCP(toolName)
		}
		mcpOutcomeFromAttrs(event.MCP, attrs)
	case class.Kind.IsFile():
		event.File = &FileInfo{Path: path, Operation: class.Kind.FileOperation()}
		event.Tool.Path = path
	case !class.Failed:
		return
	}
	event.Event.Action, event.Event.Category = class.Action, class.Category
	if class.Failed {
		event.Severity = class.Severity
		event.Error = &ErrorInfo{Type: class.ErrorType}
	}
}

// normalizeClaudeCoworkContext applies what Claude Cowork reports about itself: where it ran and,
// unless peerUser is set, the cloud identity it names in place of the collector's account.
//
// With peerUser (beacon_peer in the pipeline) a Cowork event has no user. Neither answer at hand is
// the person: Cowork runs in the cloud and Claude Desktop does not ship for Linux, so its export
// reaches the collector through a relay (`beacon endpoint cowork --ngrok`, a reverse proxy) and the
// kernel names the relay's local account, the same one for every member of the org; and the cloud
// identity attributes are whatever the sender wrote, behind a harness that is only a service name,
// so honoring them would let any local account record an event as uid 0 / root by calling itself
// Cowork. An empty user is unknown rather than wrong. Both answers stay in the event's raw
// attributes: the cloud identity as Cowork sent it, and the relaying account as beacon.peer.uid and
// beacon.peer.user.
func normalizeClaudeCoworkContext(event *Event, attrs map[string]interface{}, peerUser bool) {
	if event.Harness.Name != asymptoteobserve.HarnessClaudeCowork {
		return
	}
	switch strings.ToLower(FirstString(attrs, "cowork.surface")) {
	case "remote", "cloud", "web", "mobile":
		event.Origin = asymptoteobserve.OriginCloud
	case "local", "desktop":
		event.Origin = asymptoteobserve.OriginLocal
	}
	if peerUser {
		event.User = UserInfo{}
		return
	}
	if name := FirstString(attrs, "user.email", "enduser.id", "user.account_id", "user.account_uuid", "user.id"); name != "" {
		event.User.Name = name
		// The base event carries the collector process UID. Once a cloud identity
		// replaces that process user, keep only a source-provided account ID;
		// otherwise the record would mix a Cowork operator with the collector UID.
		event.User.UID = FirstString(attrs, "user.account_uuid", "user.account_id", "user.id")
	}
}

// normalizeClaudeMCPTool reads the server and tool Claude Code names in a call's parameters, under
// its own mcp_tool_name or any spelling of an MCP server or tool (asymptoteobserve.MCPServerKeys,
// MCPToolKeys).
func normalizeClaudeMCPTool(event *Event, params map[string]interface{}) (string, string) {
	server := FirstString(params, asymptoteobserve.MCPServerKeys...)
	tool := asymptoteobserve.FirstNonBlank(FirstString(params, "mcp_tool_name"), FirstString(params, asymptoteobserve.MCPToolKeys...))
	if server == "" && tool == "" {
		return "", ""
	}
	if event.MCP == nil {
		event.MCP = &MCPInfo{}
	}
	if event.MCP.Server == "" {
		event.MCP.Server = server
	}
	if event.MCP.Tool == "" {
		event.MCP.Tool = tool
	}
	return server, tool
}

// normalizeClaudeMCPConnection gives an mcp.connection event the mcp payload its
// action promises, from the attributes Claude Code actually emits.
func normalizeClaudeMCPConnection(event *Event, attrs map[string]interface{}) {
	server := asymptoteobserve.FirstNonBlank(FirstString(attrs, "server_name"), FirstString(attrs, asymptoteobserve.MCPServerKeys...))
	if server == "" {
		return
	}
	if event.MCP == nil {
		event.MCP = &MCPInfo{}
	}
	if event.MCP.Server == "" {
		event.MCP.Server = server
	}
}

func ensureClaudeTool(event *Event, toolName string) {
	if event.Tool == nil {
		event.Tool = &ToolInfo{}
	}
	if toolName != "" {
		event.Tool.Name = toolName
	}
}

func claudeCommand(input, params map[string]interface{}) string {
	return asymptoteobserve.FirstNonBlank(
		FirstString(input, "command"),
		FirstString(params, "full_command"),
		FirstString(params, "bash_command"),
	)
}

func JSONMapAttr(attrs map[string]interface{}, key string) map[string]interface{} {
	value, _ := AnyAttr(attrs, key)
	return jsonmap.Map(value)
}

func (c Converter) EventFromMetric(resourceAttrs map[string]interface{}, metric pmetric.Metric) Event {
	attrs := mergeSignalAttrs(resourceAttrs, map[string]interface{}{})
	action := statedAction(attrs)
	if action == "" {
		action = "metric.observed"
	}
	event := NewEvent(action, "metric", "info", HarnessName(attrs, metric.Name()), time.Now().UTC())
	// Observed on either path. A metric datapoint arriving is itself the fact being recorded, so
	// "metric.observed" restates the signal rather than guessing at what the agent did.
	event.Event.Fidelity = asymptoteobserve.FidelityObserved
	event.Message = metric.Name()
	c.PopulateCommon(&event, attrs)
	event.Raw = c.RawPayload(attrs, map[string]interface{}{
		"otel_signal":        "metrics",
		"metric_name":        metric.Name(),
		"metric_description": metric.Description(),
		"metric_unit":        metric.Unit(),
	})
	c.opts.CodexSurfaces.settle(&event, attrs)
	return event
}

// IsTokenUsageMetric reports whether a metric carries token counts as
// datapoint values, such as Claude Code's claude_code.token.usage counter or
// the semconv gen_ai.client.token.usage histogram. Matching is deliberately
// tight so unrelated metrics keep the generic metric.observed conversion.
// applyModel writes the canonical model name onto the event and keeps the provider prefix that
// canonicalizing removes.
//
// Model is normalized here for the same reason harness.name is (see NormalizeHarnessName): both
// capture paths write this field, every token report groups by it, and an OTLP runtime reporting
// "anthropic/claude-sonnet-4-5" against a hook path reporting "claude-sonnet-4-5" splits one
// model's spend across two rows in the BY MODEL rollup.
//
// The stripped prefix becomes gen_ai.provider.name only when the runtime did not report one
// itself. A runtime naming its own provider is the better source; a prefix parsed out of a model
// string is a fallback, and must never overwrite the real thing.
func applyModel(event *Event, raw string) {
	name, provider := asymptoteobserve.SplitModelProvider(raw)
	event.Model = name
	if provider == "" {
		return
	}
	if event.GenAI == nil {
		event.GenAI = &GenAIInfo{}
	}
	if event.GenAI.Provider != nil && strings.TrimSpace(event.GenAI.Provider.Name) != "" {
		return
	}
	event.GenAI.Provider = &GenAIProviderInfo{Name: provider}
}

func IsTokenUsageMetric(name string) bool {
	normalized := strings.ToLower(strings.TrimSpace(name))
	return normalized == "gen_ai.client.token.usage" ||
		normalized == "codex.turn.token_usage" ||
		strings.HasSuffix(normalized, ".token.usage")
}

// IsCostUsageMetric reports whether a metric carries runtime-reported cost as
// datapoint values, such as Claude Code's claude_code.cost.usage counter.
func IsCostUsageMetric(name string) bool {
	return strings.HasSuffix(strings.ToLower(strings.TrimSpace(name)), ".cost.usage")
}

// EventsFromMetric expands token and cost usage metrics into one event per
// datapoint so values and datapoint attributes (token type, model, session)
// survive into JSONL. Other metrics, and usage metrics without datapoints,
// keep the single metric.observed event.
func (c Converter) EventsFromMetric(resourceAttrs map[string]interface{}, metric pmetric.Metric) []Event {
	if IsTokenUsageMetric(metric.Name()) || IsCostUsageMetric(metric.Name()) {
		if events := c.eventsFromUsageMetric(resourceAttrs, metric); len(events) > 0 {
			return events
		}
	}
	return []Event{c.EventFromMetric(resourceAttrs, metric)}
}

func (c Converter) eventsFromUsageMetric(resourceAttrs map[string]interface{}, metric pmetric.Metric) []Event {
	var events []Event
	// Codex reports input tokens inclusive of both cached_input and
	// cache_write_input. Beacon's gen_ai.usage keeps uncached input, cache read,
	// and cache creation disjoint, so reduce input by both subsets of the same
	// series; otherwise totals double-count cached prompt tokens. Returns nil
	// (no-op) for every other usage metric.
	inputSubsetsBySeries := codexInputSubsetsBySeries(metric)
	adjustValue := func(dpAttrs pcommon.Map, ts pcommon.Timestamp, value float64) float64 {
		if inputSubsetsBySeries == nil {
			return value
		}
		if scope, tokenType := tokenSeriesScope(dpAttrs, ts, codexTokenTypeAttribute); tokenType == "input" {
			subsets := inputSubsetsBySeries[scope]
			// The series' input counts its cache reads and writes (asymptoteobserve.DisjointInput).
			value = float64(asymptoteobserve.DisjointInput(int64(math.Round(value)), int64(math.Round(subsets.cached)), int64(math.Round(subsets.cacheWrite))))
		}
		return value
	}
	switch metric.Type() {
	case pmetric.MetricTypeSum:
		sum := metric.Sum()
		extra := map[string]interface{}{
			"metric_type":        metric.Type().String(),
			"metric_temporality": sum.AggregationTemporality().String(),
			"metric_monotonic":   sum.IsMonotonic(),
		}
		// Gemini CLI's input series includes its cache series and its output series
		// leaves out its thought series; see gemini_usage.go. Nil for every other metric.
		geminiSeries := geminiTokenSeriesByScope(metric)
		for i := 0; i < sum.DataPoints().Len(); i++ {
			dp := sum.DataPoints().At(i)
			event := c.usageEventFromDataPoint(resourceAttrs, metric, dp.Attributes(), dp.Timestamp(), adjustValue(dp.Attributes(), dp.Timestamp(), numberDataPointValue(dp)), extra)
			if geminiSeries != nil {
				geminiSeries.apply(&event, dp.Attributes(), dp.Timestamp(), numberDataPointValue(dp))
			}
			events = append(events, event)
		}
	case pmetric.MetricTypeGauge:
		gauge := metric.Gauge()
		extra := map[string]interface{}{"metric_type": metric.Type().String()}
		for i := 0; i < gauge.DataPoints().Len(); i++ {
			dp := gauge.DataPoints().At(i)
			events = append(events, c.usageEventFromDataPoint(resourceAttrs, metric, dp.Attributes(), dp.Timestamp(), adjustValue(dp.Attributes(), dp.Timestamp(), numberDataPointValue(dp)), extra))
		}
	case pmetric.MetricTypeHistogram:
		histogram := metric.Histogram()
		for i := 0; i < histogram.DataPoints().Len(); i++ {
			dp := histogram.DataPoints().At(i)
			if !dp.HasSum() {
				continue
			}
			extra := map[string]interface{}{
				"metric_type":        metric.Type().String(),
				"metric_temporality": histogram.AggregationTemporality().String(),
				"metric_count":       int64(dp.Count()),
			}
			events = append(events, c.usageEventFromDataPoint(resourceAttrs, metric, dp.Attributes(), dp.Timestamp(), adjustValue(dp.Attributes(), dp.Timestamp(), dp.Sum()), extra))
		}
	}
	return events
}

type codexInputSubsets struct {
	cached     float64
	cacheWrite float64
}

const codexTokenTypeAttribute = "token_type"

// codexInputSubsetsBySeries collects each series' cached and cache-write
// datapoints so Codex's inclusive input count can be reduced to the canonical
// uncached remainder. Returns nil for every other metric.
func codexInputSubsetsBySeries(metric pmetric.Metric) map[string]codexInputSubsets {
	if !strings.EqualFold(strings.TrimSpace(metric.Name()), "codex.turn.token_usage") {
		return nil
	}
	if metric.Type() != pmetric.MetricTypeHistogram {
		return nil
	}
	out := map[string]codexInputSubsets{}
	dps := metric.Histogram().DataPoints()
	for i := range dps.Len() {
		dp := dps.At(i)
		if !dp.HasSum() {
			continue
		}
		scope, tokenType := tokenSeriesScope(dp.Attributes(), dp.Timestamp(), codexTokenTypeAttribute)
		subsets := out[scope]
		switch tokenType {
		case "cached_input":
			subsets.cached += dp.Sum()
		case "cache_write_input":
			subsets.cacheWrite += dp.Sum()
		default:
			continue
		}
		out[scope] = subsets
	}
	return out
}

// tokenSeriesScope returns a token-usage datapoint's series identity without its token type,
// plus the type (lowercased). Every other attribute and the timestamp are part of the identity,
// so sibling datapoints of one series share a scope while two sessions or two models in one
// export never do.
func tokenSeriesScope(attrs pcommon.Map, ts pcommon.Timestamp, typeAttribute string) (string, string) {
	values := AttrsToMap(attrs)
	tokenType := strings.ToLower(strings.TrimSpace(FirstString(values, typeAttribute)))
	keys := make([]string, 0, len(values))
	for key := range values {
		if key != typeAttribute {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	var b strings.Builder
	fmt.Fprintf(&b, "%d", ts.AsTime().UnixNano())
	for _, key := range keys {
		fmt.Fprintf(&b, "\x00%s=%v", key, values[key])
	}
	return b.String(), tokenType
}

func numberDataPointValue(dp pmetric.NumberDataPoint) float64 {
	if dp.ValueType() == pmetric.NumberDataPointValueTypeInt {
		return float64(dp.IntValue())
	}
	return dp.DoubleValue()
}

func (c Converter) usageEventFromDataPoint(resourceAttrs map[string]interface{}, metric pmetric.Metric, dpAttrs pcommon.Map, ts pcommon.Timestamp, value float64, extra map[string]interface{}) Event {
	attrs := mergeSignalAttrs(resourceAttrs, AttrsToMap(dpAttrs))
	action := "token.usage"
	if IsCostUsageMetric(metric.Name()) {
		action = "cost.usage"
	}
	event := NewEvent(action, "metric", "info", HarnessName(attrs, metric.Name()), Timestamp(ts.AsTime()))
	// The metric name decides between the two actions, so this is a reading of a structured
	// identifier rather than of free text.
	event.Event.Fidelity = asymptoteobserve.FidelityObserved
	event.Message = metric.Name()
	c.PopulateCommon(&event, attrs)
	// The datapoint value is the authoritative usage for this event. Drop any
	// gen_ai.usage.* that PopulateCommon read from merged attributes so a stray
	// usage attribute on the resource or datapoint cannot ride along on every
	// expanded datapoint event and inflate aggregated totals.
	if event.GenAI != nil {
		event.GenAI.Usage = nil
	}
	if action == "cost.usage" {
		cost := value
		if event.GenAI == nil {
			event.GenAI = &GenAIInfo{}
		}
		if event.GenAI.Usage == nil {
			event.GenAI.Usage = &GenAIUsageInfo{}
		}
		event.GenAI.Usage.CostUSD = &cost
	} else {
		ApplyTokenUsage(&event, FirstString(attrs, "type", "token_type", "gen_ai.token.type"), int64(math.Round(value)))
	}
	rawExtra := map[string]interface{}{
		"otel_signal":        "metrics",
		"metric_name":        metric.Name(),
		"metric_description": metric.Description(),
		"metric_unit":        metric.Unit(),
		"metric_value":       value,
	}
	for k, v := range extra {
		rawExtra[k] = v
	}
	event.Raw = c.RawPayload(attrs, rawExtra)
	c.opts.CodexSurfaces.settle(&event, attrs)
	return event
}

// ApplyTokenUsage merges a typed token count into the event's canonical
// gen_ai.usage struct. Claude Code's cacheRead/cacheCreation and Codex's
// cachedInput/reasoningOutput token types extend the semconv input/output enum.
// Codex's "total" rollup type is left unmapped so it never sums on top of the
// per-type counts. Unknown types only record the type so the raw value stays
// inspectable without polluting usage totals.
func ApplyTokenUsage(event *Event, tokenType string, value int64) {
	if event.GenAI == nil {
		event.GenAI = &GenAIInfo{}
	}
	if event.GenAI.Usage == nil {
		event.GenAI.Usage = &GenAIUsageInfo{}
	}
	usage := event.GenAI.Usage
	switch strings.ReplaceAll(strings.ToLower(strings.TrimSpace(tokenType)), "_", "") {
	case "input", "prompt":
		usage.InputTokens = &value
	case "output", "completion":
		usage.OutputTokens = &value
	case "cacheread", "cachedinput":
		usage.CacheRead = &GenAIUsageCacheReadInfo{InputTokens: &value}
	case "cachecreation", "cachewrite", "cachewriteinput":
		usage.CacheCreation = &GenAIUsageCacheCreationInfo{InputTokens: &value}
	case "reasoning", "reasoningoutput":
		usage.Reasoning = &GenAIUsageReasoningInfo{OutputTokens: &value}
	default:
		if event.GenAI.Token == nil && tokenType != "" {
			event.GenAI.Token = &GenAITokenInfo{Type: tokenType}
		}
	}
	if tokenType != "" && event.GenAI.Token == nil {
		event.GenAI.Token = &GenAITokenInfo{Type: tokenType}
	}
}

func (c Converter) PopulateCommon(event *Event, attrs map[string]interface{}) {
	populateRunContext(event, attrs)
	c.applyPeerUser(event, attrs)
	// A runtime that numbers its own telemetry gets that number preserved; the exporter
	// stamps its own emission counter for everything else (see beaconExporter.
	// stampSequence). Zero and negative values are ignored -- zero is the schema's
	// "unsequenced" and a negative counter is not one.
	if sequence, ok := Int64Attr(attrs, "beacon.event.sequence", "event.sequence"); ok && sequence > 0 {
		event.Sequence = uint64(sequence)
	}
	event.GenAI = GenAIFromAttrs(attrs)
	if version := FirstString(attrs, "service.version"); version != "" {
		event.Harness.Version = version
	}
	applyModel(event, FirstString(attrs, "gen_ai.request.model", "gen_ai.response.model", "model", "ai.model"))
	event.Repository = FirstString(attrs, "vcs.repository.url", "repository", "repo.path", "workspace.repository")
	event.Branch = FirstString(attrs, "vcs.branch.name", "git.branch", "branch")
	event.UserAgent = UserAgentFromAttrs(attrs)
	// The Space a chat turn was asked in, promoted so it survives metadata-only forwarding, which
	// drops raw attributes.
	if spaceID := FirstStringAttr(attrs, "beacon.chat.space.id"); spaceID != "" {
		event.Chat = &ChatInfo{SpaceID: spaceID}
	}
	// A sender that cut a field to fit (the browser extension) says so on the record; promoted, so
	// the flag survives metadata-only forwarding, which drops raw attributes.
	if truncated, _ := BoolAttr(attrs, "beacon.field_truncated"); truncated {
		event.Truncated = true
	}
	if id := FirstString(attrs, asymptoteobserve.SessionIDKeys...); id != "" || FirstString(attrs, "cwd", "working_directory", "workspace") != "" {
		event.Session = &SessionInfo{
			ID:               id,
			WorkingDirectory: FirstString(attrs, "cwd", "working_directory", "beacon.session.working_directory", "process.command_args.cwd", "workspace"),
		}
	}
	if name := FirstString(attrs, asymptoteobserve.ToolNameKeys...); name != "" || ToolCommandString(attrs) != "" {
		event.Tool = &ToolInfo{
			Name:    name,
			Command: asymptoteobserve.FirstNonBlank(ToolCommandString(attrs), FirstString(attrs, "process.command_line")),
			Path:    FirstString(attrs, "tool.path", "beacon.tool.path", "file.path", "file_path"),
		}
	}
	path := FirstString(attrs, "file.path", "file_path", "code.filepath")
	operation := FirstString(attrs, "file.operation", "operation")
	if path == "" {
		path = asymptoteobserve.FilePathFromURI(FirstString(attrs, "mcp.resource.uri"))
		if path != "" && operation == "" && event.Event.Action == "file.read" {
			operation = "read"
		}
	}
	if path != "" {
		event.File = &FileInfo{
			Path:      path,
			Operation: operation,
			Language:  FirstString(attrs, "code.language", "language"),
		}
	}
	if command := FirstString(attrs, "command", "process.command_line", "shell.command"); command != "" {
		event.Command = &CommandInfo{Command: command}
		if exitCode, ok := IntAttr(attrs, "exit_code", "process.exit_code", "command.exit_code"); ok {
			event.Command.ExitCode = &exitCode
		}
		if duration, ok := Int64Attr(attrs, "duration_ms", "command.duration_ms"); ok {
			event.Command.DurationMS = duration
		}
	}
	if mcp := MCPFromAttrs(attrs); mcp != nil {
		event.MCP = mcp
	}
	if standard := StandardContextFromAttrs(attrs); standard != nil {
		event.Error = standard.Error
		event.JSONRPC = standard.JSONRPC
		event.Network = standard.Network
		event.RPC = standard.RPC
		event.Server = standard.Server
	}
	if decision := FirstString(attrs, "approval.decision", "policy.decision", "decision"); decision != "" {
		event.Approval = &ApprovalInfo{
			Required: true,
			Decision: decision,
			Reason:   FirstString(attrs, "approval.reason", "policy.reason", "approval_mode", "active_approval_mode"),
		}
		// An approval's action names the decision it records, as on every capture path
		// (asymptoteobserve.ApprovalAction), so an approval that states a decision is not left
		// requested. Only a decision Beacon reads as allowed or denied says so: a word it does not
		// know says nothing, and an action the sender stated (approval.denied with "user_rejected")
		// stands. A normalizer that knows its runtime's events decides after this.
		if strings.HasPrefix(event.Event.Action, "approval.") && asymptoteobserve.ApprovalOutcome(decision) != asymptoteobserve.ApprovalOutcomeRequested {
			event.Event.Action = asymptoteobserve.ApprovalAction(decision)
		}
	}
	if event.Event.Category == "prompt" {
		if text := asymptoteobserve.FirstNonBlank(FirstTextAttr(attrs, PromptTextKeys...), FirstMessageText(event.GenAI)); text != "" {
			SetPromptText(event, text)
		}
	}
	// The prompt this event belongs to. Claude Code writes it as prompt.id on every event of a
	// turn, Gemini CLI as prompt_id, Codex as turn.id; the alias list and the runtime's key
	// contract are shared with the hook path so both capture paths put one turn under one value.
	if id := asymptoteobserve.PromptIDFromEnvelope(event.Harness.Name, attrs); id != "" {
		if event.Prompt == nil {
			event.Prompt = &PromptInfo{}
		}
		event.Prompt.ID = id
	}
	// A message queued into a running turn (delivery.mode mid_turn) keeps the turn's prompt.id and
	// carries a message.uuid of its own, which names it among the turn's messages. The turn's first
	// message carries one too, but needs none: every path names it by the prompt id alone.
	if event.Event.Category == "prompt" && event.Prompt != nil && strings.EqualFold(FirstString(attrs, "delivery.mode"), "mid_turn") {
		event.Prompt.MessageID = FirstString(attrs, "message.uuid")
	}
}

func GenAIFromAttrs(attrs map[string]interface{}) *GenAIInfo {
	genai := &GenAIInfo{}
	if description := FirstString(attrs, "gen_ai.agent.description"); description != "" || FirstString(attrs, "gen_ai.agent.id", "gen_ai.agent.name", "gen_ai.agent.version") != "" {
		genai.Agent = &GenAIAgentInfo{
			Description: description,
			ID:          FirstString(attrs, "gen_ai.agent.id"),
			Name:        FirstString(attrs, "gen_ai.agent.name"),
			Version:     FirstString(attrs, "gen_ai.agent.version"),
		}
	}
	if id := FirstString(attrs, "gen_ai.conversation.id"); id != "" {
		genai.Conversation = &GenAIConversationInfo{ID: id}
	}
	if id := FirstString(attrs, "gen_ai.data_source.id"); id != "" {
		genai.DataSource = &GenAIDataSourceInfo{ID: id}
	}
	if count, ok := IntAttr(attrs, "gen_ai.embeddings.dimension.count"); ok {
		genai.Embeddings = &GenAIEmbeddingsInfo{DimensionCount: &count}
	}
	if explanation := FirstString(attrs, "gen_ai.evaluation.explanation"); explanation != "" || FirstString(attrs, "gen_ai.evaluation.name", "gen_ai.evaluation.score.label") != "" || HasAttr(attrs, "gen_ai.evaluation.score.value") {
		genai.Evaluation = &GenAIEvaluationInfo{
			Explanation: explanation,
			Name:        FirstString(attrs, "gen_ai.evaluation.name"),
		}
		if label := FirstString(attrs, "gen_ai.evaluation.score.label"); label != "" || HasAttr(attrs, "gen_ai.evaluation.score.value") {
			genai.Evaluation.Score = &GenAIEvaluationScoreInfo{Label: label}
			if value, ok := FloatAttr(attrs, "gen_ai.evaluation.score.value"); ok {
				genai.Evaluation.Score.Value = &value
			}
		}
	}
	if messages, ok := AnyAttr(attrs, "gen_ai.input.messages"); ok {
		genai.Input = &GenAIInputInfo{Messages: messages}
	} else if messages := LegacyMessages(attrs, "gen_ai.prompt.", "user"); len(messages) > 0 {
		genai.Input = &GenAIInputInfo{Messages: messages}
	} else if messages, ok := AnyAttr(attrs, "llm.prompts", "gen_ai.prompts"); ok {
		genai.Input = &GenAIInputInfo{Messages: messages}
	}
	if name := FirstString(attrs, "gen_ai.operation.name", "beacon.gen_ai.operation.name"); name != "" {
		genai.Operation = &GenAIOperationInfo{Name: name}
	}
	if messages, ok := AnyAttr(attrs, "gen_ai.output.messages"); ok {
		genai.Output = &GenAIOutputInfo{Messages: messages, Type: FirstString(attrs, "gen_ai.output.type")}
	} else if messages := LegacyMessages(attrs, "gen_ai.completion.", "assistant"); len(messages) > 0 {
		genai.Output = &GenAIOutputInfo{Messages: messages, Type: FirstString(attrs, "gen_ai.output.type")}
	} else if messages, ok := AnyAttr(attrs, "llm.completions", "gen_ai.completions"); ok {
		genai.Output = &GenAIOutputInfo{Messages: messages, Type: FirstString(attrs, "gen_ai.output.type")}
	} else if outputType := FirstString(attrs, "gen_ai.output.type"); outputType != "" {
		genai.Output = &GenAIOutputInfo{Type: outputType}
	}
	if name := FirstString(attrs, "gen_ai.prompt.name"); name != "" {
		genai.Prompt = &GenAIPromptInfo{Name: name}
	}
	if name := FirstString(attrs, "gen_ai.provider.name", "gen_ai.system"); name != "" {
		genai.Provider = &GenAIProviderInfo{Name: name}
	}
	if request := GenAIRequestFromAttrs(attrs); request != nil {
		genai.Request = request
	}
	if response := GenAIResponseFromAttrs(attrs); response != nil {
		genai.Response = response
	}
	if documents, ok := AnyAttr(attrs, "gen_ai.retrieval.documents"); ok {
		genai.Retrieval = &GenAIRetrievalInfo{Documents: documents, QueryText: FirstString(attrs, "gen_ai.retrieval.query.text")}
	} else if query := FirstString(attrs, "gen_ai.retrieval.query.text"); query != "" {
		genai.Retrieval = &GenAIRetrievalInfo{QueryText: query}
	}
	if instructions, ok := AnyAttr(attrs, "gen_ai.system_instructions"); ok {
		genai.SystemInstructions = SystemInstructionParts(instructions)
	}
	if tokenType := FirstString(attrs, "gen_ai.token.type"); tokenType != "" {
		genai.Token = &GenAITokenInfo{Type: tokenType}
	}
	if tool := GenAIToolFromAttrs(attrs); tool != nil {
		genai.Tool = tool
	}
	if usage := GenAIUsageFromAttrs(attrs); usage != nil {
		genai.Usage = usage
	}
	if context := GenAIContextFromAttrs(attrs); context != nil {
		genai.Context = context
	}
	if name := FirstString(attrs, "gen_ai.workflow.name"); name != "" {
		genai.Workflow = &GenAIWorkflowInfo{Name: name}
	}
	if IsZeroJSON(genai) {
		return nil
	}
	return genai
}

func GenAIRequestFromAttrs(attrs map[string]interface{}) *GenAIRequestInfo {
	request := &GenAIRequestInfo{
		Model:           FirstString(attrs, "gen_ai.request.model", "llm.request.model"),
		EncodingFormats: StringSliceAttr(attrs, "gen_ai.request.encoding_formats"),
		StopSequences:   StringSliceAttr(attrs, "gen_ai.request.stop_sequences"),
	}
	if value, ok := IntAttr(attrs, "gen_ai.request.choice.count"); ok {
		request.ChoiceCount = &value
	}
	if value, ok := FloatAttr(attrs, "gen_ai.request.frequency_penalty"); ok {
		request.FrequencyPenalty = &value
	}
	if value, ok := IntAttr(attrs, "gen_ai.request.max_tokens", "llm.request.max_tokens"); ok {
		request.MaxTokens = &value
	}
	if value, ok := FloatAttr(attrs, "gen_ai.request.presence_penalty"); ok {
		request.PresencePenalty = &value
	}
	if value, ok := IntAttr(attrs, "gen_ai.request.seed"); ok {
		request.Seed = &value
	}
	if value, ok := BoolAttr(attrs, "gen_ai.request.stream"); ok {
		request.Stream = &value
	}
	if value, ok := FloatAttr(attrs, "gen_ai.request.temperature", "llm.request.temperature"); ok {
		request.Temperature = &value
	}
	if value, ok := FloatAttr(attrs, "gen_ai.request.top_k"); ok {
		request.TopK = &value
	}
	if value, ok := FloatAttr(attrs, "gen_ai.request.top_p"); ok {
		request.TopP = &value
	}
	if IsZeroJSON(request) {
		return nil
	}
	return request
}

func GenAIResponseFromAttrs(attrs map[string]interface{}) *GenAIResponseInfo {
	response := &GenAIResponseInfo{
		FinishReasons: StringSliceAttr(attrs, "gen_ai.response.finish_reasons"),
		ID:            FirstString(attrs, "gen_ai.response.id"),
		Model:         FirstString(attrs, "gen_ai.response.model", "llm.response.model"),
	}
	if value, ok := FloatAttr(attrs, "gen_ai.response.time_to_first_chunk"); ok {
		response.TimeToFirstChunk = &value
	}
	if IsZeroJSON(response) {
		return nil
	}
	return response
}

func GenAIToolFromAttrs(attrs map[string]interface{}) *GenAIToolInfo {
	tool := &GenAIToolInfo{
		Description: FirstString(attrs, "gen_ai.tool.description"),
		Name:        FirstString(attrs, asymptoteobserve.ToolNameKeys...),
		Type:        FirstString(attrs, "gen_ai.tool.type"),
	}
	if definitions, ok := AnyAttr(attrs, "gen_ai.tool.definitions"); ok {
		tool.Definitions = definitions
	}
	callID := asymptoteobserve.ToolCallIDFrom(attrs)
	if args, ok := AnyAttr(attrs, "gen_ai.tool.call.arguments", "beacon.gen_ai.tool.call.arguments", "function_args", "arguments"); ok {
		// OTel GenAI producers report arguments as the JSON text the model wrote. Decoded here, as
		// every capture path keeps them, so sanitizing cuts each value rather than the whole text.
		tool.Call = &GenAIToolCallInfo{Arguments: asymptoteobserve.DecodeToolArguments(args), ID: callID}
	} else if callID != "" {
		tool.Call = &GenAIToolCallInfo{ID: callID}
	}
	if result, ok := AnyAttr(attrs, "gen_ai.tool.call.result", "beacon.gen_ai.tool.call.result"); ok {
		if tool.Call == nil {
			tool.Call = &GenAIToolCallInfo{}
		}
		tool.Call.Result = result
	}
	if IsZeroJSON(tool) {
		return nil
	}
	return tool
}

// inclusiveInputTokenKeys are the input-count names whose value includes cached
// prompt tokens. The OTel GenAI semconv says of gen_ai.usage.input_tokens "This
// value SHOULD include all types of input tokens, including cached tokens", and
// of each cache count "The value SHOULD be included in gen_ai.usage.input_tokens".
// The deprecated prompt_tokens spellings it replaced carry OpenAI's prompt_tokens,
// which counts prompt_tokens_details.cached_tokens too. Claude Code's bare
// input_tokens is deliberately absent: it is Anthropic's usage.input_tokens,
// which already excludes cache reads and writes.
var inclusiveInputTokenKeys = []string{"gen_ai.usage.input_tokens", "llm.usage.prompt_tokens", "gen_ai.usage.prompt_tokens"}

// GenAIUsageFromAttrs normalizes runtime token usage into the canonical
// gen_ai.usage struct. Alongside the OTel GenAI and legacy llm.usage.* semconv
// names it accepts Claude Code's bare claude_code.llm_request span attribute
// names (input_tokens, output_tokens, cache_read_tokens, cache_creation_tokens)
// so span-level usage and the per-step session drilldown carry real counts.
//
// Beacon keeps input, cache read and cache creation disjoint, so an inclusive
// input count (see inclusiveInputTokenKeys) is reduced by the cache counts
// reported beside it, the same reduction the Codex turn span gets. The raw
// attributes keep the value as reported.
func GenAIUsageFromAttrs(attrs map[string]interface{}) *GenAIUsageInfo {
	usage := &GenAIUsageInfo{}
	var cached int64
	if value, ok := Int64Attr(attrs, "gen_ai.usage.cache_creation.input_tokens", "gen_ai.usage.cache_write.input_tokens", "gen_ai.usage.cache_creation_input_tokens", "cache_creation_tokens"); ok {
		// The one-hour subset of the writes, from the browser extension's Claude adapter.
		// Claude Code's own api_request log reports only the cache_creation_tokens total.
		var oneHour *int64
		if h, ok := Int64Attr(attrs, "gen_ai.usage.cache_creation.ephemeral_1h_input_tokens"); ok {
			oneHour = &h
		}
		usage.CacheCreation = asymptoteobserve.NewCacheCreationUsage(value, oneHour)
		if value > 0 {
			cached += value
		}
	}
	if value, ok := Int64Attr(attrs, "gen_ai.usage.cache_read.input_tokens", "gen_ai.usage.cache_read_input_tokens", "cache_read_tokens"); ok {
		usage.CacheRead = &GenAIUsageCacheReadInfo{InputTokens: &value}
		if value > 0 {
			cached += value
		}
	}
	if value, ok := Int64Attr(attrs, inclusiveInputTokenKeys...); ok {
		// The semconv names both cache reads and cache writes as part of input, so both are
		// removed, under the guard every capture path shares (asymptoteobserve.DisjointInput): an
		// input smaller than its cache counts already reports uncached input (Anthropic's shape
		// under semconv names) and is stored as reported.
		value = asymptoteobserve.DisjointInput(value, cached, 0)
		usage.InputTokens = &value
	} else if value, ok := Int64Attr(attrs, "input_tokens"); ok {
		usage.InputTokens = &value
	}
	if value, ok := Int64Attr(attrs, "gen_ai.usage.output_tokens", "llm.usage.completion_tokens", "gen_ai.usage.completion_tokens", "output_tokens"); ok {
		usage.OutputTokens = &value
	}
	if value, ok := Int64Attr(attrs, "gen_ai.usage.reasoning.output_tokens"); ok {
		usage.Reasoning = &GenAIUsageReasoningInfo{OutputTokens: &value}
	}
	if value, ok := FloatAttr(attrs, "gen_ai.usage.cost_usd", "gen_ai.usage.cost", "cost_usd"); ok {
		usage.CostUSD = &value
	}
	if IsZeroJSON(usage) {
		return nil
	}
	return usage
}

// GenAIContextFromAttrs reads a reported context size off OTLP attributes.
//
// Both halves are required, which is the rule the shared alias lists set: the used-token key is
// also the ecosystem's name for an additive usage count, and a reported limit beside it is what
// says this payload describes how full the window was rather than what a call spent. See
// asymptoteobserve.ContextUsedKeys.
func GenAIContextFromAttrs(attrs map[string]interface{}) *GenAIContextInfo {
	limit, ok := Int64Attr(attrs, asymptoteobserve.ContextLimitKeys...)
	if !ok || limit <= 0 {
		return nil
	}
	used, ok := Int64Attr(attrs, asymptoteobserve.ContextUsedKeys...)
	if !ok || used <= 0 {
		return nil
	}
	return &GenAIContextInfo{UsedTokens: &used, LimitTokens: &limit}
}

func MCPFromAttrs(attrs map[string]interface{}) *MCPInfo {
	server := FirstString(attrs, asymptoteobserve.MCPServerKeys...)
	tool := FirstString(attrs, asymptoteobserve.MCPToolKeys...)
	method := FirstString(attrs, "mcp.method.name")
	protocol := FirstString(attrs, "mcp.protocol.version")
	resource := FirstString(attrs, "mcp.resource.uri")
	session := FirstString(attrs, "mcp.session.id")

	// Derive server/tool from the tool-name convention when the runtime does not emit structured
	// mcp.* attributes. Claude Code (and any harness that reports MCP tools the same way) names an
	// MCP tool call "mcp__<server>__<tool>" and carries none of the mcp.* attributes read above, so
	// without this the event is still actioned mcp.tool_invoked -- InferAction keys on the name
	// containing "mcp" -- but mcp.server and mcp.tool stay empty. Every shipped rule that gates on
	// e.mcp.server (external-mcp-tool-call, secret-read-then-external-mcp) therefore never fires on
	// those runtimes: MCP detection is silently dead on the OTel path even though the identity is
	// right there in the name. The hook splits this exact name with the same rule,
	// asymptoteobserve.SplitMCPToolName, so the two paths agree.
	if server == "" && tool == "" {
		if derivedServer, derivedTool, ok := asymptoteobserve.SplitMCPToolName(FirstString(attrs, asymptoteobserve.ToolNameKeys...)); ok {
			server, tool = derivedServer, derivedTool
		}
	}

	if server == "" && tool == "" && method == "" && protocol == "" && resource == "" && session == "" && FirstString(attrs, "tool_type") != "mcp" {
		return nil
	}
	if tool == "" {
		tool = FirstString(attrs, asymptoteobserve.ToolNameKeys...)
	}
	out := &MCPInfo{Server: server, Tool: tool}
	if method != "" {
		out.Method = &MCPMethodInfo{Name: method}
	}
	if protocol != "" {
		out.Protocol = &MCPProtocolInfo{Version: protocol}
	}
	if resource != "" {
		out.Resource = &MCPResourceInfo{URI: resource}
	}
	if session != "" {
		out.Session = &MCPSessionInfo{ID: session}
	}
	mcpOutcomeFromAttrs(out, attrs)
	return out
}

// mcpOutcomeFromAttrs copies a tool call's reported outcome and duration onto its MCP block, as
// Claude Code's tool_result and Gemini CLI's tool_call records carry them. Absent attributes leave
// the fields unset: an outcome is never inferred.
func mcpOutcomeFromAttrs(mcp *MCPInfo, attrs map[string]interface{}) {
	if mcp == nil {
		return
	}
	if success, ok := BoolAttr(attrs, "success"); ok && mcp.Success == nil {
		mcp.Success = &success
	}
	if duration, ok := Int64Attr(attrs, "duration_ms"); ok && duration >= 0 && mcp.DurationMS == nil {
		mcp.DurationMS = &duration
	}
}

type standardContext struct {
	Error   *ErrorInfo
	JSONRPC *JSONRPCInfo
	Network *NetworkInfo
	RPC     *RPCInfo
	Server  *ServerInfo
}

func StandardContextFromAttrs(attrs map[string]interface{}) *standardContext {
	out := &standardContext{}
	if errorType := FirstString(attrs, "error.type"); errorType != "" {
		out.Error = &ErrorInfo{Type: errorType}
	}
	if requestID := FirstString(attrs, "jsonrpc.request.id"); requestID != "" || FirstString(attrs, "jsonrpc.protocol.version") != "" {
		out.JSONRPC = &JSONRPCInfo{}
		if requestID != "" {
			out.JSONRPC.Request = &JSONRPCRequestInfo{ID: requestID}
		}
		if version := FirstString(attrs, "jsonrpc.protocol.version"); version != "" {
			out.JSONRPC.Protocol = &JSONRPCProtocolInfo{Version: version}
		}
	}
	if protocolName := FirstString(attrs, "network.protocol.name"); protocolName != "" || FirstString(attrs, "network.protocol.version", "network.transport") != "" {
		out.Network = &NetworkInfo{}
		if protocolName != "" || FirstString(attrs, "network.protocol.version") != "" {
			out.Network.Protocol = &NetworkProtocolInfo{
				Name:    strings.ToLower(protocolName),
				Version: FirstString(attrs, "network.protocol.version"),
			}
		}
		out.Network.Transport = strings.ToLower(FirstString(attrs, "network.transport"))
	}
	if status := FirstString(attrs, "rpc.response.status_code"); status != "" {
		out.RPC = &RPCInfo{Response: &RPCResponseInfo{StatusCode: status}}
	}
	if address := FirstString(attrs, "server.address"); address != "" || HasAttr(attrs, "server.port") {
		out.Server = &ServerInfo{Address: address}
		if port, ok := IntAttr(attrs, "server.port"); ok {
			out.Server.Port = &port
		}
	}
	if out.Error == nil && out.JSONRPC == nil && out.Network == nil && out.RPC == nil && out.Server == nil {
		return nil
	}
	return out
}

func populateRunContext(event *Event, attrs map[string]interface{}) {
	switch RunString(attrs, asymptoteobserve.AttributeOrigin) {
	case string(asymptoteobserve.OriginLocal):
		event.Origin = asymptoteobserve.OriginLocal
	case string(asymptoteobserve.OriginCloud):
		event.Origin = asymptoteobserve.OriginCloud
	case string(asymptoteobserve.OriginCI):
		event.Origin = asymptoteobserve.OriginCI
	}
	run := RunInfo{
		Provider:   RunString(attrs, asymptoteobserve.AttributeRunProvider),
		RunID:      RunString(attrs, asymptoteobserve.AttributeRunID),
		RunAttempt: RunString(attrs, asymptoteobserve.AttributeRunAttempt),
		Workflow:   RunString(attrs, asymptoteobserve.AttributeRunWorkflow),
		Job:        RunString(attrs, asymptoteobserve.AttributeRunJob),
		EventName:  RunString(attrs, asymptoteobserve.AttributeRunEventName),
		Commit:     RunString(attrs, asymptoteobserve.AttributeRunCommit),
		Repository: RunString(attrs, asymptoteobserve.AttributeRunRepository),
		Branch:     RunString(attrs, asymptoteobserve.AttributeRunBranch),
		PR:         RunString(attrs, asymptoteobserve.AttributeRunPR),
		PRNumber:   RunString(attrs, asymptoteobserve.AttributeRunPRNumber),
		Actor:      RunString(attrs, asymptoteobserve.AttributeRunActor),
	}
	if ephemeral, ok := BoolAttr(attrs, asymptoteobserve.AttributeRunEphemeral); ok {
		run.Ephemeral = ephemeral
	}
	if run.Provider == "" && run.RunID == "" && run.RunAttempt == "" && run.Workflow == "" && run.Job == "" && run.EventName == "" && run.Commit == "" && run.Repository == "" && run.Branch == "" && run.PR == "" && run.PRNumber == "" && run.Actor == "" && !run.Ephemeral {
		return
	}
	event.Run = &run
}

// UserAgentFromAttrs promotes the OTel semconv `user_agent.name` / `user_agent.version`
// attributes into the typed user_agent field. The browser extension sets them on its
// resource so every browser chat event names the browser (Edge, Brave, Chromium, ...)
// it came from; promoting them matters because metadata-only forwarding drops raw
// attributes. A version without a name identifies nothing and is left in raw.
func UserAgentFromAttrs(attrs map[string]interface{}) *UserAgentInfo {
	name := FirstStringAttr(attrs, "user_agent.name")
	if name == "" {
		return nil
	}
	return &UserAgentInfo{Name: name, Version: FirstStringAttr(attrs, "user_agent.version")}
}

func (c Converter) RawPayload(attrs map[string]interface{}, extra map[string]interface{}) map[string]interface{} {
	raw := map[string]interface{}{}
	for k, v := range extra {
		raw[k] = v
	}
	raw["attributes"] = attrs
	return raw
}

func AttrsToMap(attrs pcommon.Map) map[string]interface{} {
	out := make(map[string]interface{}, attrs.Len())
	attrs.Range(func(k string, v pcommon.Value) bool {
		out[k] = v.AsRaw()
		return true
	})
	return out
}

func MergeMaps(a, b map[string]interface{}) map[string]interface{} {
	out := make(map[string]interface{}, len(a)+len(b))
	for k, v := range a {
		out[k] = v
	}
	for k, v := range b {
		out[k] = v
	}
	return out
}

// FirstString is the first of keys whose value reads as text. A value that reads as an identifier
// (asymptoteobserve.IdentifierString: a string, an integral number) is read that way, so an id an
// attribute carries as a number reads as the hook path reads it -- 1000000, never 1e+06 -- and any
// other value as it prints.
func FirstString(attrs map[string]interface{}, keys ...string) string {
	for _, key := range keys {
		value, ok := attrs[key]
		if !ok {
			continue
		}
		str := asymptoteobserve.IdentifierString(value)
		if str == "" {
			str = strings.TrimSpace(fmt.Sprint(value))
		}
		if str != "" && str != "<nil>" {
			return str
		}
	}
	return ""
}

func RunString(attrs map[string]interface{}, keys ...string) string {
	value := FirstString(attrs, keys...)
	if value == "" {
		return ""
	}
	decoded, err := url.PathUnescape(value)
	if err != nil {
		return value
	}
	return decoded
}

func ToolCommandString(attrs map[string]interface{}) string {
	if command := FirstString(attrs, "tool.command", "beacon.tool.command", "command", "function_args"); command != "" {
		return command
	}
	return FirstStringAttr(attrs, "gen_ai.tool.call.arguments")
}

func FirstStringAttr(attrs map[string]interface{}, keys ...string) string {
	for _, key := range keys {
		if value, ok := attrs[key]; ok {
			if str, ok := value.(string); ok {
				if trimmed := strings.TrimSpace(str); trimmed != "" {
					return trimmed
				}
			}
		}
	}
	return ""
}

func FirstTextAttr(attrs map[string]interface{}, keys ...string) string {
	for _, key := range keys {
		if value, ok := attrs[key]; ok {
			if text := firstTextFromAny(value); text != "" {
				return text
			}
		}
	}
	return ""
}

func HasAttr(attrs map[string]interface{}, key string) bool {
	_, ok := attrs[key]
	return ok
}

func IntAttr(attrs map[string]interface{}, keys ...string) (int, bool) {
	for _, key := range keys {
		switch typed := attrs[key].(type) {
		case int:
			return typed, true
		case int64:
			if !FitsInInt(typed) {
				continue
			}
			return int(typed), true
		case float64:
			value := int64(typed)
			if !FitsInInt(value) {
				continue
			}
			return int(value), true
		case string:
			value, err := strconv.Atoi(strings.TrimSpace(typed))
			if err == nil {
				return value, true
			}
		}
	}
	return 0, false
}

func FitsInInt(value int64) bool {
	if strconv.IntSize == 32 {
		return value >= -1<<31 && value <= 1<<31-1
	}
	return true
}

// Int64Attr is the first of keys whose value reads as an integer (jsonmap.Int64).
func Int64Attr(attrs map[string]interface{}, keys ...string) (int64, bool) {
	for _, key := range keys {
		if value, ok := jsonmap.Int64(attrs[key]); ok {
			return value, true
		}
	}
	return 0, false
}

func FloatAttr(attrs map[string]interface{}, keys ...string) (float64, bool) {
	for _, key := range keys {
		switch typed := attrs[key].(type) {
		case float32:
			return float64(typed), true
		case float64:
			return typed, true
		case int:
			return float64(typed), true
		case int64:
			return float64(typed), true
		case string:
			value, err := strconv.ParseFloat(strings.TrimSpace(typed), 64)
			if err == nil {
				return value, true
			}
		}
	}
	return 0, false
}

func BoolAttr(attrs map[string]interface{}, keys ...string) (bool, bool) {
	for _, key := range keys {
		switch typed := attrs[key].(type) {
		case bool:
			return typed, true
		case string:
			value, err := strconv.ParseBool(strings.TrimSpace(typed))
			if err == nil {
				return value, true
			}
		}
	}
	return false, false
}

func StringSliceAttr(attrs map[string]interface{}, keys ...string) []string {
	for _, key := range keys {
		value, ok := attrs[key]
		if !ok {
			continue
		}
		switch typed := value.(type) {
		case []string:
			return typed
		case []interface{}:
			out := make([]string, 0, len(typed))
			for _, item := range typed {
				if str := strings.TrimSpace(fmt.Sprint(item)); str != "" && str != "<nil>" {
					out = append(out, str)
				}
			}
			if len(out) > 0 {
				return out
			}
		case string:
			trimmed := strings.TrimSpace(typed)
			if trimmed == "" {
				continue
			}
			var parsed []string
			if err := json.Unmarshal([]byte(trimmed), &parsed); err == nil {
				return parsed
			}
			if strings.Contains(trimmed, ",") {
				parts := strings.Split(trimmed, ",")
				out := make([]string, 0, len(parts))
				for _, part := range parts {
					if part = strings.TrimSpace(part); part != "" {
						out = append(out, part)
					}
				}
				if len(out) > 0 {
					return out
				}
			}
			return []string{trimmed}
		}
	}
	return nil
}

func AnyAttr(attrs map[string]interface{}, keys ...string) (interface{}, bool) {
	for _, key := range keys {
		value, ok := attrs[key]
		if !ok || value == nil {
			continue
		}
		if str, ok := value.(string); ok {
			trimmed := strings.TrimSpace(str)
			if trimmed == "" {
				continue
			}
			if decoded, ok := DecodeJSONValue(trimmed); ok {
				return decoded, true
			}
			return trimmed, true
		}
		return value, true
	}
	return nil, false
}

func DecodeJSONValue(value string) (interface{}, bool) {
	if value == "" {
		return nil, false
	}
	first := value[0]
	if first != '{' && first != '[' && first != '"' {
		return nil, false
	}
	var decoded interface{}
	if err := json.Unmarshal([]byte(value), &decoded); err != nil {
		return nil, false
	}
	return decoded, true
}

func LegacyMessages(attrs map[string]interface{}, prefix, role string) []interface{} {
	type messagePart struct {
		index int
		text  string
	}
	var parts []messagePart
	for key, value := range attrs {
		if !strings.HasPrefix(key, prefix) || !strings.HasSuffix(key, ".content") {
			continue
		}
		indexText := strings.TrimSuffix(strings.TrimPrefix(key, prefix), ".content")
		index, err := strconv.Atoi(indexText)
		if err != nil {
			continue
		}
		text := strings.TrimSpace(fmt.Sprint(value))
		if text == "" || text == "<nil>" {
			continue
		}
		parts = append(parts, messagePart{index: index, text: text})
	}
	sort.Slice(parts, func(i, j int) bool { return parts[i].index < parts[j].index })
	out := make([]interface{}, 0, len(parts))
	for _, part := range parts {
		out = append(out, map[string]interface{}{
			"role": role,
			"parts": []interface{}{
				map[string]interface{}{"type": "text", "content": part.text},
			},
		})
	}
	return out
}

func FirstMessageText(genai *GenAIInfo) string {
	if genai == nil || genai.Input == nil || genai.Input.Messages == nil {
		return ""
	}
	return firstTextFromAny(genai.Input.Messages)
}

// firstTextFromAny is the first meaningful text part in a messages, parts or prompt value, read the
// way every Beacon reader reads one.
func firstTextFromAny(value interface{}) string {
	for _, text := range asymptoteobserve.GenAIText(value, "", asymptoteobserve.GenAIPartTypeText) {
		if text = meaningfulText(text); text != "" {
			return text
		}
	}
	return ""
}

// SystemInstructionParts puts a gen_ai.system_instructions value in the semconv shape, a list of
// parts. Producers that predate the convention send the instructions as one string, and AnyAttr
// keeps a value that is not JSON as that string. Stored as is, the field would hold a string on
// some events and a list on others, and a typed log index such as Elasticsearch's rejects every
// event whose shape differs from the first it saw. A single part object becomes a one-part list.
func SystemInstructionParts(value interface{}) interface{} {
	switch typed := value.(type) {
	case string:
		return asymptoteobserve.SystemInstructionParts(typed)
	case map[string]interface{}:
		return []interface{}{typed}
	}
	return value
}

func meaningfulText(value string) string {
	trimmed := strings.TrimSpace(value)
	switch strings.ToLower(trimmed) {
	case "", "<nil>", "{}", "[]", "null":
		return ""
	default:
		return trimmed
	}
}

func IsZeroJSON(value interface{}) bool {
	data, err := json.Marshal(value)
	if err != nil {
		return false
	}
	return string(data) == "{}"
}

// LogRecordTime is when a log record's event happened: its Timestamp, else the event.timestamp
// attribute its sender wrote, else when the SDK observed it, else now. Codex from 0.179 sends every
// record with timeUnixNano 0 and the time only in event.timestamp; reading neither stamped its
// events with the collector's arrival time, seconds after the session file's record of the same
// prompt.
func LogRecordTime(record plog.LogRecord, attrs map[string]interface{}) time.Time {
	if ts := record.Timestamp().AsTime(); ts.UnixNano() != 0 {
		return ts
	}
	if ts, err := time.Parse(time.RFC3339Nano, FirstString(attrs, "event.timestamp")); err == nil && ts.UnixNano() > 0 {
		return ts.UTC()
	}
	return Timestamp(record.ObservedTimestamp().AsTime())
}

func Timestamp(ts time.Time) time.Time {
	if ts.IsZero() || ts.UnixNano() == 0 {
		return time.Now().UTC()
	}
	return ts
}

func Severity(text, number string) string {
	lower := strings.ToLower(text + " " + number)
	switch {
	case strings.Contains(lower, "fatal") || strings.Contains(lower, "critical"):
		return "critical"
	case strings.Contains(lower, "error"):
		return "high"
	case strings.Contains(lower, "warn"):
		return "medium"
	default:
		return "info"
	}
}

func SpanSeverity(status string) string {
	if strings.Contains(strings.ToLower(status), "error") {
		return "high"
	}
	return "info"
}

// HarnessName is the runtime NamedHarness finds, or HarnessOTel when nothing names one.
func HarnessName(attrs map[string]interface{}, hints ...string) string {
	if name, ok := NamedHarness(attrs, hints...); ok {
		return name
	}
	return asymptoteobserve.HarnessOTel
}

// NamedHarness is the runtime the attributes or the hints name: an explicit beacon.harness.name or
// harness.name first, so the browser extension's claude_web/chatgpt_web wins over its service.name,
// then service.name, telemetry.sdk.name and the hints in order. It reports false when nothing names
// one, so a caller that must not take the "otel" fallback for a runtime (the forward filter) asks
// the same question the exporter does.
func NamedHarness(attrs map[string]interface{}, hints ...string) (string, bool) {
	if explicit := FirstString(attrs, "beacon.harness.name", "harness.name"); explicit != "" {
		name := asymptoteobserve.NormalizeHarnessName(explicit)
		return name, name != ""
	}
	candidates := append([]string{FirstString(attrs, "service.name", "telemetry.sdk.name")}, hints...)
	for _, candidate := range candidates {
		if normalized := asymptoteobserve.NormalizeHarnessName(candidate); normalized != "" {
			// VS Code 1.151+ runs Copilot Agent Mode inside its built-in Agent Host, whose bundled
			// Copilot runtime sets service.name=github-copilot with service.namespace=vscode.agent-host.
			if normalized == asymptoteobserve.HarnessCopilotCLI && isVSCodeAgentHost(attrs) {
				return asymptoteobserve.HarnessVSCodeCopilot, true
			}
			return normalized, true
		}
	}
	if isVSCodeAgentHost(attrs) {
		return asymptoteobserve.HarnessVSCodeCopilot, true
	}
	return "", false
}

// isCodexHarness reports whether name is Codex CLI or a surface of it (Codex Desktop).
func isCodexHarness(name string) bool {
	return asymptoteobserve.HarnessFamily(name) == asymptoteobserve.HarnessCodexCLI
}

// InferAction derives an event action from OTLP attributes. It is retained for callers that only
// need the action; InferActionWithFidelity is the same logic and additionally reports how sure
// Beacon is of the answer.
func InferAction(attrs map[string]interface{}, fallback string) string {
	action, _ := InferActionWithFidelity(attrs, fallback)
	return action
}

// InferActionWithFidelity derives an event action and classifies how it was derived.
//
// The classification rule is structural, not semantic: a branch keyed on an attribute whose value
// names the operation returns FidelityObserved, and a branch keyed on a substring of `text`
// returns FidelityInferred. `text` is the weak input -- it folds in `fallback`, which is the log
// record body or the span name, so free-form prose that happens to contain "file" or "exec"
// reaches those branches -- and the `default` arm below is the weakest of all, having matched
// nothing at all before landing on tool.invoked.
//
// Deliberately not a judgement about whether each mapping is semantically ideal. Some of the
// structured branches still take a step (`execute_hook` becoming approval.requested is a reading
// of what a hook execution means, not a restatement of it), and marking those inferred as well
// would make the field a running commentary on this function that no reviewer could check.
// "Did the source name the operation, or did Beacon pattern-match prose" is a question with one
// answer per branch, which is what makes it worth recording.
//
// The Gemini branches are the interesting case: GeminiToolAction and GeminiFileAction both key on
// structured attributes and would qualify as observed on their own, but they are *reached* by
// substring-matching an event name out of the same blob, so a body mentioning
// "gemini_cli.file_operation" arrives there too. Tightening the reach to an exact `event.name`
// comparison would promote them, and is a behavior change rather than a labeling one.
func InferActionWithFidelity(attrs map[string]interface{}, fallback string) (string, string) {
	tool := strings.ToLower(asymptoteobserve.FirstNonBlank(FirstString(attrs, asymptoteobserve.ToolNameKeys...), FirstString(attrs, asymptoteobserve.MCPToolKeys...)))
	operation := strings.ToLower(FirstString(attrs, "gen_ai.operation.name"))
	mcpMethod := strings.ToLower(FirstString(attrs, "mcp.method.name"))
	mcpServer := FirstString(attrs, asymptoteobserve.MCPServerKeys...)
	harness := HarnessName(attrs, fallback)
	text := strings.ToLower(strings.Join([]string{
		fallback,
		tool,
		operation,
		mcpMethod,
		FirstString(attrs, "event.name", "codex.op", "rpc.method"),
	}, " "))
	observed := asymptoteobserve.FidelityObserved
	inferred := asymptoteobserve.FidelityInferred
	switch {
	case harness == asymptoteobserve.HarnessCopilotCLI || harness == asymptoteobserve.HarnessVSCodeCopilot:
		return CopilotActionWithFidelity(attrs, operation, text)
	case mcpMethod == "tools/call":
		return "mcp.tool_invoked", observed
	case mcpMethod == "resources/read" && IsFileURI(FirstString(attrs, "mcp.resource.uri")):
		return "file.read", observed
	case mcpServer != "" || FirstString(attrs, asymptoteobserve.MCPToolKeys...) != "":
		return "mcp.tool_invoked", observed
	case operation == "execute_tool":
		return "tool.invoked", observed
	case (operation == "chat" || operation == "generate_content" || operation == "text_completion") && HasPromptLikeContent(attrs):
		return "prompt.submitted", observed
	case HasToolCall(attrs):
		return "tool.invoked", observed
	case strings.Contains(text, "gemini_cli.user_prompt"):
		return "prompt.submitted", inferred
	case strings.Contains(text, "gemini_cli.tool_call"):
		return GeminiToolAction(attrs), inferred
	case strings.Contains(text, "gemini_cli.file_operation"):
		return GeminiFileAction(attrs), inferred
	case strings.Contains(text, "approval_mode_switch") || strings.Contains(text, "approval_mode_duration") || strings.Contains(text, "plan_execution"):
		return "approval.requested", inferred
	case strings.Contains(text, "prompt") || strings.Contains(text, "user_input"):
		return "prompt.submitted", inferred
	case strings.Contains(text, "mcp"):
		return "mcp.tool_invoked", inferred
	case strings.Contains(text, "command") || strings.Contains(text, "shell") || strings.Contains(text, "exec"):
		return "command.executed", inferred
	case strings.Contains(text, "file") || strings.Contains(text, "write") || strings.Contains(text, "edit"):
		return "file.modified", inferred
	case strings.Contains(text, "approval"):
		return "approval.requested", inferred
	default:
		return "tool.invoked", inferred
	}
}

// HasToolCall reports attributes that name a tool call: a call id the shared alias list reads
// (asymptoteobserve.ToolCallIDFrom, as every other id read here), or its arguments.
func HasToolCall(attrs map[string]interface{}) bool {
	return asymptoteobserve.ToolCallIDFrom(attrs) != "" || IsMeaningfulValue(attrs["gen_ai.tool.call.arguments"])
}

// SetPromptText records an event's prompt text, keeping the prompt id already on it. A Copilot
// runtime prompt is recorded as the person typed it (asymptoteobserve.CopilotPrompt), as the hook
// records it, so both reports have one content hash and the repeat filter pairs them.
func SetPromptText(event *Event, text string) {
	if event.Prompt == nil {
		event.Prompt = &PromptInfo{}
	}
	event.Prompt.Text = asymptoteobserve.CopilotPromptFor(event.Harness.Name, text)
}

func IsMeaningfulValue(value interface{}) bool {
	switch typed := value.(type) {
	case nil:
		return false
	case string:
		trimmed := strings.TrimSpace(typed)
		return trimmed != "" && trimmed != "<nil>" && trimmed != "{}" && trimmed != "[]" && trimmed != "null"
	case map[string]interface{}:
		for _, item := range typed {
			if IsMeaningfulValue(item) {
				return true
			}
		}
		return false
	case []interface{}:
		for _, item := range typed {
			if IsMeaningfulValue(item) {
				return true
			}
		}
		return false
	default:
		return true
	}
}

func IsFileURI(value string) bool {
	return asymptoteobserve.FilePathFromURI(value) != ""
}

func HasPromptLikeContent(attrs map[string]interface{}) bool {
	if FirstTextAttr(attrs, "gen_ai.prompt", "prompt", "user_prompt", "input.prompt", "copilot_chat.user_request") != "" {
		return true
	}
	if v, ok := AnyAttr(attrs, "gen_ai.input.messages"); ok && firstTextFromAny(v) != "" {
		return true
	}
	return len(LegacyMessages(attrs, "gen_ai.prompt.", "user")) > 0
}

// CopilotAction is CopilotActionWithFidelity without the fidelity, kept for callers that only
// want the action.
func CopilotAction(attrs map[string]interface{}, operation, text string) string {
	action, _ := CopilotActionWithFidelity(attrs, operation, text)
	return action
}

// CopilotActionWithFidelity classifies a Copilot event on the same structural rule as
// InferActionWithFidelity: exact `event.name` and `gen_ai.operation.name` comparisons are
// observed, the substring match and the catch-all are not.
func CopilotActionWithFidelity(attrs map[string]interface{}, operation, text string) (string, string) {
	observed := asymptoteobserve.FidelityObserved
	if eventName := FirstString(attrs, "event.name", "name"); eventName != "" {
		switch eventName {
		case "copilot_chat.session.start", "copilot_chat.cloud.session.invoke":
			return "session.activity", observed
		case "copilot_chat.tool.call":
			if strings.EqualFold(FirstString(attrs, "success"), "false") || FirstString(attrs, "error.type") != "" {
				return "tool.failed", observed
			}
			return "tool.invoked", observed
		case "copilot_chat.edit.feedback", "copilot_chat.edit.hunk.action", "copilot_chat.inline.done":
			return "file.modified", observed
		}
	}
	switch {
	case operation == "invoke_agent" && FirstString(attrs, "copilot_chat.user_request") != "":
		return "prompt.submitted", observed
	case operation == "invoke_agent":
		return "session.activity", observed
	case operation == "execute_hook":
		return "approval.requested", observed
	case operation == "chat":
		initiator := strings.ToLower(FirstString(attrs, "github.copilot.initiator"))
		turnID := FirstString(attrs, "github.copilot.turn_id")
		if initiator == "agent" || (turnID != "" && turnID != "0") {
			return "session.activity", observed
		}
		return "prompt.submitted", observed
	case operation == "execute_tool":
		return "tool.invoked", observed
	case strings.Contains(text, "permission"):
		return "approval.requested", asymptoteobserve.FidelityInferred
	default:
		return "tool.invoked", asymptoteobserve.FidelityInferred
	}
}

// GeminiToolAction is the action of a Gemini CLI tool call: an MCP call when the record says so
// (tool_type mcp, an MCP server named) or its tool's name does, as on every capture path
// (asymptoteobserve.MCPToolCall reads Gemini CLI's mcp_<server>_<tool> spelling), else a tool.
func GeminiToolAction(attrs map[string]interface{}) string {
	if FirstString(attrs, "tool_type") == "mcp" || FirstString(attrs, asymptoteobserve.MCPServerKeys...) != "" {
		return asymptoteobserve.ActionMCPToolInvoked
	}
	if action, _, ok := asymptoteobserve.MCPToolCall(asymptoteobserve.HarnessGeminiCLI, FirstString(attrs, asymptoteobserve.ToolNameKeys...)); ok {
		return action
	}
	return "tool.invoked"
}

func GeminiFileAction(attrs map[string]interface{}) string {
	switch strings.ToLower(FirstString(attrs, "operation")) {
	case "read":
		return "file.read"
	case "create":
		return "file.created"
	default:
		return "file.modified"
	}
}

// applyPeerUser records the account that sent an export in place of the collector's own.
//
// Without it every OTLP event carries the collector process's account, which on a system install
// is root for everyone: a prompt typed by one person on a shared machine reads as root's. The
// beacon_peer processor resolves the sender from the kernel; this only copies what it found, and
// changes nothing when it found nobody, so an unattributed event is the collector's account as it
// always was rather than someone's guess. With it on, nothing a sender reports replaces the kernel's
// answer; a Claude Cowork event of any signal, which arrives through a relay, gets no user instead
// (see normalizeClaudeCoworkContext).
func (c Converter) applyPeerUser(event *Event, attrs map[string]interface{}) {
	if !c.opts.PeerUser {
		return
	}
	// With the processor in the pipeline, the collector's own account is never a fallback: on a
	// system install it is root, and a sender that closed its connection before the lookup would
	// otherwise be recorded exactly like root's own, kernel-attributed exports. An event whose sender
	// could not be identified carries no user at all.
	uid := FirstString(attrs, PeerUIDAttribute)
	// Claude Cowork reaches the collector only through a relay (see normalizeClaudeCoworkContext),
	// so the kernel's answer is the relay's account, not the person. That holds for every signal,
	// including the spans and metric datapoints that never pass through the log normalizer.
	if uid == "" || event.Harness.Name == asymptoteobserve.HarnessClaudeCowork {
		event.User = UserInfo{}
		return
	}
	event.User.UID = uid
	// An account the system cannot name is still recorded by its id, rather than keeping the
	// collector's name beside someone else's uid.
	event.User.Name = FirstString(attrs, PeerUserAttribute)
}

// mergeSignalAttrs is MergeMaps(resource, signal) for one record, span or datapoint, except that the
// peer attributes come from the resource alone. beacon_peer writes them on the resource, and in a
// plain merge a record, span or datapoint attribute of the same name would win, letting a sender
// name any account it liked. The processor also strips them below the resource; this keeps the
// converter right on its own.
func mergeSignalAttrs(resource, signal map[string]interface{}) map[string]interface{} {
	merged := MergeMaps(resource, signal)
	for _, key := range []string{PeerUIDAttribute, PeerUserAttribute} {
		if value, ok := resource[key]; ok {
			merged[key] = value
		} else {
			delete(merged, key)
		}
	}
	return merged
}
