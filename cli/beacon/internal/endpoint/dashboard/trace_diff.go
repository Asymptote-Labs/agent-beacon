package dashboard

import (
	"fmt"
	"sort"
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/pricing"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/tokens"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// TraceNotFoundError reports which trace ID in a comparison could not be found.
type TraceNotFoundError struct {
	ID string
}

func (e TraceNotFoundError) Error() string {
	return "trace not found: " + e.ID
}

// TraceDiffOptions configures how DiffTraces loads pricing overrides.
type TraceDiffOptions struct {
	UserMode bool
	Pricer   *pricing.Pricer
}

// TraceDiffResultV1 compares two explicit local traces across tokens, cost, tool calls, errors,
// shell commands, and files touched without claiming which trace performed better.
type TraceDiffResultV1 struct {
	A        TraceDiffSideV1              `json:"a"`
	B        TraceDiffSideV1              `json:"b"`
	Tokens   TraceDiffTokensCompareV1     `json:"tokens"`
	Pricing  *TraceDiffPricingV1          `json:"pricing,omitempty"`
	Tools    TraceDiffToolComparisonV1    `json:"tools"`
	Commands TraceDiffCommandComparisonV1 `json:"commands"`
	Files    TraceDiffFilesComparisonV1   `json:"files"`
	Events   TraceDiffEventComparisonV1   `json:"events"`
}

// TraceDiffPricingV1 captures pricing overrides provenance and load errors for dashboard callers.
type TraceDiffPricingV1 struct {
	Overrides *tokens.PricingOverrides `json:"overrides,omitempty"`
}

// TraceDiffSideV1 holds the summary and computed activity breakdown for one trace in a diff.
type TraceDiffSideV1 struct {
	Trace         asymptoteobserve.TraceSummaryV1 `json:"trace"`
	Tokens        TraceDiffTokensV1               `json:"tokens"`
	ToolCalls     int                             `json:"tool_calls"`
	FailedTools   int                             `json:"failed_tools"`
	ErrorEvents   int                             `json:"error_events"`
	Tools         []TraceDiffNamedCountV1         `json:"tools,omitempty"`
	CommandsTotal int                             `json:"commands_total"`
	Commands      []TraceDiffCommandCountV1       `json:"commands,omitempty"`
	FilesTouched  []string                        `json:"files_touched,omitempty"`
	FilesModified []string                        `json:"files_modified,omitempty"`
}

// TraceDiffTokensV1 captures deduplicated token counts and cost provenance for one trace.
type TraceDiffTokensV1 struct {
	InputTokens                int64   `json:"input_tokens"`
	OutputTokens               int64   `json:"output_tokens"`
	CacheReadInputTokens       int64   `json:"cache_read_input_tokens"`
	CacheCreationInputTokens   int64   `json:"cache_creation_input_tokens"`
	CacheCreation1hInputTokens int64   `json:"cache_creation_1h_input_tokens,omitempty"`
	ReasoningOutputTokens      int64   `json:"reasoning_output_tokens,omitempty"`
	TotalTokens                int64   `json:"total_tokens"`
	ReportedCostUSD            float64 `json:"reported_cost_usd,omitempty"`
	EstimatedCostUSD           float64 `json:"estimated_cost_usd,omitempty"`
	EffectiveCostUSD           float64 `json:"effective_cost_usd,omitempty"`
	CostSource                 string  `json:"cost_source,omitempty"`
	Source                     string  `json:"source"`
	Approximate                bool    `json:"approximate,omitempty"`
}

// TraceDiffTokensDeltaV1 records numeric differences (B - A) across token and cost fields.
type TraceDiffTokensDeltaV1 struct {
	InputTokens                int64   `json:"input_tokens"`
	OutputTokens               int64   `json:"output_tokens"`
	CacheReadInputTokens       int64   `json:"cache_read_input_tokens"`
	CacheCreationInputTokens   int64   `json:"cache_creation_input_tokens"`
	CacheCreation1hInputTokens int64   `json:"cache_creation_1h_input_tokens,omitempty"`
	ReasoningOutputTokens      int64   `json:"reasoning_output_tokens,omitempty"`
	TotalTokens                int64   `json:"total_tokens"`
	ReportedCostUSD            float64 `json:"reported_cost_usd,omitempty"`
	EstimatedCostUSD           float64 `json:"estimated_cost_usd,omitempty"`
	EffectiveCostUSD           float64 `json:"effective_cost_usd,omitempty"`
	Approximate                bool    `json:"approximate,omitempty"`
}

// TraceDiffTokensCompareV1 pairs token totals from A and B with their B - A delta.
type TraceDiffTokensCompareV1 struct {
	A     TraceDiffTokensV1      `json:"a"`
	B     TraceDiffTokensV1      `json:"b"`
	Delta TraceDiffTokensDeltaV1 `json:"delta"`
}

// TraceDiffNamedCountV1 holds a single label and its count.
type TraceDiffNamedCountV1 struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

// TraceDiffCountRowV1 compares a named item's counts across trace A and trace B.
type TraceDiffCountRowV1 struct {
	Name  string `json:"name"`
	A     int    `json:"a"`
	B     int    `json:"b"`
	Delta int    `json:"delta"`
}

// TraceDiffToolComparisonV1 compares tool call counts, failures, and error events.
type TraceDiffToolComparisonV1 struct {
	TotalA       int                   `json:"total_a"`
	TotalB       int                   `json:"total_b"`
	Delta        int                   `json:"delta"`
	FailedToolsA int                   `json:"failed_tools_a"`
	FailedToolsB int                   `json:"failed_tools_b"`
	FailedDelta  int                   `json:"failed_delta"`
	ErrorEventsA int                   `json:"error_events_a"`
	ErrorEventsB int                   `json:"error_events_b"`
	ErrorsDelta  int                   `json:"errors_delta"`
	ByTool       []TraceDiffCountRowV1 `json:"by_tool,omitempty"`
}

// TraceDiffCommandCountV1 summarizes one shell command's executions and failures in one trace.
type TraceDiffCommandCountV1 struct {
	Command string `json:"command"`
	Count   int    `json:"count"`
	Failed  int    `json:"failed,omitempty"`
}

// TraceDiffCommandRowV1 compares one shell command's runs and failures across trace A and trace B.
type TraceDiffCommandRowV1 struct {
	Command string `json:"command"`
	CountA  int    `json:"count_a"`
	CountB  int    `json:"count_b"`
	Delta   int    `json:"delta"`
	FailedA int    `json:"failed_a,omitempty"`
	FailedB int    `json:"failed_b,omitempty"`
}

// TraceDiffCommandComparisonV1 compares shell commands run in trace A and trace B.
type TraceDiffCommandComparisonV1 struct {
	TotalA  int                     `json:"total_a"`
	TotalB  int                     `json:"total_b"`
	Delta   int                     `json:"delta"`
	FailedA int                     `json:"failed_a"`
	FailedB int                     `json:"failed_b"`
	OnlyA   []string                `json:"only_a,omitempty"`
	OnlyB   []string                `json:"only_b,omitempty"`
	Both    []string                `json:"both,omitempty"`
	Rows    []TraceDiffCommandRowV1 `json:"rows,omitempty"`
}

// TraceDiffSetV1 partitions distinct items into only in A, only in B, and present in both.
type TraceDiffSetV1 struct {
	OnlyA []string `json:"only_a,omitempty"`
	OnlyB []string `json:"only_b,omitempty"`
	Both  []string `json:"both,omitempty"`
}

// TraceDiffFilesComparisonV1 compares distinct files touched and modified across trace A and B.
type TraceDiffFilesComparisonV1 struct {
	Touched  TraceDiffSetV1 `json:"touched"`
	Modified TraceDiffSetV1 `json:"modified"`
}

// TraceDiffEventComparisonV1 compares event counts and event-type distributions across A and B.
type TraceDiffEventComparisonV1 struct {
	TotalA int                   `json:"total_a"`
	TotalB int                   `json:"total_b"`
	Delta  int                   `json:"delta"`
	ByType []TraceDiffCountRowV1 `json:"by_type,omitempty"`
}

// DiffTraces compares two explicitly named local traces without ranking or comparing duration.
func DiffTraces(logPath, idA, idB string, opts TraceDiffOptions) (TraceDiffResultV1, error) {
	idA = strings.TrimSpace(idA)
	idB = strings.TrimSpace(idB)
	if idA == "" || idB == "" {
		return TraceDiffResultV1{}, fmt.Errorf("two trace ids are required")
	}

	fullQuery := TraceQuery{EventQuery: EventQuery{NoLimit: true}}
	showA, ok, err := ShowTrace(logPath, idA, fullQuery)
	if err != nil {
		return TraceDiffResultV1{}, err
	}
	if !ok {
		return TraceDiffResultV1{}, TraceNotFoundError{ID: idA}
	}
	showB, ok, err := ShowTrace(logPath, idB, fullQuery)
	if err != nil {
		return TraceDiffResultV1{}, err
	}
	if !ok {
		return TraceDiffResultV1{}, TraceNotFoundError{ID: idB}
	}

	pricer := opts.Pricer
	if pricer == nil {
		pricer, _ = pricing.LoadPricer(pricing.Default(), pricing.DefaultOverridesPath(opts.UserMode), false)
	}

	rawA, rawB, err := readTraceReportsPair(logPath, idA, idB)
	if err != nil {
		return TraceDiffResultV1{}, err
	}

	sideA, eventsByTypeA := summarizeDiffSide(logPath, idA, showA, rawA, pricer)
	sideB, eventsByTypeB := summarizeDiffSide(logPath, idB, showB, rawB, pricer)

	return TraceDiffResultV1{
		A: sideA,
		B: sideB,
		Tokens: TraceDiffTokensCompareV1{
			A:     sideA.Tokens,
			B:     sideB.Tokens,
			Delta: subtractDiffTokens(sideA.Tokens, sideB.Tokens),
		},
		Pricing:  diffPricingSummary(pricer),
		Tools:    compareDiffTools(sideA, sideB),
		Commands: compareDiffCommands(sideA, sideB),
		Files: TraceDiffFilesComparisonV1{
			Touched:  compareDiffStringSets(sideA.FilesTouched, sideB.FilesTouched),
			Modified: compareDiffStringSets(sideA.FilesModified, sideB.FilesModified),
		},
		Events: TraceDiffEventComparisonV1{
			TotalA: len(showA.Events),
			TotalB: len(showB.Events),
			Delta:  len(showB.Events) - len(showA.Events),
			ByType: compareDiffCountMaps(eventsByTypeA, eventsByTypeB),
		},
	}, nil
}

// traceReports is every capture path's report of the phases of one trace the runtime log holds, in
// the order they were written, and how many of the trace's phases those are.
type traceReports struct {
	events []schema.Event
	phases int
}

// readTraceReportsPair reads the reports of traces idA and idB from the runtime log, grouped by the
// phase each merges into (readPhases), so a trace's reports are those of its phases, as its token
// total counts them (TraceTokenUsage).
func readTraceReportsPair(logPath, idA, idB string) (traceReports, traceReports, error) {
	result, all, err := readPhases(logPath, EventQuery{NoLimit: true})
	if err != nil {
		return traceReports{}, traceReports{}, err
	}
	byID := make(map[string]int, len(all))
	for i, report := range all {
		byID[report.ID] = i
	}
	var positionsA, positionsB []int
	var a, b traceReports
	for _, record := range result.Events {
		id := asymptoteobserve.TraceProjectionID(record.Event)
		if id != idA && id != idB {
			continue
		}
		var positions []int
		for _, report := range record.Phase.Reports {
			positions = append(positions, byID[report.ID])
		}
		if id == idA {
			a.phases++
			positionsA = append(positionsA, positions...)
		}
		if id == idB {
			b.phases++
			positionsB = append(positionsB, positions...)
		}
	}
	written := func(positions []int) []schema.Event {
		sort.Ints(positions)
		events := make([]schema.Event, len(positions))
		for i, position := range positions {
			events[i] = all[position].Event
		}
		return events
	}
	a.events, b.events = written(positionsA), written(positionsB)
	return a, b, nil
}

func diffPricingSummary(pricer *pricing.Pricer) *TraceDiffPricingV1 {
	if pricer == nil {
		return nil
	}
	if o := pricer.Overrides(); o != nil {
		return &TraceDiffPricingV1{
			Overrides: &tokens.PricingOverrides{
				Path:    o.Path(),
				SHA256:  o.SHA256(),
				Models:  len(o.Models()),
				Aliases: len(o.Aliases()),
			},
		}
	}
	if path, err := pricer.OverridesError(); err != nil {
		return &TraceDiffPricingV1{
			Overrides: &tokens.PricingOverrides{
				Path:  path,
				Error: err.Error(),
			},
		}
	}
	return nil
}

func computeDiffTokens(logPath, id string, expectedEvents int, summary asymptoteobserve.TraceSummaryV1, raw traceReports, pricer *pricing.Pricer) TraceDiffTokensV1 {
	aggregate := func(events []schema.Event, source string, approximate bool) TraceDiffTokensV1 {
		// The reports in the order they happened, as the trace's own total reads them (tokenInput,
		// TraceTokenUsage), with the pricer for cost.
		report := tokens.Aggregate(tokenInput(events), tokens.Options{Pricer: pricer})
		u := report.Totals
		return TraceDiffTokensV1{
			InputTokens:                u.InputTokens,
			OutputTokens:               u.OutputTokens,
			CacheReadInputTokens:       u.CacheReadInputTokens,
			CacheCreationInputTokens:   u.CacheCreationInputTokens,
			CacheCreation1hInputTokens: u.CacheCreation1hInputTokens,
			ReasoningOutputTokens:      u.ReasoningOutputTokens,
			TotalTokens:                u.TotalTokens(),
			ReportedCostUSD:            u.CostUSD,
			EstimatedCostUSD:           u.EstimatedCostUSD,
			EffectiveCostUSD:           u.EffectiveCostUSD,
			CostSource:                 u.CostSource,
			Source:                     source,
			Approximate:                approximate,
		}
	}
	if expectedEvents == 0 {
		return TraceDiffTokensV1{Source: "none"}
	}
	// Use JSONL events only when they hold every event of the trace; when early events have
	// rotated out while later ones remain, reading only JSONL would undercount the trace.
	if raw.phases == expectedEvents {
		return aggregate(raw.events, "events", false)
	}
	if histRaw, completeRawKeys, ok, err := historyTraceRawEvents(logPath, id); err == nil && ok {
		if completeRawKeys {
			return aggregate(histRaw, "history", false)
		}
		return aggregate(histRaw, "history_approximate", true)
	}
	if len(raw.events) > 0 {
		return aggregate(raw.events, "partial_events", true)
	}
	if summary.TokenUsage != nil {
		u := summary.TokenUsage
		total := u.InputTokens + u.OutputTokens + u.CacheReadInputTokens + u.CacheCreationInputTokens
		out := TraceDiffTokensV1{
			InputTokens:                u.InputTokens,
			OutputTokens:               u.OutputTokens,
			CacheReadInputTokens:       u.CacheReadInputTokens,
			CacheCreationInputTokens:   u.CacheCreationInputTokens,
			CacheCreation1hInputTokens: u.CacheCreation1hInputTokens,
			ReasoningOutputTokens:      u.ReasoningOutputTokens,
			TotalTokens:                total,
			ReportedCostUSD:            u.CostUSD,
			EffectiveCostUSD:           u.CostUSD,
			Source:                     "summary",
			Approximate:                true,
		}
		if u.CostUSD > 0 {
			out.CostSource = tokens.CostSourceReported
		}
		return out
	}
	return TraceDiffTokensV1{Source: "none"}
}

func subtractDiffTokens(a, b TraceDiffTokensV1) TraceDiffTokensDeltaV1 {
	return TraceDiffTokensDeltaV1{
		InputTokens:                b.InputTokens - a.InputTokens,
		OutputTokens:               b.OutputTokens - a.OutputTokens,
		CacheReadInputTokens:       b.CacheReadInputTokens - a.CacheReadInputTokens,
		CacheCreationInputTokens:   b.CacheCreationInputTokens - a.CacheCreationInputTokens,
		CacheCreation1hInputTokens: b.CacheCreation1hInputTokens - a.CacheCreation1hInputTokens,
		ReasoningOutputTokens:      b.ReasoningOutputTokens - a.ReasoningOutputTokens,
		TotalTokens:                b.TotalTokens - a.TotalTokens,
		ReportedCostUSD:            b.ReportedCostUSD - a.ReportedCostUSD,
		EstimatedCostUSD:           b.EstimatedCostUSD - a.EstimatedCostUSD,
		EffectiveCostUSD:           b.EffectiveCostUSD - a.EffectiveCostUSD,
		Approximate:                a.Approximate || b.Approximate,
	}
}

type diffCallAccumulator struct {
	name    string
	command string
	mcpName string
	hasCmd  bool
	hasFile bool
	hasMCP  bool
	failed  bool
}

func summarizeDiffSide(logPath, id string, show asymptoteobserve.TraceShowResultV1, raw traceReports, pricer *pricing.Pricer) (TraceDiffSideV1, map[string]int) {
	calls := make([]*diffCallAccumulator, 0)
	byCallID := map[string]*diffCallAccumulator{}
	byTwin := map[string]*diffCallAccumulator{}
	eventsByType := map[string]int{}
	errorEvents := 0
	touchedSet := map[string]bool{}
	modifiedSet := map[string]bool{}

	for _, event := range show.Events {
		eventType := strings.TrimSpace(event.Type)
		if eventType == "" {
			eventType = "other"
		}
		eventsByType[eventType]++

		isApproval := eventType == "approval" || strings.EqualFold(event.Category, "approval")
		if isApproval {
			continue
		}
		if event.File != nil {
			if p := strings.TrimSpace(event.File.Path); p != "" {
				touchedSet[p] = true
				if isWriteFileEvent(event) {
					modifiedSet[p] = true
				}
			}
		}
		if event.Tool != nil {
			if p := strings.TrimSpace(event.Tool.Path); p != "" {
				touchedSet[p] = true
			}
		}
		for _, p := range extractPatchPathsFromEvent(event) {
			touchedSet[p] = true
			modifiedSet[p] = true
		}

		if !isDiffCallEventType(eventType) {
			if eventType == "error" || traceEventFailed(event) {
				errorEvents++
			}
			continue
		}

		// One call is one action (ActionID: the call id as its runtime's key contract trusts it, a
		// reused id's later call apart); a runtime whose ids name no action falls back to the call id.
		callID := asymptoteobserve.FirstNonEmpty(event.ActionID, event.ToolCallID)
		twin := ""
		if callID == "" && isDiffResultEventType(eventType) && event.Timestamp != "" {
			if key := diffEventIdentityKey(event); key != "" {
				twin = key + "\x00" + event.Timestamp
			}
		}

		var call *diffCallAccumulator
		if callID != "" {
			call = byCallID[callID]
		} else if twin != "" {
			call = byTwin[twin]
		}
		if call == nil {
			call = &diffCallAccumulator{}
			calls = append(calls, call)
			if callID != "" {
				byCallID[callID] = call
			}
		}
		if twin != "" && byTwin[twin] == nil {
			byTwin[twin] = call
		}
		absorbDiffCall(call, event)
	}

	toolCounts := map[string]int{}
	commandCounts := map[string]*TraceDiffCommandCountV1{}
	failedTools := 0
	commandsTotal := 0

	for _, call := range calls {
		name := diffCallToolName(call)
		toolCounts[name]++
		if call.failed {
			failedTools++
		}
		if call.command != "" {
			commandsTotal++
			entry := commandCounts[call.command]
			if entry == nil {
				entry = &TraceDiffCommandCountV1{Command: call.command}
				commandCounts[call.command] = entry
			}
			entry.Count++
			if call.failed {
				entry.Failed++
			}
		}
	}

	side := TraceDiffSideV1{
		Trace:         show.Trace,
		Tokens:        computeDiffTokens(logPath, id, len(show.Events), show.Trace, raw, pricer),
		ToolCalls:     len(calls),
		FailedTools:   failedTools,
		ErrorEvents:   errorEvents,
		Tools:         sortedNamedCounts(toolCounts),
		CommandsTotal: commandsTotal,
		Commands:      sortedCommandCounts(commandCounts),
		FilesTouched:  sortedMapKeys(touchedSet),
		FilesModified: sortedMapKeys(modifiedSet),
	}
	return side, eventsByType
}

func isDiffCallEventType(eventType string) bool {
	switch eventType {
	case "tool_call", "tool_result", "command", "mcp", "file":
		return true
	default:
		return false
	}
}

func isDiffResultEventType(eventType string) bool {
	switch eventType {
	case "tool_result", "command", "mcp", "file":
		return true
	default:
		return false
	}
}

// traceEventFailed reports whether a trace event failed: its error, which a phase whose call's
// Outcome is failed carries (TraceEventV1.SetPhase) -- a tool.failed, an error, a nonzero exit.
func traceEventFailed(event asymptoteobserve.TraceEventV1) bool {
	return event.Error != nil && strings.TrimSpace(event.Error.Type) != ""
}

func isWriteFileEvent(event asymptoteobserve.TraceEventV1) bool {
	if event.File != nil {
		switch strings.ToLower(strings.TrimSpace(event.File.Operation)) {
		case "create", "modify", "delete", "write", "edit", "rename", "move":
			return true
		}
	}
	switch strings.ToLower(strings.TrimSpace(event.Action)) {
	case "file.created", "file.modified", "file.deleted", "file.edited":
		return true
	default:
		return false
	}
}

func diffEventIdentityKey(event asymptoteobserve.TraceEventV1) string {
	if event.Command != nil {
		if cmd := strings.TrimSpace(event.Command.Command); cmd != "" {
			return "command\x00" + cmd
		}
	}
	if event.Tool != nil {
		if cmd := strings.TrimSpace(event.Tool.Command); cmd != "" {
			return "command\x00" + cmd
		}
	}
	if event.MCP != nil {
		server := strings.TrimSpace(event.MCP.Server)
		tool := strings.TrimSpace(event.MCP.Tool)
		if server != "" || tool != "" {
			return "mcp\x00" + server + "\x00" + tool
		}
	}
	if event.Tool != nil {
		if name := strings.TrimSpace(event.Tool.Name); name != "" {
			return "tool\x00" + name + "\x00" + strings.TrimSpace(event.Tool.Path)
		}
	}
	if event.File != nil {
		if path := strings.TrimSpace(event.File.Path); path != "" {
			return "file\x00" + path + "\x00" + strings.TrimSpace(event.File.Operation)
		}
	}
	return ""
}

func absorbDiffCall(call *diffCallAccumulator, event asymptoteobserve.TraceEventV1) {
	if event.Tool != nil {
		if call.name == "" {
			call.name = strings.TrimSpace(event.Tool.Name)
		}
		if call.command == "" {
			call.command = strings.TrimSpace(event.Tool.Command)
		}
	}
	if event.Command != nil {
		call.hasCmd = true
		if call.command == "" {
			call.command = strings.TrimSpace(event.Command.Command)
		}
	}
	if event.MCP != nil {
		server := strings.TrimSpace(event.MCP.Server)
		tool := strings.TrimSpace(event.MCP.Tool)
		if server != "" || tool != "" {
			call.hasMCP = true
			if call.mcpName == "" {
				if server != "" && tool != "" {
					call.mcpName = "mcp:" + server + "/" + tool
				} else if tool != "" {
					call.mcpName = "mcp:" + tool
				} else {
					call.mcpName = "mcp:" + server
				}
			}
		}
	}
	if event.Type == "mcp" {
		call.hasMCP = true
	}
	if event.File != nil || event.Type == "file" {
		call.hasFile = true
	}
	if traceEventFailed(event) {
		call.failed = true
	}
}

func diffCallToolName(call *diffCallAccumulator) string {
	if call.name != "" {
		return call.name
	}
	if call.hasMCP && call.mcpName != "" {
		return call.mcpName
	}
	if call.hasCmd || call.command != "" {
		return "command"
	}
	if call.hasFile {
		return "file"
	}
	if call.hasMCP {
		return "mcp"
	}
	return "unknown"
}

func compareDiffTools(a, b TraceDiffSideV1) TraceDiffToolComparisonV1 {
	mapA := make(map[string]int, len(a.Tools))
	for _, row := range a.Tools {
		mapA[row.Name] = row.Count
	}
	mapB := make(map[string]int, len(b.Tools))
	for _, row := range b.Tools {
		mapB[row.Name] = row.Count
	}
	return TraceDiffToolComparisonV1{
		TotalA:       a.ToolCalls,
		TotalB:       b.ToolCalls,
		Delta:        b.ToolCalls - a.ToolCalls,
		FailedToolsA: a.FailedTools,
		FailedToolsB: b.FailedTools,
		FailedDelta:  b.FailedTools - a.FailedTools,
		ErrorEventsA: a.ErrorEvents,
		ErrorEventsB: b.ErrorEvents,
		ErrorsDelta:  b.ErrorEvents - a.ErrorEvents,
		ByTool:       compareDiffCountMaps(mapA, mapB),
	}
}

func compareDiffCommands(a, b TraceDiffSideV1) TraceDiffCommandComparisonV1 {
	mapA := make(map[string]TraceDiffCommandCountV1, len(a.Commands))
	namesA := make([]string, 0, len(a.Commands))
	failedA := 0
	for _, row := range a.Commands {
		mapA[row.Command] = row
		namesA = append(namesA, row.Command)
		failedA += row.Failed
	}
	mapB := make(map[string]TraceDiffCommandCountV1, len(b.Commands))
	namesB := make([]string, 0, len(b.Commands))
	failedB := 0
	for _, row := range b.Commands {
		mapB[row.Command] = row
		namesB = append(namesB, row.Command)
		failedB += row.Failed
	}
	set := compareDiffStringSets(namesA, namesB)

	seen := map[string]bool{}
	for k := range mapA {
		seen[k] = true
	}
	for k := range mapB {
		seen[k] = true
	}
	rows := make([]TraceDiffCommandRowV1, 0, len(seen))
	for cmd := range seen {
		ca := mapA[cmd]
		cb := mapB[cmd]
		rows = append(rows, TraceDiffCommandRowV1{
			Command: cmd,
			CountA:  ca.Count,
			CountB:  cb.Count,
			Delta:   cb.Count - ca.Count,
			FailedA: ca.Failed,
			FailedB: cb.Failed,
		})
	}
	sort.Slice(rows, func(i, j int) bool {
		maxI := max(rows[i].CountA, rows[i].CountB)
		maxJ := max(rows[j].CountA, rows[j].CountB)
		if maxI != maxJ {
			return maxI > maxJ
		}
		return rows[i].Command < rows[j].Command
	})
	return TraceDiffCommandComparisonV1{
		TotalA:  a.CommandsTotal,
		TotalB:  b.CommandsTotal,
		Delta:   b.CommandsTotal - a.CommandsTotal,
		FailedA: failedA,
		FailedB: failedB,
		OnlyA:   set.OnlyA,
		OnlyB:   set.OnlyB,
		Both:    set.Both,
		Rows:    rows,
	}
}

func compareDiffCountMaps(a, b map[string]int) []TraceDiffCountRowV1 {
	keys := map[string]bool{}
	for k := range a {
		keys[k] = true
	}
	for k := range b {
		keys[k] = true
	}
	rows := make([]TraceDiffCountRowV1, 0, len(keys))
	for k := range keys {
		va := a[k]
		vb := b[k]
		rows = append(rows, TraceDiffCountRowV1{
			Name:  k,
			A:     va,
			B:     vb,
			Delta: vb - va,
		})
	}
	sort.Slice(rows, func(i, j int) bool {
		maxI := max(rows[i].A, rows[i].B)
		maxJ := max(rows[j].A, rows[j].B)
		if maxI != maxJ {
			return maxI > maxJ
		}
		return rows[i].Name < rows[j].Name
	})
	return rows
}

func compareDiffStringSets(a, b []string) TraceDiffSetV1 {
	setA := make(map[string]bool, len(a))
	for _, item := range a {
		setA[item] = true
	}
	setB := make(map[string]bool, len(b))
	for _, item := range b {
		setB[item] = true
	}
	var out TraceDiffSetV1
	for item := range setA {
		if setB[item] {
			out.Both = append(out.Both, item)
		} else {
			out.OnlyA = append(out.OnlyA, item)
		}
	}
	for item := range setB {
		if !setA[item] {
			out.OnlyB = append(out.OnlyB, item)
		}
	}
	sort.Strings(out.OnlyA)
	sort.Strings(out.OnlyB)
	sort.Strings(out.Both)
	return out
}

func sortedNamedCounts(counts map[string]int) []TraceDiffNamedCountV1 {
	rows := make([]TraceDiffNamedCountV1, 0, len(counts))
	for name, count := range counts {
		rows = append(rows, TraceDiffNamedCountV1{Name: name, Count: count})
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Count != rows[j].Count {
			return rows[i].Count > rows[j].Count
		}
		return rows[i].Name < rows[j].Name
	})
	return rows
}

func sortedCommandCounts(counts map[string]*TraceDiffCommandCountV1) []TraceDiffCommandCountV1 {
	rows := make([]TraceDiffCommandCountV1, 0, len(counts))
	for _, entry := range counts {
		rows = append(rows, *entry)
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Count != rows[j].Count {
			return rows[i].Count > rows[j].Count
		}
		return rows[i].Command < rows[j].Command
	})
	return rows
}

func sortedMapKeys(m map[string]bool) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func extractPatchPathsFromEvent(event asymptoteobserve.TraceEventV1) []string {
	var paths []string
	if event.Command != nil {
		cmd := event.Command.Command
		if isApplyPatchText(cmd) {
			paths = append(paths, parseApplyPatchPaths(cmd)...)
		}
	}
	if event.Tool != nil {
		if cmd := event.Tool.Command; isApplyPatchText(cmd) {
			paths = append(paths, parseApplyPatchPaths(cmd)...)
		}
		if strings.EqualFold(strings.TrimSpace(event.Tool.Name), "apply_patch") && event.Tool.Arguments != nil {
			paths = append(paths, parseApplyPatchFromArgs(event.Tool.Arguments)...)
		}
	}
	return paths
}

func isApplyPatchText(text string) bool {
	if !strings.Contains(text, "*** Begin Patch") {
		return false
	}
	trimmed := strings.TrimSpace(text)
	return strings.HasPrefix(trimmed, "*** Begin Patch") || strings.Contains(text, "tools.apply_patch")
}

func parseApplyPatchFromArgs(args interface{}) []string {
	switch v := args.(type) {
	case string:
		return parseApplyPatchPaths(v)
	case map[string]interface{}:
		var paths []string
		for _, key := range []string{"patch", "input", "diff"} {
			if raw, ok := v[key].(string); ok {
				paths = append(paths, parseApplyPatchPaths(raw)...)
			}
		}
		return paths
	default:
		return nil
	}
}

func parseApplyPatchPaths(patch string) []string {
	if !strings.Contains(patch, "*** Begin Patch") {
		return nil
	}
	normalized := strings.ReplaceAll(patch, `\r\n`, "\n")
	normalized = strings.ReplaceAll(normalized, `\n`, "\n")
	var paths []string
	for _, line := range strings.Split(normalized, "\n") {
		line = strings.TrimSpace(line)
		for _, prefix := range []string{"*** Add File:", "*** Update File:", "*** Delete File:", "*** Move to:"} {
			if rest, ok := strings.CutPrefix(line, prefix); ok {
				if p := strings.TrimSpace(rest); p != "" {
					paths = append(paths, p)
				}
			}
		}
	}
	return paths
}
