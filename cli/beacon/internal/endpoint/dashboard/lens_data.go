package dashboard

import (
	"encoding/json"
	"errors"
	"sort"
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/detect"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/tokens"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/version"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/threatrules"
)

type LensDataV1 = asymptoteobserve.LensDataV1

// lensDataEventBudget bounds the encoded size of the events a lens receives. The data crosses into
// the frame in one structured-clone message and a lens builds its view from all of it at once, so
// a trace past this size is cut to a prefix and marked truncated rather than handed over whole.
const lensDataEventBudget = 12 << 20

// LensDataOptions selects the rules the findings are computed with, the same way `beacon scan`
// does. The zero value scans with the user's active rules.
type LensDataOptions struct {
	UserMode bool
	RulesDir string
}

// BuildLensData assembles what window.beacon.getTrace() resolves with for one trace: the trace
// bundle the trace view reads, the threat-rule findings over the trace's own events, and whether
// its runtime reports token usage at all. ok is false when no trace has that ID.
//
// The bundle comes from ShowTrace, so it answers from the opted-in history exactly when the trace
// view does. Findings and token coverage are computed from the trace's events in the live JSONL,
// because the rules engine evaluates whole endpoint events and the history keeps only projected
// ones; a trace whose lines were rotated away keeps its bundle and loses only those two. Every
// report is read: rules judge each phase of the trace once, merged from every path's report of it,
// and token usage needs them all (lensDataFromShow).
func BuildLensData(logPath, traceID string, opts LensDataOptions) (LensDataV1, bool, error) {
	show, ok, err := ShowTrace(logPath, traceID, TraceQuery{EventQuery: EventQuery{NoLimit: true}})
	if err != nil || !ok {
		return LensDataV1{}, ok, err
	}
	// The trace's events are the phases whose merged event projects to it (readTraceAggregates):
	// every capture path's report of such a phase is the trace's, whatever trace that path names
	// (an OTLP export names its own), and a report of a phase the trace does not list stays out.
	result, all, err := readPhases(logPath, EventQuery{NoLimit: true})
	if err != nil {
		return LensDataV1{}, false, err
	}
	inTrace := map[string]bool{}
	for _, phase := range result.Events {
		if asymptoteobserve.TraceProjectionID(phase.Event) != traceID {
			continue
		}
		for _, report := range phase.Phase.Reports {
			inTrace[report.ID] = true
		}
	}
	records := make([]EventRecord, 0, len(inTrace))
	for _, report := range all {
		if inTrace[report.ID] {
			records = append(records, report)
		}
	}
	return lensDataFromShow(show, records, opts), true, nil
}

// BuildSessionLensData is BuildLensData for the dashboard's session page, which shows every event
// whose session ID is exactly session. A session is not always one trace: a runtime's hook
// events project to its session while its OTLP spans project to their own trace IDs. So this
// projects the same events the session page lists -- its phases, each merged from every capture
// path's report -- with the trace projection code, into one bundle identified like a session
// trace. It reads the live JSONL, as the session page does.
func BuildSessionLensData(logPath, session string, opts LensDataOptions) (LensDataV1, bool, error) {
	show, records, ok, err := sessionShow(logPath, session)
	if err != nil || !ok {
		return LensDataV1{}, ok, err
	}
	return lensDataFromShow(show, records, opts), true, nil
}

// sessionShow projects the events the session page lists for session, with the trace projection
// code, into one trace identified like a session trace, and returns them with the endpoint events
// behind it: every report, in the order they were written. ok is false when no event has that
// session ID.
func sessionShow(logPath, session string) (TraceShowResultV1, []EventRecord, bool, error) {
	result, all, err := readPhases(logPath, EventQuery{Session: session, NoLimit: true})
	if err != nil {
		return TraceShowResultV1{}, nil, false, err
	}
	records := make([]EventRecord, 0, len(result.Events))
	for _, record := range result.Events {
		if sessionID(record.Event) == session {
			records = append(records, record)
		}
	}
	if len(records) == 0 {
		return TraceShowResultV1{}, nil, false, nil
	}
	SortRecordsAppendOrder(records)
	reports := make([]EventRecord, 0, len(all))
	for _, report := range all {
		if sessionID(report.Event) == session {
			reports = append(reports, report)
		}
	}

	var fold *traceFold
	for _, record := range records {
		if fold == nil {
			fold = newTraceFold(asymptoteobserve.SessionTraceID(asymptoteobserve.EventHarness(&record.Event), session), record.Event)
		}
		fold.add(record.Event, traceEventFromRecord(record, 0))
	}
	events := fold.builder.Events()
	total := len(events)
	show := TraceShowResultV1{
		Trace:  fold.summary(),
		Events: events,
		Spans:  asymptoteobserve.TraceSpans(events),
		Range:  TraceRangeV1{TotalEvents: total, ReturnedEvents: total, Offset: 1, Limit: total},
	}
	return show, reports, true, nil
}

// lensDataFromShow finishes lens data from a projected trace and the endpoint events behind it:
// every report, a repeat marked. Rules judge each phase once, merged from every path's report of
// it, as every scan does (detect.Scan); token usage reads them all, since it settles one request's
// usage across capture paths. The trace's summary carries the same token total the lens's
// token_usage does.
func lensDataFromShow(show TraceShowResultV1, records []EventRecord, opts LensDataOptions) LensDataV1 {
	data := LensDataV1{
		APIVersion: asymptoteobserve.LensAPIVersion,
		Trace:      TraceBundleFromShow(show, version.Version),
	}
	data.Truncated = fitLensEvents(&data.Trace, lensDataEventBudget)
	// Findings and coverage are each optional in the contract. A rule pack that fails to load
	// leaves Findings nil -- "not scanned" -- instead of failing the whole lens, since every other
	// part of the data is still right.
	if findings, err := lensFindings(records, opts); err == nil {
		data.Findings = findings
	}
	written := make([]schema.Event, len(records))
	for i, record := range records {
		written[i] = record.Event
	}
	raw := tokenInput(written)
	data.TokenCoverage = lensTokenCoverage(raw, show.Trace.Harness.Name)
	data.TokenUsage = lensTokenUsage(raw)
	// The summary's total is the trace's (TraceTokenUsage), here counted again from the lines the
	// lens reads so the two agree. A trace whose lines have rotated out of the log keeps the total
	// the history counted from them.
	if data.TokenUsage != nil {
		data.Trace.Summary.TokenUsage = nil
		if data.TokenUsage.Totals != (TraceUsageV1{}) {
			totals := data.TokenUsage.Totals
			data.Trace.Summary.TokenUsage = &totals
		}
	}
	return data
}

// tokenInput is reports, in the order they were written, as every token count reads them: in the
// order they happened (asymptoteobserve.OrderKey, the order SortRecordsAppendOrder gives), which
// the cumulative handling relies on. reports is not reordered.
func tokenInput(reports []schema.Event) []schema.Event {
	keys := make([]asymptoteobserve.OrderKey, len(reports))
	for i, report := range reports {
		keys[i] = asymptoteobserve.NewOrderKey(report.Timestamp, report.Sequence, int64(i))
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i].Compare(keys[j]) < 0 })
	events := make([]schema.Event, len(keys))
	for i, key := range keys {
		events[i] = reports[key.Position]
	}
	return events
}

// TraceTokenUsage is the token total of a trace or session: its reports, given in the order they
// were written, counted as `beacon token-usage` counts them (tokens.Aggregate over tokenInput), nil
// when they report none. It is the one total a trace's summary carries -- the local trace, its
// history, its lens and its shared copy -- since adding each event's own usage would count a
// request reported on two channels, or a cumulative counter, more than once.
func TraceTokenUsage(reports []schema.Event) *TraceUsageV1 {
	if len(reports) == 0 {
		return nil
	}
	totals := lensUsage(tokens.Aggregate(tokenInput(reports), tokens.Options{}).Totals)
	if totals == (TraceUsageV1{}) {
		return nil
	}
	return &totals
}

// lensTokenUsage counts the trace's usage with the same aggregation `beacon token-usage` and the
// dashboard's token view use, so a lens's total matches theirs (TraceTokenUsage). raw is in the
// order the events happened (tokenInput).
func lensTokenUsage(raw []schema.Event) *asymptoteobserve.LensTokenUsageV1 {
	if len(raw) == 0 {
		return nil
	}
	report := tokens.Aggregate(raw, tokens.Options{})
	out := &asymptoteobserve.LensTokenUsageV1{
		Totals:          lensUsage(report.Totals),
		EventsWithUsage: report.EventsWithUsage,
	}
	for _, group := range report.ByModel {
		out.ByModel = append(out.ByModel, asymptoteobserve.LensTokenModelV1{
			Model:  group.Key,
			Usage:  lensUsage(group.Usage),
			Events: group.Usage.Events,
		})
	}
	return out
}

func lensUsage(u tokens.Usage) TraceUsageV1 {
	return TraceUsageV1{
		InputTokens:                u.InputTokens,
		OutputTokens:               u.OutputTokens,
		CacheReadInputTokens:       u.CacheReadInputTokens,
		CacheCreationInputTokens:   u.CacheCreationInputTokens,
		CacheCreation1hInputTokens: u.CacheCreation1hInputTokens,
		ReasoningOutputTokens:      u.ReasoningOutputTokens,
		CostUSD:                    u.CostUSD,
	}
}

// fitLensEvents keeps the longest prefix of the bundle's events that encodes within budget, and
// reports whether it dropped any. Spans that only cover dropped events are kept: they are small,
// and a lens resolves span event IDs leniently because truncation already allows a miss.
func fitLensEvents(bundle *asymptoteobserve.TraceBundleV1, budget int) bool {
	used := 0
	for i, event := range bundle.Events {
		encoded, err := json.Marshal(event)
		if err != nil {
			continue
		}
		used += len(encoded) + 1
		if used > budget {
			bundle.Events = bundle.Events[:i]
			if bundle.Range != nil {
				bundle.Range.ReturnedEvents = i
				bundle.Range.Limit = i
			}
			return true
		}
	}
	return false
}

// lensFindings runs the active rules over the trace's reports. Any error, including no active rules
// (*detect.NoRulesError), leaves the caller's Findings nil: "not scanned".
func lensFindings(records []EventRecord, opts LensDataOptions) (*asymptoteobserve.LensFindingsV1, error) {
	if len(records) == 0 {
		// The trace is known only to the history: its lines have rotated out of the live log.
		// Scanning nothing would report a clean scan of a trace no rule ever saw.
		return nil, errors.New("no live events to scan")
	}
	report, err := detect.Scan(opts.UserMode, opts.RulesDir, func() ([]asymptoteobserve.Event, error) {
		events := make([]asymptoteobserve.Event, 0, len(records))
		for _, record := range records {
			event := record.Event
			// A finding's evidence cites trace.events[].id: a phase's first report's own ID, which
			// the trace lists, or, for a report without one, its record's. Only these scan copies
			// get the fallback; token aggregation and source logs keep raw IDs.
			if event.Event.ID == "" {
				event.Event.ID = record.ID
			}
			events = append(events, event)
		}
		return events, nil
	})
	if err != nil {
		return nil, err
	}

	taxonomy := make(map[string]map[string]string, len(report.Rules))
	for _, rule := range report.Rules {
		taxonomy[rule.Rule().ID] = threatrules.MergeTaxonomy(rule.Rule().Taxonomy, report.Frameworks, rule.Rule().ID)
	}
	items := make([]asymptoteobserve.LensFindingV1, 0, len(report.Findings))
	for _, f := range report.Findings {
		ids := make([]string, 0, len(f.Events))
		for _, event := range f.Events {
			if id := event.Event.ID; id != "" {
				ids = append(ids, id)
			}
		}
		items = append(items, asymptoteobserve.LensFindingV1{
			ID:        f.ID,
			RuleID:    f.RuleID,
			Title:     f.Title,
			Severity:  f.Severity,
			Posture:   string(f.Posture),
			Reason:    f.Reason,
			Taxonomy:  taxonomy[f.RuleID],
			EventIDs:  ids,
			ActionIDs: f.ActionIDs,
		})
	}
	var failed []string
	for _, f := range report.Failed {
		failed = append(failed, f.RuleID)
	}
	return &asymptoteobserve.LensFindingsV1{RulesEvaluated: len(report.Rules), Items: items, Skipped: detect.SkippedStrings(report.Skipped),
		Invalid: detect.InvalidStrings(report.Invalid), Failed: failed}, nil
}

// lensTokenCoverage is the trace's own line from the token coverage join, computed over just its
// events. The question a lens asks is about this run -- did it report usage, and should it have --
// so the installed-runtime half of the join, which answers "was the runtime used", is left out.
func lensTokenCoverage(raw []schema.Event, harness string) *asymptoteobserve.LensTokenCoverageV1 {
	want := asymptoteobserve.NormalizeHarnessName(strings.TrimSpace(harness))
	if want == "" || len(raw) == 0 {
		return nil
	}
	for _, line := range tokens.Coverage(raw, nil).Runtimes {
		if line.Harness == want {
			return &asymptoteobserve.LensTokenCoverageV1{
				Harness:     line.Harness,
				Status:      line.Status,
				Expectation: line.Expectation,
				Reason:      line.Reason,
			}
		}
	}
	return nil
}
