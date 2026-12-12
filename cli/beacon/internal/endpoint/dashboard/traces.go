package dashboard

import (
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/tokens"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

const TraceSchemaVersion = asymptoteobserve.TraceSchemaVersion

type TraceBundleV1 = asymptoteobserve.TraceBundleV1
type TraceProvenanceV1 = asymptoteobserve.TraceProvenanceV1
type TraceSummaryV1 = asymptoteobserve.TraceSummaryV1
type TraceHarnessV1 = asymptoteobserve.TraceHarnessV1
type TraceSessionV1 = asymptoteobserve.TraceSessionV1
type TraceIdentityV1 = asymptoteobserve.TraceIdentityV1
type TraceRepositoryV1 = asymptoteobserve.TraceRepositoryV1
type TraceNamespaceV1 = asymptoteobserve.TraceNamespaceV1
type TraceModelV1 = asymptoteobserve.TraceModelV1
type TraceRemoteV1 = asymptoteobserve.TraceRemoteV1
type TraceSharingV1 = asymptoteobserve.TraceSharingV1
type TraceActorV1 = asymptoteobserve.TraceActorV1
type TraceContentSummaryV1 = asymptoteobserve.TraceContentSummaryV1
type TraceEventV1 = asymptoteobserve.TraceEventV1
type TraceEventTraceV1 = asymptoteobserve.TraceEventTraceV1
type TraceContentV1 = asymptoteobserve.TraceContentV1
type TraceToolV1 = asymptoteobserve.TraceToolV1
type TraceCommandV1 = asymptoteobserve.TraceCommandV1
type TraceFileV1 = asymptoteobserve.TraceFileV1
type TraceMCPV1 = asymptoteobserve.TraceMCPV1
type TraceApprovalV1 = asymptoteobserve.TraceApprovalV1
type TracePolicyV1 = asymptoteobserve.TracePolicyV1
type TraceErrorV1 = asymptoteobserve.TraceErrorV1
type TraceUsageV1 = asymptoteobserve.TraceUsageV1
type TraceSpanV1 = asymptoteobserve.TraceSpanV1
type TraceRangeV1 = asymptoteobserve.TraceRangeV1
type TraceListResultV1 = asymptoteobserve.TraceListResultV1
type TraceSearchResultV1 = asymptoteobserve.TraceSearchResultV1
type TraceEventMatchV1 = asymptoteobserve.TraceEventMatchV1
type TraceShowResultV1 = asymptoteobserve.TraceShowResultV1

type TraceQuery struct {
	EventQuery
	Limit       int
	Page        int
	State       string
	Visibility  string
	EventTypes  []string
	ResultLevel string
	Offset      int
	AroundEvent int
	Before      int
	After       int
	// Set flags distinguish an explicitly requested zero from the default.
	BeforeSet bool
	AfterSet  bool
}

// traceAggregate is one projected trace as the JSONL scan answers from it: its finished summary
// and its events, built by asymptoteobserve.TraceBuilder, and every capture path's report of each
// event, by event number, which free text is matched against too (tracePhaseHaystack).
type traceAggregate struct {
	summary TraceSummaryV1
	events  []TraceEventV1
	reports map[int][]schema.Event
}

// eventMatches reports whether free text matches one of the trace's events: the phase it shows or
// any of the phase's reports.
func (agg *traceAggregate) eventMatches(event TraceEventV1, query string) bool {
	return matchesAllTerms(tracePhaseHaystack(event, agg.reports[event.Number]), query)
}

// traceFold is a trace being folded: asymptoteobserve.TraceBuilder, which projects the summary
// every reader shares, the local view's sharing staleness, which only local views show, and the
// trace's token total, counted from its reports once they are all read (TraceTokenUsage), with
// the live-capture starts it was counted under (liveCaptureStarts). The JSONL scan and the history
// fold both go through it, so they answer alike.
type traceFold struct {
	builder    *asymptoteobserve.TraceBuilder
	stale      traceStaleness
	tokens     *TraceUsageV1
	liveStarts map[string]int64
}

func newTraceFold(id string, first schema.Event) *traceFold {
	return &traceFold{builder: asymptoteobserve.NewTraceBuilder(id, first)}
}

// add numbers and keeps te, and folds event into the summary and the staleness. It returns te as
// numbered.
func (f *traceFold) add(event schema.Event, te TraceEventV1) TraceEventV1 {
	te = f.builder.Add(event, te)
	f.stale.observe(event, te.CallKey)
	return te
}

// fold folds event without keeping its projection, for the history, which stores events itself.
func (f *traceFold) fold(event schema.Event, te TraceEventV1) {
	f.builder.Fold(event, te)
	f.stale.observe(event, te.CallKey)
}

// summary is the finished summary with the sharing staleness and the token total applied. Neither
// changes the fold.
func (f *traceFold) summary() TraceSummaryV1 {
	summary := f.builder.Summary()
	f.stale.apply(&summary)
	summary.TokenUsage = f.tokens
	return summary
}

// traceAggregateState is what the history stores of a fold between catch-ups: the builder's state,
// the staleness, the token total and the live-capture starts it was counted under, in one JSON
// object.
type traceAggregateState struct {
	asymptoteobserve.TraceBuilderState
	traceStaleness
	TokenUsage *TraceUsageV1    `json:"token_usage,omitempty"`
	LiveStarts map[string]int64 `json:"live_starts,omitempty"`
}

func (f *traceFold) state() traceAggregateState {
	return traceAggregateState{TraceBuilderState: f.builder.State(), traceStaleness: f.stale, TokenUsage: f.tokens, LiveStarts: f.liveStarts}
}

// liveCaptureStarts is the earliest start of each live-capture key among reports
// (tokens.LiveCaptureKey), in Unix nanoseconds: with the reports that carry usage
// (tokens.CarriesUsage), all a token total depends on.
func liveCaptureStarts(reports []schema.Event) map[string]int64 {
	starts := map[string]int64{}
	for _, report := range reports {
		if key, ts, ok := tokens.LiveCaptureKey(report); ok {
			if known, seen := starts[key]; !seen || ts.UnixNano() < known {
				starts[key] = ts.UnixNano()
			}
		}
	}
	return starts
}

// countsTowardTokens reports whether a token total counts report: it carries usage
// (tokens.CarriesUsage) or starts a live-capture key (tokens.LiveCaptureKey). A total depends on
// those reports and on nothing else, so the total of only the reports this marks is the total of
// every report, and the history store recounts a trace from them alone.
func countsTowardTokens(report schema.Event) bool {
	if tokens.CarriesUsage(report) {
		return true
	}
	_, _, ok := tokens.LiveCaptureKey(report)
	return ok
}

// tokenTotalMoves reports whether adding reports to a trace whose total was counted under starts
// could change that total: one of them carries usage, or starts a live-capture key earlier than
// the trace's reports did. Any other report leaves it as it was.
func tokenTotalMoves(reports []schema.Event, starts map[string]int64) bool {
	for _, report := range reports {
		if tokens.CarriesUsage(report) {
			return true
		}
		if key, ts, ok := tokens.LiveCaptureKey(report); ok {
			if known, seen := starts[key]; !seen || ts.UnixNano() < known {
				return true
			}
		}
	}
	return false
}

// traceStaleness tells whether a shared trace is behind its session: lastActivity is the newest
// timestamp of an event the session itself produced, and lastShareRecord the newest point a
// session.shared record covered (its shared_through, else its timestamp); a shared trace whose
// session has activity after that is stale. share tells the share's own events (a share made from
// inside the session) from activity.
type traceStaleness struct {
	LastActivity    string        `json:"last_activity,omitempty"`
	LastShareRecord string        `json:"last_share_record,omitempty"`
	Share           shareActivity `json:"share,omitempty"`
}

// observe folds in event, a phase's merged event, and the call the phase is part of (CallKey).
func (s *traceStaleness) observe(event schema.Event, call string) {
	if event.Event.Action == "session.shared" {
		// What the upload covered (shared_through, when the session was read for it), or the
		// record's own time for a record from before that field.
		s.LastShareRecord = laterTimestamp(s.LastShareRecord, asymptoteobserve.FirstNonEmpty(rawString(event.Raw, "shared_through"), event.Timestamp))
	}
	if s.Share.counts(event, call) {
		s.LastActivity = laterTimestamp(s.LastActivity, event.Timestamp)
	}
}

// apply marks a shared summary stale when the session has activity after what the share covered,
// and gives it the refresh command a reader can copy.
func (s traceStaleness) apply(summary *TraceSummaryV1) {
	if summary.Sharing.URL == "" {
		return
	}
	if s.stale() {
		summary.Sharing.State = "stale"
	}
	if summary.Session != nil {
		summary.Sharing.RefreshCommand = asymptoteobserve.ShareRefreshCommand(summary.Harness.Name, summary.Session.ID)
	}
}

// stale reports whether the session has activity after what its last share covered. The session
// page decides a shared session's state by it too (sharingOf), so a trace and its session
// are never shown in two states.
func (s traceStaleness) stale() bool {
	return s.LastShareRecord != "" && s.LastActivity != "" && laterTimestamp(s.LastShareRecord, s.LastActivity) != s.LastShareRecord
}

func laterTimestamp(a, b string) string {
	if b == "" {
		return a
	}
	if a == "" {
		return b
	}
	ta, errA := schema.ParseTimestamp(a)
	tb, errB := schema.ParseTimestamp(b)
	if errA != nil {
		return b
	}
	if errB != nil || !tb.After(ta) {
		return a
	}
	return b
}

// The local history, once the user has opted in to it, answers the same
// question the JSONL scan below answers, over a longer window: it keeps what
// rotation deletes. Any error -- no history, a query it does not support, an
// unreadable database -- falls back to the scan rather than failing the read.
// The two paths share one free-text matcher (matchesAllTerms), one pair of
// haystacks and one event projection so the fallback cannot change the answer.
func ReadTraceList(path string, query TraceQuery) (TraceListResultV1, error) {
	if result, err := historyList(path, query); err == nil {
		return result, nil
	}
	traces, err := readTraceAggregates(path, withoutFreeText(query.EventQuery))
	if err != nil {
		return TraceListResultV1{}, err
	}
	filtered := filterTraceSummaries(traces, query)
	if needle := strings.TrimSpace(query.Q); needle != "" {
		matched := make([]TraceSummaryV1, 0, len(filtered))
		for _, summary := range filtered {
			if traceAggregateMatches(traces[summary.ID], needle) {
				matched = append(matched, summary)
			}
		}
		filtered = matched
	}
	sortTraceSummaries(filtered)
	limit := normalizeLimit(query.Limit)
	page := query.Page
	if page <= 0 {
		page = 1
	}
	// Clamp before multiplying: a valid positive page can overflow an int.
	start := len(filtered)
	if page-1 <= len(filtered)/limit {
		start = (page - 1) * limit
	}
	end := start + limit
	if end > len(filtered) {
		end = len(filtered)
	}
	return TraceListResultV1{
		Traces:       filtered[start:end],
		TotalMatched: len(filtered),
		Returned:     end - start,
		Limit:        limit,
		Page:         page,
		Truncated:    end < len(filtered),
		Filters:      activeTraceFilters(query),
	}, nil
}

// SearchTraces prefers the local store and falls back to scanning JSONL; see
// ReadTraceList on why a store error is not an error here.
func SearchTraces(path string, query TraceQuery) (TraceSearchResultV1, error) {
	if result, err := historySearch(path, query); err == nil {
		return result, nil
	}
	if query.ResultLevel == "" {
		query.ResultLevel = "trace"
	}
	limit := normalizeLimit(query.Limit)
	traces, err := readTraceAggregates(path, withoutFreeText(query.EventQuery))
	if err != nil {
		return TraceSearchResultV1{}, err
	}
	filtered := filterTraceSummaries(traces, query)
	sortTraceSummaries(filtered)
	needle := strings.TrimSpace(query.Q)
	resp := TraceSearchResultV1{ResultLevel: query.ResultLevel, Limit: limit, Filters: activeTraceFilters(query)}
	switch query.ResultLevel {
	case "event":
		for _, summary := range filtered {
			agg := traces[summary.ID]
			events := filterTraceEvents(agg.events, query.EventTypes)
			for _, event := range events {
				if needle != "" && !agg.eventMatches(event, needle) {
					continue
				}
				resp.TotalMatched++
				if len(resp.Events) < limit {
					resp.Events = append(resp.Events, TraceEventMatchV1{
						Trace:   agg.summary,
						Event:   event,
						Snippet: traceSnippet(event, needle),
						Score:   1,
					})
				}
			}
		}
	default:
		resp.ResultLevel = "trace"
		matched := make([]TraceSummaryV1, 0, len(filtered))
		for _, summary := range filtered {
			if needle == "" || traceSummaryMatches(summary, needle) {
				matched = append(matched, summary)
			}
		}
		sortTraceSummaries(matched)
		resp.TotalMatched = len(matched)
		if len(matched) > limit {
			resp.Traces = matched[:limit]
		} else {
			resp.Traces = matched
		}
	}
	if resp.ResultLevel == "event" {
		resp.Returned = len(resp.Events)
	} else {
		resp.Returned = len(resp.Traces)
	}
	return resp, nil
}

// ShowTrace prefers the local store and falls back to scanning JSONL; see
// ReadTraceList on why a store error is not an error here.
func ShowTrace(path, id string, query TraceQuery) (TraceShowResultV1, bool, error) {
	if result, ok, err := historyShow(path, id, query); err == nil {
		return result, ok, nil
	}
	traces, err := readTraceAggregates(path, withoutFreeText(query.EventQuery))
	if err != nil {
		return TraceShowResultV1{}, false, err
	}
	agg := traces[id]
	if agg == nil {
		return TraceShowResultV1{}, false, nil
	}
	events := filterTraceEvents(agg.events, query.EventTypes)
	total := len(events)
	offset, limit := traceShowRange(query, total, func(i int) int { return events[i].Number })
	end := offset - 1 + limit
	if end > total {
		end = total
	}
	if offset-1 > end {
		end = offset - 1
	}
	resp := TraceShowResultV1{
		Trace:  agg.summary,
		Events: append([]TraceEventV1(nil), events[offset-1:end]...),
		Spans:  asymptoteobserve.TraceSpans(events),
		Range: TraceRangeV1{
			TotalEvents:    total,
			ReturnedEvents: end - (offset - 1),
			Offset:         offset,
			Limit:          limit,
			AroundEvent:    query.AroundEvent,
		},
	}
	return resp, true, nil
}

// ShowSessionTurn reads the projected events of one turn (promptID) for a single session, gathered
// from every trace the session's events project to. A session captured over OTLP files its events
// under a provider trace id (asymptoteobserve.TraceProjectionID), not session:<harness>:<id>, so its
// reply and commands sit in traces that SessionTraceID does not name and reading one session-stamped
// trace would miss them. Scoping the log to the session (harness and id) and folding whatever traces
// that yields finds the turn wherever its events landed. The events are returned in time order, as a
// single turn reads. ok is false when the log holds no event of the session; it reads the JSONL
// directly, as blame's own scan does, so the two see the same log.
func ShowSessionTurn(path, harness, session, promptID string) (events []TraceEventV1, ok bool, err error) {
	result, all, err := readPhases(path, EventQuery{Session: session, Harness: harness, NoLimit: true})
	if err != nil {
		return nil, false, err
	}
	traces := traceAggregatesFromPhases(result.Events, all)
	if len(traces) == 0 {
		return nil, false, nil
	}
	for _, agg := range traces {
		for _, event := range agg.events {
			if event.PromptID == promptID {
				events = append(events, event)
			}
		}
	}
	sort.SliceStable(events, func(i, j int) bool {
		ti, _ := asymptoteobserve.ParseTimestamp(events[i].Timestamp)
		tj, _ := asymptoteobserve.ParseTimestamp(events[j].Timestamp)
		if !ti.Equal(tj) {
			return ti.Before(tj)
		}
		return events[i].Number < events[j].Number
	})
	return events, true, nil
}

func TraceBundleFromShow(show TraceShowResultV1, beaconVersion string) TraceBundleV1 {
	return TraceBundleV1{
		SchemaVersion: TraceSchemaVersion,
		ID:            show.Trace.ID,
		Summary:       show.Trace,
		Events:        show.Events,
		Spans:         show.Spans,
		Range:         &show.Range,
		Provenance: TraceProvenanceV1{
			Source:        "runtime_jsonl",
			GeneratedAt:   asymptoteobserve.FormatTimestamp(time.Now()),
			BeaconVersion: beaconVersion,
		},
	}
}

// readTraceAggregates folds the log's phases (readPhases) into their traces. A phase belongs to
// the trace its merged event projects to: the session's, when any capture path's report of it
// names one. Each trace's token total is counted from every report of its phases
// (TraceTokenUsage).
func readTraceAggregates(path string, query EventQuery) (map[string]*traceAggregate, error) {
	query.NoLimit = true
	result, all, err := readPhases(path, query)
	if err != nil {
		return nil, err
	}
	traces := traceAggregatesFromPhases(result.Events, all)
	if len(traces) == 0 || !traceQueryFiltersSharing(query) {
		return traces, nil
	}

	// Event filters select traces and shape their summaries, but sharing is trace-level
	// bookkeeping. Fold the complete timeline separately and copy only its sharing result so
	// an older session.shared record (or activity outside the selected window) is not lost.
	full, fullReports, err := readPhases(path, EventQuery{NoLimit: true})
	if err != nil {
		return nil, err
	}
	selected := full.Events[:0]
	for _, record := range full.Events {
		if _, ok := traces[asymptoteobserve.TraceProjectionID(record.Event)]; ok {
			selected = append(selected, record)
		}
	}
	fullTraces := traceAggregatesFromPhases(selected, fullReports)
	for id, trace := range traces {
		if complete := fullTraces[id]; complete != nil {
			trace.summary.Sharing = complete.summary.Sharing
		}
	}
	return traces, nil
}

func traceQueryFiltersSharing(query EventQuery) bool {
	return len(activeFilters(query)) != 0
}

// traceAggregatesFromPhases folds phases (readPhases' merged records) into their traces, each
// event with the reports of its phase, read from all (every report readPhases read).
func traceAggregatesFromPhases(phases, all []EventRecord) map[string]*traceAggregate {
	SortRecordsAppendOrder(phases)
	byID := make(map[string]int, len(all))
	for i, report := range all {
		byID[report.ID] = i
	}
	folds := map[string]*traceFold{}
	reports := map[string]map[int][]schema.Event{}
	// Each trace's reports, as positions in all: the order they were written.
	traceReports := map[string][]int{}
	for _, record := range phases {
		event := record.Event
		id := asymptoteobserve.TraceProjectionID(event)
		fold := folds[id]
		if fold == nil {
			fold = newTraceFold(id, event)
			folds[id] = fold
			reports[id] = map[int][]schema.Event{}
		}
		phase := make([]schema.Event, len(record.Phase.Reports))
		for k, report := range record.Phase.Reports {
			phase[k] = all[byID[report.ID]].Event
			traceReports[id] = append(traceReports[id], byID[report.ID])
		}
		te := fold.add(event, traceEventFromRecord(record, 0))
		reports[id][te.Number] = phase
	}
	traces := make(map[string]*traceAggregate, len(folds))
	for id, fold := range folds {
		positions := traceReports[id]
		sort.Ints(positions)
		written := make([]schema.Event, len(positions))
		for i, position := range positions {
			written[i] = all[position].Event
		}
		fold.tokens = TraceTokenUsage(written)
		traces[id] = &traceAggregate{summary: fold.summary(), events: fold.builder.Events(), reports: reports[id]}
	}
	return traces
}

// traceEventFromRecord is the trace projection of a phase ReadEvents lists: the line's ID names an
// event that carries no event.id, and every report merged into the phase says how its call ended
// among them and which call it is.
func traceEventFromRecord(record EventRecord, number int) TraceEventV1 {
	te := asymptoteobserve.TraceEventFromEvent(record.Event, record.ID, number)
	if record.Phase != nil {
		te.SetPhaseOf(asymptoteobserve.TracePhase{Outcome: record.Phase.Outcome, Reports: record.Phase.refs(), CallKey: record.Phase.CallKey})
	}
	return te
}

// RetainedOutputText is asymptoteobserve.RetainedOutputText, for readers that reach it through
// the dashboard, such as the handoff brief.
func RetainedOutputText(genAI *schema.GenAIInfo, partType string) string {
	return asymptoteobserve.RetainedOutputText(genAI, partType)
}

// sharingStateMatches is the --state filter. "stale" is a kind of "shared" (published, with newer
// local activity), so asking for shared sessions includes stale ones and "stale" narrows to them.
// The history query (sharingCondition) applies the same rule.
func sharingStateMatches(state, want string) bool {
	if strings.EqualFold(want, "shared") {
		return strings.EqualFold(state, "shared") || strings.EqualFold(state, "stale")
	}
	return strings.EqualFold(state, want)
}

func filterTraceSummaries(traces map[string]*traceAggregate, query TraceQuery) []TraceSummaryV1 {
	out := make([]TraceSummaryV1, 0, len(traces))
	for _, agg := range traces {
		if query.State != "" && !sharingStateMatches(agg.summary.Sharing.State, query.State) {
			continue
		}
		if query.Visibility != "" && !strings.EqualFold(agg.summary.Sharing.Visibility, query.Visibility) {
			continue
		}
		out = append(out, agg.summary)
	}
	return out
}

// traceAggregateMatches keeps a trace whose summary or any of its events match
// the free-text query. Matching the summary alone would hide a trace whose only
// mention of the term is in a command, a path, or a message -- the events the
// list is built from but does not show.
func traceAggregateMatches(agg *traceAggregate, needle string) bool {
	if agg == nil {
		return false
	}
	if traceSummaryMatches(agg.summary, needle) {
		return true
	}
	for _, event := range agg.events {
		if agg.eventMatches(event, needle) {
			return true
		}
	}
	return false
}

func sortTraceSummaries(traces []TraceSummaryV1) {
	sort.SliceStable(traces, func(i, j int) bool {
		it, _ := schema.ParseTimestamp(traces[i].UpdatedAt)
		jt, _ := schema.ParseTimestamp(traces[j].UpdatedAt)
		if !it.Equal(jt) {
			return it.After(jt)
		}
		return traces[i].ID < traces[j].ID
	})
}

func filterTraceEvents(events []TraceEventV1, eventTypes []string) []TraceEventV1 {
	if len(eventTypes) == 0 {
		return events
	}
	allowed := traceEventTypeSet(eventTypes)
	out := make([]TraceEventV1, 0, len(events))
	for _, event := range events {
		if allowed[strings.ToLower(event.Type)] || allowed[traceEventTypeAlias(event.Type)] {
			out = append(out, event)
		}
	}
	return out
}

// traceShowRange keeps pagination in filtered coordinates, but around-event names
// an original event number. If that event is filtered out, its insertion point
// separates the matching events before and after it without adding an anchor slot.
func traceShowRange(query TraceQuery, total int, numberAt func(int) int) (int, int) {
	if query.AroundEvent <= 0 || len(query.EventTypes) == 0 {
		return traceRange(query, total)
	}
	before, after := aroundContext(query)
	anchor := sort.Search(total, func(i int) bool { return numberAt(i) >= query.AroundEvent })
	start := anchor - before
	if start < 0 {
		start = 0
	}
	end := anchor
	if anchor < total && numberAt(anchor) == query.AroundEvent {
		end++
	}
	if after > total-end {
		after = total - end
	}
	end += after
	return start + 1, end - start
}

// aroundContext is how many events --around-event shows on each side, 3 unless set.
func aroundContext(query TraceQuery) (before, after int) {
	before, after = query.Before, query.After
	if before < 0 || (before == 0 && !query.BeforeSet) {
		before = 3
	}
	if after < 0 || (after == 0 && !query.AfterSet) {
		after = 3
	}
	return before, after
}

func traceRange(query TraceQuery, total int) (int, int) {
	limit := normalizeLimit(query.Limit)
	offset := query.Offset
	if offset <= 0 {
		offset = 1
	}
	if query.NoLimit {
		// Lens data needs the whole trace in one read; the size budget is applied by its caller.
		limit = total
	}
	if query.AroundEvent > 0 {
		before, after := aroundContext(query)
		offset = query.AroundEvent - before
		if offset < 1 {
			offset = 1
		}
		// Count the events before the anchor from where the window starts, so one cut short at
		// the start of the trace does not run past --after at the other end.
		limit = min(query.AroundEvent-offset, total) + 1 + min(after, total)
	}
	if total == 0 {
		return 1, 0
	}
	if offset > total {
		offset = total + 1
		return offset, 0
	}
	if limit > total-offset+1 {
		limit = total - offset + 1
	}
	return offset, limit
}

// traceSummaryHaystack is the text a free-text query is matched against for one
// trace. The local store indexes this exact string, so the store and the JSONL
// fallback select the same traces from the same query.
//
// Fields are joined with a newline rather than concatenated: strings.Fields
// splits the query on whitespace, so no term can contain one, and no term can
// straddle two fields.
func traceSummaryHaystack(summary TraceSummaryV1) string {
	return strings.Join([]string{
		summary.ID,
		summary.Title,
		summary.Preview,
		summary.Harness.Name,
		summary.Harness.Version,
		valueOrEmpty(summary.Session, func(s *TraceSessionV1) string { return s.ID + " " + s.WorkingDirectory }),
		valueOrEmpty(summary.Repository, func(r *TraceRepositoryV1) string { return r.RemoteURL + " " + r.Branch + " " + r.Ref + " " + r.Path }),
		valueOrEmpty(summary.Namespace, func(n *TraceNamespaceV1) string { return n.ID + " " + n.Slug + " " + n.Name }),
		summary.Sharing.State,
		summary.Sharing.Visibility,
		summary.Sharing.URL,
	}, "\n")
}

func traceSummaryMatches(summary TraceSummaryV1, query string) bool {
	return matchesAllTerms(traceSummaryHaystack(summary), query)
}

// traceEventHaystack is the per-event counterpart to traceSummaryHaystack, and
// is indexed by the local store for the same reason.
func traceEventHaystack(event TraceEventV1) string {
	return strings.Join(traceEventHayFields(event), "\n")
}

func traceEventHayFields(event TraceEventV1) []string {
	return []string{
		event.ID,
		event.Type,
		event.Action,
		event.Category,
		event.Actor,
		event.Title,
		event.Summary,
		event.Model,
		valueOrEmpty(event.Content, func(c *TraceContentV1) string { return c.Text + " " + c.Hash }),
		valueOrEmpty(event.Tool, func(t *TraceToolV1) string {
			return t.Name + " " + t.Command + " " + t.Path + " " + fmt.Sprint(t.Arguments) + " " + fmt.Sprint(t.Result)
		}),
		valueOrEmpty(event.Command, func(c *TraceCommandV1) string {
			return c.Command + " " + valueOrEmpty(c.Output, func(o *TraceContentV1) string { return o.Text })
		}),
		valueOrEmpty(event.File, func(f *TraceFileV1) string {
			return f.Path + " " + f.Operation + " " + f.Language + " " + f.DiffHash + " " + valueOrEmpty(f.Diff, func(d *TraceContentV1) string { return d.Text })
		}),
		valueOrEmpty(event.MCP, func(m *TraceMCPV1) string { return m.Server + " " + m.Tool + " " + m.Method + " " + m.ResourceURI }),
		valueOrEmpty(event.Approval, func(a *TraceApprovalV1) string { return a.Decision + " " + a.Reason }),
		valueOrEmpty(event.Policy, func(p *TracePolicyV1) string {
			return p.ID + " " + p.Name + " " + p.Decision + " " + p.Enforcement + " " + p.Reason
		}),
		valueOrEmpty(event.Error, func(e *TraceErrorV1) string { return e.Type }),
	}
}

// tracePhaseHaystack is the text free text is matched against for one event of a trace, which the
// local store indexes: the event's own haystack, then each field of a capture path's report of it
// (reports, in the order they were written) the haystack does not already hold, so a term only
// one path's line carries still finds the event. A report is projected under its own event.id, so
// its text does not change when its file rotates.
func tracePhaseHaystack(event TraceEventV1, reports []schema.Event) string {
	fields := traceEventHayFields(event)
	seen := make(map[string]bool, len(fields))
	for _, field := range fields {
		seen[field] = true
	}
	for _, report := range reports {
		for _, field := range traceEventHayFields(asymptoteobserve.TraceEventFromEvent(report, report.Event.ID, 0)) {
			if strings.TrimSpace(field) == "" || seen[field] {
				continue
			}
			seen[field] = true
			fields = append(fields, field)
		}
	}
	return strings.Join(fields, "\n")
}

// matchesAllTerms reports whether every whitespace-separated term in query is a
// case-insensitive substring of haystack. This is the one free-text matcher
// Beacon's trace queries use; the store must not reinterpret a query as
// anything else, or the same search would return different hits depending on
// whether the index happened to be readable.
func matchesAllTerms(haystack, query string) bool {
	haystack = strings.ToLower(haystack)
	for _, term := range strings.Fields(strings.ToLower(query)) {
		if !strings.Contains(haystack, term) {
			return false
		}
	}
	return true
}

func traceSnippet(event TraceEventV1, query string) string {
	candidates := []string{event.Summary, event.Title}
	if event.Content != nil {
		candidates = append([]string{event.Content.Text}, candidates...)
	}
	for _, candidate := range candidates {
		if strings.TrimSpace(candidate) == "" {
			continue
		}
		if query == "" || strings.Contains(strings.ToLower(candidate), strings.ToLower(strings.Fields(query)[0])) {
			return asymptoteobserve.TruncateUTF8(strings.TrimSpace(candidate), 240)
		}
	}
	return ""
}

func activeTraceFilters(query TraceQuery) map[string]string {
	filters := activeFilters(query.EventQuery)
	if filters == nil {
		filters = map[string]string{}
	}
	add := func(key, value string) {
		if strings.TrimSpace(value) != "" {
			filters[key] = strings.TrimSpace(value)
		}
	}
	add("state", query.State)
	add("visibility", query.Visibility)
	add("result_level", query.ResultLevel)
	if len(query.EventTypes) > 0 {
		filters["event_type"] = strings.Join(query.EventTypes, ",")
	}
	if len(filters) == 0 {
		return nil
	}
	return filters
}

func ParseTraceQuery(r *http.Request, fallbackLimit int) TraceQuery {
	q := r.URL.Query()
	query := TraceQuery{
		EventQuery:  parseQuery(r, fallbackLimit),
		State:       q.Get("state"),
		Visibility:  q.Get("visibility"),
		ResultLevel: q.Get("result_level"),
		EventTypes:  splitCSV(q.Get("event_type")),
	}
	query.Limit = query.EventQuery.Limit
	query.Page, _ = strconv.Atoi(q.Get("page"))
	query.Offset, _ = strconv.Atoi(q.Get("offset"))
	query.AroundEvent, _ = strconv.Atoi(q.Get("around_event"))
	if before, err := strconv.Atoi(q.Get("before")); err == nil {
		query.Before, query.BeforeSet = before, true
	}
	if after, err := strconv.Atoi(q.Get("after")); err == nil {
		query.After, query.AfterSet = after, true
	}
	return query
}

func withoutFreeText(query EventQuery) EventQuery {
	query.Q = ""
	return query
}

func splitCSV(value string) []string {
	var out []string
	for _, item := range strings.Split(value, ",") {
		if trimmed := strings.TrimSpace(item); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func sortedKeys(values map[string]bool) []string {
	out := make([]string, 0, len(values))
	for value := range values {
		if value != "" {
			out = append(out, value)
		}
	}
	sort.Strings(out)
	return out
}

func valueOrEmpty[T any](value *T, render func(*T) string) string {
	if value == nil {
		return ""
	}
	return render(value)
}

// LastAgentMessages is the text of the newest agent message in each trace among the events query
// matches, keyed by trace ID as the trace list names traces. It keeps one message per trace, never
// the events themselves.
func LastAgentMessages(path string, query EventQuery) (map[string]string, error) {
	query, err := resolveSessionState(path, query)
	if err != nil {
		return nil, err
	}
	type message struct {
		record EventRecord
		text   string
	}
	newest := map[string]message{}
	_, err = scanRecords(path, func(record EventRecord) error {
		if !matchesQuery(record, query) || asymptoteobserve.TraceEventType(record.Event) != "agent_message" {
			return nil
		}
		id := asymptoteobserve.TraceProjectionID(record.Event)
		if previous, ok := newest[id]; ok && !recordBefore(previous.record, record) {
			return nil
		}
		content := traceEventFromRecord(record, 0).Content
		if content == nil || strings.TrimSpace(content.Text) == "" {
			return nil
		}
		newest[id] = message{record: EventRecord{ID: record.ID, Parsed: record.Parsed, Event: schema.Event{Sequence: record.Event.Sequence}}, text: content.Text}
		return nil
	})
	if err != nil {
		return nil, err
	}
	messages := make(map[string]string, len(newest))
	for id, m := range newest {
		messages[id] = m.text
	}
	return messages, nil
}
