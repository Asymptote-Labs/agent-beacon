package dashboard

import (
	"errors"
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/wazuh"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// RecordPhase is what a record ReadEvents lists says beyond its event: the action the phase is
// part of, the call it is part of or decides, how a call ended, and every capture path's report of
// it.
type RecordPhase struct {
	ActionID string `json:"action_id,omitempty"`
	Kind     string `json:"kind,omitempty"`
	// CallKey names, within the session, the tool call the phase is part of or the approval decides
	// (asymptoteobserve.PhaseCallKey): a denial and the call it blocked share it.
	CallKey string `json:"call_key,omitempty"`
	// Outcome is how a tool call ended (asymptoteobserve.Outcome), empty for anything else.
	Outcome string `json:"outcome,omitempty"`
	// Reports are the phase's reports in the order they were written; the first is the record's
	// own line.
	Reports []PhaseReport `json:"reports"`
}

// PhaseReport is one report of a phase: its line's record ID and what the line says of itself.
type PhaseReport struct {
	ID string `json:"id"`
	asymptoteobserve.ReportRef
}

// Methods are the capture paths that reported the phase, each once (asymptoteobserve.RefMethods).
func (p *RecordPhase) Methods() []string {
	return asymptoteobserve.RefMethods(p.refs())
}

// refs are the phase's reports as the action layer names them.
func (p *RecordPhase) refs() []asymptoteobserve.ReportRef {
	refs := make([]asymptoteobserve.ReportRef, len(p.Reports))
	for i, report := range p.Reports {
		refs[i] = report.ReportRef
	}
	return refs
}

// recordOutcome is how the call a record shows ended (asymptoteobserve.Outcome): its phase's, merged
// from every capture path's report, or for a single report read alone, what that report says. It is
// the one answer to whether a call failed that the summary, the review filter, the Wazuh level and
// the trace projection all read.
func recordOutcome(record EventRecord) string {
	if record.Phase != nil {
		return record.Phase.Outcome
	}
	return reportOutcome(record.Event)
}

// reportOutcome is how the call one report tells of ended, by that report alone.
func reportOutcome(event schema.Event) string {
	kind := ""
	if action := asymptoteobserve.LineAction(event); action.Valid() {
		kind = action.Kind
	}
	return asymptoteobserve.Outcome(kind, []schema.Event{event})
}

// ReadEvents reads the log's phases (asymptoteobserve.ProjectPhases): one record per line that
// starts a phase, under that line's ID and Line, with its Event merged from every capture
// path's report of the phase and Phase naming those reports. A text-less export of a prompt written
// before the hook's copy is listed with the hook's text, and a command with the hook's exit code
// beside the export's duration.
//
// A filter matches the merged event, so a phase is counted and listed once with what every path
// said of it. q matches when the merged event or any one report matches it: a term only one
// path's line holds still finds the phase.
//
// It goes over one read of the log (openLogRead) twice and holds none of it: the first pass finds
// where each phase's last report is, and the second merges each phase there, lists it or not, and
// lets its reports go. Beyond the view the dashboard caches, a page of fifty events holds a key per
// phase, the phases still open and the page, on a large log as on a small one.
func ReadEvents(path string, query EventQuery) (EventResult, error) {
	query, err := resolveSessionState(path, query)
	if err != nil {
		return EventResult{}, err
	}
	logRead, err := openLogRead(path)
	if err != nil {
		return EventResult{}, err
	}
	defer logRead.close()
	scoped := func(fn func(EventRecord)) (int, error) {
		return logRead.each(func(record EventRecord) error {
			if inPhaseScope(record, query) {
				fn(record)
			}
			return nil
		})
	}
	var last []int
	assigner := asymptoteobserve.NewPhaseAssigner()
	read := 0
	if _, err := scoped(func(record EventRecord) {
		if n, _ := assigner.Add(record.Event); n == len(last) {
			last = append(last, read)
		} else {
			last[n] = read
		}
		read++
	}); err != nil {
		return EventResult{}, err
	}
	list := newPhaseList(query)
	open := map[int]*openPhase{}
	assigner = asymptoteobserve.NewPhaseAssigner()
	seen := 0
	list.result.MalformedLines, err = scoped(func(record EventRecord) {
		n, first := assigner.Add(record.Event)
		if first != nil {
			open[n] = &openPhase{view: *first, reports: []EventRecord{record}}
		} else {
			phase := open[n]
			phase.view.Reports = append(phase.view.Reports, record.Event)
			phase.reports = append(phase.reports, record)
		}
		if last[n] == seen {
			phase := open[n]
			delete(open, n)
			phase.view.Merge()
			ids := make([]string, len(phase.reports))
			for k, report := range phase.reports {
				ids[k] = report.ID
			}
			list.add(phaseRecord(phase.reports[0], phase.view, ids), phase.reports)
		}
		seen++
	})
	if err != nil {
		return EventResult{}, err
	}
	return list.done(), nil
}

// openPhase is a phase ReadEvents has read the first report of and not yet the last.
type openPhase struct {
	view    asymptoteobserve.PhaseView
	reports []EventRecord
}

// readPhases is ReadEvents, and every report of the phases it read, in the order they were
// written: what reads each report rather than each phase (token usage, the rules) takes these.
func readPhases(path string, query EventQuery) (EventResult, []EventRecord, error) {
	query, err := resolveSessionState(path, query)
	if err != nil {
		return EventResult{}, nil, err
	}
	list := newPhaseList(query)
	var records []EventRecord
	list.result.MalformedLines, err = scanRecords(path, func(record EventRecord) error {
		if inPhaseScope(record, query) {
			records = append(records, record)
		}
		return nil
	})
	if err != nil {
		return EventResult{}, nil, err
	}
	eachPhase(records, func(record EventRecord, indexes []int) {
		reports := make([]EventRecord, len(indexes))
		for k, i := range indexes {
			reports[k] = records[i]
		}
		list.add(record, reports)
	})
	return list.done(), records, nil
}

// inPhaseScope reports whether record can be a report of a phase query matches. Every report of a
// phase shares its session and its runtime, so a line outside the queried ones belongs to no phase
// the query can match, and is left out before grouping.
func inPhaseScope(record EventRecord, query EventQuery) bool {
	if query.Session != "" && (record.Event.Session == nil || !containsFold(record.Event.Session.ID, query.Session)) {
		return false
	}
	return query.Harness == "" || strings.EqualFold(asymptoteobserve.EventHarness(&record.Event), asymptoteobserve.NormalizeHarnessName(query.Harness))
}

// phaseList is a query's result as phases are added to it: every match counted, the newest up to
// the limit kept (all of them with NoLimit).
type phaseList struct {
	result   EventResult
	query    EventQuery
	filters  EventQuery
	freeText string
}

func newPhaseList(query EventQuery) *phaseList {
	filters := query
	filters.Q = ""
	return &phaseList{
		result:   EventResult{Limit: normalizeLimit(query.Limit), Query: strings.TrimSpace(query.Q), Filters: activeFilters(query)},
		query:    query,
		filters:  filters,
		freeText: query.Q,
	}
}

// add counts and keeps record, a phase as ReadEvents lists it (phaseRecord), when the query
// matches it or, for q, any one of its reports, the phase's records in log order.
func (l *phaseList) add(record EventRecord, reports []EventRecord) {
	if !matchesQuery(record, l.filters) || (l.freeText != "" && !phaseMatchesFreeText(record, reports, l.freeText)) {
		return
	}
	l.result.TotalMatched++
	if l.query.NoLimit {
		l.result.Events = append(l.result.Events, record)
	} else {
		l.result.Events = insertEventRecord(l.result.Events, record, l.result.Limit)
	}
}

// done is the result, newest first.
func (l *phaseList) done() EventResult {
	sortNewestFirst(l.result.Events)
	l.result.Returned = len(l.result.Events)
	l.result.Truncated = l.result.TotalMatched > len(l.result.Events)
	return l.result
}

// eachPhase projects records, reports in the order they were written, into phases
// (asymptoteobserve.ProjectPhases) and gives fn each phase as ReadEvents lists it (phaseRecord),
// with the positions of its reports among records.
func eachPhase(records []EventRecord, fn func(phase EventRecord, reports []int)) {
	events := make([]schema.Event, len(records))
	for i := range records {
		events[i] = records[i].Event
	}
	for _, view := range asymptoteobserve.ProjectPhases(events) {
		ids := make([]string, len(view.Indexes))
		for k, i := range view.Indexes {
			ids[k] = records[i].ID
		}
		fn(phaseRecord(records[view.Indexes[0]], view, ids), view.Indexes)
	}
}

// phaseRecord is a phase as ReadEvents lists it: head, the record of its first report, with its
// event merged from every report (view) and Phase naming each report under its record ID (ids;
// one the reader does not know is empty). The history store builds its phases with it too.
func phaseRecord(head EventRecord, view asymptoteobserve.PhaseView, ids []string) EventRecord {
	head.Event = view.Event
	head.Parsed, _ = asymptoteobserve.ParseTimestamp(view.Event.Timestamp)
	head.WazuhLevel = wazuh.Level(view.Event.Event.Action, view.Outcome == asymptoteobserve.OutcomeFailed)
	phase := &RecordPhase{ActionID: view.ActionID, Kind: view.Kind, CallKey: view.CallKey, Outcome: view.Outcome, Reports: make([]PhaseReport, len(view.Reports))}
	for k, report := range view.Reports {
		phase.Reports[k].ReportRef = asymptoteobserve.RefOf(report)
		if k < len(ids) {
			phase.Reports[k].ID = ids[k]
		}
	}
	head.Phase = phase
	return head
}

// phaseMatchesFreeText reports whether q matches the merged record or any one report of its phase.
func phaseMatchesFreeText(merged EventRecord, reports []EventRecord, q string) bool {
	if matchesFreeText(merged, q) {
		return true
	}
	for _, report := range reports {
		if matchesFreeText(report, q) {
			return true
		}
	}
	return false
}

// FindPhase returns the phase a report belongs to, by the report's record ID (line-12,
// archive-1-line-4) or the event.id of any of its reports. It finds the report first -- a record ID
// by its line, an event.id by the first record that carries it -- and reads only that report's
// session, or its runtime's lines when it has none; an ID no report carries is not found without
// reading any phase.
func FindPhase(path, id string) (EventRecord, bool, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return EventRecord{}, false, nil
	}
	report, ok, err := FindEvent(path, id)
	if err != nil {
		return EventRecord{}, false, err
	}
	if !ok {
		report, ok, err = findReportByEventID(path, id)
		if err != nil || !ok {
			return EventRecord{}, false, err
		}
	}
	query := EventQuery{NoLimit: true}
	if report.Event.Session != nil && report.Event.Session.ID != "" {
		query.Session = report.Event.Session.ID
	} else {
		query.Harness = report.Event.Harness.Name
	}
	result, err := ReadEvents(path, query)
	if err != nil {
		return EventRecord{}, false, err
	}
	for _, record := range result.Events {
		for _, report := range record.Phase.Reports {
			if report.ID == id || report.EventID == id {
				return record, true, nil
			}
		}
	}
	return EventRecord{}, false, nil
}

// errScanDone stops a scan that has found what it was after.
var errScanDone = errors.New("scan done")

// findReportByEventID is the first report whose event.id is id.
func findReportByEventID(path, id string) (EventRecord, bool, error) {
	var found EventRecord
	_, err := scanRecords(path, func(record EventRecord) error {
		if record.Event.Event.ID != id {
			return nil
		}
		found = record
		return errScanDone
	})
	if err != nil && !errors.Is(err, errScanDone) {
		return EventRecord{}, false, err
	}
	return found, found.ID != "", nil
}
