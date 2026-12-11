package dashboard

import (
	"errors"
	"sort"
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// RecordPhase is what a record ReadEvents lists says beyond its event: the action the phase is
// part of, how a call ended, and every capture path's report of it.
type RecordPhase struct {
	ActionID string `json:"action_id,omitempty"`
	Kind     string `json:"kind,omitempty"`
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

// Methods are the capture paths that reported the phase, each once (asymptoteobserve.CanonicalMethods).
func (p *RecordPhase) Methods() []string {
	methods := make([]string, len(p.Reports))
	for i, report := range p.Reports {
		methods[i] = report.CollectionMethod
	}
	return asymptoteobserve.CanonicalMethods(methods)
}

// refs are the phase's reports as the action layer names them.
func (p *RecordPhase) refs() []asymptoteobserve.ReportRef {
	refs := make([]asymptoteobserve.ReportRef, len(p.Reports))
	for i, report := range p.Reports {
		refs[i] = report.ReportRef
	}
	return refs
}

// ReadEvents reads the log's phases (asymptoteobserve.ProjectPhases): one record per line a
// RepeatFilter keeps, under that line's ID, Line and Raw, with its Event merged from every capture
// path's report of the phase and Phase naming those reports. A text-less export of a prompt written
// before the hook's copy is listed with the hook's text, and a command with the hook's exit code
// beside the export's duration.
//
// A filter matches the merged event, so a phase is counted and listed once with what every path
// said of it. q matches when the merged event or any one report matches it: a term only one
// path's line holds still finds the phase.
//
// It reads the log twice and never holds it: the first read finds where each phase's last report
// is, and the second merges each phase there, lists it or not, and lets its reports go. What it
// holds is a key per phase, the phases still open, and the page -- a dashboard poll or an activity
// search of fifty events costs as much memory on a large log as on a small one. A line appended
// between the two reads is left for the next one.
func ReadEvents(path string, query EventQuery) (EventResult, error) {
	query, err := resolveSessionState(path, query)
	if err != nil {
		return EventResult{}, err
	}
	var last []int
	assigner := asymptoteobserve.NewPhaseAssigner()
	read := 0
	err = scanRecords(path, false, nil, func(record EventRecord, _ []byte) error {
		if !inPhaseScope(record, query) {
			return nil
		}
		if n, _ := assigner.Add(record.Event); n == len(last) {
			last = append(last, read)
		} else {
			last[n] = read
		}
		read++
		return nil
	})
	if err != nil {
		return EventResult{}, err
	}
	list := newPhaseList(query)
	open := map[int]*openPhase{}
	assigner = asymptoteobserve.NewPhaseAssigner()
	seen := 0
	finish := func(n int) {
		phase := open[n]
		delete(open, n)
		phase.view.Merge()
		list.add(phaseRecord(phase.view, phase.reports), phase.reports)
	}
	err = scanRecords(path, false, func() { list.result.MalformedLines++ }, func(record EventRecord, line []byte) error {
		if !inPhaseScope(record, query) {
			return nil
		}
		if seen == read {
			return errScanDone
		}
		n, first := assigner.Add(record.Event)
		if first != nil {
			open[n] = &openPhase{view: *first, reports: []EventRecord{withLine(record, line)}}
		} else if phase := open[n]; phase != nil {
			phase.view.Reports = append(phase.view.Reports, record.Event)
			phase.reports = append(phase.reports, withTime(record))
		}
		if open[n] != nil && n < len(last) && last[n] == seen {
			finish(n)
		}
		seen++
		return nil
	})
	if err != nil && !errors.Is(err, errScanDone) {
		return EventResult{}, err
	}
	// A phase the second read did not see to its end -- the log rotated between the reads -- is
	// merged from what it did see.
	remaining := make([]int, 0, len(open))
	for n := range open {
		remaining = append(remaining, n)
	}
	sort.Ints(remaining)
	for _, n := range remaining {
		finish(n)
	}
	return list.done(), nil
}

// errScanDone stops a scan that has read every line it was after.
var errScanDone = errors.New("scan done")

// openPhase is a phase ReadEvents has read the first report of and not yet the last.
type openPhase struct {
	view    asymptoteobserve.PhaseView
	reports []EventRecord
}

// readPhases is ReadEvents, and every report of the phases it read, in the order they were
// written: what reads each report rather than each phase (token usage, the rules) takes these.
// It holds the whole log it reads, which those readers need whole.
func readPhases(path string, query EventQuery) (EventResult, []EventRecord, error) {
	query, err := resolveSessionState(path, query)
	if err != nil {
		return EventResult{}, nil, err
	}
	list := newPhaseList(query)
	var records []EventRecord
	err = scanRecords(path, false, func() { list.result.MalformedLines++ }, func(record EventRecord, line []byte) error {
		if !inPhaseScope(record, query) {
			return nil
		}
		if record.Repeat {
			// A repeat is read for what it adds to its phase, never listed: its raw line is not kept.
			record = withTime(record)
		} else {
			record = withLine(record, line)
		}
		records = append(records, record)
		return nil
	})
	if err != nil {
		return EventResult{}, nil, err
	}
	events := make([]schema.Event, len(records))
	for i := range records {
		events[i] = records[i].Event
	}
	for _, view := range asymptoteobserve.ProjectPhases(events) {
		reports := make([]EventRecord, len(view.Indexes))
		for k, i := range view.Indexes {
			reports[k] = records[i]
		}
		list.add(phaseRecord(view, reports), reports)
	}
	return list.done(), records, nil
}

// inPhaseScope reports whether record can be a report of a phase query matches. Every report of a
// phase shares its session and its runtime, so a line outside the queried ones belongs to no phase
// the query can match, and is left out before grouping.
func inPhaseScope(record EventRecord, query EventQuery) bool {
	if query.Session != "" && (record.Event.Session == nil || !containsFold(record.Event.Session.ID, query.Session)) {
		return false
	}
	return query.Harness == "" || strings.EqualFold(asymptoteobserve.NormalizeHarnessName(record.Event.Harness.Name), asymptoteobserve.NormalizeHarnessName(query.Harness))
}

// phaseRecord is the record a phase is listed as: its first report's record, with the merged event
// and the phase naming every report.
func phaseRecord(view asymptoteobserve.PhaseView, reports []EventRecord) EventRecord {
	record := reports[0]
	record.Event = view.Event
	record.Parsed, _ = asymptoteobserve.ParseTimestamp(view.Event.Timestamp)
	record.WazuhLevel = WazuhLevel(view.Event.Event.Action)
	phase := &RecordPhase{ActionID: view.ActionID, Kind: view.Kind, Outcome: view.Outcome, Reports: make([]PhaseReport, len(reports))}
	for k, report := range reports {
		phase.Reports[k] = PhaseReport{ID: report.ID, ReportRef: asymptoteobserve.RefOf(report.Event)}
	}
	record.Phase = phase
	return record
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
	limit := normalizeLimit(query.Limit)
	return &phaseList{
		result:   EventResult{Limit: limit, Query: strings.TrimSpace(query.Q), Filters: activeFilters(query)},
		query:    query,
		filters:  filters,
		freeText: query.Q,
	}
}

// add counts and keeps record, a phase merged from reports, when the query matches it.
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
// by its line, an event.id by one read of the log that stops at it -- and reads only that report's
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

// findReportByEventID is the first report whose event.id is id, read as far as it.
func findReportByEventID(path, id string) (EventRecord, bool, error) {
	var found EventRecord
	err := scanRecords(path, false, nil, func(record EventRecord, _ []byte) error {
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
