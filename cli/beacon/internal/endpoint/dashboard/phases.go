package dashboard

import (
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
func ReadEvents(path string, query EventQuery) (EventResult, error) {
	result, _, err := readPhases(path, query)
	return result, err
}

// readPhases is ReadEvents, and every report of the phases it read, in the order they were
// written: what reads each report rather than each phase (token usage, the rules) takes these.
func readPhases(path string, query EventQuery) (EventResult, []EventRecord, error) {
	limit := normalizeLimit(query.Limit)
	query, err := resolveSessionState(path, query)
	if err != nil {
		return EventResult{}, nil, err
	}
	result := EventResult{Limit: limit, Query: strings.TrimSpace(query.Q), Filters: activeFilters(query)}
	// Every report of a phase shares its session and its runtime, so a line outside the queried
	// ones belongs to no phase the query can match, and is left out before grouping.
	var records []EventRecord
	err = scanRecords(path, false, func() { result.MalformedLines++ }, func(record EventRecord, line []byte) error {
		if query.Session != "" && (record.Event.Session == nil || !containsFold(record.Event.Session.ID, query.Session)) {
			return nil
		}
		if query.Harness != "" && !strings.EqualFold(asymptoteobserve.NormalizeHarnessName(record.Event.Harness.Name), asymptoteobserve.NormalizeHarnessName(query.Harness)) {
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
	filters, freeText := query, query.Q
	filters.Q = ""
	for _, view := range asymptoteobserve.ProjectPhases(events) {
		record := records[view.Indexes[0]]
		record.Event = view.Event
		record.Parsed, _ = asymptoteobserve.ParseTimestamp(view.Event.Timestamp)
		record.WazuhLevel = WazuhLevel(view.Event.Event.Action)
		if !matchesQuery(record, filters) || (freeText != "" && !phaseMatchesFreeText(record, records, view.Indexes, freeText)) {
			continue
		}
		phase := &RecordPhase{ActionID: view.ActionID, Kind: view.Kind, Outcome: view.Outcome, Reports: make([]PhaseReport, len(view.Indexes))}
		for k, i := range view.Indexes {
			phase.Reports[k] = PhaseReport{ID: records[i].ID, ReportRef: asymptoteobserve.RefOf(records[i].Event)}
		}
		record.Phase = phase
		result.TotalMatched++
		if query.NoLimit {
			result.Events = append(result.Events, record)
		} else {
			result.Events = insertEventRecord(result.Events, record, limit)
		}
	}
	sortNewestFirst(result.Events)
	result.Returned = len(result.Events)
	result.Truncated = result.TotalMatched > len(result.Events)
	return result, records, nil
}

// phaseMatchesFreeText reports whether q matches the merged record or any one report of its phase.
func phaseMatchesFreeText(merged EventRecord, records []EventRecord, reports []int, q string) bool {
	if matchesFreeText(merged, q) {
		return true
	}
	for _, i := range reports {
		if matchesFreeText(records[i], q) {
			return true
		}
	}
	return false
}

// FindPhase returns the phase a report belongs to, by the report's record ID (line-12,
// archive-1-line-4) or the event.id of any of its reports. It reads the log as ReadEvents does,
// within the session of the report a record ID names.
func FindPhase(path, id string) (EventRecord, bool, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return EventRecord{}, false, nil
	}
	query := EventQuery{NoLimit: true}
	if report, ok, err := FindEvent(path, id); err != nil {
		return EventRecord{}, false, err
	} else if ok && report.Event.Session != nil && report.Event.Session.ID != "" {
		query.Session = report.Event.Session.ID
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
