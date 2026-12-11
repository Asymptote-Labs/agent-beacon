package asymptoteobserve

import (
	"hash/fnv"
	"sort"
	"strconv"
	"strings"
)

// ActionView is one action as the reports of it describe it together.
type ActionView struct {
	// ID names the action: its action id, refined by occurrence for a runtime whose call ids
	// repeat; for a report that names no action, an id of that report's own (see ActionGrouper).
	ID string
	// Kind is the action's kind, empty for a report that names no action.
	Kind string
	// Event is the action seen whole (MergeReports), its action block naming the view.
	Event Event
	// Reports are the reports of the action, in the order they were given.
	Reports []Event
	// Outcome is how the action ended, for a tool call (Outcome).
	Outcome string
	Provenance
}

// Methods is the distinct capture paths that reported the action (CanonicalMethods).
func (v ActionView) Methods() []string {
	return reportMethods(v.Reports)
}

// CanonicalMethods is methods, each capture path once and none empty, in the order the merge
// prefers their reports: hook, plugin, OTLP, gateway, poll, then any other as first given. Every
// list of the paths that reported something is in this order.
func CanonicalMethods(methods []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, method := range methods {
		if method != "" && !seen[method] {
			seen[method] = true
			out = append(out, method)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return methodRank(out[i]) < methodRank(out[j]) })
	return out
}

func reportMethods(reports []Event) []string {
	methods := make([]string, len(reports))
	for i, report := range reports {
		methods[i] = report.Harness.CollectionMethod
	}
	return CanonicalMethods(methods)
}

// Project groups reports into the actions they report and merges each one, in the order each
// action was first reported. events is a log's reports in the order they were written. It holds
// every report and merged event at once; to count a large log, use an ActionGrouper.
func Project(events []Event) []ActionView {
	grouper := NewActionGrouper()
	index := map[string]int{}
	var views []ActionView
	for _, event := range events {
		id, kind := grouper.Add(event)
		if i, ok := index[id]; ok {
			views[i].Reports = append(views[i].Reports, event)
			continue
		}
		index[id] = len(views)
		views = append(views, ActionView{ID: id, Kind: kind, Reports: []Event{event}})
	}
	for i := range views {
		view := &views[i]
		var sources map[string][]int
		view.Event, sources = mergeReports(view.ID, view.Reports)
		view.Provenance = newProvenance(view.Reports, sources)
		view.Outcome = Outcome(view.Kind, view.Reports)
		if view.Kind == "" {
			continue
		}
		// The view, not any one report, names the action: a later call of a reused id is its own
		// action, and a legacy line carried no block to merge.
		named := &ActionInfo{ID: view.ID, Kind: view.Kind}
		if view.Event.Action != nil {
			named.ReplayOf = view.Event.Action.ReplayOf
		}
		view.Event.Action = named
	}
	return views
}

// PhaseView is one phase of an action as every capture path's report of it describes it together:
// one prompt, or one phase of a tool call or an approval for each file it touched. It is the unit
// a reader that lists or counts reports shows -- RepeatFilter keeps one line of each, and a
// PhaseView is that line with what the other paths' lines of it carried merged in.
type PhaseView struct {
	// ID names the phase among the log's phases: its repeat key, or, for a phase the filter does
	// not key, its action; numbered #2, #3, ... in log order when the same path wrote another
	// phase under it before (the next report of one capture path is a phase of its own).
	ID string
	// Key is the repeat key its reports share (RepeatFilter.Check), empty for a report the filter
	// does not compare, which is a phase of its own.
	Key string
	// ActionID and Kind name the action the phase is part of (ActionGrouper); Kind is empty for a
	// report that names none.
	ActionID string
	Kind     string
	// Event is the phase seen whole (MergeReports) under the event.id and sequence of its first
	// report, so what named that line -- a link, a shared trace, a finding's evidence -- names the
	// phase.
	Event Event
	// Reports are the phase's reports in the order they were given. The first is the line a
	// RepeatFilter keeps; the rest are the lines it skips as repeats of it.
	Reports []Event
	// Indexes are the positions of Reports among the events ProjectPhases was given.
	Indexes []int
	// Outcome is how the phase ended, for a tool call (Outcome).
	Outcome string
	// Call is which call of its action's id the phase belongs to: n for the n-th call of a runtime
	// whose tool call ids repeat (ActionGrouper), 1 for every other action, 0 for a report that
	// names none.
	Call int
	Provenance
}

// Methods is the distinct capture paths that reported the phase (CanonicalMethods).
func (v PhaseView) Methods() []string {
	return reportMethods(v.Reports)
}

// ReportRef names one report of a view by what its line says of itself: its event.id, the capture
// path that wrote it, whether that path observed or inferred it, and when.
type ReportRef struct {
	EventID          string `json:"event_id,omitempty"`
	CollectionMethod string `json:"collection_method,omitempty"`
	Fidelity         string `json:"fidelity,omitempty"`
	Timestamp        string `json:"timestamp,omitempty"`
}

// RefOf is report's ReportRef.
func RefOf(report Event) ReportRef {
	return ReportRef{EventID: report.Event.ID, CollectionMethod: report.Harness.CollectionMethod, Fidelity: report.Event.Fidelity, Timestamp: report.Timestamp}
}

// ProjectPhases groups reports into the phases they report and merges each one, in the order each
// phase was first reported. events is a log's reports in the order they were written; the phases
// are the lines a RepeatFilter keeps, one for one.
func ProjectPhases(events []Event) []PhaseView {
	assigner := NewPhaseAssigner()
	var phases []PhaseView
	for i, event := range events {
		n, first := assigner.Add(event)
		if first != nil {
			first.Indexes = []int{i}
			phases = append(phases, *first)
			continue
		}
		phases[n].Reports = append(phases[n].Reports, event)
		phases[n].Indexes = append(phases[n].Indexes, i)
	}
	for i := range phases {
		phases[i].Merge()
	}
	return phases
}

// PhaseAssigner places a log's reports into phases one at a time, in the order they were written,
// as ProjectPhases places them, so a reader can project a log it does not hold: it keeps a key per
// phase, never a report. A reader that knows where each phase's last report is (a first read of
// the log) merges each phase as soon as it is whole and lets its reports go.
type PhaseAssigner struct {
	filter *RepeatFilter
	// index is the phase each repeat key was first reported under, which its repeats join.
	index map[string]int
	// named counts the phases each ID base has named so far (PhaseView.ID).
	named  map[string]int
	phases int
}

// NewPhaseAssigner is an assigner at the start of a log.
func NewPhaseAssigner() *PhaseAssigner {
	return &PhaseAssigner{filter: NewRepeatFilter(), index: map[string]int{}, named: map[string]int{}}
}

// Add places event, the log's next report, and returns the position of its phase among the phases
// in the order they were first reported. For the first report of a phase it also returns the phase,
// holding that report alone: give it the phase's other reports in order, then Merge it.
func (a *PhaseAssigner) Add(event Event) (int, *PhaseView) {
	key, name, repeat := a.filter.check(event)
	if repeat {
		return a.index[key], nil
	}
	if key == "" {
		name = a.filter.grouper.add(event)
	} else if _, ok := a.index[key]; !ok {
		a.index[key] = a.phases
	}
	base := key
	if key == "" {
		base = "report\x00" + name.id
		if name.kind != "" {
			base = "action\x00" + name.id
		}
	}
	a.named[base]++
	id := base
	if n := a.named[base]; n > 1 {
		id += "#" + strconv.Itoa(n)
	}
	a.phases++
	return a.phases - 1, &PhaseView{ID: id, Key: key, ActionID: name.id, Kind: name.kind, Call: name.call, Reports: []Event{event}}
}

// Merge sees the phase whole from its reports (MergeReports), under its first report's event.id and
// sequence, with its provenance, its outcome and the action it is part of.
func (v *PhaseView) Merge() {
	first := v.Reports[0]
	var sources map[string][]int
	v.Event, sources = mergeReports(first.Event.ID, v.Reports)
	v.Provenance = newProvenance(v.Reports, sources)
	v.Event.Sequence = first.Sequence
	v.Outcome = Outcome(v.Kind, v.Reports)
	if v.Kind == "" {
		return
	}
	named := &ActionInfo{ID: v.ActionID, Kind: v.Kind}
	if v.Event.Action != nil {
		named.ReplayOf = v.Event.Action.ReplayOf
	}
	v.Event.Action = named
}

// ActionGrouper names the action each report of a log describes, one report at a time in the
// order the log holds them, so a reader can group or count a log of any size without holding it.
//
// A report names its action by its action block, or, for a line written before writers stamped
// one, by ActionOf over the line as written. A report that names none is an action of its own: its
// event.id cannot name it, since a call-keyed event.id is shared by every path's report of one
// call and by every call a runtime gives the same id.
//
// For a runtime whose tool call ids repeat within a session (callIDsReused), one id names several
// calls in turn. Each capture path reports a call's invocation before its results, so the grouper
// follows each path's calls of an id: an invocation opens the path's next call, a result closes
// its oldest open call, and a further result line of a call already closed -- an edit that changed
// several files -- belongs to its latest. A path that reports no invocation of a call -- one that
// never does, or whose invocation is before the log's start -- counts calls by their results: a
// result is the next call unless it is the next file of the latest one, an edit that changed
// several reported as one record split into a line per file -- a file that call has not reported,
// at the instant its other lines were written. A path's n-th call is the id's n-th call, the same n-th
// call every other path reports. The first call keeps the action id; later ones are named by it
// and their number.
type ActionGrouper struct {
	occurrences map[string]*pathOccurrences
	// unnamed tells apart, under each event.id, the reports that named no action.
	unnamed map[string]unnamedReports
}

// NewActionGrouper is a grouper at the start of a log.
func NewActionGrouper() *ActionGrouper {
	return &ActionGrouper{occurrences: map[string]*pathOccurrences{}, unnamed: map[string]unnamedReports{}}
}

// pathOccurrences counts, per capture path, the calls of one id each path opened and closed, and
// the files the latest call counted by its results alone has reported and when its lines were
// written.
type pathOccurrences struct {
	opened map[string]int
	closed map[string]int
	files  map[string]map[string]bool
	at     map[string]string
}

// open opens path's next call: after every call it opened, and after every call it counted by
// results alone before an invocation was in view.
func (o *pathOccurrences) open(path string) int {
	if o.opened[path] < o.closed[path] {
		o.opened[path] = o.closed[path]
	}
	o.opened[path]++
	return o.opened[path]
}

// unnamedReports are the reports seen under one event.id that name no action: the first one's
// delivery (reportDelivery), and the number of each other report, from 2.
type unnamedReports struct {
	first uint64
	n     int
	more  map[uint64]int
}

// Add names the action event reports: its id, and its kind, empty for a report that names none.
// A report that names none is named by its event.id, and a further report under that event.id --
// the runtime's next call under a reused id it gave no action -- by a UUID derived from it and its
// number; the same report delivered again is the same action.
func (g *ActionGrouper) Add(event Event) (string, string) {
	name := g.add(event)
	return name.id, name.kind
}

// actionName is the action a report names (ActionGrouper.Add), and which call of its id it is
// part of (occurrence): 0 for a report that names none.
type actionName struct {
	id, kind string
	call     int
}

// add is Add, and the call.
func (g *ActionGrouper) add(event Event) actionName {
	if name := g.named(event); name.kind != "" {
		return name
	}
	key := reportKey(event)
	delivery := reportDelivery(event)
	reports, seen := g.unnamed[key]
	if !seen {
		g.unnamed[key] = unnamedReports{first: delivery, n: 1}
		return actionName{id: key}
	}
	if delivery == reports.first {
		return actionName{id: key}
	}
	n, ok := reports.more[delivery]
	if !ok {
		if reports.more == nil {
			reports.more = map[uint64]int{}
		}
		reports.n++
		n = reports.n
		reports.more[delivery] = n
		g.unnamed[key] = reports
	}
	return actionName{id: eventUUID("report", key+"#"+strconv.Itoa(n))}
}

// reportDelivery tells apart the reports under one event.id: the same report delivered again --
// a line read twice -- is the same path's report at the same instant, as the writer's own dedupe
// tells one (ReportIdentity, and the timestamp).
func reportDelivery(event Event) uint64 {
	session, replay := "", ""
	if event.Session != nil {
		session = event.Session.ID
	}
	if event.Action != nil {
		replay = event.Action.ReplayOf
	}
	h := fnv.New64a()
	for _, part := range []string{event.Harness.CollectionMethod, session, replay, event.Timestamp} {
		h.Write([]byte(part))
		h.Write([]byte{0})
	}
	return h.Sum64()
}

// named is add for a report that names an action, and empty for one that does not, which it does
// not count.
func (g *ActionGrouper) named(event Event) actionName {
	action, n := g.occurrence(event)
	if action == nil {
		return actionName{}
	}
	if n <= 1 {
		return actionName{id: action.ID, kind: action.Kind, call: 1}
	}
	return actionName{id: eventUUID("action", action.ID+"#"+strconv.Itoa(n)), kind: action.Kind, call: n}
}

// occurrence is the action event reports, nil for a report that names none, and which call of its
// id it is: the n-th call of a runtime whose tool call ids repeat, 1 for every other action. A
// report that names no action is not counted.
func (g *ActionGrouper) occurrence(event Event) (*ActionInfo, int) {
	action := event.Action
	if !action.Valid() {
		action = ActionOf(event)
	}
	if action == nil {
		return nil, 0
	}
	if action.Kind != ActionKindToolCall || actionCallIDTrust(event.Harness.Name) != callIDsReused {
		return action, 1
	}
	occ := g.occurrences[action.ID]
	if occ == nil {
		occ = &pathOccurrences{opened: map[string]int{}, closed: map[string]int{}, files: map[string]map[string]bool{}, at: map[string]string{}}
		g.occurrences[action.ID] = occ
	}
	path := event.Harness.CollectionMethod
	// A fork copies its origin's history whole and in order, so a replay's n-th copy of a call is
	// the origin's n-th call: each copy is counted as a path of its own.
	if action.ReplayOf != "" && event.Session != nil {
		path += "\x00" + event.Session.ID
	}
	report := toolReportOf(event)
	var n int
	switch {
	case report.invocation():
		n = occ.open(path)
	case occ.closed[path] < occ.opened[path]:
		occ.closed[path]++
		n = occ.closed[path]
	case report.dualPhase() && !report.evidence():
		// An action that names either phase, carrying no result, with no call open -- a
		// transcript's MCP tool_use, written as mcp.tool_invoked -- starts a call, and its result
		// closes it. A result action (file.modified of an edit's next file) never starts one.
		n = occ.open(path)
	case occ.opened[path] > 0:
		n = occ.opened[path]
	default:
		// No invocation of the call in view: the result is the next call, unless it is the next
		// file of the latest call counted this way -- one record of an edit that changed several,
		// split into a line per file, so a file that call has not reported, written at the same
		// instant. A later call of the id on another file is a call of its own.
		file := ""
		if event.File != nil {
			file = strings.TrimSpace(event.File.Path)
		}
		if files := occ.files[path]; occ.closed[path] > 0 && file != "" && len(files) > 0 && !files[file] &&
			event.Timestamp != "" && event.Timestamp == occ.at[path] {
			files[file] = true
			n = occ.closed[path]
			break
		}
		occ.closed[path]++
		n = occ.closed[path]
		occ.files[path] = map[string]bool{}
		occ.at[path] = event.Timestamp
		if file != "" {
			occ.files[path][file] = true
		}
	}
	return action, n
}
