package asymptoteobserve

import (
	"hash/fnv"
	"strconv"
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

// Methods is the distinct capture paths that reported the action, in canonical order.
func (v ActionView) Methods() []string {
	seen := map[string]bool{}
	var out []string
	for _, i := range canonicalOrder(v.Reports) {
		method := v.Reports[i].Harness.CollectionMethod
		if !seen[method] {
			seen[method] = true
			out = append(out, method)
		}
	}
	return out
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
	// Outcome is how the phase ended, for a tool call (Outcome).
	Outcome string
	Provenance
}

// ProjectPhases groups reports into the phases they report and merges each one, in the order each
// phase was first reported. events is a log's reports in the order they were written; the phases
// are the lines a RepeatFilter keeps, one for one.
func ProjectPhases(events []Event) []PhaseView {
	filter := NewRepeatFilter()
	index := map[string]int{}
	var phases []PhaseView
	for _, event := range events {
		key, view, kind, repeat := filter.check(event)
		if repeat {
			phase := &phases[index[key]]
			phase.Reports = append(phase.Reports, event)
			continue
		}
		if key == "" {
			view, kind = filter.grouper.Add(event)
		} else if _, ok := index[key]; !ok {
			index[key] = len(phases)
		}
		phases = append(phases, PhaseView{Key: key, ActionID: view, Kind: kind, Reports: []Event{event}})
	}
	for i := range phases {
		phase := &phases[i]
		first := phase.Reports[0]
		var sources map[string][]int
		phase.Event, sources = mergeReports(first.Event.ID, phase.Reports)
		phase.Provenance = newProvenance(phase.Reports, sources)
		phase.Event.Sequence = first.Sequence
		phase.Outcome = Outcome(phase.Kind, phase.Reports)
		if phase.Kind == "" {
			continue
		}
		named := &ActionInfo{ID: phase.ActionID, Kind: phase.Kind}
		if phase.Event.Action != nil {
			named.ReplayOf = phase.Event.Action.ReplayOf
		}
		phase.Event.Action = named
	}
	return phases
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
// several files -- belongs to its latest. A path's n-th call is the id's n-th call, the same n-th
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

// pathOccurrences counts, per capture path, the calls of one id each path opened and closed.
type pathOccurrences struct {
	opened map[string]int
	closed map[string]int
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
	if id, kind := g.named(event); kind != "" {
		return id, kind
	}
	key := reportKey(event)
	delivery := reportDelivery(event)
	reports, seen := g.unnamed[key]
	if !seen {
		g.unnamed[key] = unnamedReports{first: delivery, n: 1}
		return key, ""
	}
	if delivery == reports.first {
		return key, ""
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
	return eventUUID("report", key+"#"+strconv.Itoa(n)), ""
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

// named is Add for a report that names an action, and empty for one that does not, which it does
// not count.
func (g *ActionGrouper) named(event Event) (string, string) {
	action, n := g.occurrence(event)
	if action == nil {
		return "", ""
	}
	if n <= 1 {
		return action.ID, action.Kind
	}
	return eventUUID("action", action.ID+"#"+strconv.Itoa(n)), action.Kind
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
		occ = &pathOccurrences{opened: map[string]int{}, closed: map[string]int{}}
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
		occ.opened[path]++
		n = occ.opened[path]
	case occ.closed[path] < occ.opened[path]:
		occ.closed[path]++
		n = occ.closed[path]
	case report.dualPhase() && !report.evidence():
		// An action that names either phase, carrying no result, with no call open -- a
		// transcript's MCP tool_use, written as mcp.tool_invoked -- starts a call, and its result
		// closes it. A result action (file.modified of an edit's next file) never starts one.
		occ.opened[path]++
		n = occ.opened[path]
	case occ.opened[path] > 0:
		n = occ.opened[path]
	default:
		// A path that reports no invocations: its n-th result is the n-th call.
		occ.closed[path]++
		n = occ.closed[path]
	}
	return action, n
}
