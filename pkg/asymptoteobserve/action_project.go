package asymptoteobserve

import "strconv"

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
}

// Methods is the distinct capture paths that reported the action, in canonical order.
func (v ActionView) Methods() []string {
	seen := map[string]bool{}
	var out []string
	for _, report := range canonicalReports(v.Reports) {
		method := report.Harness.CollectionMethod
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
		view.Event = MergeReports(view.ID, view.Reports)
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
	// unnamed counts the reports that named no action under each event.id.
	unnamed map[string]int
}

// NewActionGrouper is a grouper at the start of a log.
func NewActionGrouper() *ActionGrouper {
	return &ActionGrouper{occurrences: map[string]*pathOccurrences{}, unnamed: map[string]int{}}
}

// pathOccurrences counts, per capture path, the calls of one id each path opened and closed.
type pathOccurrences struct {
	opened map[string]int
	closed map[string]int
}

// Add names the action event reports: its id, and its kind, empty for a report that names none.
func (g *ActionGrouper) Add(event Event) (string, string) {
	if id, kind := g.named(event); kind != "" {
		return id, kind
	}
	key := reportKey(event)
	g.unnamed[key]++
	if n := g.unnamed[key]; n > 1 {
		return key + "#" + strconv.Itoa(n), ""
	}
	return key, ""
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
