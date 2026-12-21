package asymptoteobserve

import "strconv"

// PhaseState is what placing a log's reports into phases remembers of the reports placed so far:
// for each repeat key, the capture path that reported it first (repeatFilter); for each action of
// a runtime whose tool call ids repeat, the calls each path opened and closed (ActionGrouper); and
// for each event.id of reports that name no action, the reports seen under it. A reader that
// projects one log across runs -- the history store, which reads a log as it grows -- keeps it
// between runs and resumes where it stopped (PhaseProjector); every value survives a JSON round
// trip. The projector sets a value again after every change to it, so a store can write back only
// what changed.
type PhaseState interface {
	// RepeatFirst is the capture path that reported key first, and whether any did.
	RepeatFirst(key string) (method string, ok bool)
	SetRepeatFirst(key, method string)
	// Calls is the call counts of an action of a runtime whose call ids repeat, and the counts of
	// each path's reports of a prompt its runtime names by its text (promptTextOccurrence).
	Calls(actionID string) (CallCounts, bool)
	SetCalls(actionID string, counts CallCounts)
	// Deliveries is the reports seen under the event.id of reports that name no action.
	Deliveries(eventKey string) (Deliveries, bool)
	SetDeliveries(eventKey string, deliveries Deliveries)
}

// CallCounts counts, per capture path, the calls of one action id the path opened and closed,
// the files the latest call counted by its results alone has reported, and when its lines were
// written (ActionGrouper).
type CallCounts struct {
	Opened map[string]int             `json:"opened,omitempty"`
	Closed map[string]int             `json:"closed,omitempty"`
	Files  map[string]map[string]bool `json:"files,omitempty"`
	At     map[string]string          `json:"at,omitempty"`
}

func (c *CallCounts) ensure() {
	if c.Opened == nil {
		c.Opened = map[string]int{}
	}
	if c.Closed == nil {
		c.Closed = map[string]int{}
	}
	if c.Files == nil {
		c.Files = map[string]map[string]bool{}
	}
	if c.At == nil {
		c.At = map[string]string{}
	}
}

// open opens path's next call: after every call it opened, and after every call it counted by
// results alone before an invocation was in view.
func (c *CallCounts) open(path string) int {
	if c.Opened[path] < c.Closed[path] {
		c.Opened[path] = c.Closed[path]
	}
	c.Opened[path]++
	return c.Opened[path]
}

// approval counts path's approvals of one call id as open and a call's results count its calls: a
// request opens the path's next approval, and a decision closes the oldest one still open -- or,
// when none is, is the next approval by itself.
func (c *CallCounts) approval(path string, request bool) int {
	if request {
		return c.open(path)
	}
	c.Closed[path]++
	return c.Closed[path]
}

// Deliveries are the reports seen under one event.id that name no action: the first one's
// delivery (reportDelivery), and the number of each other report, from 2.
type Deliveries struct {
	First uint64         `json:"first"`
	N     int            `json:"n"`
	More  map[uint64]int `json:"more,omitempty"`
}

// memoryPhaseState is a PhaseState held in memory, for a reader that places a whole log at once.
type memoryPhaseState struct {
	first      map[string]string
	calls      map[string]CallCounts
	deliveries map[string]Deliveries
}

func newMemoryPhaseState() *memoryPhaseState {
	return &memoryPhaseState{first: map[string]string{}, calls: map[string]CallCounts{}, deliveries: map[string]Deliveries{}}
}

func (s *memoryPhaseState) RepeatFirst(key string) (string, bool) {
	method, ok := s.first[key]
	return method, ok
}

func (s *memoryPhaseState) SetRepeatFirst(key, method string) { s.first[key] = method }

func (s *memoryPhaseState) Calls(actionID string) (CallCounts, bool) {
	counts, ok := s.calls[actionID]
	return counts, ok
}

func (s *memoryPhaseState) SetCalls(actionID string, counts CallCounts) { s.calls[actionID] = counts }

func (s *memoryPhaseState) Deliveries(eventKey string) (Deliveries, bool) {
	d, ok := s.deliveries[eventKey]
	return d, ok
}

func (s *memoryPhaseState) SetDeliveries(eventKey string, d Deliveries) { s.deliveries[eventKey] = d }

// PhaseProjector places a log's reports into phases one at a time, in the order they were
// written, as ProjectPhases does for a whole log: a report that repeats another capture path's
// report of a phase joins that phase, and any other report starts one. A reader that lists or
// counts one line per phase lists the reports that start one; a reader that keeps its PhaseState
// between runs places a log of any size as it grows, and places each report as it would have had
// it read the log whole.
type PhaseProjector struct {
	filter *repeatFilter
}

// NewPhaseProjector is a projector that remembers what it placed in state, and resumes from what
// state holds; with a nil state, it remembers in memory, for a reader that places a log from its
// start in one run.
func NewPhaseProjector(state PhaseState) *PhaseProjector {
	if state == nil {
		state = newMemoryPhaseState()
	}
	return &PhaseProjector{filter: newRepeatFilter(state)}
}

// PhasePlace is where a report goes: the phase it joins or starts, and the action it reports.
type PhasePlace struct {
	// Key is the repeat key the report is compared under, "" for a report no other path's report
	// is compared with, which is a phase of its own.
	Key string
	// Also is a second key the phase a report starts answers to: a reply's text, which the turn's
	// Stop reply shares with the reply its request names (repeatFilter.checkReply). A later report
	// placed under Also is a repeat of this phase, so a reader maps it to the phase too.
	Also string
	// Repeat is set when the report joins the phase the first report of Key started: another
	// capture path's report of it. Otherwise it starts a phase.
	Repeat bool
	// ActionID, Kind and Call name the action the report is part of (ActionGrouper): Kind is empty
	// for a report that names none, and Call is the call of its id (PhaseView.Call).
	ActionID string
	Kind     string
	Call     int
	// CallKey names the tool call the report is part of, or decides (PhaseCallKey).
	CallKey string
}

// Place places report.
func (p *PhaseProjector) Place(report Event) PhasePlace {
	key, also, name, repeat := p.filter.check(report)
	if key == "" {
		name = p.filter.grouper.add(report)
	}
	return PhasePlace{Key: key, Also: also, Repeat: repeat, ActionID: name.id, Kind: name.kind, Call: name.call, CallKey: PhaseCallKey(report, name.kind, name.call)}
}

// PhaseCallKey names, within its session, the one tool call a report of an action of kind is part
// of -- the call's invocation and result (tool_call), or the approval that decides it (approval) --
// as the call id its runtime's key contract trusts and which call of that id it is (call,
// PhaseView.Call). It is the one key a denial and the call it blocked share: their action ids
// differ by kind, and where a runtime gives the call and its approval uids of their own, by uid,
// so the key never holds the uid. "" for a report of another kind, or one whose call id the
// contract does not trust.
func PhaseCallKey(report Event, kind string, call int) string {
	if kind != ActionKindToolCall && kind != ActionKindApproval {
		return ""
	}
	id, _ := contractOf(&report).trustedCall(&report)
	if id == "" {
		return ""
	}
	return id + "#" + strconv.Itoa(max(call, 1))
}
