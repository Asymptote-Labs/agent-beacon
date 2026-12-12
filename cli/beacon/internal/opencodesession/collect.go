package opencodesession

import (
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionsync"
)

const StateVersion = 1

// stateCheckpointInterval is how often a sweep saves its cursors while it runs. A first sync over a
// long history can take minutes, and a sweep stopped before it returns otherwise keeps nothing.
const stateCheckpointInterval = 5 * time.Second

type Cursor struct {
	LastOrder   int             `json:"last_order"`
	UpdatedAtMS int64           `json:"updated_at_ms,omitempty"`
	Emitted     map[string]bool `json:"emitted,omitempty"`
}

type State struct {
	Version int                `json:"version"`
	Traces  map[string]*Cursor `json:"traces"`
}

// CursorFile is the collector's cursor file.
var CursorFile = sessionsync.StateFile[State]{
	Name:          asymptoteobserve.HarnessDisplayName(Harness),
	StateLocation: sessionsync.StateLocation{File: "opencode-sessions.json", SystemFile: "opencode-sessions.json"},
	New:           func() *State { return &State{Version: StateVersion, Traces: map[string]*Cursor{}} },
	Valid:         func(s *State) bool { return s.Version == StateVersion && s.Traces != nil },
	Stamp:         func(s *State) { s.Version = StateVersion },
	BlankPath:     true,
}

// KiloCursorFile is the cursor file of the Kilo Code collector, which reads Kilo's kilo.db through
// this package. Kilo keeps a cursor of its own, so a Kilo session is never taken for an OpenCode
// one already collected.
var KiloCursorFile = sessionsync.StateFile[State]{
	Name:          asymptoteobserve.HarnessDisplayName(HarnessKilo),
	StateLocation: sessionsync.StateLocation{File: "kilo-sessions.json", SystemFile: "kilo-sessions.json"},
	New:           CursorFile.New,
	Valid:         CursorFile.Valid,
	Stamp:         CursorFile.Stamp,
	BlankPath:     true,
}

// CursorFileFor is the cursor file of the collector for harness: Harness or HarnessKilo.
func CursorFileFor(harness string) sessionsync.StateFile[State] {
	if harness == HarnessKilo {
		return KiloCursorFile
	}
	return CursorFile
}

func LoadState(path string) (*State, error) { return CursorFile.Load(path) }

func (s *State) Save(path string) error { return CursorFile.Save(path, s) }

// StateKey is the key a trace's cursor is filed under.
func StateKey(ref TraceRef) string {
	return string(ref.Kind) + ":" + ref.ID
}

// Collected reports whether a sweep may skip ref without reading it. Only a trace whose store
// timestamp moved backwards is known to have nothing new: OpenCode finishing a tool call rewrites
// the part without necessarily touching the session's time_updated, so an unchanged timestamp is
// not evidence that nothing changed, and a sweep reads such a trace again.
func (s *State) Collected(ref TraceRef) bool {
	c := s.Traces[StateKey(ref)]
	return c != nil && ref.UpdatedAtUnixMS > 0 && ref.UpdatedAtUnixMS < c.UpdatedAtMS
}

// UpToDate reports whether the cursor has read ref through the timestamp the store gives it now,
// which is what `status` reports as collected. It is not Collected: a sweep stores the timestamp it
// read a trace at, so a trace read whole and unchanged since has the cursor's own timestamp, and a
// sweep still reads it again (for the reason Collected gives) where status has nothing to report.
func (s *State) UpToDate(ref TraceRef) bool {
	c := s.Traces[StateKey(ref)]
	return c != nil && c.UpdatedAtMS >= ref.UpdatedAtUnixMS
}

type CollectOptions struct {
	sessionsync.Options
	DataDir string
	// Harness is the runtime being collected: Harness, or HarnessKilo for Kilo Code. Empty means
	// Harness.
	Harness string
}

type Summary struct {
	Traces        int `json:"traces"`
	TracesChanged int `json:"traces_changed"`
	EventsEmitted int `json:"events_emitted"`
	Errors        int `json:"errors"`
	sessionsync.Retention
}

func CollectOnce(opts CollectOptions) (summary Summary, err error) {
	if opts.Harness == "" {
		opts.Harness = Harness
	}
	store, err := NewStoreForHarness(opts.DataDir, opts.Harness)
	if err != nil {
		return summary, err
	}
	refs, listErr := store.List()
	if listErr != nil && len(refs) == 0 {
		return summary, listErr
	}
	opts.GuardRetention()
	cursors := CursorFileFor(opts.Harness)
	res, err := sessionsync.Sweep[TraceRef, State]{
		State:      cursors,
		StatePath:  opts.StatePath,
		Since:      opts.Since,
		Modified:   func(r TraceRef) int64 { return r.UpdatedAtUnixMS },
		Label:      func(r TraceRef) string { return cursors.Name + " trace " + r.ID },
		Failed:     []error{listErr},
		SweepEmpty: true,
		Checkpoint: stateCheckpointInterval,
		Collect: func(state *State, ref TraceRef) (bool, error) {
			return collectTrace(store, ref, state, opts, &summary)
		},
		Sink: opts.Sink(),
	}.Run(refs)
	summary.Traces, summary.TracesChanged, summary.Errors, summary.Retention = res.Listed, res.Changed, res.Errors, res.Retention
	return summary, err
}

// collectTrace writes whatever this trace still owes the runtime log.
//
// What Beacon has already seen is tracked by event id rather than by how far it read, because
// OpenCode's store is not an append-only file. A tool part is rewritten in place when the call
// returns, and a record's position is recomputed on every read -- a part that only becomes mappable
// later, such as an assistant text part still streaming in, renumbers every record after it. A
// high-water mark over those positions both skips the completion of a tool call, which is the event
// carrying its output, exit code and diff, and re-emits whatever the renumbering shifted.
//
// Event ids are derived from the record's own identity (see mapper.append), so the same action maps
// to the same id on every sweep and the set below is all the collector needs to tell a new action
// from one already written.
func collectTrace(store *Store, ref TraceRef, state *State, opts CollectOptions, summary *Summary) (bool, error) {
	if state.Collected(ref) {
		return false, nil
	}
	cursor := sessionsync.Cursor(&state.Traces, StateKey(ref))
	records, err := store.Read(ref)
	if err != nil {
		return false, err
	}
	mapped := MapTrace(ref, records, MapOptions{Harness: opts.Harness})
	if cursor.Emitted == nil {
		cursor.Emitted = make(map[string]bool, len(mapped))
	}
	sink := opts.Sink()
	sessionsync.Sequence(mapped, func(m *MappedEvent) *schema.Event { return &m.Event },
		func(m *MappedEvent) (int, bool) { return m.SourceOrder, true })
	changed := false
	live := make(map[string]bool, len(mapped))
	for _, item := range mapped {
		id := item.Event.Event.ID
		live[id] = true
		if cursor.Emitted[id] {
			continue
		}
		if err := sink.Emit(item.Event); err != nil {
			// The ids already written stay recorded, so a retry resumes rather than doubling the
			// log. The trace's timestamp is left alone so the next sweep comes back for the rest.
			return changed, err
		}
		cursor.Emitted[id] = true
		if item.SourceOrder > cursor.LastOrder {
			cursor.LastOrder = item.SourceOrder
		}
		summary.EventsEmitted++
		changed = true
	}
	// Ids the trace no longer produces are dropped, so the cursor stays proportional to the session
	// OpenCode is actually holding rather than to everything it has ever held. Compaction, which
	// removes messages outright, is the case that makes this matter.
	for id := range cursor.Emitted {
		if !live[id] {
			delete(cursor.Emitted, id)
		}
	}
	cursor.UpdatedAtMS = ref.UpdatedAtUnixMS
	return changed, nil
}
