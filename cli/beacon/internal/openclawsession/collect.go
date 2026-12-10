package openclawsession

import (
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionsync"
)

const StateVersion = 1

type Cursor struct {
	LastOrder   int   `json:"last_order"`
	UpdatedAtMS int64 `json:"updated_at_ms,omitempty"`
}

type State struct {
	Version int                `json:"version"`
	Traces  map[string]*Cursor `json:"traces"`
}

// CursorFile is the collector's cursor file.
var CursorFile = sessionsync.StateFile[State]{
	Name:          asymptoteobserve.HarnessDisplayName(Harness),
	StateLocation: sessionsync.StateLocation{File: "openclaw-sessions.json"},
	New:           func() *State { return &State{Version: StateVersion, Traces: map[string]*Cursor{}} },
	Valid:         func(s *State) bool { return s.Version == StateVersion && s.Traces != nil },
	Stamp:         func(s *State) { s.Version = StateVersion },
	BlankPath:     true,
}

func LoadState(path string) (*State, error) { return CursorFile.Load(path) }

func (s *State) Save(path string) error { return CursorFile.Save(path, s) }

// StateKey is the key a trace's cursor is filed under.
func StateKey(ref TraceRef) string {
	return ref.Profile + ":" + ref.ID + ":" + ref.SourcePath
}

// Collected reports whether the cursor has read ref as it is now: a trace whose timestamp has not
// moved past the one it was last read at has nothing new.
func (s *State) Collected(ref TraceRef) bool {
	c := s.Traces[StateKey(ref)]
	return c != nil && ref.UpdatedAtUnixMS > 0 && ref.UpdatedAtUnixMS < c.UpdatedAtMS
}

type CollectOptions struct {
	sessionsync.Options
	OpenClawDir string
}

type Summary struct {
	Traces        int `json:"traces"`
	TracesChanged int `json:"traces_changed"`
	EventsEmitted int `json:"events_emitted"`
	Errors        int `json:"errors"`
	sessionsync.Retention
}

func CollectOnce(opts CollectOptions) (summary Summary, err error) {
	store, err := NewStore(opts.OpenClawDir)
	if err != nil {
		return summary, err
	}
	refs, err := store.List()
	if err != nil {
		return summary, err
	}
	opts.GuardRetention()
	res, err := sessionsync.Sweep[TraceRef, State]{
		State:      CursorFile,
		StatePath:  opts.StatePath,
		Since:      opts.Since,
		Modified:   func(r TraceRef) int64 { return r.UpdatedAtUnixMS },
		Label:      func(r TraceRef) string { return CursorFile.Name + " trace " + r.ID },
		SweepEmpty: true,
		Collect: func(state *State, ref TraceRef) (bool, error) {
			return collectTrace(store, ref, state, opts, &summary)
		},
		Sink: opts.Sink(),
	}.Run(refs)
	summary.Traces, summary.TracesChanged, summary.Errors, summary.Retention = res.Listed, res.Changed, res.Errors, res.Retention
	return summary, err
}

func collectTrace(store *Store, ref TraceRef, state *State, opts CollectOptions, summary *Summary) (bool, error) {
	if state.Collected(ref) {
		return false, nil
	}
	cursor := sessionsync.Cursor(&state.Traces, StateKey(ref))
	records, err := store.Read(ref)
	if err != nil {
		return false, err
	}
	mapped := MapTrace(ref, records, MapOptions{MinOrder: cursor.LastOrder})
	if len(mapped) == 0 {
		if len(records) > 0 && records[len(records)-1].Order > cursor.LastOrder {
			cursor.LastOrder = records[len(records)-1].Order
		}
		cursor.UpdatedAtMS = ref.UpdatedAtUnixMS
		return false, nil
	}
	out := sessionsync.Emit(func(event schema.Event) error { return emitEvent(event, opts) }, mapped,
		func(m *MappedEvent) *schema.Event { return &m.Event })
	summary.EventsEmitted += out.Written
	// The cursor passes a record only once all its events are written, so a failure partway
	// through one retries the whole record.
	if order, ok := sessionsync.Through(mapped, out.Written, func(m *MappedEvent) (int, bool) { return m.SourceOrder, true }, nil); ok && order > cursor.LastOrder {
		cursor.LastOrder = order
	}
	if out.Err != nil {
		return true, out.Err
	}
	cursor.UpdatedAtMS = ref.UpdatedAtUnixMS
	return true, nil
}

// emitEvent emits through the options' sink, swapped by tests to fail a chosen write.
var emitEvent = func(event schema.Event, opts CollectOptions) error { return opts.Sink().Emit(event) }
