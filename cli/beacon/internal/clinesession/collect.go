package clinesession

import (
	"crypto/sha1"
	"encoding/hex"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionsync"
)

const StateVersion = 1

type Cursor struct {
	LastOrder    int            `json:"last_order"`
	UpdatedAtMS  int64          `json:"updated_at_ms,omitempty"`
	Started      bool           `json:"started"`
	KanbanHashes map[int]string `json:"kanban_hashes,omitempty"`
}

type State struct {
	Version int                `json:"version"`
	Traces  map[string]*Cursor `json:"traces"`
}

// CursorFile is the collector's cursor file.
var CursorFile = sessionsync.StateFile[State]{
	Name:          asymptoteobserve.HarnessDisplayName(Harness),
	StateLocation: sessionsync.StateLocation{File: "cline-sessions.json"},
	New:           func() *State { return &State{Version: StateVersion, Traces: map[string]*Cursor{}} },
	Valid:         func(s *State) bool { return s.Version == StateVersion && s.Traces != nil },
	Stamp:         func(s *State) { s.Version = StateVersion },
	BlankPath:     true,
}

func LoadState(path string) (*State, error) { return CursorFile.Load(path) }

func (s *State) Save(path string) error { return CursorFile.Save(path, s) }

// StateKey is the key a trace's cursor is filed under.
func StateKey(ref TraceRef) string {
	return ref.Kind + ":" + ref.ID
}

// Collected reports whether the cursor has read ref as it is now: a trace whose timestamp is no
// later than the one it was last read at has nothing new.
func (s *State) Collected(ref TraceRef) bool {
	c := s.Traces[StateKey(ref)]
	return c != nil && ref.UpdatedAtUnixMS > 0 && ref.UpdatedAtUnixMS <= c.UpdatedAtMS
}

type CollectOptions struct {
	sessionsync.Options
	ClineDir string
}

type Summary struct {
	Traces        int `json:"traces"`
	TracesChanged int `json:"traces_changed"`
	EventsEmitted int `json:"events_emitted"`
	Errors        int `json:"errors"`
	sessionsync.Retention
}

func CollectOnce(opts CollectOptions) (summary Summary, err error) {
	store, err := NewStore(opts.ClineDir)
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
	minOrder := cursor.LastOrder
	var pendingHashes map[int]string
	if ref.Kind == SourceKanban {
		minOrder = 0
		records, pendingHashes = filterChangedKanbanRecords(records, cursor.KanbanHashes)
		for order := range cursor.KanbanHashes {
			if _, ok := pendingHashes[order]; !ok {
				delete(cursor.KanbanHashes, order)
			}
		}
	}
	mapped := MapTrace(ref, records, MapOptions{MinOrder: minOrder, SkipStarted: cursor.Started})
	if len(mapped) == 0 {
		if len(records) > 0 && records[len(records)-1].Order > cursor.LastOrder {
			cursor.LastOrder = records[len(records)-1].Order
		}
		cursor.UpdatedAtMS = ref.UpdatedAtUnixMS
		return false, nil
	}
	out := sessionsync.Emit(func(event schema.Event) error { return emitEvent(event, opts) }, mapped,
		func(m *MappedEvent) *schema.Event { return &m.Event }, func(m *MappedEvent) (int, bool) { return m.SourceOrder, true })
	summary.EventsEmitted += out.Written
	cursor.Started = cursor.Started || out.Started
	// A record can map to several events (a prompt and its session.handoff link). The cursor, and
	// for a kanban card its content hash, passes a record only once its last event is written, so a
	// failure partway through retries the whole record rather than skipping what was left of it.
	through, ok := sessionsync.Through(mapped, out.Written, func(m *MappedEvent) (int, bool) { return m.SourceOrder, true }, nil)
	if ok {
		cursor.LastOrder = through
		for _, item := range mapped[:out.Written] {
			if h, pending := pendingHashes[item.SourceOrder]; pending && item.SourceOrder <= through {
				if cursor.KanbanHashes == nil {
					cursor.KanbanHashes = map[int]string{}
				}
				cursor.KanbanHashes[item.SourceOrder] = h
			}
		}
	}
	if out.Err != nil {
		return true, out.Err
	}
	cursor.UpdatedAtMS = ref.UpdatedAtUnixMS
	return true, nil
}

func filterChangedKanbanRecords(records []Record, stored map[int]string) ([]Record, map[int]string) {
	hashes := make(map[int]string, len(records))
	var changed []Record
	for _, r := range records {
		h := kanbanContentHash(r)
		hashes[r.Order] = h
		if stored[r.Order] == h {
			continue
		}
		changed = append(changed, r)
	}
	return changed, hashes
}

func kanbanContentHash(r Record) string {
	h := sha1.Sum([]byte(r.Type + "\x00" + r.Content))
	return hex.EncodeToString(h[:])
}

// emitEvent emits through the options' sink, swapped by tests to fail a chosen write.
var emitEvent = func(event schema.Event, opts CollectOptions) error { return opts.Sink().Emit(event) }
