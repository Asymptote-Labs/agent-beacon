package clinesession

import (
	"crypto/sha1"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/writer"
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

var stateFile = sessionsync.StateFile[State]{
	Name:      "Cline",
	New:       func() *State { return &State{Version: StateVersion, Traces: map[string]*Cursor{}} },
	Valid:     func(s *State) bool { return s.Version == StateVersion && s.Traces != nil },
	Stamp:     func(s *State) { s.Version = StateVersion },
	BlankPath: true,
}

func LoadState(path string) (*State, error) { return stateFile.Load(path) }

func (s *State) Save(path string) error { return stateFile.Save(path, s) }

func (s *State) cursor(ref TraceRef) *Cursor {
	if s.Traces == nil {
		s.Traces = map[string]*Cursor{}
	}
	key := ref.Kind + ":" + ref.ID
	cursor := s.Traces[key]
	if cursor == nil {
		cursor = &Cursor{}
		s.Traces[key] = cursor
	}
	return cursor
}

func DefaultStatePath() string {
	base := filepath.Join(os.TempDir(), "beacon")
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		base = filepath.Join(home, ".beacon")
	}
	return filepath.Join(base, "endpoint", "state", "cline-sessions.json")
}

type CollectOptions struct {
	ClineDir  string
	StatePath string
	Write     bool
	LogPath   string
	UserMode  bool
	Print     bool
	Out       io.Writer
	// Since, when set, limits the sweep to sessions modified at or after it, newest first. Older
	// sessions are not read and their cursors do not move, so a later sync still collects them.
	// The install-time backfill sets it; an ordinary sync leaves it zero.
	Since time.Time
	// Budget, when set, caps the bytes this sweep may append. The sweep stops at the first event
	// that does not fit and returns writer.ErrBudgetSpent, with cursors past only what was written.
	Budget *writer.Budget
	// RotateBytes is the size the runtime log rotates at while this sweep writes it; zero is
	// writer.DefaultRotateBytes.
	RotateBytes int64

	// guard keeps the sweep from rotating its own output out of the log; CollectOnce sets it.
	guard *writer.RetentionGuard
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
	opts.guard = sessionsync.NewRetentionGuard(opts.Print, opts.Write)
	res, err := sessionsync.Sweep[TraceRef, State]{
		State:      stateFile,
		StatePath:  opts.StatePath,
		Since:      opts.Since,
		Modified:   func(r TraceRef) int64 { return r.UpdatedAtUnixMS },
		Label:      func(r TraceRef) string { return "Cline trace " + r.ID },
		SweepEmpty: true,
		Collect: func(state *State, ref TraceRef) (bool, error) {
			return collectTrace(store, ref, state, opts, &summary)
		},
		Sink: opts.sink(),
	}.Run(refs)
	summary.Traces, summary.TracesChanged, summary.Errors, summary.Retention = res.Listed, res.Changed, res.Errors, res.Retention
	return summary, err
}

func collectTrace(store *Store, ref TraceRef, state *State, opts CollectOptions, summary *Summary) (bool, error) {
	cursor := state.cursor(ref)
	if ref.UpdatedAtUnixMS > 0 && ref.UpdatedAtUnixMS <= cursor.UpdatedAtMS {
		return false, nil
	}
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
	for i, item := range mapped {
		if err := emitEvent(item.Event, opts); err != nil {
			return true, err
		}
		// A record can map to several events (a prompt and its session.handoff link). The cursor,
		// and for a kanban card its content hash, passes a record only once its last event is
		// written, so a failure partway through retries the whole record rather than skipping what
		// was left of it.
		if recordComplete(mapped, i) {
			cursor.LastOrder = item.SourceOrder
			if pendingHashes != nil {
				if h, ok := pendingHashes[item.SourceOrder]; ok {
					if cursor.KanbanHashes == nil {
						cursor.KanbanHashes = map[int]string{}
					}
					cursor.KanbanHashes[item.SourceOrder] = h
				}
			}
		}
		if item.Event.Event.Action == "session.started" {
			cursor.Started = true
		}
		summary.EventsEmitted++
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

// emitEvent emits through opts.sink(), swapped by tests to fail a chosen write.
var emitEvent = func(event schema.Event, opts CollectOptions) error { return opts.sink().Emit(event) }

func (o CollectOptions) sink() sessionsync.Sink {
	return sessionsync.Sink{Print: o.Print, Out: o.Out, Write: o.Write, Log: writer.Options{Path: o.LogPath, UserMode: o.UserMode, RotateSize: o.RotateBytes, Budget: o.Budget, Guard: o.guard}}
}

// recordComplete reports whether mapped[i] is the last event of its source record.
func recordComplete(mapped []MappedEvent, i int) bool {
	return i+1 == len(mapped) || mapped[i+1].SourceOrder != mapped[i].SourceOrder
}
