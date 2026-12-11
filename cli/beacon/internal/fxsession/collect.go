package fxsession

import (
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionsync"
)

// StateVersion is the on-disk version of the collector's cursor file. It exists so a future change
// to what a cursor holds can reset the file rather than misread it: re-collecting a session is
// cheap and duplicates are suppressed downstream, while misreading a cursor loses events silently.
const StateVersion = 1

// Cursor is what the collector remembers about one fx session between sweeps.
//
// Generation is fx's log generation and LastSeq is the last sequence collected within it. Both are
// needed because fx restarts the sequence at 1 whenever it compacts a session's log -- a cursor
// holding only a sequence would silently skip the first events of every compacted session.
type Cursor struct {
	Generation string `json:"generation"`
	LastSeq    uint64 `json:"last_seq"`
	// Started records that a session.started has already been reported. fx writes a fresh
	// session_started at sequence 1 of every generation, including the one compaction creates,
	// and a session that never restarted must not be reported as starting twice.
	Started bool `json:"started"`
	// UpdatedAtMS is the manifest's updated_at at the last full sweep, kept only as a cheap
	// "nothing changed" check. It is never the thing that decides what to emit.
	UpdatedAtMS int64 `json:"updated_at_ms,omitempty"`
}

// State is the collector's cursor file: one cursor per fx session.
type State struct {
	Version  int                `json:"version"`
	Sessions map[string]*Cursor `json:"sessions"`
}

// CursorFile is the collector's cursor file. It lives beside Beacon's other endpoint state rather
// than in fx's directory: it is Beacon's record of what Beacon has read, and writing it into ~/.fx
// would put a file fx does not know about inside the store fx owns.
var CursorFile = sessionsync.StateFile[State]{
	Name:          asymptoteobserve.HarnessDisplayName(Harness),
	StateLocation: sessionsync.StateLocation{File: "fx.json", SystemFile: "fx-state.json"},
	New:           func() *State { return &State{Version: StateVersion, Sessions: map[string]*Cursor{}} },
	Valid:         func(s *State) bool { return s.Version == StateVersion && s.Sessions != nil },
	Stamp:         func(s *State) { s.Version = StateVersion },
}

// LoadState reads the cursor file. A missing file is an empty state, which is what a first run
// looks like. An empty path yields state that is never persisted, which is what --print uses.
//
// A file from another state version is discarded rather than parsed: re-collecting a session
// appends events that the writer's own duplicate window and the deterministic event ids already
// make harmless, while reading a cursor under the wrong meaning skips events for good.
func LoadState(path string) (*State, error) { return CursorFile.Load(path) }

// Save writes the cursor file atomically. An empty path is a no-op.
func (s *State) Save(path string) error { return CursorFile.Save(path, s) }

// Collected reports whether the cursor has read ref as it is now. The manifest is fx's own summary
// of what it has committed, so when it says the session has not moved past the cursor there is
// nothing to read; a session with no readable manifest is never known to be collected.
func (s *State) Collected(ref SessionRef) bool {
	c := s.Sessions[ref.ID]
	return c != nil && ref.Manifest != nil && ref.Manifest.LogGeneration == c.Generation &&
		ref.Manifest.LastEventSeq <= c.LastSeq
}

// CollectOptions configures one sweep over fx's session store.
type CollectOptions struct {
	sessionsync.Options
	// SessionsDir is fx's session directory. Empty means fx's default location.
	SessionsDir string
}

// Summary reports what a sweep did. Malformed and PartialSessions are reported rather than logged
// because "Beacon collected nothing" and "Beacon could not read this" look identical from outside.
type Summary struct {
	Sessions        int `json:"sessions"`
	SessionsChanged int `json:"sessions_changed"`
	EventsEmitted   int `json:"events_emitted"`
	Errors          int `json:"errors"`
	MalformedLines  int `json:"malformed_lines"`
	PartialSessions int `json:"partial_sessions"`
	sessionsync.Retention
}

// CollectOnce performs one sweep: list fx's sessions, read the ones that moved since the last
// sweep, map their new records, and emit them.
//
// Idempotent by construction. The cursor advances only over records that were actually emitted, so
// a sweep that fails partway leaves the rest to be retried; and because the cursor is a position in
// fx's own log rather than a set of ids, its size does not grow with the session.
//
// One session's failure does not end the sweep. A session directory can be unreadable for ordinary
// reasons -- another user owns it, fx is mid-write, a disk error -- and none of them is a reason to
// collect nothing from the other sessions on the machine.
func CollectOnce(opts CollectOptions) (summary Summary, err error) {
	store, err := NewStore(opts.SessionsDir)
	if err != nil {
		return summary, err
	}
	refs, err := store.List()
	if err != nil {
		return summary, err
	}
	opts.GuardRetention()
	res, err := sessionsync.Sweep[SessionRef, State]{
		State:     CursorFile,
		StatePath: opts.StatePath,
		Since:     opts.Since,
		Modified:  func(r SessionRef) int64 { return r.ModTimeUnixMS },
		Label:     func(r SessionRef) string { return CursorFile.Name + " session " + r.ID },
		Collect: func(state *State, ref SessionRef) (bool, error) {
			return collectSession(store, ref, state, opts, &summary)
		},
		Sink: opts.Sink(),
	}.Run(refs)
	summary.Sessions, summary.SessionsChanged, summary.Errors, summary.Retention = res.Listed, res.Changed, res.Errors, res.Retention
	return summary, err
}

func collectSession(store *Store, ref SessionRef, state *State, opts CollectOptions, summary *Summary) (bool, error) {
	// Skipping a session the manifest says has not moved keeps a sweep over a machine with
	// hundreds of old sessions proportional to what changed rather than to what exists. A session
	// with no readable manifest is always read: there is nothing cheaper to trust, and reading it
	// is correct, just not free.
	if state.Collected(ref) {
		return false, nil
	}
	cursor := sessionsync.Cursor(&state.Sessions, ref.ID)

	events, stats, err := store.Read(ref)
	summary.MalformedLines += stats.Malformed
	if stats.PartialTail {
		summary.PartialSessions++
	}
	if err != nil {
		return false, err
	}
	if len(events) == 0 {
		return false, nil
	}

	minSeq := cursor.LastSeq
	if cursor.Generation != "" && cursor.Generation != generationOf(events) {
		// fx compacted this session's log: the sequence restarted, and the turns that were in the
		// old log are not in the new one -- compaction rewrites it as a session_started plus an
		// opaque state blob. So everything in the new generation is new, and starting from zero
		// re-reads nothing that was already collected.
		//
		// The honest limitation of reading a log rather than being handed events: a turn committed
		// after the last sweep and before a compaction is folded into that blob and is gone. fx
		// compacts on log growth, so this needs a long gap between sweeps and a lot of activity in
		// it; sweeping on a schedule (the watch mode of `beacon endpoint fx sync`) is what keeps
		// the window small.
		minSeq = 0
	}

	mapped := MapSession(ref, events, MapOptions{MinSeq: minSeq, SkipSessionStarted: cursor.Started})
	if len(mapped) == 0 {
		advanceCursor(cursor, ref, events, stats)
		return false, nil
	}

	out := sessionsync.Emit(opts.Sink().Emit, mapped, func(m *MappedEvent) *schema.Event { return &m.Event },
		func(m *MappedEvent) (uint64, bool) { return m.SourceSeq, true })
	summary.EventsEmitted += out.Written
	cursor.Started = cursor.Started || out.Started
	if out.Err != nil {
		// The partially written source event is re-emitted in full on the next sweep, and its
		// coordinate-derived event IDs make the duplicates identifiable.
		advanceCursorPartial(cursor, ref, events, mapped, out.Written)
		return true, out.Err
	}
	advanceCursor(cursor, ref, events, stats)
	return true, nil
}

// advanceCursor moves the cursor to the last record this sweep read.
//
// It uses the events actually decoded rather than the manifest's numbers, so a manifest that runs
// ahead of the log -- a copied session directory, an interrupted sync -- cannot advance the cursor
// past records that were never read.
func advanceCursor(cursor *Cursor, ref SessionRef, events []Event, stats Stats) {
	if len(events) == 0 {
		return
	}
	last := events[len(events)-1]
	cursor.Generation = last.LogGeneration
	cursor.LastSeq = last.Seq
	// The decoder sees every committed envelope, including non-mapped kinds like
	// recovery checkpoints that it skips. When those land after the last mapped
	// event, the cursor's seq falls behind the manifest's LastEventSeq and the
	// cheap skip in collectSession never fires. Advancing to the highest decoded
	// seq fixes the gap without trusting the manifest's claim, which can overrun
	// the log in a copied or interrupted-sync directory.
	if stats.MaxSeq > cursor.LastSeq {
		cursor.LastSeq = stats.MaxSeq
	}
	if ref.Manifest != nil {
		cursor.UpdatedAtMS = ref.Manifest.UpdatedAtMS
	} else {
		cursor.UpdatedAtMS = ref.ModTimeUnixMS
	}
	for i := range events {
		if events[i].Kind == KindSessionStarted && events[i].Seq <= cursor.LastSeq {
			cursor.Started = true
			break
		}
	}
}

// advanceCursorPartial moves the cursor past the source events whose mapped events were all
// written, the first written of mapped (sessionsync.Through), so the next sweep retries only from
// the source event that failed.
func advanceCursorPartial(cursor *Cursor, ref SessionRef, events []Event, mapped []MappedEvent, written int) {
	lastCompleteSeq, ok := sessionsync.Through(mapped, written, func(m *MappedEvent) (uint64, bool) { return m.SourceSeq, true }, nil)
	if !ok {
		return
	}
	cursor.Generation = generationOf(events)
	cursor.LastSeq = lastCompleteSeq
	if ref.Manifest != nil {
		cursor.UpdatedAtMS = ref.Manifest.UpdatedAtMS
	} else {
		cursor.UpdatedAtMS = ref.ModTimeUnixMS
	}
	for i := range events {
		if events[i].Kind == KindSessionStarted && events[i].Seq <= lastCompleteSeq {
			cursor.Started = true
			break
		}
	}
}

func generationOf(events []Event) string {
	if len(events) == 0 {
		return ""
	}
	return events[len(events)-1].LogGeneration
}
