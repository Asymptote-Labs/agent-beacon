package claudesession

import (
	"errors"
	"fmt"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/writer"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionsync"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

const StateVersion = 1

type Cursor struct {
	LastLine      int   `json:"last_line"`
	SizeBytes     int64 `json:"size_bytes,omitempty"`
	ModTimeUnixMS int64 `json:"mtime_unix_ms,omitempty"`
	Started       bool  `json:"started,omitempty"`
}

type State struct {
	Version int                `json:"version"`
	Files   map[string]*Cursor `json:"files"`
}

type CollectOptions struct {
	sessionsync.Options
	ProjectsDir string
}

type Summary struct {
	Sessions        int `json:"sessions"`
	SessionsChanged int `json:"sessions_changed"`
	EventsEmitted   int `json:"events_emitted"`
	Errors          int `json:"errors"`
	MalformedLines  int `json:"malformed_lines"`
	PartialSessions int `json:"partial_sessions"`
	// EventsRetained is how many of the events this sweep wrote are still in the local view of the
	// runtime log (writer.LocalViewLogPaths) when it finishes. Events the writer suppressed as
	// duplicates are in neither.
	EventsRetained int `json:"events_retained"`
	// EventsRotatedOut is how many events this sweep wrote that another writer's rotations moved
	// out of the local view before it finished. The sweep never rotates out its own output.
	EventsRotatedOut int `json:"events_rotated_out"`
	// RetentionLimited is set when the sweep stopped because writing more would have rotated its
	// own output out of the local view. SessionsPending is how many sessions still have records to read:
	// the one the sweep stopped inside (also counted in SessionsChanged when it wrote part of it)
	// and every later one with new records. Their cursors were left where they were.
	RetentionLimited bool `json:"retention_limited"`
	SessionsPending  int  `json:"sessions_pending"`
}

// CursorFile is the collector's cursor file.
var CursorFile = sessionsync.StateFile[State]{
	Name:          asymptoteobserve.HarnessDisplayName(Harness),
	StateLocation: sessionsync.StateLocation{File: "claude.json"},
	New:           func() *State { return &State{Version: StateVersion, Files: map[string]*Cursor{}} },
	Valid:         func(s *State) bool { return s.Version == StateVersion && s.Files != nil },
	Stamp:         func(s *State) { s.Version = StateVersion },
}

func LoadState(path string) (*State, error) { return CursorFile.Load(path) }

func (s *State) Save(path string) error { return CursorFile.Save(path, s) }

// Collected reports whether the cursor has read ref as it is now: a transcript whose size and
// modification time match the ones it was last read at has nothing new.
func (s *State) Collected(ref SessionRef) bool {
	c := s.Files[ref.Path]
	return c != nil && c.SizeBytes == ref.SizeBytes && c.ModTimeUnixMS == ref.ModTimeUnixMS
}

func CollectOnce(opts CollectOptions) (summary Summary, err error) {
	store, err := NewStore(opts.ProjectsDir)
	if err != nil {
		return summary, err
	}
	refs, err := store.List()
	if err != nil {
		return summary, err
	}
	opts.GuardRetention()
	sink := opts.Sink()
	responses := responseLedger{}
	res, err := sessionsync.Sweep[SessionRef, State]{
		State:     CursorFile,
		StatePath: opts.StatePath,
		Since:     opts.Since,
		Modified:  func(r SessionRef) int64 { return r.ModTimeUnixMS },
		Label:     func(r SessionRef) string { return CursorFile.Name + " session " + r.ID },
		Collect: func(state *State, ref SessionRef) (bool, error) {
			return collectSession(store, ref, state, sink, responses, &summary)
		},
		Stop: func(state *State, rest []SessionRef, err error) error {
			if !errors.Is(err, writer.ErrRetentionWindowFull) {
				return err
			}
			summary.SessionsPending = 1 + countChanged(rest, state)
			return fmt.Errorf("stopped after %d events with %d %s session(s) pending: %w",
				summary.EventsEmitted, summary.SessionsPending, CursorFile.Name, err)
		},
		Sink: sink,
	}.Run(refs)
	summary.Sessions, summary.SessionsChanged, summary.Errors = res.Listed, res.Changed, res.Errors
	summary.EventsRetained, summary.EventsRotatedOut, summary.RetentionLimited = res.EventsRetained, res.EventsRotatedOut, res.RetentionLimited
	return summary, err
}

// countChanged is how many of refs have records the cursor has not reached, which is what a
// sweep that stopped before them leaves for the next one.
func countChanged(refs []SessionRef, state *State) int {
	n := 0
	for _, ref := range refs {
		if !state.Collected(ref) {
			n++
		}
	}
	return n
}

func collectSession(store *Store, ref SessionRef, state *State, sink sessionsync.Sink, responses responseLedger, summary *Summary) (bool, error) {
	cursor := sessionsync.Cursor(&state.Files, ref.Path)
	if ref.SizeBytes < cursor.SizeBytes {
		cursor.LastLine = 0
		cursor.Started = false
	}
	if state.Collected(ref) {
		return false, nil
	}
	records, stats, err := store.Read(ref)
	summary.MalformedLines += stats.Malformed
	if stats.PartialTail {
		summary.PartialSessions++
	}
	if err != nil {
		return false, err
	}
	mapped := MapSession(ref, records, MapOptions{MinLine: cursor.LastLine, SkipSessionStarted: cursor.Started, Sweep: true, responses: responses})
	if len(mapped) == 0 {
		advanceCursor(cursor, ref, stats.Lines)
		return false, nil
	}
	out := sessionsync.Emit(sink.Emit, mapped, func(m *MappedEvent) *schema.Event { return &m.Event },
		func(m *MappedEvent) (int, bool) { return m.SourceLine, true })
	summary.EventsEmitted += out.Written
	cursor.Started = cursor.Started || out.Started
	if out.Err != nil {
		advanceCursorPartial(cursor, mapped, out.Written)
		return true, out.Err
	}
	advanceCursor(cursor, ref, stats.Lines)
	return true, nil
}

func advanceCursor(cursor *Cursor, ref SessionRef, lines int) {
	cursor.LastLine = lines
	cursor.SizeBytes = ref.SizeBytes
	cursor.ModTimeUnixMS = ref.ModTimeUnixMS
}

// advanceCursorPartial moves the cursor past the source lines whose events were all written, the
// first written of mapped (sessionsync.Through). A usage event holds back every line from its
// RetryFrom on, since it accounts for the block lines before its own: a cursor left between them
// would make the next sweep treat the response as already counted.
func advanceCursorPartial(cursor *Cursor, mapped []MappedEvent, written int) {
	line, ok := sessionsync.Through(mapped, written,
		func(m *MappedEvent) (int, bool) { return m.SourceLine, true },
		func(m *MappedEvent) (int, bool) {
			if m.RetryFrom > 0 && m.RetryFrom < m.SourceLine {
				return m.RetryFrom, true
			}
			return m.SourceLine, true
		})
	if ok && line > cursor.LastLine {
		cursor.LastLine = line
	}
}
