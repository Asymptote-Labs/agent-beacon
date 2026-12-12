package harness2session

import (
	"encoding/json"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"sort"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionfs"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionsync"
)

const StateVersion = 1

// Cursor records how far Beacon has read one trajectory file.
type Cursor struct {
	// SessionID is the session the file held when it was last read. Harness² re-rolls a run whose
	// output it cannot reuse by deleting the run directory and running again into the same path, so
	// a file that now names another session is a new stream, read from its start.
	SessionID string `json:"session_id,omitempty"`
	// SizeBytes and ModTimeUnixMS are the file as last read, a cheap check that skips files that
	// cannot have changed. They are not the record of what was written.
	SizeBytes     int64 `json:"size_bytes,omitempty"`
	ModTimeUnixMS int64 `json:"mod_time_unix_ms,omitempty"`
	// Line is the last line whose events were all written.
	Line int `json:"line,omitempty"`
	// Started records that session.started was written for this file.
	Started bool `json:"started,omitempty"`
	// Events is the running total written for this file, across all sweeps.
	Events int `json:"events,omitempty"`
}

type State struct {
	Version int `json:"version"`
	// Roots are the runs directories earlier sweeps were pointed at with --runs-dir. A sweep with no
	// directory of its own reads these as well as the default, so a scheduled sync and the
	// install-time backfill keep reading a checkout that lives somewhere Beacon would not look.
	Roots []string `json:"roots,omitempty"`
	// Files is keyed by the trajectory's absolute path.
	Files map[string]*Cursor `json:"files"`
}

// CursorFile is the collector's cursor file.
var CursorFile = sessionsync.StateFile[State]{
	Name:          asymptoteobserve.HarnessDisplayName(Harness),
	StateLocation: sessionsync.StateLocation{File: "harness2.json", SystemFile: "harness2-state.json"},
	New:           func() *State { return &State{Version: StateVersion, Files: map[string]*Cursor{}} },
	Valid:         func(s *State) bool { return s.Version == StateVersion && s.Files != nil },
	Stamp: func(s *State) {
		if s.Files == nil {
			s.Files = map[string]*Cursor{}
		}
		s.Version = StateVersion
	},
}

func LoadState(path string) (*State, error) { return CursorFile.Load(path) }

func (s *State) Save(path string) error { return CursorFile.Save(path, s) }

// Collected reports whether the cursor has read ref as it is now: a trajectory whose size and
// modification time match the ones it was last read at has nothing new.
func (s *State) Collected(ref TrajectoryRef) bool {
	c := s.Files[ref.Path]
	return c != nil && c.SizeBytes > 0 && c.SizeBytes == ref.SizeBytes && c.ModTimeUnixMS == ref.ModTimeUnixMS
}

// remember adds roots to the ones later sweeps read.
func (s *State) remember(roots []string) {
	seen := map[string]bool{}
	for _, root := range s.Roots {
		seen[root] = true
	}
	for _, root := range roots {
		if !seen[root] {
			seen[root] = true
			s.Roots = append(s.Roots, root)
		}
	}
	sort.Strings(s.Roots)
}

type CollectOptions struct {
	// RunsDirs are the runs directories to read. Empty reads DefaultRunsDirs and every directory an
	// earlier sweep was given; given, they are read and remembered for later sweeps.
	RunsDirs []string
	// ExtraRoots are read beside the defaults and the remembered roots when RunsDirs is empty, and
	// are not remembered. A system-mode backfill passes the roots the console user's own syncs
	// remembered (UserRememberedRoots), which live in that user's cursor file, not the system one.
	ExtraRoots []string
	sessionsync.Options
}

type Summary struct {
	Roots          []string `json:"roots"`
	Trajectories   int      `json:"trajectories"`
	FilesChanged   int      `json:"files_changed"`
	EventsEmitted  int      `json:"events_emitted"`
	Errors         int      `json:"errors"`
	MalformedLines int      `json:"malformed_lines"`
	// PartialFiles counts trajectories that ended in a line the executor was still writing. That
	// line is read on a later sweep.
	PartialFiles int `json:"partial_files"`
	sessionsync.Retention
}

// Roots resolves the runs directories a sweep with these options reads: the ones given, or else
// the defaults together with every directory an earlier sweep remembered.
func Roots(runsDirs []string, state *State) ([]string, error) {
	if len(runsDirs) > 0 {
		store, err := NewStore(runsDirs)
		if err != nil {
			return nil, err
		}
		return store.Roots, nil
	}
	var roots []string
	roots = append(roots, DefaultRunsDirs()...)
	if state != nil {
		roots = append(roots, state.Roots...)
	}
	store, err := NewStore(roots)
	if err != nil {
		return nil, err
	}
	return store.Roots, nil
}

// UserRememberedRoots is the runs directories a user's own syncs remembered in the cursor file at
// statePath. It reads through sessionfs, because a system-mode backfill reads it as root from a
// home the user controls, and a file it cannot read or parse remembers nothing.
func UserRememberedRoots(statePath string) []string {
	data, err := sessionfs.ReadFile(statePath)
	if err != nil {
		return nil
	}
	var state State
	if err := json.Unmarshal(data, &state); err != nil || state.Version != StateVersion {
		return nil
	}
	return state.Roots
}

func CollectOnce(opts CollectOptions) (summary Summary, err error) {
	if opts.Print && !opts.Write {
		opts.StatePath = ""
	}
	state, err := LoadState(opts.StatePath)
	if err != nil {
		return summary, err
	}
	roots, err := Roots(opts.RunsDirs, state)
	if err != nil {
		return summary, err
	}
	if len(opts.RunsDirs) == 0 && len(opts.ExtraRoots) > 0 {
		merged, err := NewStore(append(append([]string{}, roots...), opts.ExtraRoots...))
		if err != nil {
			return summary, err
		}
		roots = merged.Roots
	}
	summary.Roots = roots
	store := &Store{Roots: roots}
	// A root that cannot be read is an error for the sweep, not the end of it: the other roots,
	// the default among them, are still collected.
	refs, listErrs := store.list()
	if len(opts.RunsDirs) > 0 {
		state.remember(roots)
	}
	opts.GuardRetention()
	res, err := sessionsync.Sweep[TrajectoryRef, State]{
		State:     CursorFile,
		StatePath: opts.StatePath,
		// The roots to list came from the cursor file, and the ones this sweep was given are
		// remembered in it, so it is loaded first and saved even when no trajectory is in the window.
		Load:       func() (*State, error) { return state, nil },
		SweepEmpty: true,
		Since:      opts.Since,
		Modified:   func(r TrajectoryRef) int64 { return r.ModTimeUnixMS },
		Label:      func(r TrajectoryRef) string { return CursorFile.Name + " trajectory " + r.Path },
		Failed:     listErrs,
		Collect: func(state *State, ref TrajectoryRef) (bool, error) {
			return collectFile(store, ref, state, opts, &summary)
		},
		Sink: opts.Sink(),
	}.Run(refs)
	summary.Trajectories, summary.FilesChanged, summary.Errors, summary.Retention = res.Listed, res.Changed, res.Errors, res.Retention
	return summary, err
}

func collectFile(store *Store, ref TrajectoryRef, state *State, opts CollectOptions, summary *Summary) (bool, error) {
	if state.Collected(ref) {
		return false, nil
	}
	cursor := sessionsync.Cursor(&state.Files, ref.Path)
	trajectory, stats, err := store.Read(ref)
	summary.MalformedLines += stats.Malformed
	if stats.PartialTail {
		summary.PartialFiles++
	}
	if err != nil {
		return false, err
	}
	sessionID := sessionIDOf(trajectory)
	// A file that now holds another session, or fewer lines than the cursor has passed, was
	// rewritten rather than appended to: Harness² re-rolled the run into the same path. Its lines
	// are read from the start. A new session id names new events, so nothing already written is
	// written again; a rewrite of the same session keeps session.started from being repeated.
	if cursor.SessionID != "" && cursor.SessionID != sessionID {
		*cursor = Cursor{}
	} else if trajectory.LineCount < cursor.Line {
		cursor.Line = 0
	}
	cursor.SessionID = sessionID
	mapped := MapTrajectory(trajectory, MapOptions{MinLine: cursor.Line, SkipStarted: cursor.Started})
	if len(mapped) == 0 {
		cursor.Line = maxInt(cursor.Line, trajectory.LineCount)
		// A file with nothing new is not a changed file, but its size is remembered so it is not
		// read again until it changes.
		cursor.SizeBytes, cursor.ModTimeUnixMS = ref.SizeBytes, ref.ModTimeUnixMS
		return false, nil
	}
	out := sessionsync.Emit(opts.Sink().Emit, mapped, func(m *MappedEvent) *schema.Event { return &m.Event },
		func(m *MappedEvent) (int, bool) { return m.SourceLine, true })
	summary.EventsEmitted += out.Written
	commit(cursor, mapped, out, trajectory.LineCount)
	if out.Err != nil {
		return out.Written > 0, out.Err
	}
	cursor.SizeBytes, cursor.ModTimeUnixMS = ref.SizeBytes, ref.ModTimeUnixMS
	return true, nil
}

// commit advances the cursor over the lines whose events were all written (sessionsync.Through).
// One line can map to several events -- an apply_patch touching three files is three -- so a line
// with an unwritten event left on it stays behind the cursor and is mapped again whole by the next
// sweep, whose ids match the ones already written. On a clean pass every complete line advances,
// including the ones that mapped to nothing.
func commit(cursor *Cursor, mapped []MappedEvent, out sessionsync.Emitted, lineCount int) {
	cursor.Started = cursor.Started || out.Started
	cursor.Events += out.Written
	if out.Err == nil {
		cursor.Line = maxInt(cursor.Line, lineCount)
		return
	}
	if line, ok := sessionsync.Through(mapped, out.Written, func(m *MappedEvent) (int, bool) { return m.SourceLine, true }, nil); ok && line > cursor.Line {
		cursor.Line = line
	}
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
