package copilotsession

import (
	"path/filepath"
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionsync"
)

type Cursor struct {
	LastLine      int   `json:"last_line"`
	SizeBytes     int64 `json:"size_bytes,omitempty"`
	ModTimeUnixMS int64 `json:"mtime_unix_ms,omitempty"`
	Started       bool  `json:"started,omitempty"`
	PartialTail   bool  `json:"partial_tail,omitempty"`
}

type State struct {
	Version int                `json:"version"`
	Files   map[string]*Cursor `json:"files"`
}

type CollectOptions struct {
	sessionsync.Options
	CopilotDir string
	Workspace  string
	SessionID  string
}

type Summary struct {
	Sessions        int `json:"sessions"`
	SessionsChanged int `json:"sessions_changed"`
	EventsEmitted   int `json:"events_emitted"`
	Errors          int `json:"errors"`
	MalformedLines  int `json:"malformed_lines"`
	PartialSessions int `json:"partial_sessions"`
	sessionsync.Retention
}

// CursorFile is the collector's cursor file.
var CursorFile = sessionsync.StateFile[State]{
	Name:          asymptoteobserve.HarnessDisplayName(Harness),
	StateLocation: sessionsync.StateLocation{File: "copilot.json", SystemFile: "copilot-state.json"},
	New:           func() *State { return &State{Version: StateVersion, Files: map[string]*Cursor{}} },
	Valid:         func(s *State) bool { return s.Version == StateVersion && s.Files != nil },
	Stamp:         func(s *State) { s.Version = StateVersion },
}

func LoadState(path string) (*State, error) { return CursorFile.Load(path) }

func (s *State) Save(path string) error { return CursorFile.Save(path, s) }

// Collected reports whether the cursor has read ref as it is now: a session log whose size and
// modification time match the ones it was last read at, and that did not end in a record Copilot
// was still writing, has nothing new.
func (s *State) Collected(ref SessionRef) bool {
	c := s.Files[ref.Path]
	return c != nil && c.SizeBytes == ref.SizeBytes && c.ModTimeUnixMS == ref.ModTimeUnixMS && !c.PartialTail
}

func CollectOnce(opts CollectOptions) (summary Summary, err error) {
	if opts.Print {
		opts.StatePath = ""
		opts.Write = false
	}
	store, err := NewStore(opts.CopilotDir)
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
	}.Run(FilterRefs(refs, opts))
	summary.Sessions, summary.SessionsChanged, summary.Errors, summary.Retention = res.Listed, res.Changed, res.Errors, res.Retention
	return summary, err
}

func collectSession(store *Store, ref SessionRef, state *State, opts CollectOptions, summary *Summary) (bool, error) {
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
	mapped := MapSession(ref, records, MapOptions{MinLine: cursor.LastLine, SkipSessionStarted: cursor.Started})
	if len(mapped) == 0 {
		advanceCursor(cursor, ref, records, stats)
		return false, nil
	}
	out := sessionsync.Emit(opts.Sink().Emit, mapped, func(m *MappedEvent) *schema.Event { return &m.Event },
		func(m *MappedEvent) (int, bool) { return m.SourceLine, true })
	summary.EventsEmitted += out.Written
	cursor.Started = cursor.Started || out.Started
	if out.Err != nil {
		advanceCursorPartial(cursor, mapped, out.Written)
		return true, out.Err
	}
	advanceCursor(cursor, ref, records, stats)
	return true, nil
}

func advanceCursor(cursor *Cursor, ref SessionRef, records []Record, stats Stats) {
	if len(records) > 0 {
		cursor.LastLine = records[len(records)-1].Line
	}
	cursor.SizeBytes = ref.SizeBytes
	cursor.ModTimeUnixMS = ref.ModTimeUnixMS
	cursor.PartialTail = stats.PartialTail
	for _, record := range records {
		if record.Type == "session.start" && record.Line <= cursor.LastLine {
			cursor.Started = true
			break
		}
	}
}

// advanceCursorPartial moves the cursor past the source lines whose events were all written, the
// first written of mapped (sessionsync.Through).
func advanceCursorPartial(cursor *Cursor, mapped []MappedEvent, written int) {
	if line, ok := sessionsync.Through(mapped, written, func(m *MappedEvent) (int, bool) { return m.SourceLine, true }, nil); ok && line > cursor.LastLine {
		cursor.LastLine = line
	}
}

func FilterRefs(refs []SessionRef, opts CollectOptions) []SessionRef {
	sessionID := strings.TrimSpace(opts.SessionID)
	workspace := cleanPath(opts.Workspace)
	if sessionID == "" && workspace == "" {
		return refs
	}
	out := refs[:0]
	for _, ref := range refs {
		if sessionID != "" && ref.ID != sessionID {
			continue
		}
		if workspace != "" && cleanPath(workspaceOf(ref)) != workspace {
			continue
		}
		out = append(out, ref)
	}
	return out
}

func workspaceOf(ref SessionRef) string {
	if ref.Meta == nil {
		return ""
	}
	if strings.TrimSpace(ref.Meta.CWD) != "" {
		return ref.Meta.CWD
	}
	return ref.Meta.GitRoot
}

func cleanPath(path string) string {
	path = strings.TrimSpace(path)
	if path == "" {
		return ""
	}
	if abs, err := filepath.Abs(path); err == nil {
		return filepath.Clean(abs)
	}
	return filepath.Clean(path)
}
