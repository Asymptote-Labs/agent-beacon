package dshsession

import (
	"path/filepath"
	"strings"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionsync"
)

type Cursor struct {
	LastLine     int   `json:"last_line"`
	Started      bool  `json:"started"`
	SizeBytes    int64 `json:"size_bytes,omitempty"`
	ModTimeMS    int64 `json:"mod_time_ms,omitempty"`
	Events       int   `json:"events,omitempty"`
	PartialTail  bool  `json:"partial_tail,omitempty"`
	PartialFrame bool  `json:"partial_frame,omitempty"`
}

type State struct {
	Version int                `json:"version"`
	Sources map[string]*Cursor `json:"sources"`
}

type CollectOptions struct {
	sessionsync.Options
	DSHHome   string
	Workspace string
	SessionID string
}

type Summary struct {
	Sessions        int `json:"sessions"`
	SessionsChanged int `json:"sessions_changed"`
	EventsEmitted   int `json:"events_emitted"`
	SpoolEvents     int `json:"spool_events,omitempty"`
	// SpoolRejected counts staged lines the drain refused: unreadable, or not a hook event of the
	// session whose workspace held them.
	SpoolRejected   int `json:"spool_rejected,omitempty"`
	Errors          int `json:"errors"`
	MalformedLines  int `json:"malformed_lines"`
	PartialSessions int `json:"partial_sessions"`
	sessionsync.Retention
}

// CursorFile is the collector's cursor file.
var CursorFile = sessionsync.StateFile[State]{
	Name:          asymptoteobserve.HarnessDisplayName(Harness),
	StateLocation: sessionsync.StateLocation{File: "dsh.json", SystemFile: "dsh-state.json"},
	New:           func() *State { return &State{Version: StateVersion, Sources: map[string]*Cursor{}} },
	Valid:         func(s *State) bool { return s.Version == StateVersion && s.Sources != nil },
	Stamp:         func(s *State) { s.Version = StateVersion },
}

func LoadState(path string) (*State, error) { return CursorFile.Load(path) }

func (s *State) Save(path string) error { return CursorFile.Save(path, s) }

// Collected reports whether the cursor has read ref as it is now: a session file whose size and
// modification time match the ones it was last read at, and that did not end in a record or a
// compressed frame DeepSeek was still writing, has nothing new.
func (s *State) Collected(ref SessionRef) bool {
	c := s.Sources[ref.Path]
	return c != nil && c.ModTimeMS == ref.ModTimeUnixMS && c.SizeBytes == ref.SizeBytes && !c.PartialTail && !c.PartialFrame
}

func CollectOnce(opts CollectOptions) (summary Summary, err error) {
	store, err := NewStore(opts.DSHHome)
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
		// Drain before the store mapping so the live hook copy of an event lands first. The writer
		// keeps the line it saw and skips a matching candidate, so wherever the two capture paths
		// describe one event identically (same key, same call id), the surviving copy is the
		// collection_method=hook line doctor's capture check counts, not the poll backfill of the
		// same moment. A stop leaves the rest staged for a later sync.
		Prelude:     func(ref SessionRef) error { return drainSessionSpool(ref, opts, &summary) },
		PreludeName: "spool",
		Collect: func(state *State, ref SessionRef) (bool, error) {
			return collectSession(store, ref, state, opts, &summary)
		},
		Sink: opts.Sink(),
	}.Run(filterRefs(refs, opts))
	summary.Sessions, summary.SessionsChanged, summary.Errors, summary.Retention = res.Listed, res.Changed, res.Errors, res.Retention
	return summary, err
}

func collectSession(store *Store, ref SessionRef, state *State, opts CollectOptions, summary *Summary) (bool, error) {
	if state.Collected(ref) {
		return false, nil
	}
	cursor := sessionsync.Cursor(&state.Sources, ref.Path)
	if ref.SizeBytes < cursor.SizeBytes {
		cursor.LastLine = 0
		cursor.Started = false
	}
	records, stats, err := store.Read(ref)
	summary.MalformedLines += stats.Malformed
	if stats.PartialTail || stats.PartialFrame {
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
	out := sessionsync.Emit(func(event schema.Event) error { return emitEvent(event, opts) }, mapped,
		func(m *MappedEvent) *schema.Event { return &m.Event }, func(m *MappedEvent) (int, bool) { return m.SourceLine, true })
	summary.EventsEmitted += out.Written
	cursor.Events += out.Written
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
	cursor.ModTimeMS = ref.ModTimeUnixMS
	cursor.PartialTail = stats.PartialTail
	cursor.PartialFrame = stats.PartialFrame
	for _, record := range records {
		if record.Kind == "session" && record.Line <= cursor.LastLine {
			cursor.Started = true
			break
		}
	}
}

// advanceCursorPartial moves the cursor past the source lines whose events were all written, the
// first written of mapped (sessionsync.Through). One line maps to several events (an assistant
// message's reasoning, text and token usage), and a line left half written is read again whole.
func advanceCursorPartial(cursor *Cursor, mapped []MappedEvent, written int) {
	if line, ok := sessionsync.Through(mapped, written, func(m *MappedEvent) (int, bool) { return m.SourceLine, true }, nil); ok && line > cursor.LastLine {
		cursor.LastLine = line
	}
}

// emitEvent emits through the options' sink, swapped by tests to fail a chosen write.
var emitEvent = func(event schema.Event, opts CollectOptions) error { return opts.Sink().Emit(event) }

func filterRefs(refs []SessionRef, opts CollectOptions) []SessionRef {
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
		if workspace != "" {
			cwd := ""
			if ref.Meta != nil {
				cwd = cleanPath(ref.Meta.CWD)
			}
			if cwd != workspace {
				continue
			}
		}
		out = append(out, ref)
	}
	return out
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
