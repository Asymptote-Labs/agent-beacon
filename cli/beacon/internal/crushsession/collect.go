package crushsession

import (
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionsync"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

const StateVersion = 1

// Cursor records how far Beacon has collected one Crush session.
type Cursor struct {
	UpdatedAtSec int64   `json:"updated_at_sec,omitempty"`
	RowID        int64   `json:"row_id,omitempty"`
	Started      bool    `json:"started,omitempty"`
	Cost         float64 `json:"cost,omitempty"`
	Events       int     `json:"events,omitempty"`
}

// State is the persisted cursor map keyed by SessionRef.CursorKey().
type State struct {
	Version  int                `json:"version"`
	Sessions map[string]*Cursor `json:"sessions"`
}

// CursorFile is the collector's cursor file.
var CursorFile = sessionsync.StateFile[State]{
	Name:          asymptoteobserve.HarnessDisplayName(Harness),
	StateLocation: sessionsync.StateLocation{File: "crush-sessions.json"},
	New:           func() *State { return &State{Version: StateVersion, Sessions: map[string]*Cursor{}} },
	Valid:         func(s *State) bool { return s.Version == StateVersion && s.Sessions != nil },
	Stamp: func(s *State) {
		if s.Sessions == nil {
			s.Sessions = map[string]*Cursor{}
		}
		s.Version = StateVersion
	},
}

func LoadState(path string) (*State, error) { return CursorFile.Load(path) }

func (s *State) Save(path string) error { return CursorFile.Save(path, s) }

// Collected reports whether the cursor has reached ref's last update timestamp (used by `status`).
func (s *State) Collected(ref SessionRef) bool {
	c := s.Sessions[ref.CursorKey()]
	return c != nil && c.UpdatedAtSec >= ref.UpdatedAtSec && c.Events > 0
}

// skipSweep reports whether a sweep can safely skip reading ref from SQLite. Crush's
// sessions.updated_at has one-second resolution, so only a session strictly older than the
// cursor's recorded timestamp is skipped; a same-second write is re-checked (AfterRowID and
// PrevCost prevent duplicates).
func (s *State) skipSweep(ref SessionRef) bool {
	c := s.Sessions[ref.CursorKey()]
	return c != nil && c.UpdatedAtSec > ref.UpdatedAtSec && c.Events > 0
}

// CollectOptions configures a single Crush session-store sweep.
type CollectOptions struct {
	sessionsync.Options
	ProjectsFile string
	DataDir      string
	LiveCoverage sessionsync.LiveCoverage
}

// SummaryResult reports what one sweep found and emitted.
type SummaryResult struct {
	Sessions             int `json:"sessions"`
	SessionsChanged      int `json:"sessions_changed"`
	EventsEmitted        int `json:"events_emitted"`
	EventsSuppressedLive int `json:"events_suppressed_live"`
	SkippedDatabases     int `json:"skipped_databases"`
	Errors               int `json:"errors"`
	sessionsync.Retention
}

// CollectOnce runs a single sweep across all Crush databases listed by projects.json (or DataDir).
func CollectOnce(opts CollectOptions) (summary SummaryResult, err error) {
	if opts.Print && !opts.Write {
		opts.StatePath = ""
	}
	listed, listErr := NewStore(opts.ProjectsFile, opts.DataDir).List()
	summary.SkippedDatabases = listed.SkippedDatabases
	if listErr != nil && len(listed.Sessions) == 0 {
		return summary, listErr
	}
	opts.StartSweep()
	res, err := sessionsync.Sweep[SessionRef, State]{
		State:     CursorFile,
		StatePath: opts.StatePath,
		Since:     opts.Since,
		Modified:  func(r SessionRef) int64 { return r.UpdatedAtMS() },
		Label:     func(r SessionRef) string { return CursorFile.Name + " session " + r.ID },
		Failed:    []error{listErr},
		Collect: func(state *State, ref SessionRef) (bool, error) {
			return collectSession(ref, state, opts, &summary)
		},
		Sink: opts.Sink(),
	}.Run(listed.Sessions)
	summary.Sessions, summary.SessionsChanged, summary.Errors, summary.Retention = res.Listed, res.Changed, res.Errors, res.Retention
	return summary, err
}

func collectSession(ref SessionRef, state *State, opts CollectOptions, summary *SummaryResult) (bool, error) {
	if state.skipSweep(ref) {
		return false, nil
	}
	cursor := sessionsync.Cursor(&state.Sessions, ref.CursorKey())
	data, err := ReadSession(ref)
	if err != nil {
		return false, err
	}

	mapped := MapSession(data, MapOptions{
		AfterRowID:  cursor.RowID,
		SkipStarted: cursor.Started,
		PrevCost:    cursor.Cost,
	})
	if len(mapped.Events) == 0 {
		if !mapped.HeldBack {
			cursor.UpdatedAtSec = ref.UpdatedAtSec
		}
		return false, nil
	}

	sink := opts.Sink()
	sessionsync.Sequence(mapped.Events, func(m *MappedEvent) *schema.Event { return &m.Event }, recordOf)
	written := 0
	var recordedPromptRowID int64
	for _, item := range mapped.Events {
		if liveDuplicate(item, ref.ID, opts.LiveCoverage, &recordedPromptRowID) {
			written++
			summary.EventsSuppressedLive++
			continue
		}
		if err := sink.Emit(item.Event); err != nil {
			commit(cursor, ref, mapped.Events, written)
			return true, err
		}
		written++
		summary.EventsEmitted++
	}
	commit(cursor, ref, mapped.Events, written)
	if !mapped.HeldBack {
		cursor.UpdatedAtSec = ref.UpdatedAtSec
	}
	return true, nil
}

// liveDuplicate reports whether the live Crush hooks already recorded item.
//   - User bang-mode shell_command events are never suppressed (Crush fires no tool hook for them).
//   - Prompts are matched by content hash (Crush hooks emit no prompts today, so all are backfilled).
//   - Assistant replies (`agent.message`) are matched by content hash against hook TurnEnd replies,
//     suppressing duplicate final replies while keeping intermediate replies and reasoning.
//   - Everything else (session.started and agent tool/command/file/MCP events) uses Suppresses.
func liveDuplicate(item MappedEvent, sessionID string, coverage sessionsync.LiveCoverage, recordedPromptRowID *int64) bool {
	if item.UserShell {
		return false
	}
	switch item.Event.Event.Action {
	case "prompt.submitted":
		hash := ""
		if item.Event.Content != nil {
			hash = item.Event.Content.Hash
		}
		if !coverage.RecordedPrompt(sessionID, hash) {
			return false
		}
		*recordedPromptRowID = item.RowID
		return true
	case "session.handoff":
		return item.RowID > 0 && item.RowID == *recordedPromptRowID
	case "agent.message":
		hash := ""
		if item.Event.Content != nil {
			hash = item.Event.Content.Hash
		}
		return coverage.RecordedMessage(sessionID, hash)
	}
	return coverage.Suppresses(sessionID, item.Event.Event.Action, item.TimestampMS)
}

func commit(cursor *Cursor, ref SessionRef, mapped []MappedEvent, written int) {
	for _, item := range mapped[:written] {
		switch item.SourceKind {
		case SourceSession:
			cursor.Started = true
		case SourceUsage:
			cursor.Cost = ref.Cost
		}
	}
	rowID, ok := sessionsync.Through(mapped, written, recordOf, nil)
	if ok && rowID > cursor.RowID {
		cursor.RowID = rowID
	}
	cursor.Events += written
}

func recordOf(m *MappedEvent) (int64, bool) {
	return m.RowID, m.SourceKind == SourceMessage
}
