package piformat

import (
	"path/filepath"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionsync"
)

const StateVersion = 1

// Cursor is how far the collector has read one transcript.
type Cursor struct {
	LastLine  int   `json:"last_line"`
	Started   bool  `json:"started"`
	ModTimeMS int64 `json:"mod_time_ms,omitempty"`
	SizeBytes int64 `json:"size_bytes,omitempty"`
	// SubagentOf is the session that spawned this one, kept so the events of a later sweep name it
	// even if the transcript's header no longer can.
	SubagentOf string `json:"subagent_of,omitempty"`
	// CopiedThrough is the last line of the copy of its parent's conversation a fork or branch
	// starts with (Store.copies). The copy is written ahead of the session's own entries, so a sweep
	// past it need not read the parent again.
	CopiedThrough int `json:"copied_through,omitempty"`
}

type State struct {
	Version int                `json:"version"`
	Files   map[string]*Cursor `json:"files"`
}

// CursorFile is the runtime's cursor file.
func (r Runtime) CursorFile() sessionsync.StateFile[State] {
	return sessionsync.StateFile[State]{
		Name:          r.Name,
		StateLocation: r.State,
		New:           func() *State { return &State{Version: StateVersion, Files: map[string]*Cursor{}} },
		Valid:         func(s *State) bool { return s.Version == StateVersion && s.Files != nil },
		Stamp:         func(s *State) { s.Version = StateVersion },
	}
}

// LoadState reads the runtime's cursor file at path.
func (r Runtime) LoadState(path string) (*State, error) { return r.CursorFile().Load(path) }

// Collected reports whether the cursor has read ref as it is now: a transcript it has read lines
// of, at the size and modification time it was last read at, has nothing new.
func (s *State) Collected(ref SessionRef) bool {
	c := s.Files[StateKey(ref.Path)]
	return c != nil && c.LastLine > 0 && c.ModTimeMS == ref.ModTimeMS && c.SizeBytes == ref.SizeBytes
}

// StateKey is the key a transcript's cursor is filed under: its absolute path.
func StateKey(path string) string {
	if abs, err := filepath.Abs(path); err == nil {
		return abs
	}
	return path
}
