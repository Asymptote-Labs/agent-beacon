package crushsession

import (
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/writer"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionsync"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionwindow"
)

const StateVersion = 1

// Cursor records how far Beacon has read one session. Sessions are keyed by database and id
// (stateKey): the id is a UUID, but two databases copied from one project would share it.
type Cursor struct {
	// UpdatedAtMS and SeenRowID are the session's SessionRef.UpdatedAtMS and MaxRowID at the last
	// sweep that read it whole, a pre-filter for sessions that cannot have changed (Collected).
	// Neither is recorded when a reply was held back, so that session is read again.
	UpdatedAtMS int64 `json:"updated_at_ms,omitempty"`
	SeenRowID   int64 `json:"seen_rowid,omitempty"`
	// RowID is the last message row whose events were all written.
	RowID int64 `json:"rowid,omitempty"`
	// Started records that session.started was written.
	Started bool `json:"started,omitempty"`
	// CostUSD is the session cost already recorded as token.usage.
	CostUSD float64 `json:"cost_usd,omitempty"`
	// Events is the running total of events handled for the session: written, or suppressed as
	// already recorded by the live hooks.
	Events int `json:"events,omitempty"`
}

type State struct {
	Version  int                `json:"version"`
	Sessions map[string]*Cursor `json:"sessions"`
}

func DefaultStatePath() string {
	base := filepath.Join(os.TempDir(), "beacon")
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		base = filepath.Join(home, ".beacon")
	}
	return filepath.Join(base, "endpoint", "state", "crush-sessions.json")
}

var stateFile = sessionsync.StateFile[State]{
	Name:  "Crush session",
	New:   func() *State { return &State{Version: StateVersion, Sessions: map[string]*Cursor{}} },
	Valid: func(s *State) bool { return s.Version == StateVersion && s.Sessions != nil },
	Stamp: func(s *State) {
		if s.Sessions == nil {
			s.Sessions = map[string]*Cursor{}
		}
		s.Version = StateVersion
	},
}

func LoadState(path string) (*State, error) { return stateFile.Load(path) }

func (s *State) Save(path string) error { return stateFile.Save(path, s) }

// stateKey names a session's cursor by its database and id.
func stateKey(ref SessionRef) string { return ref.Database.Path + "#" + ref.ID }

// Cursor returns the session's cursor, or nil when none has been recorded.
func (s *State) Cursor(ref SessionRef) *Cursor { return s.Sessions[stateKey(ref)] }

func (s *State) cursor(ref SessionRef) *Cursor {
	if s.Sessions == nil {
		s.Sessions = map[string]*Cursor{}
	}
	key := stateKey(ref)
	c := s.Sessions[key]
	if c == nil {
		c = &Cursor{}
		s.Sessions[key] = c
	}
	return c
}

// Collected reports whether the cursor has read the session as it stands: nothing updated since,
// no newer message row, and the cost already recorded. The time alone is not enough, since it is
// in whole seconds.
func (c *Cursor) Collected(ref SessionRef) bool {
	return c != nil && c.Events > 0 && c.UpdatedAtMS >= ref.UpdatedAtMS && c.SeenRowID >= ref.MaxRowID &&
		math.Abs(c.CostUSD-ref.CostUSD) <= costEpsilonUSD
}

type CollectOptions struct {
	// DataDir is Crush's global data directory; empty is DefaultDataDir.
	DataDir string
	// Database, when set, is one crush.db read instead of the projects.json list.
	Database  string
	StatePath string
	LogPath   string
	Write     bool
	UserMode  bool
	Print     bool
	Out       io.Writer
	// Since, when set, limits the sweep to sessions active at or after it, newest first. Older
	// ones are not read and their cursors do not move. The install-time backfill sets it.
	Since time.Time
	// Budget, when set, caps the bytes this sweep may append; the sweep stops at the first event
	// that does not fit and returns writer.ErrBudgetSpent.
	Budget *writer.Budget
	// RotateBytes is the size the runtime log rotates at while this sweep writes it; zero is
	// writer.DefaultRotateBytes.
	RotateBytes int64
	// LiveCoverage is what the live Crush hooks already recorded (see liveDuplicate).
	LiveCoverage sessionsync.LiveCoverage

	guard *writer.RetentionGuard
}

type SummaryResult struct {
	Sessions        int `json:"sessions"`
	SessionsChanged int `json:"sessions_changed"`
	EventsEmitted   int `json:"events_emitted"`
	Errors          int `json:"errors"`
	MalformedParts  int `json:"malformed_parts"`
	// EventsSuppressedLive counts events mapped but not emitted because the live hooks had
	// recorded them.
	EventsSuppressedLive int `json:"events_suppressed_live"`
	sessionsync.Retention
}

func CollectOnce(opts CollectOptions) (summary SummaryResult, err error) {
	if opts.Print && !opts.Write {
		opts.StatePath = ""
	}
	refs, listErr := NewStore(opts.DataDir, opts.Database).List()
	if listErr != nil && len(refs) == 0 {
		return summary, listErr
	}
	refs = sessionwindow.Recent(refs, opts.Since, func(r SessionRef) int64 { return r.UpdatedAtMS })
	summary.Sessions = len(refs)
	if len(refs) == 0 {
		return summary, listErr
	}
	state, err := LoadState(opts.StatePath)
	if err != nil {
		return summary, err
	}
	defer func() {
		if saveErr := state.Save(opts.StatePath); saveErr != nil && err == nil {
			err = fmt.Errorf("save Crush session collector state: %w", saveErr)
		}
	}()

	var errs []error
	if listErr != nil {
		summary.Errors++
		errs = append(errs, listErr)
	}
	opts.guard = sessionsync.NewRetentionGuard(opts.Print, opts.Write)
	var stopErr error
	for _, ref := range refs {
		changed, collectErr := collectSession(ref, state, opts, &summary)
		if changed {
			summary.SessionsChanged++
		}
		if sessionsync.Stopped(collectErr) {
			// Not a failed session: it and the rest are left for a later sync, with cursors
			// past only what was written.
			stopErr = collectErr
			errs = append(errs, collectErr)
			break
		}
		if collectErr != nil {
			summary.Errors++
			errs = append(errs, fmt.Errorf("Crush session %s: %w", ref.ID, collectErr))
		}
	}
	if rotatedOut := summary.Finish(opts.sink(), stopErr); rotatedOut != nil {
		errs = append(errs, rotatedOut)
	}
	return summary, errors.Join(errs...)
}

func collectSession(ref SessionRef, state *State, opts CollectOptions, summary *SummaryResult) (bool, error) {
	cursor := state.cursor(ref)
	if cursor.Collected(ref) {
		return false, nil
	}
	data, stats, err := readSession(ref)
	summary.MalformedParts += stats.MalformedParts
	if err != nil {
		return false, err
	}
	mapped := MapSession(data, MapOptions{AfterRowID: cursor.RowID, SkipStarted: cursor.Started, CostSeenUSD: cursor.CostUSD})
	heldBack := hasUnfinishedReply(data)
	written, changed := 0, false
	for _, item := range mapped {
		if item.SourceKind == SourceCost && item.Event.Event.Action == "" {
			// A cost that went down: a new baseline, nothing to write.
			written++
			continue
		}
		if liveDuplicate(item, ref.ID, opts.LiveCoverage) {
			written++
			summary.EventsSuppressedLive++
			continue
		}
		if err := opts.sink().Emit(item.Event); err != nil {
			commit(cursor, mapped, written)
			return changed, err
		}
		written++
		changed = true
		summary.EventsEmitted++
	}
	commit(cursor, mapped, written)
	if !heldBack {
		cursor.UpdatedAtMS, cursor.SeenRowID = ref.UpdatedAtMS, ref.MaxRowID
	}
	return changed, nil
}

// hasUnfinishedReply reports whether the session has an assistant message Crush is still
// writing, which MapSession stops at.
func hasUnfinishedReply(data SessionData) bool {
	for _, message := range data.Messages {
		if message.Role == RoleAssistant && !message.Finished {
			return true
		}
	}
	return false
}

// liveDuplicate reports whether the live hooks already recorded item. Crush hooks carry no prompt
// text and only the turn's last reply, so prompts and replies are matched by content hash, never
// by time; reasoning and cost are never covered. Everything else is LiveCoverage.Suppresses.
func liveDuplicate(item MappedEvent, sessionID string, coverage sessionsync.LiveCoverage) bool {
	hash := ""
	if item.Event.Content != nil {
		hash = item.Event.Content.Hash
	}
	switch item.Event.Event.Action {
	case "prompt.submitted":
		return coverage.RecordedPrompt(sessionID, hash)
	case "session.handoff":
		return false
	case "agent.message":
		return coverage.RecordedReply(sessionID, hash)
	}
	return coverage.Suppresses(sessionID, item.Event.Event.Action, item.TimestampMS)
}

// commit advances the cursor over the events that were written. A message counts as read only
// once every event it produced was written; one with an unwritten event stays behind the cursor
// and is mapped again, under the same event ids, by the next sweep.
func commit(cursor *Cursor, mapped []MappedEvent, written int) {
	blocked := int64(-1)
	for _, item := range mapped[written:] {
		if item.SourceKind == SourceMessage && (blocked < 0 || item.SourceRowID < blocked) {
			blocked = item.SourceRowID
		}
	}
	for _, item := range mapped[:written] {
		switch item.SourceKind {
		case SourceSession:
			cursor.Started = true
		case SourceCost:
			cursor.CostUSD = item.CostUSD
		case SourceMessage:
			if (blocked < 0 || item.SourceRowID < blocked) && item.SourceRowID > cursor.RowID {
				cursor.RowID = item.SourceRowID
			}
		}
	}
	cursor.Events += written
}

func (o CollectOptions) sink() sessionsync.Sink {
	return sessionsync.Sink{Print: o.Print, Out: o.Out, Write: o.Write, Log: writer.Options{Path: o.LogPath, UserMode: o.UserMode, RotateSize: o.RotateBytes, Budget: o.Budget, Guard: o.guard}}
}
