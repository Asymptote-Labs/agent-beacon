package warpsession

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/writer"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionsync"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionwindow"
)

const StateVersion = 2

// stateCheckpointInterval is how often a sweep saves its cursors while it runs, so a first sync
// over many conversations that is stopped partway does not start again from nothing.
const stateCheckpointInterval = 5 * time.Second

// Cursor records what Beacon has written for one conversation.
//
// It is the set of event ids written rather than a position, because a Warp conversation is not an
// append-only log. Warp rewrites every task of a conversation each time it saves it, a subagent's
// task grows alongside its parent's, a rewind deletes messages, and a message streamed in pieces is
// rewritten in place. Every event's id is derived from the message it came from (see eventID), so
// the set is all the collector needs to tell a new action from one already written.
type Cursor struct {
	// UpdatedAtMS is the conversation's last-seen modification time. A conversation whose time has
	// not moved since every event it maps was written is not read again.
	UpdatedAtMS int64 `json:"updated_at_ms,omitempty"`
	// Emitted holds the id of every event written, with the message it was mapped from, so an id is
	// forgotten only once Warp no longer holds that message (see collectSession).
	Emitted map[string]EmittedFrom `json:"emitted,omitempty"`
	// Pending says the last read held back messages still being written, so the conversation is
	// read again even if its modification time has not moved.
	Pending bool `json:"pending,omitempty"`
}

// EmittedFrom is the message an event was mapped from: its task and its own id, both empty for
// session.started.
type EmittedFrom struct {
	Task    string `json:"t,omitempty"`
	Message string `json:"m,omitempty"`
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
	return filepath.Join(base, "endpoint", "state", "warp-sessions.json")
}

var stateFile = sessionsync.StateFile[State]{
	Name:  "Warp session",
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

func (s *State) cursor(id string) *Cursor {
	if s.Sessions == nil {
		s.Sessions = map[string]*Cursor{}
	}
	c := s.Sessions[id]
	if c == nil {
		c = &Cursor{}
		s.Sessions[id] = c
	}
	return c
}

type CollectOptions struct {
	// DBPaths are explicit warp.sqlite files; empty reads every one DefaultDBPaths finds.
	DBPaths   []string
	StatePath string
	LogPath   string
	Write     bool
	UserMode  bool
	Print     bool
	Out       io.Writer
	// Since, when set, limits the sweep to conversations modified at or after it, newest first.
	// Older ones are not read and their cursors do not move, so a later sync still collects them.
	// The install-time backfill sets it; an ordinary sync leaves it zero.
	Since time.Time
	// Budget, when set, caps the bytes this sweep may append. The sweep stops at the first event
	// that does not fit and returns writer.ErrBudgetSpent, with cursors past only what was written.
	Budget *writer.Budget
	// RotateBytes is the size the runtime log rotates at while this sweep writes it; zero is
	// writer.DefaultRotateBytes.
	RotateBytes int64
	// Now is when the sweep reads, for the quiet period; zero is the current time.
	Now time.Time

	// guard keeps the sweep from rotating its own output out of the log; CollectOnce sets it.
	guard *writer.RetentionGuard
}

type Summary struct {
	Databases       int `json:"databases"`
	Sessions        int `json:"sessions"`
	SessionsChanged int `json:"sessions_changed"`
	EventsEmitted   int `json:"events_emitted"`
	Errors          int `json:"errors"`
	// MalformedTasks counts task blobs that did not decode, OversizedTasks those over
	// MaxTaskBytes; both are skipped and the rest of their conversation read.
	MalformedTasks int `json:"malformed_tasks"`
	OversizedTasks int `json:"oversized_tasks"`
	// DelegatedSessions counts conversations Warp delegated to another agent's CLI, which are
	// skipped (see SessionRef.DelegatedHarness).
	DelegatedSessions int `json:"delegated_sessions"`
	// PendingSessions counts conversations with messages still being written, held back until
	// they settle.
	PendingSessions int `json:"pending_sessions"`
	sessionsync.Retention
}

func CollectOnce(opts CollectOptions) (summary Summary, err error) {
	if opts.Print && !opts.Write {
		opts.StatePath = ""
	}
	stores := NewStores(opts.DBPaths...)
	summary.Databases = len(stores)
	refs, listErr := stores.List()
	if listErr != nil && len(refs) == 0 {
		return summary, listErr
	}
	refs = sessionwindow.Recent(refs, opts.Since, func(r SessionRef) int64 { return r.ModTimeUnixMS })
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
			err = fmt.Errorf("save Warp session collector state: %w", saveErr)
		}
	}()

	byPath := map[string]*Store{}
	for _, store := range stores {
		byPath[store.DBPath] = store
	}

	var errs []error
	if listErr != nil {
		summary.Errors++
		errs = append(errs, listErr)
	}
	saved := time.Now()
	opts.guard = sessionsync.NewRetentionGuard(opts.Print, opts.Write)
	var stopErr error
	for _, ref := range refs {
		if time.Since(saved) >= stateCheckpointInterval {
			if err := state.Save(opts.StatePath); err == nil {
				saved = time.Now()
			}
		}
		if ref.DelegatedHarness() != "" || ref.Data.IsRemoteChild {
			summary.DelegatedSessions++
			continue
		}
		store := byPath[ref.DBPath]
		if store == nil {
			store = &Store{DBPath: ref.DBPath}
		}
		changed, collectErr := collectSession(store, ref, state, opts, &summary)
		if sessionsync.Stopped(collectErr) {
			// Not a failed conversation: this one and the rest are left for a later sync, with
			// cursors that have not moved past anything that was not written.
			if changed {
				summary.SessionsChanged++
			}
			stopErr = collectErr
			errs = append(errs, collectErr)
			break
		}
		if collectErr != nil {
			summary.Errors++
			errs = append(errs, fmt.Errorf("Warp conversation %s: %w", ref.ID, collectErr))
			continue
		}
		if changed {
			summary.SessionsChanged++
		}
	}
	if rotatedOut := summary.Finish(opts.sink(), stopErr); rotatedOut != nil {
		errs = append(errs, rotatedOut)
	}
	if len(errs) > 0 {
		return summary, errors.Join(errs...)
	}
	return summary, nil
}

func collectSession(store *Store, ref SessionRef, state *State, opts CollectOptions, summary *Summary) (bool, error) {
	cursor := state.cursor(ref.ID)
	if !cursor.Pending && len(cursor.Emitted) > 0 && ref.ModTimeUnixMS > 0 && ref.ModTimeUnixMS <= cursor.UpdatedAtMS {
		return false, nil
	}
	data, stats, err := store.Read(ref)
	summary.MalformedTasks += stats.Malformed
	summary.OversizedTasks += stats.Oversized
	if err != nil {
		return false, err
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	mapped := MapSession(data, MapOptions{Now: now})
	pending := ref.ModTimeUnixMS > 0 && now.Sub(time.UnixMilli(ref.ModTimeUnixMS)) < QuietPeriod
	if pending {
		summary.PendingSessions++
	}
	if cursor.Emitted == nil {
		cursor.Emitted = make(map[string]EmittedFrom, len(mapped))
	}
	changed := false
	for _, item := range mapped {
		id := item.Event.Event.ID
		if _, written := cursor.Emitted[id]; written {
			continue
		}
		if err := opts.sink().Emit(item.Event); err != nil {
			// The ids already written stay recorded, so a retry resumes rather than doubling the
			// log, and the conversation's time is left alone so the next sweep comes back for the
			// rest.
			cursor.Pending = true
			return changed, err
		}
		cursor.Emitted[id] = EmittedFrom{Task: item.TaskID, Message: item.MessageID}
		summary.EventsEmitted++
		changed = true
	}
	forgetDeletedMessages(cursor, data.Tasks)
	cursor.UpdatedAtMS = ref.ModTimeUnixMS
	cursor.Pending = pending
	return changed, nil
}

// forgetDeletedMessages drops the ids of events whose message Warp has deleted (a rewind), so the
// cursor stays proportional to what Warp holds. Only a message missing from a task this read
// returned counts as deleted. A task the read did not return -- not yet written again after Warp
// deleted it to save the conversation, or skipped as malformed or oversized -- keeps its ids, and so
// does a message that is there but maps to nothing for now (a reply streaming again after the
// conversation changed), since either comes back with the same ids.
func forgetDeletedMessages(cursor *Cursor, tasks []Task) {
	held := make(map[string]map[string]bool, len(tasks))
	for i := range tasks {
		messages := held[tasks[i].ID]
		if messages == nil {
			messages = make(map[string]bool, len(tasks[i].Messages))
			held[tasks[i].ID] = messages
		}
		for _, msg := range tasks[i].Messages {
			messages[msg.ID] = true
		}
	}
	for id, from := range cursor.Emitted {
		if from.Message == "" {
			continue
		}
		if messages, read := held[from.Task]; read && !messages[from.Message] {
			delete(cursor.Emitted, id)
		}
	}
}

func (o CollectOptions) sink() sessionsync.Sink {
	return sessionsync.Sink{Print: o.Print, Out: o.Out, Write: o.Write, Log: writer.Options{Path: o.LogPath, UserMode: o.UserMode, RotateSize: o.RotateBytes, Budget: o.Budget, Guard: o.guard}}
}
