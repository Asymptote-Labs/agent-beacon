package zedsession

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

const StateVersion = 1

// Cursor records how far Beacon has read one thread.
//
// Zed appends to a thread while it runs and rewrites it when a user edits an earlier prompt, so the
// cursor keeps a content hash of every message it has emitted rather than a count: on the next
// sweep the hashes say how many leading messages are unchanged (the common prefix), and only the
// messages past that prefix are emitted. Appending a turn leaves the prefix intact; editing an
// earlier turn shortens it, so the rewritten tail is re-emitted. The message's content hash is
// folded into its event ids (see mapper.eventID), so a resent unchanged message keeps its ids (and
// readers dedupe it) while an edited message gets fresh ids rather than reusing the pre-edit ones.
type Cursor struct {
	// UpdatedAtMS is the thread's last-seen modification time, a cheap pre-check that skips a thread
	// that cannot have changed. Zed's updated_at advances on an edit as well as an append.
	UpdatedAtMS int64 `json:"updated_at_ms,omitempty"`
	// Started records that session.started was written. It has no position of its own.
	Started bool `json:"started,omitempty"`
	// Hashes is the content hash of each emitted message, by index.
	Hashes []string `json:"hashes,omitempty"`
	// CumulativeTokens is the thread's cumulative token usage as of the last token.usage this
	// collector emitted. The next sweep emits the delta between it and the thread's current total,
	// so token spend is captured once and never double counted. Nil until a token.usage is emitted.
	CumulativeTokens *TokenUsage `json:"cumulative_tokens,omitempty"`
	// Skipped records that this thread was skipped as a legacy format Beacon cannot decode, so the
	// next sweep skips it again until Zed rewrites it (which advances UpdatedAtMS). It is never
	// reported as collected.
	Skipped bool `json:"skipped,omitempty"`
}

type State struct {
	Version  int                `json:"version"`
	Sessions map[string]*Cursor `json:"sessions"`
}

// DefaultStatePath is the per-user cursor file.
func DefaultStatePath() string {
	base := filepath.Join(os.TempDir(), "beacon")
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		base = filepath.Join(home, ".beacon")
	}
	return filepath.Join(base, "endpoint", "state", "zed-sessions.json")
}

var stateFile = sessionsync.StateFile[State]{
	Name:  "Zed Agent session",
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
	// DataDir is an explicit Zed data directory; empty reads DefaultDataDir.
	DataDir   string
	StatePath string
	LogPath   string
	Write     bool
	UserMode  bool
	Print     bool
	Out       io.Writer
	// Since, when set, limits the sweep to threads modified at or after it, newest first. The
	// install-time backfill sets it; an ordinary sync leaves it zero.
	Since time.Time
	// Budget, when set, caps the bytes this sweep may append.
	Budget *writer.Budget
	// RotateBytes is the size the runtime log rotates at while this sweep writes it; zero is
	// writer.DefaultRotateBytes.
	RotateBytes int64

	guard *writer.RetentionGuard
}

type SummaryResult struct {
	Sessions        int `json:"sessions"`
	SessionsChanged int `json:"sessions_changed"`
	EventsEmitted   int `json:"events_emitted"`
	Errors          int `json:"errors"`
	// Skipped counts threads in a legacy format Beacon cannot decode; they are not collected and
	// not errors. Zed upgrades such a thread to the current format the next time it is opened.
	Skipped int `json:"skipped,omitempty"`
	sessionsync.Retention
}

func CollectOnce(opts CollectOptions) (summary SummaryResult, err error) {
	if opts.Print && !opts.Write {
		opts.StatePath = ""
	}
	store := NewStore(opts.DataDir)
	refs, listErr := store.List()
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
			err = fmt.Errorf("save Zed Agent session collector state: %w", saveErr)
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
		changed, collectErr := collectSession(store, ref, state, opts, &summary)
		if sessionsync.Stopped(collectErr) {
			if changed {
				summary.SessionsChanged++
			}
			stopErr = collectErr
			errs = append(errs, collectErr)
			break
		}
		if collectErr != nil {
			summary.Errors++
			errs = append(errs, fmt.Errorf("Zed Agent thread %s: %w", ref.ID, collectErr))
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

func collectSession(store *Store, ref SessionRef, state *State, opts CollectOptions, summary *SummaryResult) (bool, error) {
	cursor := state.cursor(ref.ID)
	if cursor.UpdatedAtMS >= ref.ModTimeUnixMS && (cursor.Skipped || (len(cursor.Hashes) > 0 && cursor.Started)) {
		return false, nil
	}
	data, err := store.Read(ref)
	if err != nil {
		return false, err
	}
	if data.Thread.isLegacy() {
		// A legacy-format thread this collector cannot decode: skip it rather than emit
		// session.started alone and report it collected. Record the modification time so it is not
		// re-read until Zed rewrites it to the current format (which advances updated_at), and clear
		// any collected state so it is never counted as collected.
		summary.Skipped++
		cursor.Skipped = true
		cursor.Started = false
		cursor.Hashes = nil
		cursor.UpdatedAtMS = ref.ModTimeUnixMS
		return false, nil
	}
	cursor.Skipped = false

	hashes := data.Thread.MessageHashes
	prefix := commonPrefixLen(cursor.Hashes, hashes)
	mapped := MapSession(data, MapOptions{FromMessage: prefix, SkipStarted: cursor.Started})

	changed := false
	written := 0
	for _, item := range mapped {
		if err := opts.sink().Emit(item.Event); err != nil {
			commit(cursor, mapped, written, hashes)
			return true, err
		}
		written++
		summary.EventsEmitted++
	}
	if len(mapped) > 0 {
		commit(cursor, mapped, written, hashes)
		changed = true
	} else {
		// No new messages: record the current hashes (in case an edit left the thread shorter) and
		// that session.started is written, so the next sweep can skip the message prefix.
		cursor.Hashes = append([]string(nil), hashes...)
		cursor.Started = true
	}

	// Token spend is emitted once per sweep from the thread's cumulative total, as a delta since the
	// last sweep, independent of the message prefix: Zed's cumulative usage advances within a turn
	// and across tool rounds, not per message. A mid-turn sweep therefore still captures the growth,
	// and a budget stop here leaves the cursor's recorded total untouched so the next sweep retries.
	if tokenErr := emitTokenUsage(data, cursor, opts, summary, &changed); tokenErr != nil {
		return changed, tokenErr
	}

	cursor.UpdatedAtMS = ref.ModTimeUnixMS
	return changed, nil
}

// emitTokenUsage emits one token.usage for the tokens spent since the cursor last recorded this
// thread's cumulative total, and advances the cursor only once the event is written. A nil or empty
// delta emits nothing.
func emitTokenUsage(data SessionData, cursor *Cursor, opts CollectOptions, summary *SummaryResult, changed *bool) error {
	cumulative := data.Thread.CumulativeTokenUsage
	if cumulative.empty() {
		return nil
	}
	var prior TokenUsage
	if cursor.CumulativeTokens != nil {
		prior = *cursor.CumulativeTokens
	}
	delta := cumulative.minus(prior)
	if delta.empty() {
		return nil
	}
	ev := TokenUsageEvent(data, delta, cumulative, lastPromptID(data))
	if err := opts.sink().Emit(ev); err != nil {
		return err
	}
	summary.EventsEmitted++
	recorded := cumulative
	cursor.CumulativeTokens = &recorded
	*changed = true
	return nil
}

// commit advances the cursor over the messages whose events were all written. A message produces
// several events -- reasoning, a message, a tool call, token usage -- so a message counts as
// collected only once every event it produced has been emitted; a message with an unwritten event
// left on it stays behind the cursor and the next sweep re-emits the whole message under the same
// event ids.
func commit(cursor *Cursor, mapped []MappedEvent, written int, hashes []string) {
	blocked := -1
	for _, item := range mapped[written:] {
		if item.MessageIndex >= 0 && (blocked < 0 || item.MessageIndex < blocked) {
			blocked = item.MessageIndex
		}
	}
	for _, item := range mapped[:written] {
		if item.MessageIndex < 0 {
			cursor.Started = true
		}
	}
	committed := len(hashes)
	if blocked >= 0 {
		committed = blocked
	}
	if committed > len(hashes) {
		committed = len(hashes)
	}
	cursor.Hashes = append([]string(nil), hashes[:committed]...)
}

// commonPrefixLen is the number of leading messages whose hashes still match what the cursor last
// saw: the unchanged prefix of a thread that was appended to or edited.
func commonPrefixLen(seen, current []string) int {
	n := len(seen)
	if len(current) < n {
		n = len(current)
	}
	for i := 0; i < n; i++ {
		if seen[i] != current[i] {
			return i
		}
	}
	return n
}

func (o CollectOptions) sink() sessionsync.Sink {
	return sessionsync.Sink{Print: o.Print, Out: o.Out, Write: o.Write, Log: writer.Options{Path: o.LogPath, UserMode: o.UserMode, RotateSize: o.RotateBytes, Budget: o.Budget, Guard: o.guard}}
}
