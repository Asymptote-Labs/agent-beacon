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
// earlier turn shortens it, so the rewritten tail is re-emitted. A message still streaming shortens
// it too, so the growing turn is re-emitted; its events keep their ids (keyed by the turn and tool
// ids, not the content hash, see mapper.eventID), so readers dedupe the re-emitted copies, while an
// edited turn gets a fresh user-message id from Zed and so fresh ids.
type Cursor struct {
	// UpdatedAtMS is the thread's last-seen modification time, a cheap pre-check that skips a thread
	// that cannot have changed. Zed's updated_at advances on an edit as well as an append.
	UpdatedAtMS int64 `json:"updated_at_ms,omitempty"`
	// Started records that session.started was written. It has no position of its own.
	Started bool `json:"started,omitempty"`
	// Hashes is the content hash of each emitted message, by index.
	Hashes []string `json:"hashes,omitempty"`
	// CumulativeTokens is the thread's cumulative token usage as of the last token.usage this
	// collector emitted from the cumulative total. The next sweep emits the delta between it and the
	// thread's current total, so token spend is captured once and never double counted. Nil until a
	// cumulative token.usage is emitted; a thread that emitted from per-request usage instead leaves
	// this nil and uses RequestTokens.
	CumulativeTokens *TokenUsage `json:"cumulative_tokens,omitempty"`
	// RequestTokens is each user turn's per-request token usage as of the last token.usage this
	// collector emitted for that turn, keyed by the turn's user-message id. It is used only when the
	// thread records no cumulative total (Zed's agent leaves cumulative_token_usage at zero); the next
	// sweep emits each turn's delta since the value here. Empty until a per-request token.usage is
	// emitted. A thread uses one source for its life -- whichever is populated here -- so the two
	// paths can never double-count the same spend.
	RequestTokens map[string]TokenUsage `json:"request_tokens,omitempty"`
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

// emitTokenUsage emits this thread's token spend since the last sweep. Zed's agent writes per-request
// usage keyed by user turn (request_token_usage) on every request, and declares cumulative_token_usage
// but may leave it at zero (it is #[allow(unused)] in the agent), so the cumulative total is used only
// when the thread actually records one; otherwise spend is emitted per user turn from request_token_usage.
// A thread stays on whichever source it first emitted from -- recorded in the cursor -- so a thread that
// later begins recording a cumulative total is not counted twice. The cursor advances only once each
// event is written, so a budget stop retries the unwritten turns.
func emitTokenUsage(data SessionData, cursor *Cursor, opts CollectOptions, summary *SummaryResult, changed *bool) error {
	switch {
	case cursor.CumulativeTokens != nil:
		return emitCumulativeTokenUsage(data, cursor, opts, summary, changed)
	case len(cursor.RequestTokens) > 0:
		return emitRequestTokenUsage(data, cursor, opts, summary, changed)
	case !data.Thread.CumulativeTokenUsage.empty():
		return emitCumulativeTokenUsage(data, cursor, opts, summary, changed)
	case hasRequestUsage(data.Thread):
		return emitRequestTokenUsage(data, cursor, opts, summary, changed)
	}
	return nil
}

// emitCumulativeTokenUsage emits one token.usage for the delta of the thread's cumulative total since
// the cursor last recorded it, attributed to the latest turn. A nil or empty delta emits nothing.
func emitCumulativeTokenUsage(data SessionData, cursor *Cursor, opts CollectOptions, summary *SummaryResult, changed *bool) error {
	cumulative := data.Thread.CumulativeTokenUsage
	var prior TokenUsage
	if cursor.CumulativeTokens != nil {
		prior = *cursor.CumulativeTokens
	}
	delta := cumulative.minus(prior)
	if delta.empty() {
		return nil
	}
	if err := opts.sink().Emit(TokenUsageEvent(data, delta, cumulative, lastPromptID(data))); err != nil {
		return err
	}
	summary.EventsEmitted++
	recorded := cumulative
	cursor.CumulativeTokens = &recorded
	*changed = true
	return nil
}

// emitRequestTokenUsage emits one token.usage per user turn whose per-request usage grew since the
// last sweep, in thread order, attributed to that turn. Zed overwrites a turn's request entry with
// each request of its tool loop, so this is the turn's last request rather than the sum of its
// requests; it is the per-turn spend Zed records when it keeps no cumulative total. The cursor
// advances per turn as each event is written, so a budget stop mid-thread retries only the unwritten
// turns.
func emitRequestTokenUsage(data SessionData, cursor *Cursor, opts CollectOptions, summary *SummaryResult, changed *bool) error {
	if cursor.RequestTokens == nil {
		cursor.RequestTokens = map[string]TokenUsage{}
	}
	for _, msg := range data.Thread.Messages {
		if msg.Kind != MessageUser || msg.User == nil || strings.TrimSpace(msg.User.ID) == "" {
			continue
		}
		usage, ok := data.Thread.RequestTokenUsage[msg.User.ID]
		if !ok || usage.empty() {
			continue
		}
		delta := usage.minus(cursor.RequestTokens[msg.User.ID])
		if delta.empty() {
			continue
		}
		if err := opts.sink().Emit(RequestTokenUsageEvent(data, delta, usage, msg.User.ID)); err != nil {
			return err
		}
		summary.EventsEmitted++
		cursor.RequestTokens[msg.User.ID] = usage
		*changed = true
	}
	return nil
}

// hasRequestUsage reports whether the thread records any non-empty per-request token usage.
func hasRequestUsage(thread Thread) bool {
	for _, usage := range thread.RequestTokenUsage {
		if !usage.empty() {
			return true
		}
	}
	return false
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
