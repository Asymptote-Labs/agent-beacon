package antigravitysession

import (
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionsync"
)

const StateVersion = 1

// Cursor records how far Beacon has read one conversation.
//
// A transcript is appended to while the conversation runs and again when it is resumed, so the
// cursor keeps the last line written rather than a count: remembering only the modification time
// and an event total would make every sweep after the conversation grew re-map it from its first
// line and append a duplicate set to the runtime log.
type Cursor struct {
	// UpdatedAtMS is the transcript's last-seen modification time, used to skip conversations
	// that cannot have changed. It is a cheap pre-filter, not the record of what was written.
	UpdatedAtMS int64 `json:"updated_at_ms,omitempty"`
	// Events is the running total of events handled for this conversation across all sweeps:
	// written, or suppressed as already recorded by the live hooks.
	Events int `json:"events,omitempty"`
	// Line is the last transcript line whose events were all written, as a physical line number.
	Line int `json:"line,omitempty"`
	// Started records that session.started was written. It has no line of its own.
	Started bool `json:"started,omitempty"`
}

type State struct {
	Version  int                `json:"version"`
	Sessions map[string]*Cursor `json:"sessions"`
}

// CursorFile is the collector's cursor file.
var CursorFile = sessionsync.StateFile[State]{
	Name:          asymptoteobserve.HarnessDisplayName(Harness),
	StateLocation: sessionsync.StateLocation{File: "antigravity-sessions.json"},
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

// Collected reports whether the cursor has read ref as it is now: a conversation with events
// written whose transcript has not been modified since it was last read has nothing new.
func (s *State) Collected(ref SessionRef) bool {
	c := s.Sessions[ref.ID]
	return c != nil && c.UpdatedAtMS >= ref.ModTimeUnixMS && c.Events > 0
}

type CollectOptions struct {
	sessionsync.Options
	// BrainDir is an explicit Antigravity brain directory; empty reads every one of DefaultBrainDirs.
	// Each summaries database is read from beside its brain directory.
	BrainDir string
	// LiveCoverage, when set, is what the live Antigravity hooks already recorded. The hook payload
	// carries prompts and tool calls but no assistant text, reasoning or token counts, so for a
	// covered conversation the sweep keeps what hooks cannot see, and every prompt they did not
	// record (see liveDuplicate).
	LiveCoverage sessionsync.LiveCoverage
}

type SummaryResult struct {
	Sessions        int `json:"sessions"`
	SessionsChanged int `json:"sessions_changed"`
	EventsEmitted   int `json:"events_emitted"`
	Errors          int `json:"errors"`
	MalformedLines  int `json:"malformed_lines"`
	// EventsSuppressedLive counts events the sweep mapped but did not emit because live hook
	// coverage made them duplicates (see CollectOptions.LiveCoverage).
	EventsSuppressedLive int `json:"events_suppressed_live"`
	sessionsync.Retention
}

func CollectOnce(opts CollectOptions) (summary SummaryResult, err error) {
	if opts.Print && !opts.Write {
		opts.StatePath = ""
	}
	refs, listErr := NewStores(opts.BrainDir).List()
	if listErr != nil && len(refs) == 0 {
		return summary, listErr
	}
	opts.GuardRetention()
	res, err := sessionsync.Sweep[SessionRef, State]{
		State:     CursorFile,
		StatePath: opts.StatePath,
		Since:     opts.Since,
		Modified:  func(r SessionRef) int64 { return r.ModTimeUnixMS },
		Label:     func(r SessionRef) string { return CursorFile.Name + " conversation " + r.ID },
		Failed:    []error{listErr},
		Collect: func(state *State, ref SessionRef) (bool, error) {
			return collectSession(ref, state, opts, &summary)
		},
		Sink: opts.Sink(),
	}.Run(refs)
	summary.Sessions, summary.SessionsChanged, summary.Errors, summary.Retention = res.Listed, res.Changed, res.Errors, res.Retention
	return summary, err
}

func collectSession(ref SessionRef, state *State, opts CollectOptions, summary *SummaryResult) (bool, error) {
	if state.Collected(ref) {
		return false, nil
	}
	cursor := sessionsync.Cursor(&state.Sessions, ref.ID)
	data, stats, err := readSession(ref)
	summary.MalformedLines += stats.Malformed
	if err != nil {
		return false, err
	}
	// A transcript that came back shorter than the cursor was rewritten, not appended to, and every
	// line of the new one would sit at or below the cursor and be skipped forever. Reset the
	// position so the rewritten content is read; Started is left alone, so session.started is not
	// written twice. The comparison is against the lines the file held, not the steps that parsed,
	// so one malformed line is not read as a rewrite; and a file that yielded no lines at all --
	// absent, or truncated to nothing for a moment -- never resets a good cursor.
	minLine := cursor.Line
	if data.Lines > 0 && data.Lines < cursor.Line {
		minLine = 0
		cursor.Line = 0
	}
	// A planner response whose model has not been written yet is held back with everything after
	// it. The transcript's modification time is then not recorded, so the next sweep reads the
	// conversation again even if the transcript has not changed since.
	stopLine := awaitingGeneration(data, timeNow())
	mapped := MapSession(data, MapOptions{MinLine: minLine, SkipStarted: cursor.Started, StopLine: stopLine})
	if len(mapped) == 0 {
		if stopLine == 0 {
			cursor.UpdatedAtMS = ref.ModTimeUnixMS
		}
		return false, nil
	}
	// written is how far through mapped the sweep got: an event suppressed as a live duplicate is
	// passed over exactly as if it had been written, so the cursor moves past it.
	sink := opts.Sink()
	sessionsync.Sequence(mapped, func(m *MappedEvent) *schema.Event { return &m.Event }, recordOf)
	written, recordedPromptLine := 0, 0
	for _, item := range mapped {
		if liveDuplicate(item, ref.ID, opts.LiveCoverage, &recordedPromptLine) {
			written++
			summary.EventsSuppressedLive++
			continue
		}
		if err := sink.Emit(item.Event); err != nil {
			commit(cursor, mapped, written)
			return true, err
		}
		written++
		summary.EventsEmitted++
	}
	commit(cursor, mapped, written)
	if stopLine == 0 {
		cursor.UpdatedAtMS = ref.ModTimeUnixMS
	}
	return true, nil
}

// liveDuplicate reports whether the live hooks already recorded item. Prompts are matched by
// content hash, not by time: hooks written by Beacon v1.3.60 record only a conversation's first
// prompt, and a PreInvocation hook that failed records none of its turn, so a prompt the hooks never
// saw is backfilled even in a covered conversation. A handoff link goes with the prompt it was read
// from, since the hook path records the two together; recordedPromptLine carries the line of the
// last prompt found recorded. Everything else is sessionsync.LiveCoverage.Suppresses.
func liveDuplicate(item MappedEvent, conversationID string, coverage sessionsync.LiveCoverage, recordedPromptLine *int) bool {
	switch item.Event.Event.Action {
	case "prompt.submitted":
		hash := ""
		if item.Event.Content != nil {
			hash = item.Event.Content.Hash
		}
		if !coverage.RecordedPrompt(conversationID, hash) {
			return false
		}
		*recordedPromptLine = item.SourceLine
		return true
	case "session.handoff":
		return item.SourceLine > 0 && item.SourceLine == *recordedPromptLine
	}
	return coverage.Suppresses(conversationID, item.Event.Event.Action, item.TimestampMS)
}

// commit advances the cursor over the events that were actually written (sessionsync.Through).
//
// One step can produce several events -- a planner response yields reasoning, a message, one event
// per tool call and its token usage -- so a line counts as collected only once every event it
// produced has been written. A line with an unwritten event left on it stays behind the cursor, and
// the next sweep re-emits the whole line, under the same event ids, rather than dropping its tail.
// session.started has no line of its own and neither moves nor holds the cursor.
func commit(cursor *Cursor, mapped []MappedEvent, written int) {
	for _, item := range mapped[:written] {
		if item.SourceKind == SourceSession {
			cursor.Started = true
		}
	}
	line, ok := sessionsync.Through(mapped, written, recordOf, nil)
	if ok && line > cursor.Line {
		cursor.Line = line
	}
	cursor.Events += written
}

// recordOf is the transcript line an event was mapped from, the position commit moves the cursor
// by; session.started comes from no line.
func recordOf(m *MappedEvent) (int, bool) { return m.SourceLine, m.SourceKind == SourceTranscript }
