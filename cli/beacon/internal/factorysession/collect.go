package factorysession

import (
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionsync"
)

const StateVersion = 1

type Cursor struct {
	SourcePath     string `json:"source_path,omitempty"`
	LastLine       int    `json:"last_line"`
	Started        bool   `json:"started"`
	ModTimeUnixMS  int64  `json:"mtime_ms,omitempty"`
	SizeBytes      int64  `json:"size_bytes,omitempty"`
	SettingsUnixMS int64  `json:"settings_mtime_ms,omitempty"`
	// Usage is the cumulative settings usage Beacon has already emitted for this session, the
	// baseline the next token.usage delta is measured from. Nil means none has been emitted yet.
	Usage *UsageTotals `json:"usage_totals,omitempty"`
	// LongLines marks a cursor saved by the reader that reads past a line over MaxLineBytes. An
	// earlier reader stopped at such a line yet saved the file's full size and time, so a cursor
	// without it is read once more even when the file is unchanged, and the records after the long
	// line are collected; the records it already read stay behind LastLine.
	LongLines bool `json:"long_lines,omitempty"`
}

type State struct {
	Version  int                `json:"version"`
	Sessions map[string]*Cursor `json:"sessions"`
}

// CursorFile is the collector's cursor file.
var CursorFile = sessionsync.StateFile[State]{
	Name:          asymptoteobserve.HarnessDisplayName(Harness),
	StateLocation: sessionsync.StateLocation{File: "factory.json", SystemFile: "factory-state.json"},
	New:           func() *State { return &State{Version: StateVersion, Sessions: map[string]*Cursor{}} },
	Valid:         func(s *State) bool { return s.Version == StateVersion && s.Sessions != nil },
	Stamp:         func(s *State) { s.Version = StateVersion },
}

func LoadState(path string) (*State, error) { return CursorFile.Load(path) }

func (s *State) Save(path string) error { return CursorFile.Save(path, s) }

// Collected reports whether the cursor has read ref as it is now: a transcript at the path, size
// and modification time it was last read at, with the settings file at its time then, has nothing
// new. A cursor saved before LongLines is read once more (see Cursor.LongLines).
func (s *State) Collected(ref SessionRef) bool {
	c := s.Sessions[ref.ID]
	return c != nil && c.LastLine > 0 && c.LongLines &&
		(c.SourcePath == "" || c.SourcePath == ref.Path) &&
		c.ModTimeUnixMS == ref.ModTimeUnixMS &&
		c.SizeBytes == ref.SizeBytes &&
		c.SettingsUnixMS == ref.SettingsUnixMS
}

type CollectOptions struct {
	sessionsync.Options
	SessionsDir string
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

func CollectOnce(opts CollectOptions) (summary Summary, err error) {
	store, err := NewStore(opts.SessionsDir)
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
	}.Run(refs)
	summary.Sessions, summary.SessionsChanged, summary.Errors, summary.Retention = res.Listed, res.Changed, res.Errors, res.Retention
	return summary, err
}

func collectSession(store *Store, ref SessionRef, state *State, opts CollectOptions, summary *Summary) (bool, error) {
	cursor := sessionsync.Cursor(&state.Sessions, ref.ID)
	if cursor.SourcePath != "" && cursor.SourcePath != ref.Path {
		cursor.LastLine = 0
		cursor.Started = false
		cursor.SettingsUnixMS = 0
		// Usage stays: the session id is the same session, and its settings totals are still
		// cumulative from the same start, so forgetting them would count them again.
	}
	seedLegacyUsageBaseline(cursor, ref)
	if state.Collected(ref) {
		return false, nil
	}
	records, stats, err := store.Read(ref)
	summary.MalformedLines += stats.Malformed
	if stats.Partial {
		summary.PartialSessions++
	}
	if err != nil {
		return false, err
	}
	emitSettingsUsage := ref.Settings != nil && ref.SettingsUnixMS > 0 && ref.SettingsUnixMS != cursor.SettingsUnixMS
	mapped := MapSession(ref, records, MapOptions{
		MinLine:            cursor.LastLine,
		SkipSessionStarted: cursor.Started,
		EmitSettingsUsage:  emitSettingsUsage,
		PreviousUsage:      cursor.Usage,
	})
	out := sessionsync.Emit(func(event schema.Event) error { return emitEvent(event, opts) }, mapped,
		func(m *MappedEvent) *schema.Event { return &m.Event }, func(m *MappedEvent) (int, bool) { return m.SourceLine, true })
	summary.EventsEmitted += out.Written
	cursor.Started = cursor.Started || out.Started
	if out.Err != nil {
		advanceCursorPartial(cursor, ref, mapped, out.Written)
		return true, out.Err
	}
	advanceCursor(cursor, ref, stats)
	// Committed only once every event is on disk, so a failed write retries the same delta. A
	// settings file with no usable totals keeps the baseline it had.
	if emitSettingsUsage {
		if totals := SettingsUsageTotals(ref.Settings); totals != nil {
			cursor.Usage = totals
		}
	}
	return len(mapped) > 0 || stats.Lines != cursor.LastLine || emitSettingsUsage, nil
}

// seedLegacyUsageBaseline upgrades state written before Beacon kept usage totals. That release
// emitted the whole cumulative total each time the settings mtime changed, so a cursor that has a
// settings mtime but no totals already holds a token.usage event for exactly the settings it
// recorded. When the file is still at that mtime, its totals are what was emitted, and they become
// the baseline instead of being counted again. A file that changed since then cannot be told
// apart from first sight, so it is counted from zero, as that release would have.
func seedLegacyUsageBaseline(cursor *Cursor, ref SessionRef) {
	if cursor.Usage != nil || cursor.SettingsUnixMS == 0 || cursor.SettingsUnixMS != ref.SettingsUnixMS {
		return
	}
	cursor.Usage = SettingsUsageTotals(ref.Settings)
}

func advanceCursor(cursor *Cursor, ref SessionRef, stats ReadStats) {
	cursor.SourcePath = ref.Path
	cursor.LastLine = stats.Lines
	cursor.LongLines = true
	cursor.ModTimeUnixMS = ref.ModTimeUnixMS
	cursor.SizeBytes = ref.SizeBytes
	cursor.SettingsUnixMS = ref.SettingsUnixMS
}

// advanceCursorPartial moves the cursor past the source lines whose events were all written, the
// first written of mapped (sessionsync.Through). One line maps to several events (a message's text
// blocks, a tool call and its result), and a line left half written is read again whole.
func advanceCursorPartial(cursor *Cursor, ref SessionRef, mapped []MappedEvent, written int) {
	cursor.SourcePath = ref.Path
	if line, ok := sessionsync.Through(mapped, written, func(m *MappedEvent) (int, bool) { return m.SourceLine, true }, nil); ok && line > cursor.LastLine {
		cursor.LastLine = line
	}
}

// emitEvent emits through the options' sink, swapped by tests to fail a chosen write.
var emitEvent = func(event schema.Event, opts CollectOptions) error { return opts.Sink().Emit(event) }
