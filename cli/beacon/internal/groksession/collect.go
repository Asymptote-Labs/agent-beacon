package groksession

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/writer"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionsync"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionwindow"
)

const StateVersion = 1

// Cursor records how far Beacon has read one Grok session.
//
// A Grok session directory holds append-only logs that grow independently, so the cursor keeps
// a line position for each rather than a single "how far did we get" number. Remembering only the
// session's modification time and a total event count would make every sweep after the session grew
// -- a --watch tick, tomorrow's sync -- re-map the session from its first line and append a full
// duplicate set to the runtime log.
type Cursor struct {
	// UpdatedAtMS is the session's last-seen modification time, used to skip sessions that cannot
	// have changed. It is a cheap pre-filter, not the record of what was written.
	UpdatedAtMS int64 `json:"updated_at_ms,omitempty"`
	// Events is the running total written for this session, across all sweeps.
	Events int `json:"events,omitempty"`
	// ChatLine, LifecycleLine and UpdatesLine are the last line of chat_history.jsonl,
	// events.jsonl and updates.jsonl whose events were all written. Lines are physical line
	// numbers, so a half-written line at the tail of a live session does not shift the positions
	// of the lines before it.
	ChatLine      int `json:"chat_line,omitempty"`
	LifecycleLine int `json:"lifecycle_line,omitempty"`
	UpdatesLine   int `json:"updates_line,omitempty"`
	// Started records that session.started was written. It has no line of its own, being derived
	// from summary.json and the first turn_started row.
	Started bool `json:"started,omitempty"`
	// ChatRewrites counts the times chat_history.jsonl came back shorter than ChatLine: Grok
	// rewrote it, compacting the session or migrating its format, and its lines are new records
	// at old positions. It is part of their event ids (MapOptions.ChatRewrites), so an event of
	// the rewritten file never takes the id of the one the old line at its position produced. It
	// lives only here: a sync started over from no state counts from zero and names the current
	// file's events as a file never rewritten.
	ChatRewrites int `json:"chat_rewrites,omitempty"`
	// UpdatesRewrites is ChatRewrites for updates.jsonl, which Grok rewrites rather than appends
	// to when it compacts a session (MapOptions.UpdatesRewrites).
	UpdatesRewrites int `json:"updates_rewrites,omitempty"`
	// Conversation is the file this session's conversation has been collected from, recorded once
	// the first event of it is written and kept from then on (MapOptions.Conversation): the other
	// file holds the same conversation again under other lines. The line positions cannot stand in
	// for it, since a rewrite of either file puts its position back to zero.
	Conversation Conversation `json:"conversation,omitempty"`
	// UsageTurns and UsageUntilUS record the turns whose token.usage was written from updates.jsonl
	// (MapOptions.ReportedTurns, MapOptions.ReportedUntil): the latest maxUsageTurns by turnKey,
	// and the time of the latest turn_completed. The line cursor cannot, since a rewrite of the file
	// that keeps earlier turn_completed lines puts it back to zero, and those turns' usage would be
	// counted a second time.
	UsageTurns   []string `json:"usage_turns,omitempty"`
	UsageUntilUS int64    `json:"usage_until_us,omitempty"`
}

// maxUsageTurns bounds Cursor.UsageTurns. An older turn is still known by UsageUntilUS, so the
// list only has to cover a rewrite that also restamps the turns it keeps.
const maxUsageTurns = 256

// reportTurn records that the token usage of the turn named key, ended at at, was written.
func (c *Cursor) reportTurn(key string, at time.Time) {
	if key != "" {
		c.UsageTurns = append(c.UsageTurns, key)
		if extra := len(c.UsageTurns) - maxUsageTurns; extra > 0 {
			c.UsageTurns = append(c.UsageTurns[:0], c.UsageTurns[extra:]...)
		}
	}
	if us := at.UnixMicro(); !at.IsZero() && us > c.UsageUntilUS {
		c.UsageUntilUS = us
	}
}

// reportedTurns is MapOptions.ReportedTurns and MapOptions.ReportedUntil from the cursor.
func (c *Cursor) reportedTurns() (map[string]bool, time.Time) {
	turns := make(map[string]bool, len(c.UsageTurns))
	for _, key := range c.UsageTurns {
		turns[key] = true
	}
	var until time.Time
	if c.UsageUntilUS > 0 {
		until = time.UnixMicro(c.UsageUntilUS)
	}
	return turns, until
}

// conversation is Conversation, or for a cursor saved before Beacon recorded it, the file its
// positions show: chat_history.jsonl for one with chat lines or rewrites and no update lines,
// updates.jsonl for one with update lines or rewrites. A cursor with neither has collected no
// conversation, and the session's files decide.
func (c *Cursor) conversation() Conversation {
	switch {
	case c.Conversation != "":
		return c.Conversation
	case c.UpdatesLine == 0 && c.UpdatesRewrites == 0 && (c.ChatLine > 0 || c.ChatRewrites > 0):
		return ConversationChat
	case c.UpdatesLine > 0 || c.UpdatesRewrites > 0:
		return ConversationUpdates
	}
	return ""
}

type State struct {
	Version  int                `json:"version"`
	Sessions map[string]*Cursor `json:"sessions"`
	// AgentHost holds the cursors of Grok Build 2.x sessions, read from the agent-host directory.
	// They are kept apart from Sessions because the two layouts are read differently, and a
	// session id could in principle turn up in both.
	AgentHost map[string]*AgentHostCursor `json:"agent_host,omitempty"`
}

// AgentHostCursor records how far Beacon has read one agent-host session.
type AgentHostCursor struct {
	// UpdatedAtMS is AgentHostRef.ModTimeUnixMS as of the last sweep that read the session in full,
	// so an unchanged session is skipped without being read.
	UpdatedAtMS int64 `json:"updated_at_ms,omitempty"`
	// Events is the running total written for this session, across all sweeps.
	Events int `json:"events,omitempty"`
	// Started records that session.started was written.
	Started bool `json:"started,omitempty"`
	// TranscriptOrder is the order of the last transcript record whose events were all written.
	// Grok only appends to a transcript, so a record's order never changes while the file grows.
	TranscriptOrder int `json:"transcript_order,omitempty"`
	// TranscriptRewrites counts the times the transcript came back with fewer records than
	// TranscriptOrder: rewritten rather than appended to, its records new ones at old orders. It is
	// part of their event ids (AgentHostMapOptions.Rewrites).
	TranscriptRewrites int `json:"transcript_rewrites,omitempty"`
	// UsageTurns are the usage.json turns (AgentHostTurnUsage.key) whose token.usage was written.
	// usage.json is rewritten whole as turns end, so its turns are remembered by identity rather
	// than position, and a turn is reported once however many sweeps see it.
	UsageTurns []string `json:"usage_turns,omitempty"`
}

// SyncedMapOptions is what a caller that maps a session itself passes to MapSession so its events
// carry the ids the sync wrote: the counts of file rewrites (Cursor.ChatRewrites,
// Cursor.UpdatesRewrites) and the file the conversation is read from, of the first of statePaths
// whose sync has read the session. A session no sync has read maps as one a sync would read now.
// `beacon share` is such a caller: shared events are upserted by id.
func SyncedMapOptions(sessionID string, statePaths ...string) MapOptions {
	opts := MapOptions{Now: time.Now()}
	for _, path := range statePaths {
		state, err := LoadState(path)
		if err != nil || state.Sessions[sessionID] == nil {
			continue
		}
		cursor := state.Sessions[sessionID]
		opts.ChatRewrites, opts.UpdatesRewrites, opts.Conversation = cursor.ChatRewrites, cursor.UpdatesRewrites, cursor.conversation()
		break
	}
	return opts
}

func DefaultStatePath() string {
	base := filepath.Join(os.TempDir(), "beacon")
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		base = filepath.Join(home, ".beacon")
	}
	return filepath.Join(base, "endpoint", "state", "grok-sessions.json")
}

// SystemStatePath is the cursor file of a system-mode sync (`beacon endpoint grok sync --system`
// and the install-time backfill), which keeps its cursors beside the system state rather than in
// one person's home directory.
func SystemStatePath() string {
	return filepath.Join(endpointconfig.BaseDir(false), "state", "grok-sessions.json")
}

var stateFile = sessionsync.StateFile[State]{
	Name:  "Grok session",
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

func (s *State) agentHostCursor(id string) *AgentHostCursor {
	if s.AgentHost == nil {
		s.AgentHost = map[string]*AgentHostCursor{}
	}
	c := s.AgentHost[id]
	if c == nil {
		c = &AgentHostCursor{}
		s.AgentHost[id] = c
	}
	return c
}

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
	SessionsDir string
	// AgentHostDir is Grok Build 2.x's agent-host directory; empty is DefaultAgentHostDir. Both it
	// and SessionsDir are read on every sweep, since a machine that upgraded Grok keeps the
	// sessions the old layout recorded.
	AgentHostDir string
	StatePath    string
	LogPath      string
	Write        bool
	UserMode     bool
	Print        bool
	Out          io.Writer
	// Since, when set, limits the sweep to sessions modified at or after it, newest first. Older
	// sessions are not read and their cursors do not move, so a later sync still collects them.
	// The install-time backfill sets it; an ordinary sync leaves it zero.
	Since time.Time
	// Budget, when set, caps the bytes this sweep may append. The sweep stops at the first event
	// that does not fit and returns writer.ErrBudgetSpent, with cursors past only what was written.
	Budget *writer.Budget
	// RotateBytes is the size the runtime log rotates at while this sweep writes it; zero is
	// writer.DefaultRotateBytes.
	RotateBytes int64

	// guard keeps the sweep from rotating its own output out of the log; CollectOnce sets it.
	guard *writer.RetentionGuard
}

type SummaryResult struct {
	Sessions        int `json:"sessions"`
	SessionsChanged int `json:"sessions_changed"`
	EventsEmitted   int `json:"events_emitted"`
	Errors          int `json:"errors"`
	MalformedLines  int `json:"malformed_lines"`
	sessionsync.Retention
}

func CollectOnce(opts CollectOptions) (summary SummaryResult, err error) {
	if opts.Print && !opts.Write {
		opts.StatePath = ""
	}
	store, err := NewStore(opts.SessionsDir)
	if err != nil {
		return summary, err
	}
	refs, err := store.List()
	if err != nil {
		return summary, err
	}
	hostStore := NewAgentHostStore(opts.AgentHostDir)
	hostRefs, err := hostStore.List()
	if err != nil {
		return summary, err
	}
	items := sessionwindow.Recent(sweepItems(refs, hostRefs), opts.Since, func(item sweepItem) int64 { return item.modTimeMS })
	summary.Sessions = len(items)
	if len(items) == 0 {
		return summary, nil
	}
	state, err := LoadState(opts.StatePath)
	if err != nil {
		return summary, err
	}
	defer func() {
		if saveErr := state.Save(opts.StatePath); saveErr != nil && err == nil {
			err = fmt.Errorf("save Grok session collector state: %w", saveErr)
		}
	}()

	var errs []error
	opts.guard = sessionsync.NewRetentionGuard(opts.Print, opts.Write)
	var stopErr error
	for _, item := range items {
		var changed bool
		var collectErr error
		id := ""
		if item.host != nil {
			id = item.host.ID
			changed, collectErr = collectAgentHostSession(hostStore, *item.host, state, opts, &summary)
		} else {
			id = item.legacy.ID
			changed, collectErr = collectSession(store, *item.legacy, state, opts, &summary)
		}
		if sessionsync.Stopped(collectErr) {
			// Not a failed session: this one and the rest are left for a later sync, with cursors
			// that have not moved past anything that was not written.
			if changed {
				summary.SessionsChanged++
			}
			stopErr = collectErr
			errs = append(errs, collectErr)
			break
		}
		if collectErr != nil {
			summary.Errors++
			errs = append(errs, fmt.Errorf("Grok session %s: %w", id, collectErr))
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

// sweepItem is one session to sweep, from either layout.
type sweepItem struct {
	legacy    *SessionRef
	host      *AgentHostRef
	modTimeMS int64
}

// sweepItems puts the sessions of both layouts in one list, oldest first, so Since and Budget
// treat them as one store: the newest sessions are the ones a budgeted backfill reaches, whichever
// Grok version recorded them.
func sweepItems(legacy []SessionRef, host []AgentHostRef) []sweepItem {
	items := make([]sweepItem, 0, len(legacy)+len(host))
	for i := range legacy {
		items = append(items, sweepItem{legacy: &legacy[i], modTimeMS: legacy[i].ModTimeUnixMS})
	}
	for i := range host {
		items = append(items, sweepItem{host: &host[i], modTimeMS: host[i].ModTimeUnixMS})
	}
	sort.SliceStable(items, func(i, j int) bool { return items[i].modTimeMS < items[j].modTimeMS })
	return items
}

func collectAgentHostSession(store *AgentHostStore, ref AgentHostRef, state *State, opts CollectOptions, summary *SummaryResult) (bool, error) {
	cursor := state.agentHostCursor(ref.ID)
	if cursor.UpdatedAtMS > 0 && cursor.UpdatedAtMS >= ref.ModTimeUnixMS {
		return false, nil
	}
	data, err := store.Read(ref)
	if err != nil {
		return false, err
	}
	lastOrder := 0
	for _, record := range data.Records {
		lastOrder = max(lastOrder, record.Order)
	}
	// A transcript with fewer records than the cursor was rewritten, not appended to, and every
	// record of it would sit at or below the cursor; read it again from the start, under ids of
	// its own. One with no records at all never resets anything, the same guard collectSession
	// keeps for a log that reads as empty.
	if lastOrder > 0 && lastOrder < cursor.TranscriptOrder {
		cursor.TranscriptOrder = 0
		cursor.TranscriptRewrites++
	}
	reported := make(map[string]bool, len(cursor.UsageTurns))
	for _, turn := range cursor.UsageTurns {
		reported[turn] = true
	}
	mapped, heldFrom := MapAgentHost(data, AgentHostMapOptions{
		MinOrder:      cursor.TranscriptOrder,
		SkipStarted:   cursor.Started,
		ReportedTurns: reported,
		Rewrites:      cursor.TranscriptRewrites,
		Now:           time.Now(),
	})
	for written, item := range mapped {
		if err := opts.sink().Emit(item.Event); err != nil {
			commitAgentHost(cursor, mapped, written)
			return written > 0, err
		}
		summary.EventsEmitted++
	}
	commitAgentHost(cursor, mapped, len(mapped))
	// Every record has been mapped and every event written, so the cursor also passes the records
	// that mapped to nothing (an empty message), which would otherwise be read again next sweep;
	// but not the records held back for a turn usage.json does not have yet. While any are, or
	// usage.json or session.sqlite could not be read, the session is read again next sweep even if
	// nothing in it changed, so a turn that never ends is still mapped once it settles.
	if heldFrom > 0 {
		lastOrder = heldFrom - 1
	}
	cursor.TranscriptOrder = max(cursor.TranscriptOrder, lastOrder)
	if heldFrom == 0 && !data.UsageUnreadable && data.Store != storeBusy {
		cursor.UpdatedAtMS = ref.ModTimeUnixMS
	}
	return len(mapped) > 0, nil
}

// commitAgentHost advances an agent-host cursor over the events that were written, as commit does
// for a legacy session: a transcript record counts as collected only once all of its events were
// written, a turn's usage once its event was.
func commitAgentHost(cursor *AgentHostCursor, mapped []MappedEvent, written int) {
	blocked := 0
	for _, item := range mapped[written:] {
		if item.SourceKind == SourceTranscript && (blocked == 0 || item.SourceLine < blocked) {
			blocked = item.SourceLine
		}
	}
	for _, item := range mapped[:written] {
		switch item.SourceKind {
		case SourceSession:
			cursor.Started = true
		case SourceTranscript:
			if (blocked == 0 || item.SourceLine < blocked) && item.SourceLine > cursor.TranscriptOrder {
				cursor.TranscriptOrder = item.SourceLine
			}
		case SourceUsage:
			cursor.UsageTurns = append(cursor.UsageTurns, item.TurnKey)
		}
	}
	cursor.Events += written
}

// Progress reports how many of the Grok sessions in sessionsDir and agentHostDir (empty for their
// defaults) the sync whose cursors are at statePath has read up to their latest change. A store
// that is not there holds no sessions; it is not an error.
func Progress(sessionsDir, agentHostDir, statePath string) (collected, total int, err error) {
	store, err := NewStore(sessionsDir)
	if err != nil {
		return 0, 0, err
	}
	refs, err := store.List()
	if err != nil {
		return 0, 0, err
	}
	hostRefs, err := NewAgentHostStore(agentHostDir).List()
	if err != nil {
		return 0, 0, err
	}
	total = len(refs) + len(hostRefs)
	if total == 0 {
		return 0, 0, nil
	}
	state, err := LoadState(statePath)
	if err != nil {
		return 0, total, err
	}
	for _, ref := range refs {
		if cursor := state.Sessions[ref.ID]; cursor != nil && cursor.UpdatedAtMS >= ref.ModTimeUnixMS && cursor.Events > 0 {
			collected++
		}
	}
	for _, ref := range hostRefs {
		if cursor := state.AgentHost[ref.ID]; cursor != nil && cursor.UpdatedAtMS > 0 && cursor.UpdatedAtMS >= ref.ModTimeUnixMS {
			collected++
		}
	}
	return collected, total, nil
}

func collectSession(store *Store, ref SessionRef, state *State, opts CollectOptions, summary *SummaryResult) (bool, error) {
	cursor := state.cursor(ref.ID)
	if cursor.UpdatedAtMS >= ref.ModTimeUnixMS && cursor.Events > 0 {
		return false, nil
	}
	data, stats, err := store.Read(ref)
	summary.MalformedLines += stats.Malformed
	if err != nil {
		return false, err
	}
	// The file the conversation has been collected from is recorded before any position is reset,
	// since a cursor saved before Beacon recorded it is read from them.
	cursor.Conversation = cursor.conversation()
	// A file that came back shorter than the cursor was rewritten, not appended to: Grok compacts a
	// session and can migrate its chat format, and every line of the new file then sits at or below
	// the cursor and would be skipped forever. Reset that file's position so the rewritten content
	// is read; the Started flag is left alone, so session.started is not written a second time.
	//
	// The comparison is against the number of lines the file held, not the number of records that
	// parsed out of it. They are different numbers -- one blank or half-written line makes the
	// record count smaller than the line count -- and comparing the record count against a line
	// cursor would read an ordinary malformed line as a rewrite and re-emit the whole file.
	//
	// A file that yielded no lines at all never resets anything. Zero is what an absent file reads
	// as, and it is also what a file truncated to nothing reads as; treating that as a rewrite
	// would throw away a good cursor over a log that has nothing in it to re-collect. Compaction
	// is not missed by waiting: the check runs every sweep, so the first one that sees the
	// rewritten file with content in it resets then.
	minChat := cursor.ChatLine
	minLifecycle := cursor.LifecycleLine
	minUpdates := cursor.UpdatesLine
	if data.ChatLines > 0 && data.ChatLines < cursor.ChatLine {
		minChat = 0
		cursor.ChatLine = 0
		cursor.ChatRewrites++
	}
	if data.LifecycleLines > 0 && data.LifecycleLines < cursor.LifecycleLine {
		minLifecycle = 0
		cursor.LifecycleLine = 0
	}
	if data.UpdatesLines > 0 && data.UpdatesLines < cursor.UpdatesLine {
		minUpdates = 0
		cursor.UpdatesLine = 0
		cursor.UpdatesRewrites++
	}
	reportedTurns, reportedUntil := cursor.reportedTurns()
	m := mapSession(data, MapOptions{
		MinChatLine:      minChat,
		MinLifecycleLine: minLifecycle,
		MinUpdatesLine:   minUpdates,
		SkipStarted:      cursor.Started,
		ChatRewrites:     cursor.ChatRewrites,
		UpdatesRewrites:  cursor.UpdatesRewrites,
		Conversation:     cursor.Conversation,
		Now:              time.Now(),
		ReportedTurns:    reportedTurns,
		ReportedUntil:    reportedUntil,
	})
	mapped := m.out
	// Records held for a later sweep (a reply Grok may still be streaming, a conversation whose file
	// cannot be told yet) have the session read again next sweep even if nothing in it changes, so
	// they are written once they settle.
	settled := !m.held
	if len(mapped) == 0 {
		commit(cursor, nil, 0, m.lifecycleDecided)
		if settled {
			cursor.UpdatedAtMS = ref.ModTimeUnixMS
		}
		return false, nil
	}
	written := 0
	for _, item := range mapped {
		if err := opts.sink().Emit(item.Event); err != nil {
			commit(cursor, mapped, written, m.lifecycleDecided)
			return true, err
		}
		written++
		summary.EventsEmitted++
	}
	commit(cursor, mapped, written, m.lifecycleDecided)
	if settled {
		cursor.UpdatedAtMS = ref.ModTimeUnixMS
	}
	return true, nil
}

// commit advances the cursor over the events that were actually written.
//
// One source line can produce several events -- an assistant line yields reasoning, a message and
// one event per tool call -- so a line counts as collected only once every event it produced has
// been written. A line with an unwritten event left on it stays behind the cursor, and the next
// sweep re-emits the whole line rather than silently dropping its tail. On a clean pass there is
// nothing unwritten and every line advances.
//
// The events.jsonl cursor also passes the rows that map to nothing, through lifecycleDecided, the
// last line through which every row was decided (mapper.lifecycleDecided) -- but not past a line
// with an unwritten event. A row left out because updates.jsonl reports it is then never decided
// again, as it would be once a rewrite of updates.jsonl took the report away.
func commit(cursor *Cursor, mapped []MappedEvent, written, lifecycleDecided int) {
	blocked := map[SourceKind]int{}
	for _, item := range mapped[written:] {
		if line, seen := blocked[item.SourceKind]; !seen || item.SourceLine < line {
			blocked[item.SourceKind] = item.SourceLine
		}
	}
	for _, item := range mapped[:written] {
		switch item.SourceKind {
		case SourceSession:
			cursor.Started = true
			continue
		case SourceChat:
			if cursor.Conversation == "" {
				cursor.Conversation = ConversationChat
			}
		case SourceUpdates:
			if cursor.Conversation == "" {
				cursor.Conversation = ConversationUpdates
			}
			if item.Event.Event.Action == "token.usage" {
				cursor.reportTurn(item.TurnKey, item.TurnAt)
			}
		}
		if line, seen := blocked[item.SourceKind]; seen && item.SourceLine >= line {
			continue
		}
		switch item.SourceKind {
		case SourceChat:
			if item.SourceLine > cursor.ChatLine {
				cursor.ChatLine = item.SourceLine
			}
		case SourceLifecycle:
			if item.SourceLine > cursor.LifecycleLine {
				cursor.LifecycleLine = item.SourceLine
			}
		case SourceUpdates:
			if item.SourceLine > cursor.UpdatesLine {
				cursor.UpdatesLine = item.SourceLine
			}
		}
	}
	if line, seen := blocked[SourceLifecycle]; seen && line-1 < lifecycleDecided {
		lifecycleDecided = line - 1
	}
	if lifecycleDecided > cursor.LifecycleLine {
		cursor.LifecycleLine = lifecycleDecided
	}
	cursor.Events += written
}

func (o CollectOptions) sink() sessionsync.Sink {
	return sessionsync.Sink{Print: o.Print, Out: o.Out, Write: o.Write, Log: writer.Options{Path: o.LogPath, UserMode: o.UserMode, RotateSize: o.RotateBytes, Budget: o.Budget, Guard: o.guard}}
}
