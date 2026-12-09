// Package crushsession reads the sessions Charm Crush commits to its per-project SQLite store,
// <data_dir>/crush.db, and maps them to endpoint events marked harness.collection_method=poll.
//
// Crush keeps one database per project. The projects it has opened are listed in projects.json in
// Crush's global data directory, each with the data directory it used, so the store is found
// through that list and never by walking the disk.
//
// The live Crush hooks carry tool calls, approvals and the turn's last reply, but no prompt text,
// reasoning or cost. This collector fills those in and, for a session the hooks already cover,
// leaves the tool calls to them (CollectOptions.LiveCoverage).
package crushsession

import (
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
)

// Harness is the canonical harness name, the one asymptoteobserve.NormalizeHarnessName gives
// "crush" and the live hooks write, so a session collected both ways is one runtime in reports.
const Harness = "crush"

// Database is one project's crush.db.
type Database struct {
	// ProjectPath is the project directory Crush ran in, from projects.json. It is the working
	// directory of every session in the database.
	ProjectPath string
	// Path is <data_dir>/crush.db.
	Path string
}

// SessionRef locates one session in one database.
type SessionRef struct {
	ID              string
	ParentSessionID string
	Title           string
	Database        Database
	CreatedAtMS     int64
	// UpdatedAtMS is the later of the session row's updated_at and its newest message's, used to
	// skip sessions that cannot have changed. Crush updates the session row when it records a
	// model call's cost, not when it stores a tool result, so the row alone can lag.
	UpdatedAtMS int64
	// MaxRowID is the newest message row that is not a compaction summary (which is never mapped, and whose rowid a later message may reuse). With UpdatedAtMS and CostUSD it is how a sweep tells a
	// session has changed: Crush's timestamps are whole seconds, so a message or a cost recorded
	// in the same second as the last sweep leaves updated_at as it was.
	MaxRowID int64
	// CostUSD is the session's running cost as Crush reports it. Crush adds every model call's
	// cost to it; its token counters, by contrast, hold only the latest call's numbers and are
	// not read.
	CostUSD float64
}

// Message is one row of the messages table.
type Message struct {
	// RowID is SQLite's rowid, the order Crush inserted messages in. created_at is in whole
	// seconds and ids are random, so neither can order the messages of one second.
	RowID     int64
	ID        string
	Role      string
	Parts     MessageParts
	Model     string
	Provider  string
	CreatedAt int64
	// Finished says the message has a finished_at. Crush sets it on an assistant message when
	// the model call ends; user and tool messages never get one.
	Finished bool
	// Summary marks the summary a compaction writes. It restates the session for the model and is
	// not something the person or the agent said; Crush deletes it when the compaction fails, and
	// a later message may then take its rowid.
	Summary bool
}

// Roles Crush writes.
const (
	RoleUser      = "user"
	RoleAssistant = "assistant"
	RoleTool      = "tool"
)

// SessionData is one session as read.
type SessionData struct {
	Ref      SessionRef
	Messages []Message
}

// SourceKind names what a mapped event was read from, which decides how the cursor records it.
type SourceKind string

const (
	// SourceSession marks session.started, recorded in the cursor as a flag.
	SourceSession SourceKind = "session"
	// SourceMessage marks an event mapped from a message row, recorded as the row's rowid.
	SourceMessage SourceKind = "message"
	// SourceCost marks the cost-only token.usage, recorded as the cost it brought the cursor to.
	SourceCost SourceKind = "cost"
)

// MapOptions carries the collector's cursor into the mapper. The mapper reads the whole session,
// since a tool result needs the call an earlier message made, but emits only what lies past it.
type MapOptions struct {
	// AfterRowID is the last message row whose events were all written.
	AfterRowID int64
	// SkipStarted suppresses session.started once it has been written.
	SkipStarted bool
	// CostSeenUSD is the session cost already recorded; only growth past it is emitted.
	CostSeenUSD float64
}

// MappedEvent is one event and where it came from.
type MappedEvent struct {
	Event      schema.Event
	SourceKind SourceKind
	// SourceRowID is the message row the event was mapped from (SourceMessage only).
	SourceRowID int64
	// CostUSD is the session cost the event brings the cursor to (SourceCost only).
	CostUSD     float64
	TimestampMS int64
}
