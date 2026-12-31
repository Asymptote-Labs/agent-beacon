package crushsession

import (
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

const Harness = asymptoteobserve.HarnessCrush

// DatabaseRef identifies one project's Crush SQLite store (crush.db).
type DatabaseRef struct {
	Path        string
	ProjectPath string
	DataDir     string
}

// SessionRef is one session row from Crush's sessions table.
type SessionRef struct {
	ID               string
	ParentSessionID  string
	Title            string
	PromptTokens     int64
	CompletionTokens int64
	Cost             float64
	CreatedAtSec     int64
	UpdatedAtSec     int64
	SummaryMessageID string
	Database         DatabaseRef
}

// UpdatedAtMS returns the session's update timestamp in Unix milliseconds.
func (r SessionRef) UpdatedAtMS() int64 {
	return secToMS(r.UpdatedAtSec)
}

// CursorKey uniquely identifies a session across per-project crush.db stores.
func (r SessionRef) CursorKey() string {
	return r.Database.Path + "\x00" + r.ID
}

// Message is one row from Crush's messages table, ordered by rowid.
type Message struct {
	RowID         int64
	ID            string
	SessionID     string
	Role          string
	PartsJSON     string
	Model         string
	Provider      string
	ModelName     string
	CreatedAtSec  int64
	UpdatedAtSec  int64
	FinishedAtSec int64
	IsSummary     bool
}

// SessionData is one session and its full message list in rowid order.
type SessionData struct {
	Ref      SessionRef
	Messages []Message
}

// SourceKind names which source record produced a MappedEvent.
type SourceKind int

const (
	SourceSession SourceKind = iota + 1
	SourceMessage
	SourceUsage
)

// MappedEvent is one endpoint event derived from a Crush database record.
type MappedEvent struct {
	SourceKind  SourceKind
	RowID       int64
	TimestampMS int64
	Event       schema.Event
}

// MapOptions controls incremental emission while mapping a whole session for tool-call pairing.
type MapOptions struct {
	AfterRowID           int64
	SkipStarted          bool
	PrevPromptTokens     int64
	PrevCompletionTokens int64
	PrevCost             float64
}

// MapResult holds the newly mapped events and whether an unfinished mid-turn assistant message
// held back the tail of the session.
type MapResult struct {
	Events    []MappedEvent
	HeldBack  bool
	LastRowID int64
}

func secToMS(sec int64) int64 {
	if sec <= 0 {
		return 0
	}
	// Crush stores timestamps in Unix seconds; guard against millisecond values if a future
	// version switches units.
	if sec > 1_000_000_000_000 {
		return sec
	}
	return sec * 1000
}
