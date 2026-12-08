package groksession

import (
	"encoding/json"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
)

const Harness = "grok"

type SessionRef struct {
	ID            string
	Workspace     string
	SourcePath    string
	ModTimeUnixMS int64
	Summary       *Summary
}

type Summary struct {
	CreatedAt       string `json:"created_at"`
	UpdatedAt       string `json:"updated_at"`
	GeneratedTitle  string `json:"generated_title"`
	SessionSummary  string `json:"session_summary"`
	CurrentModelID  string `json:"current_model_id"`
	HeadBranch      string `json:"head_branch"`
	HeadCommit      string `json:"head_commit"`
	SessionKind     string `json:"session_kind"`
	NumMessages     int    `json:"num_messages"`
	NumChatMessages int    `json:"num_chat_messages"`
	ChatFormat      int    `json:"chat_format_version"`
	LastActiveAt    string `json:"last_active_at"`
	RequestID       string `json:"request_id"`
	GrokHome        string `json:"grok_home"`
}

type PromptContext struct {
	WorkingDirectory string `json:"working_directory"`
	OSName           string `json:"os_name"`
	ShellPath        string `json:"shell_path"`
	Version          int    `json:"version"`
	PromptMode       string `json:"prompt_mode"`
	IsNonInteractive bool   `json:"is_non_interactive"`
}

type ChatMessage struct {
	Type             string          `json:"type"`
	Content          json.RawMessage `json:"content"`
	Reasoning        *Reasoning      `json:"reasoning,omitempty"`
	ToolCalls        []ToolCall      `json:"tool_calls,omitempty"`
	ToolCallID       string          `json:"tool_call_id,omitempty"`
	ModelID          string          `json:"model_id,omitempty"`
	ModelFingerprint string          `json:"model_fingerprint,omitempty"`
	SyntheticReason  string          `json:"synthetic_reason,omitempty"`
	Index            int             `json:"-"`
}

type Reasoning struct {
	Text      string `json:"text,omitempty"`
	Encrypted string `json:"encrypted,omitempty"`
	ID        string `json:"id,omitempty"`
}

type ToolCall struct {
	ID        string          `json:"id"`
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
}

type LifecycleEvent struct {
	Type      string `json:"type"`
	TS        string `json:"ts"`
	SessionID string `json:"session_id,omitempty"`
	// TurnNumber is a pointer because Grok numbers turns from zero. As a plain int with omitempty,
	// the first turn's number is indistinguishable from a row that carries no turn number at all,
	// and reporting either as the other invents or drops a fact the source stated.
	TurnNumber               *int   `json:"turn_number,omitempty"`
	ModelID                  string `json:"model_id,omitempty"`
	ToolName                 string `json:"tool_name,omitempty"`
	Decision                 string `json:"decision,omitempty"`
	WaitMS                   int64  `json:"wait_ms,omitempty"`
	DurationMS               int64  `json:"duration_ms,omitempty"`
	Outcome                  string `json:"outcome,omitempty"`
	CancellationCategory     string `json:"cancellation_category,omitempty"`
	ConversationMessageCount int    `json:"conversation_message_count,omitempty"`
	Index                    int    `json:"-"`
}

type SessionData struct {
	Ref       SessionRef
	Prompt    *PromptContext
	Chat      []ChatMessage
	Lifecycle []LifecycleEvent
	// Updates is updates.jsonl, the session update stream Grok's shell route writes beside
	// chat_history.jsonl. When it is there, the conversation is read from it instead (see
	// MapSession).
	Updates []Update
	// ChatLines, LifecycleLines and UpdatesLines are how many lines each JSONL file held, which is
	// not len(Chat), len(Lifecycle) or len(Updates): a blank or unparseable line counts here and
	// produces no record. They are what the collector's line cursor is comparable against.
	ChatLines      int
	LifecycleLines int
	UpdatesLines   int
	TerminalLogs   map[string]string
}

// Update is one line of updates.jsonl: an ACP session/update notification (or Grok's own
// _x.ai/session/update extension) with the time it was written.
type Update struct {
	// Timestamp is the write time in whole seconds; TimestampUS the same time in microseconds,
	// which lines written by older versions omit.
	Timestamp   int64        `json:"timestamp"`
	TimestampUS int64        `json:"timestamp_us"`
	Method      string       `json:"method"`
	Params      UpdateParams `json:"params"`
	Index       int          `json:"-"`
}

type UpdateParams struct {
	Update UpdateBody `json:"update"`
	Meta   UpdateMeta `json:"_meta"`
}

// UpdateMeta is the envelope Grok adds to an update. EventID is "<session-id>-<counter>", but the
// counter starts again in every process that opens the session, so it does not name an event
// across a resume.
type UpdateMeta struct {
	EventID          string `json:"eventId"`
	AgentTimestampMS int64  `json:"agentTimestampMs"`
	PromptID         string `json:"promptId"`
}

// UpdateBody holds the fields of the update kinds Beacon maps. Each kind fills only its own.
type UpdateBody struct {
	SessionUpdate string          `json:"sessionUpdate"`
	Content       json.RawMessage `json:"content"`
	ToolCallID    string          `json:"toolCallId"`
	Title         string          `json:"title"`
	Status        string          `json:"status"`
	RawInput      json.RawMessage `json:"rawInput"`
	RawOutput     json.RawMessage `json:"rawOutput"`
	Entries       json.RawMessage `json:"entries"`
	EventName     string          `json:"event_name"`
	PromptID      string          `json:"prompt_id"`
	StopReason    string          `json:"stop_reason"`
	ElapsedMS     int64           `json:"elapsed_ms"`
	Usage         *TurnUsage      `json:"usage"`
	Meta          struct {
		ModelID string `json:"modelId"`
		Tool    struct {
			Name string `json:"name"`
		} `json:"x.ai/tool"`
	} `json:"_meta"`
}

// TurnUsage is what one turn spent, as turn_completed reports it. InputTokens includes the input
// the cache served (CachedReadTokens) and the input written to it (CacheCreationTokens).
type TurnUsage struct {
	InputTokens         int64                      `json:"inputTokens"`
	OutputTokens        int64                      `json:"outputTokens"`
	TotalTokens         int64                      `json:"totalTokens"`
	CachedReadTokens    int64                      `json:"cachedReadTokens"`
	CacheCreationTokens int64                      `json:"cacheCreationTokens"`
	ReasoningTokens     int64                      `json:"reasoningTokens"`
	ModelCalls          int64                      `json:"modelCalls"`
	ModelUsage          map[string]json.RawMessage `json:"modelUsage"`
}

// SourceKind names where a mapped event came from, so the collector can keep one cursor per
// append-only source file instead of re-reading a session whole. A Grok session directory has up
// to three of them -- chat_history.jsonl or updates.jsonl, and events.jsonl -- and they grow
// independently, so a single "how far did we get" number cannot describe them.
type SourceKind string

const (
	// SourceSession marks an event derived from the session as a whole (summary.json plus the
	// first turn_started row) rather than from a numbered line of either log. There is exactly
	// one, session.started, and the cursor records it as a flag rather than a position.
	SourceSession SourceKind = "session"
	// SourceChat marks an event mapped from a chat_history.jsonl line.
	SourceChat SourceKind = "chat"
	// SourceLifecycle marks an event mapped from an events.jsonl line.
	SourceLifecycle SourceKind = "lifecycle"
	// SourceUpdates marks an event mapped from updates.jsonl; its SourceLine is the last line of
	// the record (a message streamed over several chunk lines ends on its last chunk).
	SourceUpdates SourceKind = "updates"
	// SourceTranscript marks an event mapped from an agent-host transcript record; its SourceLine
	// is the record's order.
	SourceTranscript SourceKind = "transcript"
	// SourceUsage marks a token.usage event mapped from a turn in an agent-host usage.json; the
	// turn is named by MappedEvent.TurnKey.
	SourceUsage SourceKind = "usage"
)

// MapOptions carries the collector's cursor into the mapper. The mapper always reads the whole
// session -- a tool_result line names a tool call recorded in an earlier assistant line, so the
// context has to be rebuilt every sweep -- but emits only what lies past the cursor.
type MapOptions struct {
	// MinChatLine is the last chat_history.jsonl line already written; lines at or below it are
	// skipped.
	MinChatLine int
	// MinLifecycleLine is the last events.jsonl line already written.
	MinLifecycleLine int
	// MinUpdatesLine is the last updates.jsonl line already written.
	MinUpdatesLine int
	// SkipStarted suppresses session.started once it has been written for this session.
	SkipStarted bool
	// ChatRewrites is how many times chat_history.jsonl has been rewritten (Cursor.ChatRewrites).
	// Zero, a file never rewritten, leaves chat event ids as they always were.
	ChatRewrites int
	// UpdatesRewrites is the same count for updates.jsonl (Cursor.UpdatesRewrites).
	UpdatesRewrites int
	// LegacyChat reads the conversation from chat_history.jsonl even though updates.jsonl is
	// there: the sync had already collected this session from chat_history.jsonl, and reading the
	// other file would write every prompt, message and tool call a second time.
	LegacyChat bool
}

type MappedEvent struct {
	Event schema.Event
	// SourceKind and SourceLine locate the record this event was mapped from, which is what the
	// collector advances its cursor over.
	SourceKind SourceKind
	SourceLine int
	// TurnKey names the usage.json turn a SourceUsage event reports.
	TurnKey string
}

type Stats struct {
	Malformed int
}

func parseMillis(s string) int64 {
	if s == "" {
		return 0
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return 0
	}
	return t.UnixMilli()
}
