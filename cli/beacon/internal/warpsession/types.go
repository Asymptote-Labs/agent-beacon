// Package warpsession reads the agent conversations Warp (warp.dev) keeps in its local SQLite
// database and maps them to endpoint events marked harness.collection_method=poll.
//
// Warp exposes no hook, plugin or OpenTelemetry surface for its agent, so the record of what the
// agent did is the conversation Warp persists on the machine: one agent_conversations row per
// conversation, and its tasks in agent_tasks, each a protobuf-encoded warp.multi_agent.v1.Task
// holding the task's messages (the user's queries, the agent's output and reasoning, its tool calls
// and their results, and the server's account of each request's usage). ai_queries adds the
// directory each prompt was submitted in.
package warpsession

import (
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// Harness is the canonical harness name every event from this collector carries, the one
// asymptoteobserve.NormalizeHarnessName gives Warp's spellings.
const Harness = asymptoteobserve.HarnessWarp

// SessionRef locates one conversation.
type SessionRef struct {
	// ID is the conversation id Warp gives the conversation locally.
	ID string
	// DBPath is the database the conversation was read from.
	DBPath string
	// ModTimeUnixMS is the later of the conversation's and its tasks' last_modified_at.
	ModTimeUnixMS int64
	// Tasks is how many task rows the conversation has.
	Tasks int
	Data  ConversationData
	// Summary is the conversation's summary column, which Warp derives from its tasks.
	Summary ConversationSummary
	// Queries are the conversation's ai_queries rows, oldest first.
	Queries []Query
	// WorkingDirectory is the directory the conversation started in.
	WorkingDirectory string
}

// ConversationData is the part of agent_conversations.conversation_data Beacon reads.
type ConversationData struct {
	ParentConversationID string `json:"parent_conversation_id,omitempty"`
	ParentAgentID        string `json:"parent_agent_id,omitempty"`
	AgentName            string `json:"agent_name,omitempty"`
	// OrchestrationHarnessType names the agent a child conversation was delegated to: "oz" for
	// Warp's own, or claude, codex, gemini, opencode, pi for a third-party CLI Warp drives.
	OrchestrationHarnessType string `json:"orchestration_harness_type,omitempty"`
	// OrchestrationAvatarID is the name older Warp builds wrote OrchestrationHarnessType under.
	OrchestrationAvatarID string `json:"orchestration_avatar_id,omitempty"`
	IsRemoteChild         bool   `json:"is_remote_child,omitempty"`
	RunID                 string `json:"run_id,omitempty"`
}

// ConversationSummary is the part of agent_conversations.summary Beacon reads.
type ConversationSummary struct {
	Title                   string `json:"title,omitempty"`
	InitialWorkingDirectory string `json:"initial_working_directory,omitempty"`
	IsUnlistedAutoCodeDiff  bool   `json:"is_unlisted_auto_code_diff,omitempty"`
}

// Query is one ai_queries row.
type Query struct {
	Time             time.Time
	WorkingDirectory string
	Model            string
}

// DelegatedHarness names the third-party agent a conversation was delegated to, or "" for one
// Warp's own agent ran. Such a conversation is the other agent's session as Warp relays it: that
// agent records its own telemetry wherever Beacon is installed for it, so this collector skips it
// rather than record the session twice under two names.
func (r SessionRef) DelegatedHarness() string {
	harness := strings.ToLower(strings.TrimSpace(firstNonEmpty(r.Data.OrchestrationHarnessType, r.Data.OrchestrationAvatarID)))
	if harness == "" || harness == "oz" {
		return ""
	}
	return harness
}

// workingDirectory is the directory the conversation started in: the one Warp's summary records,
// else the first prompt's.
func (r SessionRef) workingDirectory() string {
	if wd := strings.TrimSpace(r.Summary.InitialWorkingDirectory); wd != "" {
		return wd
	}
	for _, q := range r.Queries {
		if q.WorkingDirectory != "" {
			return q.WorkingDirectory
		}
	}
	return ""
}

// SessionData is one conversation as read.
type SessionData struct {
	Ref   SessionRef
	Tasks []Task
}

// Stats counts what a read could not use.
type Stats struct {
	// Malformed is task blobs that did not decode.
	Malformed int
	// Oversized is task blobs larger than MaxTaskBytes.
	Oversized int
}

// MappedEvent is one event mapped from a conversation.
type MappedEvent struct {
	Event schema.Event
	// MessageID is the message the event was mapped from, and TaskID the task that holds it; both
	// are empty for session.started.
	MessageID string
	TaskID    string
}
