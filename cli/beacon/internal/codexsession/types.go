// Package codexsession reads Codex CLI's local rollout session files and turns them into
// Beacon endpoint telemetry.
//
// This is an after-the-fact collection path. Codex has already committed the JSONL row before
// Beacon sees it, so every mapped event carries harness.collection_method=poll. That is
// deliberately different from Beacon's live Codex OTLP path, which observes Codex logs and traces
// as the runtime emits them.
package codexsession

import (
	"encoding/json"
	"fmt"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// Harness is Codex's runtime name. The desktop app writes its rollouts to the same store, and
// each rollout's events are named by the originator in its session_meta (codex_desktop for the
// desktop app), the same mapping the live collector uses.
const Harness = asymptoteobserve.HarnessCodexCLI

type Entry struct {
	Type      string          `json:"type"`
	Timestamp string          `json:"timestamp,omitempty"`
	Payload   json.RawMessage `json:"payload,omitempty"`

	SessionMeta      *SessionMeta
	TurnContext      *TurnContext
	ResponseItem     *ResponseItem
	EventMessage     *EventMessage
	TokenUsageRecord *TokenUsageRecord
	Compacted        *Compacted
}

type Record struct {
	Line  int
	Entry Entry
}

type SessionMeta struct {
	SessionID string `json:"session_id,omitempty"`
	ID        string `json:"id,omitempty"`
	// ForkedFromID names the thread a fork was made from. A fork copies that thread's history
	// into its own rollout ahead of its own work.
	ForkedFromID string        `json:"forked_from_id,omitempty"`
	Timestamp    string        `json:"timestamp,omitempty"`
	CWD          string        `json:"cwd,omitempty"`
	Originator   string        `json:"originator,omitempty"`
	CLIVersion   string        `json:"cli_version,omitempty"`
	Source       SessionSource `json:"source,omitempty"`
	ThreadSource string        `json:"thread_source,omitempty"`
	// ParentThreadID names the thread that spawned this one, for a subagent thread. Codex writes it
	// here and inside source; builds that write only one are read through Parent.
	ParentThreadID string                 `json:"parent_thread_id,omitempty"`
	ModelProvider  string                 `json:"model_provider,omitempty"`
	Git            map[string]interface{} `json:"git,omitempty"`
	// BaseInstructions is the system prompt Codex sends the model for the whole thread. It is kept
	// raw and read leniently (customBaseInstructions), so a shape Beacon does not expect never
	// makes the session_meta line unreadable.
	BaseInstructions json.RawMessage `json:"base_instructions,omitempty"`
}

// SessionSource is what started a thread. Codex writes a name ("cli", "vscode", "exec") for a
// thread a person started, and an object for one another thread started: {"subagent":"review"},
// or {"subagent":{"thread_spawn":{"parent_thread_id":...,"depth":1,...}}} for a spawned agent.
// It is read leniently: a shape Beacon does not know leaves it empty rather than making the
// session_meta line unreadable, which would lose the session's id, workspace and start.
type SessionSource struct {
	// Name is the source's name, or the key of the object Codex wrote ("subagent").
	Name string
	// ParentThreadID is the spawning thread a thread_spawn record names.
	ParentThreadID string
}

func (s *SessionSource) UnmarshalJSON(data []byte) error {
	*s = SessionSource{}
	var name string
	if json.Unmarshal(data, &name) == nil {
		s.Name = name
		return nil
	}
	var object map[string]json.RawMessage
	if json.Unmarshal(data, &object) != nil || len(object) != 1 {
		return nil
	}
	for key, value := range object {
		s.Name = key
		var spawned struct {
			ThreadSpawn struct {
				ParentThreadID string `json:"parent_thread_id"`
			} `json:"thread_spawn"`
		}
		if json.Unmarshal(value, &spawned) == nil {
			s.ParentThreadID = spawned.ThreadSpawn.ParentThreadID
		}
	}
	return nil
}

// Subagent reports whether this thread is not one a person started, and which thread spawned it,
// when Codex says. Codex counts a "subagent" source (a spawned agent, a review, a compaction) and an
// "internal" one (a guardian review, memory consolidation) as non-root threads
// (SessionSource::is_non_root_agent); a fork a person made is neither and stays a session of its own.
func (meta *SessionMeta) Subagent() (parent string, ok bool) {
	parent = asymptoteobserve.FirstNonEmpty(meta.ParentThreadID, meta.Source.ParentThreadID)
	switch {
	case parent != "", meta.Source.Name == "subagent", meta.Source.Name == "internal":
		return parent, true
	}
	switch meta.ThreadSource {
	case "subagent", "guardian_review", "memory_consolidation":
		return parent, true
	}
	return "", false
}

// customBaseInstructions is the text of base instructions someone configured in place of the
// model's own prompt (a file model_instructions_file names in a user or repository config.toml, or
// base_instructions), and false for the prompt Codex builds from the model's template. Codex says
// which in the provenance it stores beside the text, "custom" or "model". A rollout written before
// Codex stored provenance cannot be told apart from the stock prompt, so nothing is read from it.
func (meta *SessionMeta) customBaseInstructions() (string, bool) {
	if len(meta.BaseInstructions) == 0 {
		return "", false
	}
	var base struct {
		Text       string `json:"text"`
		Provenance struct {
			Type string `json:"type"`
		} `json:"provenance"`
	}
	if err := json.Unmarshal(meta.BaseInstructions, &base); err != nil || base.Provenance.Type != "custom" {
		return "", false
	}
	return base.Text, base.Text != ""
}

// Compacted is the line Codex writes when it compacts a thread. ReplacementHistory is the history
// the thread continues from, which Codex sends the model in place of everything before it: the
// context it rebuilt (AGENTS.md and the rest, read again), the person's earlier prompts and the
// summary. Its items are response items, kept raw and decoded one by one, so one Beacon cannot
// read does not lose the rest.
type Compacted struct {
	ReplacementHistory []json.RawMessage `json:"replacement_history,omitempty"`
}

type TurnContext struct {
	TurnID         string                 `json:"turn_id,omitempty"`
	RootTurnID     string                 `json:"root_turn_id,omitempty"`
	CWD            string                 `json:"cwd,omitempty"`
	WorkspaceRoots []string               `json:"workspace_roots,omitempty"`
	Model          string                 `json:"model,omitempty"`
	Effort         string                 `json:"effort,omitempty"`
	ApprovalPolicy string                 `json:"approval_policy,omitempty"`
	SandboxPolicy  map[string]interface{} `json:"sandbox_policy,omitempty"`
}

type ResponseItem struct {
	Type    string      `json:"type"`
	ID      string      `json:"id,omitempty"`
	Role    string      `json:"role,omitempty"`
	Content interface{} `json:"content,omitempty"`
	Status  string      `json:"status,omitempty"`
	CallID  string      `json:"call_id,omitempty"`
	Name    string      `json:"name,omitempty"`
	// Namespace is the namespace Codex gives a tool call: `mcp__<server>` for an MCP server's
	// tools, beside a Name that is the tool's bare name.
	Namespace string         `json:"namespace,omitempty"`
	Input     interface{}    `json:"input,omitempty"`
	Output    interface{}    `json:"output,omitempty"`
	Arguments codexArguments `json:"arguments,omitempty"`
	// Tools is what a tool_search_output returned to the model: the tool definitions, grouped
	// under the namespace that owns them, that Codex loads into the model's tool list. It is
	// kept raw and read leniently (see searchTools), so a shape Beacon does not expect never
	// makes the whole record unreadable.
	Tools json.RawMessage `json:"tools,omitempty"`
	// Passthrough is the metadata newer Codex builds attach to a message. It is kept raw and
	// read leniently (see contentItemKinds), so a shape Beacon does not expect never makes the
	// whole record unreadable.
	Passthrough json.RawMessage `json:"internal_chat_message_metadata_passthrough,omitempty"`
}

// SearchTool is one entry a tool_search_output returned: a namespace with the tools it holds
// (read with searchTools), or a function tool with its description and JSON-schema parameters.
type SearchTool struct {
	Type        string          `json:"type,omitempty"`
	Name        string          `json:"name,omitempty"`
	Description string          `json:"description,omitempty"`
	Parameters  json.RawMessage `json:"parameters,omitempty"`
	Tools       json.RawMessage `json:"tools,omitempty"`
}

// searchTools reads a tool_search_output's tools, or a namespace's, skipping each entry whose
// shape does not fit SearchTool. Anything but an array reads as no tools.
func searchTools(raw json.RawMessage) []SearchTool {
	var entries []json.RawMessage
	if len(raw) == 0 || json.Unmarshal(raw, &entries) != nil {
		return nil
	}
	tools := make([]SearchTool, 0, len(entries))
	for _, entry := range entries {
		var tool SearchTool
		if json.Unmarshal(entry, &tool) == nil {
			tools = append(tools, tool)
		}
	}
	return tools
}

// codexArguments is a call's arguments as Codex wrote them: a JSON-encoded string on a
// function_call, an object on a tool_search_call. An object is kept as its JSON text, so both
// read the same way and neither makes the record unreadable.
type codexArguments string

func (a *codexArguments) UnmarshalJSON(data []byte) error {
	var text string
	if err := json.Unmarshal(data, &text); err == nil {
		*a = codexArguments(text)
		return nil
	}
	*a = codexArguments(data)
	return nil
}

// contentItemKinds is what Codex says each content block of a message is, such as "user.text"
// for what the person typed or "environments.environment_context" for context Codex injected.
// It is nil when the message carries no such list.
func (item *ResponseItem) contentItemKinds() []string {
	if len(item.Passthrough) == 0 {
		return nil
	}
	var passthrough struct {
		ContentItemKinds []string `json:"content_item_kinds"`
	}
	if err := json.Unmarshal(item.Passthrough, &passthrough); err != nil {
		return nil
	}
	return passthrough.ContentItemKinds
}

type EventMessage struct {
	Type               string          `json:"type"`
	ThreadID           string          `json:"thread_id,omitempty"`
	TurnID             string          `json:"turn_id,omitempty"`
	StartedAt          int64           `json:"started_at,omitempty"`
	CompletedAt        int64           `json:"completed_at,omitempty"`
	DurationMS         int64           `json:"duration_ms,omitempty"`
	TimeToFirstTokenMS int64           `json:"time_to_first_token_ms,omitempty"`
	LastAgentMessage   string          `json:"last_agent_message,omitempty"`
	Info               *TokenCountInfo `json:"info,omitempty"`
}

type TokenCountInfo struct {
	TotalTokenUsage *asymptoteobserve.CodexTokenUsage `json:"total_token_usage,omitempty"`
	LastTokenUsage  *asymptoteobserve.CodexTokenUsage `json:"last_token_usage,omitempty"`
	ContextWindow   int64                             `json:"model_context_window,omitempty"`
}

type TokenUsageRecord struct {
	ThreadID         string                            `json:"thread_id,omitempty"`
	TurnID           string                            `json:"turn_id,omitempty"`
	SessionID        string                            `json:"session_id,omitempty"`
	RootTurnID       string                            `json:"root_turn_id,omitempty"`
	ResponseID       string                            `json:"response_id,omitempty"`
	Usage            *asymptoteobserve.CodexTokenUsage `json:"usage,omitempty"`
	TurnTokenUsage   *asymptoteobserve.CodexTokenUsage `json:"turn_token_usage,omitempty"`
	ThreadTokenUsage *asymptoteobserve.CodexTokenUsage `json:"thread_token_usage,omitempty"`
}

func decodeEntry(line []byte) (*Entry, error) {
	var entry Entry
	if err := json.Unmarshal(line, &entry); err != nil {
		return nil, fmt.Errorf("codex session entry: %w", err)
	}
	if entry.Type == "" {
		return nil, fmt.Errorf("codex session entry: missing type")
	}
	switch entry.Type {
	case "session_meta":
		var payload SessionMeta
		if err := json.Unmarshal(entry.Payload, &payload); err != nil {
			return nil, fmt.Errorf("codex session_meta: %w", err)
		}
		entry.SessionMeta = &payload
	case "turn_context":
		var payload TurnContext
		if err := json.Unmarshal(entry.Payload, &payload); err != nil {
			return nil, fmt.Errorf("codex turn_context: %w", err)
		}
		entry.TurnContext = &payload
	case "response_item":
		var payload ResponseItem
		if err := json.Unmarshal(entry.Payload, &payload); err != nil {
			return nil, fmt.Errorf("codex response_item: %w", err)
		}
		entry.ResponseItem = &payload
	case "event_msg":
		var payload EventMessage
		if err := json.Unmarshal(entry.Payload, &payload); err != nil {
			return nil, fmt.Errorf("codex event_msg: %w", err)
		}
		entry.EventMessage = &payload
	case "token_usage_record":
		var payload TokenUsageRecord
		if err := json.Unmarshal(entry.Payload, &payload); err != nil {
			return nil, fmt.Errorf("codex token_usage_record: %w", err)
		}
		entry.TokenUsageRecord = &payload
	case "compacted":
		var payload Compacted
		if err := json.Unmarshal(entry.Payload, &payload); err != nil {
			return nil, fmt.Errorf("codex compacted: %w", err)
		}
		entry.Compacted = &payload
	}
	return &entry, nil
}
