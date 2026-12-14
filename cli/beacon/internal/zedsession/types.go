// Package zedsession reads the conversation threads Zed's built-in agent commits to its local
// thread store and maps them to endpoint events marked harness.collection_method=poll.
//
// Zed (zed-industries/zed) ships a first-party agent in its Agent Panel. It exposes no hook,
// plugin, or OpenTelemetry surface for the built-in agent (the two agent-hook requests upstream
// were converted to discussions, not implemented), so Beacon reads what it has: the threads it
// stores in a SQLite database. One thread is one row of the `threads` table, keyed by its ACP
// session id; the conversation itself is a zstd-compressed (or, for compatibility, plain) JSON
// DbThread blob in the row's `data` column, and the working directory, title, timestamps and parent
// thread come from columns beside it.
//
// External agents Zed runs over the Agent Client Protocol (Claude Code, Codex, Gemini CLI, and the
// like, configured under `agent_servers`) are already recorded by those agents' own Beacon hooks
// and OTLP, so this collector covers only Zed's own built-in agent.
//
// The on-disk shapes here were read from zed-industries/zed at tag v1.31.0
// (crates/agent/src/db.rs, crates/agent/src/thread.rs,
// crates/language_model_core/src/{language_model_core,request}.rs). They are Zed's own private
// format and may change between releases; the parser tolerates missing and unknown fields so a new
// Zed release adds data rather than breaking a sweep.
package zedsession

import (
	"bytes"
	"encoding/json"
	"strings"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// Harness is the canonical harness name every event from this collector carries. It is the name
// asymptoteobserve.NormalizeHarnessName gives "zed" and its variants.
const Harness = asymptoteobserve.HarnessZedAgent

// CurrentVersion is the DbThread format this collector reads directly (DbThread::VERSION in Zed
// v1.31.0). A thread whose version differs is Zed's legacy "agent 1" format, whose on-disk messages
// are flat role-tagged objects rather than the current externally-tagged shape, so this collector
// cannot decode them. Zed upgrades such a thread to the current format the next time it is opened;
// until then the collector skips it (see Thread.isLegacy) rather than read its messages as empty.
const CurrentVersion = "0.3.0"

// SessionRef locates one thread by its row in the threads table. The conversation blob is read
// lazily by Store.Read, so List stays a metadata-only scan.
type SessionRef struct {
	// ID is the thread id (the ACP session id), the threads table primary key and the session id
	// every event from this thread carries.
	ID string
	// Title is the thread's summary column.
	Title string
	// WorkingDirectory is the thread's first-opened folder: the directory Zed's agent worked in. Zed
	// stores folder_paths lexicographically sorted and the open order separately, so this is the
	// sorted path whose open-order index is 0 (see primaryFolderPath), not the alphabetically first.
	// Empty when the thread recorded none.
	WorkingDirectory string
	// ParentID links a subagent thread to the thread that spawned it (the parent_id column).
	ParentID string
	// CreatedAt and UpdatedAt are the row's RFC3339 timestamps. Zed records no per-message times, so
	// these are the only times a thread has.
	CreatedAt string
	UpdatedAt string
	// ModTimeUnixMS is UpdatedAt as Unix milliseconds, used by the window filter and the cursor's
	// cheap pre-check. Zero when UpdatedAt did not parse.
	ModTimeUnixMS int64
}

// Thread is one conversation as read from a row's data blob.
type Thread struct {
	// Version is the DbThread version the blob declared, or empty. CurrentVersion is the current
	// format; anything else is read best-effort as legacy.
	Version string
	// Title is the blob's own title; the row's summary column is preferred for the session title
	// because it is what Zed lists the thread by.
	Title string
	// Messages are the conversation turns in order.
	Messages []Message
	// MessageHashes is a content hash of each message's raw JSON, by index, so the collector can
	// tell a thread that was appended to from one a user edited (which rewrites the tail).
	MessageHashes []string
	// Model is the language model behind the thread, when the blob recorded one.
	Model Model
	// RequestTokenUsage maps a user message id to the token usage of the request it drove. Zed
	// overwrites a turn's entry with each request of that turn (its tool loop), so this holds only
	// the last request of each turn and must not be summed as a turn's spend; CumulativeTokenUsage
	// is the authoritative total.
	RequestTokenUsage map[string]TokenUsage
	// CumulativeTokenUsage is the thread's running total across every request, the figure Zed
	// accumulates once per request. Token spend is read from it (as a delta between sweeps) rather
	// than by summing RequestTokenUsage, which undercounts any turn that made more than one request.
	CumulativeTokenUsage TokenUsage
}

// legacyVersions are the pre-agent-2 DbThread versions whose on-disk messages are flat role-tagged
// objects rather than the current externally-tagged shape this collector reads. The empty string is
// the unversioned legacy thread (no "version" key); a current blob always carries CurrentVersion.
var legacyVersions = map[string]bool{"": true, "0.1.0": true, "0.2.0": true}

// isLegacy reports whether the thread is one of Zed's legacy formats this collector cannot decode.
// Zed upgrades such a thread to the current format the next time it is opened, so the collector skips
// it (emitting nothing and not marking it collected) rather than reading its messages as empty.
func (t Thread) isLegacy() bool {
	return legacyVersions[strings.TrimSpace(t.Version)]
}

// Model is the language model a thread recorded. Zed stores it as a SerializedLanguageModel whose
// field names live in a module the parser does not depend on, so both the provider and the model
// are read from any of a few likely keys and left empty when none is present.
type Model struct {
	Provider string
	Model    string
}

// UnmarshalJSON reads the model object leniently: it accepts provider under provider/provider_id and
// the model under model/model_id/id/name, so a key rename in a Zed release leaves the model empty
// rather than failing the thread.
func (m *Model) UnmarshalJSON(data []byte) error {
	if string(data) == "null" {
		return nil
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		// A bare string model id is accepted too.
		var s string
		if json.Unmarshal(data, &s) == nil {
			m.Model = s
		}
		return nil
	}
	m.Provider = firstString(raw, "provider", "provider_id", "providerId")
	m.Model = firstString(raw, "model", "model_id", "modelId", "id", "name")
	return nil
}

// Name is how an event names the model: the model id, with the provider only when the model id is
// empty, so a reader sees the model rather than the provider alone.
func (m Model) Name() string {
	if m.Model != "" {
		return m.Model
	}
	return m.Provider
}

// TokenUsage is Zed's per-request token accounting, Anthropic-shaped: the counts are disjoint
// (input excludes the cached tokens), so they map straight onto gen_ai.usage without differencing.
type TokenUsage struct {
	InputTokens              int64 `json:"input_tokens"`
	OutputTokens             int64 `json:"output_tokens"`
	CacheCreationInputTokens int64 `json:"cache_creation_input_tokens"`
	CacheReadInputTokens     int64 `json:"cache_read_input_tokens"`
}

func (u TokenUsage) empty() bool {
	return u.InputTokens == 0 && u.OutputTokens == 0 && u.CacheCreationInputTokens == 0 && u.CacheReadInputTokens == 0
}

// minus is the field-wise increase of u over prior, clamped at zero. It is how a sweep turns the
// thread's cumulative total into the spend since the last sweep: each count only ever grows, so a
// non-empty result is exactly the tokens spent since prior was recorded. A count that somehow went
// backwards (a thread rewritten smaller) contributes zero rather than a negative.
func (u TokenUsage) minus(prior TokenUsage) TokenUsage {
	sub := func(a, b int64) int64 {
		if a < b {
			return 0
		}
		return a - b
	}
	return TokenUsage{
		InputTokens:              sub(u.InputTokens, prior.InputTokens),
		OutputTokens:             sub(u.OutputTokens, prior.OutputTokens),
		CacheCreationInputTokens: sub(u.CacheCreationInputTokens, prior.CacheCreationInputTokens),
		CacheReadInputTokens:     sub(u.CacheReadInputTokens, prior.CacheReadInputTokens),
	}
}

// MessageKind names which externally-tagged Message variant a message is.
type MessageKind string

const (
	MessageUser       MessageKind = "User"
	MessageAgent      MessageKind = "Agent"
	MessageResume     MessageKind = "Resume"
	MessageCompaction MessageKind = "Compaction"
	MessageUnknown    MessageKind = ""
)

// Message is one turn. Zed's Message enum is externally tagged: a unit variant such as Resume is the
// bare string "Resume", and a data variant is a one-key object, {"User": {...}} or {"Agent": {...}}.
type Message struct {
	Kind  MessageKind
	User  *UserMessage
	Agent *AgentMessage
}

func (m *Message) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "null" {
		return nil
	}
	// A unit variant (Resume) is a bare JSON string.
	if len(trimmed) > 0 && trimmed[0] == '"' {
		var name string
		if err := json.Unmarshal(data, &name); err != nil {
			return err
		}
		m.Kind = MessageKind(name)
		return nil
	}
	var tagged map[string]json.RawMessage
	if err := json.Unmarshal(data, &tagged); err != nil {
		return err
	}
	for key, value := range tagged {
		m.Kind = MessageKind(key)
		switch m.Kind {
		case MessageUser:
			m.User = &UserMessage{}
			return json.Unmarshal(value, m.User)
		case MessageAgent:
			m.Agent = &AgentMessage{}
			return json.Unmarshal(value, m.Agent)
		}
		// Resume carried as an object, Compaction, or a variant a later Zed adds: the kind is
		// recorded and the payload ignored, so an unmapped turn is skipped rather than failing.
		return nil
	}
	return nil
}

// UserMessage is one user turn. id is the turn id (used as prompt.id and as the key into
// request_token_usage); content is the message parts.
type UserMessage struct {
	ID      string        `json:"id"`
	Content []UserContent `json:"content"`
}

// UserContent is one part of a user message: Text(String), Mention{uri, content} or Image(..),
// externally tagged. Only text and mentions are read; an image part is recorded as neither.
type UserContent struct {
	Text    string
	Mention *Mention
}

func (c *UserContent) UnmarshalJSON(data []byte) error {
	var tagged map[string]json.RawMessage
	if err := json.Unmarshal(data, &tagged); err != nil {
		return err
	}
	if raw, ok := tagged["Text"]; ok {
		return json.Unmarshal(raw, &c.Text)
	}
	if raw, ok := tagged["Mention"]; ok {
		c.Mention = &Mention{}
		return json.Unmarshal(raw, c.Mention)
	}
	return nil
}

// Mention is an @-mention in a user message: a reference to a file, symbol or other resource. Its
// content (the referenced text) is not inlined into the prompt; only the reference is recorded.
type Mention struct {
	URI     json.RawMessage `json:"uri"`
	Content string          `json:"content"`
}

// Reference is the mention's URI as a short string, for recording as a reference rather than
// inlining the mentioned content.
func (m Mention) Reference() string {
	if len(m.URI) == 0 {
		return ""
	}
	var s string
	if json.Unmarshal(m.URI, &s) == nil {
		return s
	}
	var obj map[string]json.RawMessage
	if json.Unmarshal(m.URI, &obj) == nil {
		if ref := firstString(obj, "uri", "path", "abs_path", "url"); ref != "" {
			return ref
		}
	}
	return strings.TrimSpace(string(m.URI))
}

// AgentMessage is one agent turn: its content parts and, keyed by tool-use id, the result of each
// tool it called in that turn.
type AgentMessage struct {
	Content     []AgentContent        `json:"content"`
	ToolResults map[string]ToolResult `json:"tool_results"`
}

// AgentContentKind names which AgentMessageContent variant a part is.
type AgentContentKind string

const (
	AgentText     AgentContentKind = "Text"
	AgentThinking AgentContentKind = "Thinking"
	AgentToolUse  AgentContentKind = "ToolUse"
)

// AgentContent is one part of an agent message: Text(String), Thinking{text, signature},
// RedactedThinking(String) or ToolUse(LanguageModelToolUse), externally tagged.
type AgentContent struct {
	Kind     AgentContentKind
	Text     string
	Thinking string
	ToolUse  *ToolUse
}

func (c *AgentContent) UnmarshalJSON(data []byte) error {
	var tagged map[string]json.RawMessage
	if err := json.Unmarshal(data, &tagged); err != nil {
		return err
	}
	for key, value := range tagged {
		c.Kind = AgentContentKind(key)
		switch c.Kind {
		case AgentText:
			return json.Unmarshal(value, &c.Text)
		case AgentThinking:
			var thinking struct {
				Text string `json:"text"`
			}
			if err := json.Unmarshal(value, &thinking); err != nil {
				return err
			}
			c.Thinking = thinking.Text
			return nil
		case AgentToolUse:
			c.ToolUse = &ToolUse{}
			return json.Unmarshal(value, c.ToolUse)
		}
		// RedactedThinking carries no readable text, and a variant a later Zed adds is skipped.
		return nil
	}
	return nil
}

// ToolUse is one tool call the agent made. input is Zed's LanguageModelToolUseInput, serialized as
// {"type":"json","value":<value>} or {"type":"text","value":"..."}; Arguments decodes it. raw_input
// is the same arguments as the raw JSON string the model emitted, used as a fallback.
type ToolUse struct {
	ID       string          `json:"id"`
	Name     string          `json:"name"`
	RawInput string          `json:"raw_input"`
	Input    json.RawMessage `json:"input"`
}

// Arguments decodes the call's arguments: the value inside the {"type":"json","value":..} wrapper
// when present, otherwise the raw_input JSON string, otherwise the input read as a plain value.
func (t ToolUse) Arguments() interface{} {
	if len(t.Input) > 0 {
		var wrapper struct {
			Type  string          `json:"type"`
			Value json.RawMessage `json:"value"`
		}
		if json.Unmarshal(t.Input, &wrapper) == nil && len(wrapper.Value) > 0 {
			var value interface{}
			if json.Unmarshal(wrapper.Value, &value) == nil {
				return value
			}
		}
		var value interface{}
		if json.Unmarshal(t.Input, &value) == nil {
			// An input that is not the {type,value} wrapper is read whole.
			if _, isWrapper := value.(map[string]interface{}); !isWrapper || wrapperless(value) {
				return value
			}
		}
	}
	if raw := strings.TrimSpace(t.RawInput); raw != "" {
		var value interface{}
		if json.Unmarshal([]byte(raw), &value) == nil {
			return value
		}
	}
	return nil
}

// wrapperless reports whether a decoded input object is a bare arguments object rather than the
// {type,value} wrapper, so a tool whose own arguments happen to carry a "type" key is still read
// from the wrapper path above when it is one.
func wrapperless(value interface{}) bool {
	obj, ok := value.(map[string]interface{})
	if !ok {
		return true
	}
	_, hasType := obj["type"]
	_, hasValue := obj["value"]
	return !(hasType && hasValue)
}

// ArgumentsMap is the call's arguments as an object, or nil when they are not one. Used to read a
// command line, a file path or a working directory out of a tool call.
func (t ToolUse) ArgumentsMap() map[string]interface{} {
	if args, ok := t.Arguments().(map[string]interface{}); ok {
		return args
	}
	return nil
}

// ToolResult is the result of one tool call, joined to its ToolUse by tool_use_id. content is an
// array of result parts; ResultText is their text.
type ToolResult struct {
	ToolUseID string          `json:"tool_use_id"`
	ToolName  string          `json:"tool_name"`
	IsError   bool            `json:"is_error"`
	Content   resultContent   `json:"content"`
	Output    json.RawMessage `json:"output"`
}

// resultContent is a tool result's content parts. The current Zed format writes them as a JSON
// array (`content: Vec<LanguageModelToolResultContent>`), but the legacy format and older releases
// wrote a single value (`{"Text":"..."}` or a bare string). Decoding accepts either, so a single
// value is read as a one-part result rather than failing the whole message: an unmarshal error here
// would discard the entire agent turn (every tool, message and reasoning event it produced), since
// decodeThread keeps only messages that parse.
type resultContent []json.RawMessage

func (c *resultContent) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		*c = nil
		return nil
	}
	if trimmed[0] == '[' {
		var parts []json.RawMessage
		if err := json.Unmarshal(data, &parts); err != nil {
			return err
		}
		*c = parts
		return nil
	}
	// A single object or string: one content part.
	*c = resultContent{append(json.RawMessage(nil), data...)}
	return nil
}

// ResultText is the text of the result's content parts. Zed writes each text part as {"Text":"..."}
// but reads several shapes, so this accepts a bare string, {"Text":..}/{"text":..} and
// {"type":"text","text":..}; image parts contribute nothing.
func (r ToolResult) ResultText() string {
	var parts []string
	for _, raw := range r.Content {
		if text := resultPartText(raw); text != "" {
			parts = append(parts, text)
		}
	}
	return strings.Join(parts, "\n")
}

func resultPartText(raw json.RawMessage) string {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return ""
	}
	if trimmed[0] == '"' {
		var s string
		if json.Unmarshal(raw, &s) == nil {
			return s
		}
		return ""
	}
	var obj map[string]json.RawMessage
	if json.Unmarshal(raw, &obj) != nil {
		return ""
	}
	for _, key := range []string{"Text", "text"} {
		if value, ok := obj[key]; ok {
			var s string
			if json.Unmarshal(value, &s) == nil {
				return s
			}
		}
	}
	return ""
}

// SessionData is one thread as read, ready for the mapper.
type SessionData struct {
	Ref    SessionRef
	Thread Thread
}

// firstString returns the first key in raw that decodes to a non-empty trimmed string.
func firstString(raw map[string]json.RawMessage, keys ...string) string {
	for _, key := range keys {
		value, ok := raw[key]
		if !ok {
			continue
		}
		var s string
		if json.Unmarshal(value, &s) == nil && strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
	}
	return ""
}
