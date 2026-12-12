package asymptoteobserve

import "encoding/json"

const TraceSchemaVersion = "beacon.trace.v1"

type TraceBundleV1 struct {
	SchemaVersion string            `json:"schema_version"`
	ID            string            `json:"id"`
	Summary       TraceSummaryV1    `json:"summary"`
	Events        []TraceEventV1    `json:"events"`
	Spans         []TraceSpanV1     `json:"spans,omitempty"`
	Range         *TraceRangeV1     `json:"range,omitempty"`
	Provenance    TraceProvenanceV1 `json:"provenance"`
}

type TraceProvenanceV1 struct {
	Source        string `json:"source"`
	GeneratedAt   string `json:"generated_at"`
	BeaconVersion string `json:"beacon_version,omitempty"`
}

type TraceSummaryV1 struct {
	ID                 string                `json:"id"`
	Title              string                `json:"title,omitempty"`
	Preview            string                `json:"preview,omitempty"`
	StartedAt          string                `json:"started_at,omitempty"`
	EndedAt            string                `json:"ended_at,omitempty"`
	UpdatedAt          string                `json:"updated_at,omitempty"`
	EventCount         int                   `json:"event_count"`
	LocalEventCount    int                   `json:"local_event_count,omitempty"`
	SharedEventCount   int                   `json:"shared_event_count,omitempty"`
	RemoteEventCount   int                   `json:"remote_event_count,omitempty"`
	LocalMessageCount  int                   `json:"local_message_count,omitempty"`
	RemoteMessageCount int                   `json:"remote_message_count,omitempty"`
	Harness            TraceHarnessV1        `json:"harness"`
	Session            *TraceSessionV1       `json:"session,omitempty"`
	Trace              *TraceIdentityV1      `json:"trace,omitempty"`
	Repository         *TraceRepositoryV1    `json:"repository,omitempty"`
	Project            *TraceProjectV1       `json:"project,omitempty"`
	Namespace          *TraceNamespaceV1     `json:"namespace,omitempty"`
	Model              *TraceModelV1         `json:"model,omitempty"`
	TokenUsage         *TraceUsageV1         `json:"token_usage,omitempty"`
	Remote             *TraceRemoteV1        `json:"remote,omitempty"`
	Content            TraceContentSummaryV1 `json:"content"`
	Sharing            TraceSharingV1        `json:"sharing"`
	// Meeting is the meeting the trace's first question about one was about, for an app that
	// answers questions about meetings.
	Meeting *TraceMeetingV1 `json:"meeting,omitempty"`
}

type TraceHarnessV1 struct {
	Name              string   `json:"name"`
	Version           string   `json:"version,omitempty"`
	CollectionMethods []string `json:"collection_methods,omitempty"`
}

type TraceSessionV1 struct {
	ID               string `json:"id,omitempty"`
	WorkingDirectory string `json:"working_directory,omitempty"`
}

type TraceIdentityV1 struct {
	ID         string `json:"id,omitempty"`
	RootSpanID string `json:"root_span_id,omitempty"`
}

type TraceRepositoryV1 struct {
	RemoteURL string `json:"remote_url,omitempty"`
	Branch    string `json:"branch,omitempty"`
	Ref       string `json:"ref,omitempty"`
	Path      string `json:"path,omitempty"`
}

// TraceProjectV1 names the project a trace worked in: the name of its directory (the repository's
// root, or else the session's working directory), never a path.
type TraceProjectV1 struct {
	Name string `json:"name,omitempty"`
}

type TraceNamespaceV1 struct {
	ID   string `json:"id,omitempty"`
	Slug string `json:"slug,omitempty"`
	Name string `json:"name,omitempty"`
}

type TraceModelV1 struct {
	Names   []string `json:"names,omitempty"`
	Primary string   `json:"primary,omitempty"`
}

type TraceRemoteV1 struct {
	Title     string `json:"title,omitempty"`
	UpdatedAt string `json:"updated_at,omitempty"`
	SyncedAt  string `json:"synced_at,omitempty"`
}

type TraceSharingV1 struct {
	State           string        `json:"state"`
	Visibility      string        `json:"visibility"`
	URL             string        `json:"url,omitempty"`
	SharedAt        string        `json:"shared_at,omitempty"`
	LastRefreshedAt string        `json:"last_refreshed_at,omitempty"`
	CreatedBy       *TraceActorV1 `json:"created_by,omitempty"`
	// RefreshCommand is the `beacon share refresh` command that uploads what a shared session
	// gained since, for a reader to copy. Local views show it; they never run it.
	RefreshCommand string `json:"refresh_command,omitempty"`
}

type TraceActorV1 struct {
	ID   string `json:"id,omitempty"`
	Slug string `json:"slug,omitempty"`
}

type TraceContentSummaryV1 struct {
	Retention      string `json:"retention"`
	HasRedactions  bool   `json:"has_redactions"`
	HasTruncations bool   `json:"has_truncations"`
}

type TraceEventV1 struct {
	ID         string             `json:"id"`
	Number     int                `json:"number"`
	Timestamp  string             `json:"timestamp"`
	Type       string             `json:"type"`
	Action     string             `json:"action"`
	Category   string             `json:"category,omitempty"`
	Fidelity   string             `json:"fidelity,omitempty"`
	Trace      *TraceEventTraceV1 `json:"trace,omitempty"`
	ToolCallID string             `json:"tool_call_id,omitempty"`
	// PromptID is prompt.id: the runtime's name for the turn the event belongs to, from its prompt
	// through everything done for it.
	PromptID string           `json:"prompt_id,omitempty"`
	Actor    string           `json:"actor,omitempty"`
	Title    string           `json:"title,omitempty"`
	Summary  string           `json:"summary,omitempty"`
	Content  *TraceContentV1  `json:"content,omitempty"`
	Tool     *TraceToolV1     `json:"tool,omitempty"`
	Command  *TraceCommandV1  `json:"command,omitempty"`
	File     *TraceFileV1     `json:"file,omitempty"`
	MCP      *TraceMCPV1      `json:"mcp,omitempty"`
	Approval *TraceApprovalV1 `json:"approval,omitempty"`
	Policy   *TracePolicyV1   `json:"policy,omitempty"`
	Error    *TraceErrorV1    `json:"error,omitempty"`
	Model    string           `json:"model,omitempty"`
	Usage    *TraceUsageV1    `json:"usage,omitempty"`
	Meeting  *TraceMeetingV1  `json:"meeting,omitempty"`
	// SourceEventID is the id of the Beacon event the trace event was built from: the same as ID,
	// except for a later call under a tool call id the runtime reuses, whose events BuildShareBundle
	// gives ids of their own.
	SourceEventID string `json:"source_event_id"`
	// ActionID and ActionKind name the action the event is part of (the event's action block):
	// every capture path's report of one prompt, tool call or approval names the same one, and so
	// do a call's invocation and its result. In a shared trace each call of a tool call id the
	// runtime reuses names its own. ReplayOf is the session a forked or branched session copied
	// the event from.
	ActionID   string `json:"action_id,omitempty"`
	ActionKind string `json:"action_kind,omitempty"`
	ReplayOf   string `json:"replay_of,omitempty"`
	// CallKey names the one tool call the event is part of within its session, the same for the
	// call's invocation, its result and the approval that decides it (PhaseCallKey): the call id
	// and which call of that id it is. Readers that pair events with their call -- a denial with
	// the command it blocked, a retry with the attempt before it -- join on it rather than on
	// tool_call_id, which a runtime can give several calls, or action_id, which an approval does
	// not share with its call.
	CallKey string `json:"call_key,omitempty"`
	// CollectionMethods are the capture paths that reported the event, in canonical order
	// (CanonicalMethods): more than one when it was merged from several paths' reports of it.
	CollectionMethods []string `json:"collection_methods,omitempty"`
	// EndedAt is the latest time its reports name, when later than Timestamp, the earliest: when the
	// last capture path reported it.
	EndedAt string `json:"ended_at,omitempty"`
}

type TraceEventTraceV1 struct {
	ID           string `json:"id,omitempty"`
	SpanID       string `json:"span_id,omitempty"`
	ParentSpanID string `json:"parent_span_id,omitempty"`
}

type TraceContentV1 struct {
	Text      string      `json:"text,omitempty"`
	JSON      interface{} `json:"json,omitempty"`
	Retention string      `json:"retention"`
	Included  bool        `json:"included"`
	Redacted  bool        `json:"redacted,omitempty"`
	Truncated bool        `json:"truncated,omitempty"`
	Hash      string      `json:"hash,omitempty"`
	Bytes     int         `json:"bytes,omitempty"`
}

type TraceToolV1 struct {
	Name      string      `json:"name,omitempty"`
	Command   string      `json:"command,omitempty"`
	Path      string      `json:"path,omitempty"`
	Arguments interface{} `json:"arguments,omitempty"`
	Result    interface{} `json:"result,omitempty"`
}

type TraceCommandV1 struct {
	Command    string          `json:"command,omitempty"`
	ExitCode   *int            `json:"exit_code,omitempty"`
	DurationMS int64           `json:"duration_ms,omitempty"`
	Output     *TraceContentV1 `json:"output,omitempty"`
}

type TraceFileV1 struct {
	Path      string          `json:"path,omitempty"`
	Operation string          `json:"operation,omitempty"`
	Language  string          `json:"language,omitempty"`
	Diff      *TraceContentV1 `json:"diff,omitempty"`
	DiffHash  string          `json:"diff_hash,omitempty"`
	DiffBytes int             `json:"diff_bytes,omitempty"`
	// Written is set when the event records the file being changed (EventWroteFile): a finished
	// call that created, modified, deleted, renamed or copied it. A read, a call only proposed or
	// approved, and a call that failed name a file they did not change. Every view that lists
	// changed files reads it rather than its own action and operation sets.
	Written bool `json:"written,omitempty"`
}

type TraceMCPV1 struct {
	Server      string `json:"server,omitempty"`
	Tool        string `json:"tool,omitempty"`
	Method      string `json:"method,omitempty"`
	ResourceURI string `json:"resource_uri,omitempty"`
	SessionID   string `json:"session_id,omitempty"`
}

// TraceApprovalV1 is the approval an event records. Outcome is how it was decided
// (ApprovalOutcomeOf): allowed, denied or requested, read from the runtime's decision word, the
// action, or an enforcing policy's deny, so a reader of the trace never resolves the word itself.
// Every event that records an approval carries one, a policy's block with no approval block of
// its own included; Required, Decision and Reason are what the runtime's approval block said.
type TraceApprovalV1 struct {
	Required bool   `json:"required,omitempty"`
	Decision string `json:"decision,omitempty"`
	Reason   string `json:"reason,omitempty"`
	Outcome  string `json:"outcome,omitempty"`
}

// TracePolicyV1 is the policy decision an event recorded, such as a deny from the policy seam's
// provider (policy.enforcement "enforce") or an audit-only verdict.
type TracePolicyV1 struct {
	ID          string `json:"id,omitempty"`
	Name        string `json:"name,omitempty"`
	Decision    string `json:"decision,omitempty"`
	Enforcement string `json:"enforcement,omitempty"`
	Reason      string `json:"reason,omitempty"`
}

// TraceMeetingV1 is the event's meeting block: the meeting a question was about, never its
// transcript or notes. Participants are as the app names them ("Name <email>", or one of the two).
type TraceMeetingV1 struct {
	ID           string   `json:"id,omitempty"`
	Title        string   `json:"title,omitempty"`
	Start        string   `json:"start,omitempty"`
	Participants []string `json:"participants,omitempty"`
}

// TraceErrorV1 is the failure an event recorded, such as a tool or MCP call that a runtime
// reported as failed while keeping the call's own action.
type TraceErrorV1 struct {
	Type string `json:"type,omitempty"`
}

// ToolFailedErrorType is the error.type a trace event gets when its call's Outcome is failed and
// no report of the call named an error of its own (a hook's tool.failed, a nonzero exit). It is
// the type the session mappers already give a failed tool result.
const ToolFailedErrorType = "tool_execution_failed"

// TraceUsageV1 is gen_ai.usage flattened. CacheCreation1hInputTokens is the subset of
// CacheCreationInputTokens written with a one-hour TTL, where the source reported it; like
// ReasoningOutputTokens it is a breakdown and never part of a total.
type TraceUsageV1 struct {
	InputTokens                int64   `json:"input_tokens,omitempty"`
	OutputTokens               int64   `json:"output_tokens,omitempty"`
	CacheReadInputTokens       int64   `json:"cache_read_input_tokens,omitempty"`
	CacheCreationInputTokens   int64   `json:"cache_creation_input_tokens,omitempty"`
	CacheCreation1hInputTokens int64   `json:"cache_creation_1h_input_tokens,omitempty"`
	ReasoningOutputTokens      int64   `json:"reasoning_output_tokens,omitempty"`
	CostUSD                    float64 `json:"cost_usd,omitempty"`
}

// TotalTokens is every token the usage counts once: input, output, and the cache reads and writes,
// which every source reports apart from input (DisjointInput). The breakdowns (one-hour cache
// writes, reasoning output) are already inside those and are not added again. Every reader of a
// trace's total -- the token report, the trace view, the trace diff, the dashboard, the Token
// Usage lens -- reads this one sum, written as total_tokens.
func (u TraceUsageV1) TotalTokens() int64 {
	return u.InputTokens + u.OutputTokens + u.CacheReadInputTokens + u.CacheCreationInputTokens
}

// MarshalJSON writes the usage with its total_tokens (TotalTokens), so a reader of the JSON -- a
// lens, the dashboard script -- reads the total rather than summing the fields its own way. The
// total is derived: UnmarshalJSON accepts it and keeps only the fields it is the sum of.
func (u TraceUsageV1) MarshalJSON() ([]byte, error) {
	type fields TraceUsageV1
	return json.Marshal(struct {
		fields
		TotalTokens int64 `json:"total_tokens,omitempty"`
	}{fields(u), u.TotalTokens()})
}

// UnmarshalJSON reads usage written by MarshalJSON, total_tokens included, so a strict decoder of
// a bundle reads it back.
func (u *TraceUsageV1) UnmarshalJSON(data []byte) error {
	type fields TraceUsageV1
	var decoded struct {
		fields
		TotalTokens int64 `json:"total_tokens,omitempty"`
	}
	if err := json.Unmarshal(data, &decoded); err != nil {
		return err
	}
	*u = TraceUsageV1(decoded.fields)
	return nil
}

type TraceSpanV1 struct {
	ID           string   `json:"id"`
	ParentSpanID string   `json:"parent_span_id,omitempty"`
	TraceID      string   `json:"trace_id,omitempty"`
	Name         string   `json:"name,omitempty"`
	EventIDs     []string `json:"event_ids,omitempty"`
}

type TraceRangeV1 struct {
	TotalEvents    int `json:"total_events"`
	ReturnedEvents int `json:"returned_events"`
	Offset         int `json:"offset"`
	Limit          int `json:"limit,omitempty"`
	AroundEvent    int `json:"around_event,omitempty"`
}

type TraceListResultV1 struct {
	Traces       []TraceSummaryV1  `json:"traces"`
	TotalMatched int               `json:"total_matched"`
	Returned     int               `json:"returned"`
	Limit        int               `json:"limit"`
	Page         int               `json:"page,omitempty"`
	Truncated    bool              `json:"truncated"`
	Filters      map[string]string `json:"filters,omitempty"`
}

type TraceSearchResultV1 struct {
	Traces       []TraceSummaryV1    `json:"traces,omitempty"`
	Events       []TraceEventMatchV1 `json:"events,omitempty"`
	ResultLevel  string              `json:"result_level"`
	TotalMatched int                 `json:"total_matched"`
	Returned     int                 `json:"returned"`
	Limit        int                 `json:"limit"`
	Filters      map[string]string   `json:"filters,omitempty"`
}

type TraceEventMatchV1 struct {
	Trace   TraceSummaryV1 `json:"trace"`
	Event   TraceEventV1   `json:"event"`
	Snippet string         `json:"snippet,omitempty"`
	Score   int            `json:"score,omitempty"`
}

type TraceShowResultV1 struct {
	Trace  TraceSummaryV1 `json:"trace"`
	Events []TraceEventV1 `json:"events"`
	Spans  []TraceSpanV1  `json:"spans,omitempty"`
	Range  TraceRangeV1   `json:"range"`
}
