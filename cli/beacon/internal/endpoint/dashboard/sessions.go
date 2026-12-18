package dashboard

import (
	"encoding/json"
	"sort"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

type SessionRecord struct {
	ID              string `json:"id"`
	FirstEventAt    string `json:"first_event_at,omitempty"`
	LastEventAt     string `json:"last_event_at,omitempty"`
	EventCount      int    `json:"event_count"`
	ReviewCount     int    `json:"review_count"`
	MaxSeverity     string `json:"max_severity,omitempty"`
	Harness         string `json:"harness,omitempty"`
	Model           string `json:"model,omitempty"`
	Repository      string `json:"repository,omitempty"`
	Branch          string `json:"branch,omitempty"`
	WorkingDir      string `json:"working_directory,omitempty"`
	OriginalPrompt  string `json:"original_prompt,omitempty"`
	LastAction      string `json:"last_action,omitempty"`
	LastMessage     string `json:"last_message,omitempty"`
	LastArtifact    string `json:"last_artifact,omitempty"`
	CommandCount    int    `json:"command_count"`
	FileCount       int    `json:"file_count"`
	MCPCount        int    `json:"mcp_count"`
	ApprovalCount   int    `json:"approval_count"`
	PromptCount     int    `json:"prompt_count"`
	ToolCount       int    `json:"tool_count"`
	IsRecurring     bool   `json:"is_recurring"`
	RecurrenceCount int    `json:"recurrence_count"`
	// Sharing is set once the session was shared with `beacon share` (its session.shared record).
	Sharing *SessionSharing `json:"sharing,omitempty"`
}

// SessionSharing is a shared session's state as the local log knows it. State is "shared", or
// "stale" when the session has activity newer than its last share or refresh; RefreshCommand is
// the command that would upload it. The dashboard shows both and runs neither.
type SessionSharing struct {
	URL             string `json:"url"`
	Visibility      string `json:"visibility,omitempty"`
	State           string `json:"state"`
	SharedAt        string `json:"shared_at,omitempty"`
	LastRefreshedAt string `json:"last_refreshed_at,omitempty"`
	RefreshCommand  string `json:"refresh_command,omitempty"`
}

type SessionResult struct {
	Sessions       []SessionRecord   `json:"sessions"`
	EventsMatched  int               `json:"events_matched"`
	TotalSessions  int               `json:"total_sessions"`
	MalformedLines int               `json:"malformed_lines"`
	Limit          int               `json:"limit"`
	Query          string            `json:"query,omitempty"`
	Filters        map[string]string `json:"filters,omitempty"`
	Returned       int               `json:"returned"`
	Truncated      bool              `json:"truncated"`
}

type SessionEventRecord struct {
	ID         string          `json:"id"`
	Line       int             `json:"line"`
	Event      schema.Event    `json:"event"`
	RawEvent   json.RawMessage `json:"raw_event,omitempty"`
	Parsed     time.Time       `json:"parsed_timestamp,omitempty"`
	WazuhLevel int             `json:"wazuh_level,omitempty"`
	// Kind is what the event is (asymptoteobserve.EventKind): the same kind the session's counts and
	// the trace's event types come from, so the session page's chart and filters classify no event
	// on their own.
	Kind string `json:"kind"`
	// Dialogue is the prompt or reply retained for the conversation. Empty on
	// duplicate prompts, reasoning, telemetry, and turns without a retained reply.
	Dialogue          string `json:"dialogue,omitempty"`
	DialogueTruncated bool   `json:"dialogue_truncated,omitempty"`
	// Phase names the action the event is a phase of, how a call ended, and every capture path's
	// report of it.
	Phase *RecordPhase `json:"phase,omitempty"`
	// Internal is an event that is not the session's own activity (asymptoteobserve.SessionActivity).
	// The session page hides these until asked.
	Internal bool `json:"internal,omitempty"`
	// NeedsReview is an event the summary counts as needing review (isNeedsReview): high severity,
	// a denial or block, a failed call.
	NeedsReview bool `json:"needs_review,omitempty"`
}

type SessionDetail struct {
	Session SessionRecord        `json:"session"`
	Events  []SessionEventRecord `json:"events"`
	// TokenUsage is the session's usage as `beacon token-usage` counts it, from every report:
	// summing the events' own usage would count a turn two paths reported twice.
	TokenUsage *asymptoteobserve.LensTokenUsageV1 `json:"token_usage,omitempty"`
	// Reports are every capture path's report of the session's events, in the order they were
	// written: what a share bundle groups into those events (asymptoteobserve.BuildShareBundle).
	Reports []schema.Event `json:"-"`
}

func ReadSessions(path string, query EventQuery) (SessionResult, error) {
	limit := normalizeLimit(query.Limit)
	classifications, sharing, err := classifySessions(path, query, true)
	if err != nil {
		return SessionResult{}, err
	}
	state := normalizeSessionState(query.SessionState)
	query.SessionState = state
	if state != "" {
		query.sessionStateIDs = map[string]bool{}
		for id, classification := range classifications {
			if classification.state == state {
				query.sessionStateIDs[id] = true
			}
		}
	}
	query.NoLimit = true
	events, err := ReadEvents(path, query)
	if err != nil {
		return SessionResult{}, err
	}
	SortRecordsAppendOrder(events.Events)
	byID := map[string]*sessionAccumulator{}
	for _, record := range events.Events {
		id := sessionID(record.Event)
		if id == "" {
			continue
		}
		acc := byID[id]
		if acc == nil {
			acc = &sessionAccumulator{record: SessionRecord{ID: id}}
			byID[id] = acc
		}
		acc.add(record)
	}
	sessions := make([]SessionRecord, 0, len(byID))
	for id, acc := range byID {
		acc.finish()
		// Sharing is a property of the whole session, not of the events the filters kept.
		acc.record.Sharing = sharing[id]
		if classification := classifications[id]; classification.state == "recurring" {
			acc.record.IsRecurring = true
			acc.record.RecurrenceCount = classification.recurrenceCount
		}
		sessions = append(sessions, acc.record)
	}
	sort.SliceStable(sessions, func(i, j int) bool {
		li := parseSessionTime(sessions[i].LastEventAt)
		lj := parseSessionTime(sessions[j].LastEventAt)
		if !li.Equal(lj) {
			return li.After(lj)
		}
		return sessions[i].ID > sessions[j].ID
	})
	total := len(sessions)
	if len(sessions) > limit {
		sessions = sessions[:limit]
	}
	return SessionResult{
		Sessions:       sessions,
		EventsMatched:  events.TotalMatched,
		TotalSessions:  total,
		MalformedLines: events.MalformedLines,
		Limit:          limit,
		Query:          events.Query,
		Filters:        events.Filters,
		Returned:       len(sessions),
		Truncated:      total > len(sessions),
	}, nil
}

// ReadSessionDetail is the session id's events, each one of its phases as ReadEvents lists them,
// in the order they happened, with the session's header and its token usage.
func ReadSessionDetail(path, id string) (SessionDetail, bool, error) {
	result, all, err := readPhases(path, EventQuery{Session: id, NoLimit: true})
	if err != nil {
		return SessionDetail{}, false, err
	}
	records := make([]EventRecord, 0, len(result.Events))
	for _, record := range result.Events {
		if sessionID(record.Event) == id {
			records = append(records, record)
		}
	}
	if len(records) == 0 {
		return SessionDetail{}, false, nil
	}
	SortRecordsAppendOrder(records)
	// The drawer shows each event's first report as written.
	lines, err := rawLines(path, records)
	if err != nil {
		return SessionDetail{}, false, err
	}
	acc := &sessionAccumulator{record: SessionRecord{ID: id}}
	events := make([]SessionEventRecord, 0, len(records))
	for i, record := range records {
		acc.add(record)
		events = append(events, SessionEventRecord{
			ID:          record.ID,
			Line:        record.Line,
			Event:       record.Event,
			RawEvent:    lines[i],
			Parsed:      record.Parsed,
			WazuhLevel:  record.WazuhLevel,
			Kind:        asymptoteobserve.EventKind(record.Event),
			Phase:       record.Phase,
			Internal:    !asymptoteobserve.SessionActivity(record.Event),
			NeedsReview: isNeedsReview(record),
		})
	}
	attachDialogue(records, events)
	acc.finish()
	acc.record.Sharing = sharingOf(id, records)
	var reports []schema.Event
	for _, report := range all {
		if sessionID(report.Event) == id {
			reports = append(reports, report.Event)
		}
	}
	return SessionDetail{Session: acc.record, Events: events, TokenUsage: lensTokenUsage(tokenInput(reports)), Reports: reports}, true, nil
}

// sessionAccumulator folds a session's phases, in the order they happened, into its row.
type sessionAccumulator struct {
	record SessionRecord
	first  time.Time
	last   time.Time
	prompt asymptoteobserve.FirstPrompt
}

// sharingOf is a shared session's state (SessionSharing) from its phases in the order they
// happened, nil for a session never shared. It reads every phase of the session whatever filters a
// view applies: a session.shared record outside them still marks the session shared, and activity
// outside them still makes the share stale (traceStaleness, as a trace decides it).
func sharingOf(id string, phases []EventRecord) *SessionSharing {
	var sharing *SessionSharing
	var stale traceStaleness
	harness := ""
	for _, record := range phases {
		event := record.Event
		if harness == "" {
			harness = asymptoteobserve.EventHarness(&event)
		}
		stale.observe(event, record.Phase.CallKey)
		if event.Event.Action != asymptoteobserve.ActionSessionShared {
			continue
		}
		url := rawString(event.Raw, "shared_url")
		if url == "" {
			continue
		}
		if sharing == nil {
			sharing = &SessionSharing{}
		}
		sharing.URL = url
		if v := rawString(event.Raw, "visibility"); v != "" {
			sharing.Visibility = v
		}
		if v := rawString(event.Raw, "shared_at"); v != "" && sharing.SharedAt == "" {
			sharing.SharedAt = v
		}
		if v := rawString(event.Raw, "last_refreshed_at"); v != "" {
			sharing.LastRefreshedAt = v
		}
	}
	if sharing == nil {
		return nil
	}
	sharing.State = "shared"
	if stale.stale() {
		sharing.State = "stale"
	}
	sharing.RefreshCommand = asymptoteobserve.ShareRefreshCommand(harness, id)
	return sharing
}

// finish completes the row once every phase is added.
func (acc *sessionAccumulator) finish() {
	acc.record.OriginalPrompt = acc.prompt.Text
}

func (acc *sessionAccumulator) add(record EventRecord) {
	event := record.Event
	acc.record.EventCount++
	if isNeedsReview(record) {
		acc.record.ReviewCount++
	}
	acc.record.MaxSeverity = string(maxSeverity(schema.Severity(acc.record.MaxSeverity), event.Severity))
	if harness := asymptoteobserve.EventHarness(&event); harness != "" && acc.record.Harness == "" {
		acc.record.Harness = harness
	}
	if event.Model != "" && acc.record.Model == "" {
		acc.record.Model = event.Model
	}
	if event.Repository != "" && acc.record.Repository == "" {
		acc.record.Repository = event.Repository
	}
	if event.Branch != "" && acc.record.Branch == "" {
		acc.record.Branch = event.Branch
	}
	if event.Session != nil && event.Session.WorkingDirectory != "" && acc.record.WorkingDir == "" {
		acc.record.WorkingDir = event.Session.WorkingDirectory
	}
	acc.prompt.Observe(event)
	switch asymptoteobserve.EventKind(event) {
	case asymptoteobserve.EventKindUserMessage:
		acc.record.PromptCount++
	case asymptoteobserve.EventKindTool:
		acc.record.ToolCount++
	case asymptoteobserve.EventKindCommand:
		acc.record.CommandCount++
	case asymptoteobserve.EventKindFile:
		acc.record.FileCount++
	case asymptoteobserve.EventKindMCP:
		acc.record.MCPCount++
	case asymptoteobserve.EventKindApproval:
		acc.record.ApprovalCount++
	}
	if record.Parsed.IsZero() {
		return
	}
	if acc.first.IsZero() || record.Parsed.Before(acc.first) {
		acc.first = record.Parsed
		acc.record.FirstEventAt = event.Timestamp
	}
	if acc.last.IsZero() || !record.Parsed.Before(acc.last) {
		acc.last = record.Parsed
		acc.record.LastEventAt = event.Timestamp
		acc.record.LastAction = event.Event.Action
		acc.record.LastMessage = event.Message
		acc.record.LastArtifact = asymptoteobserve.EventLabel(event)
	}
}

func sessionID(event schema.Event) string {
	if event.Session == nil {
		return ""
	}
	return event.Session.ID
}

// maxSeverity is the higher of two severities by asymptoteobserve.Severity.Rank; any severity
// replaces none.
func maxSeverity(a, b schema.Severity) schema.Severity {
	if a == "" || b.Rank() > a.Rank() {
		return b
	}
	return a
}

func parseSessionTime(value string) time.Time {
	parsed, _ := schema.ParseTimestamp(value)
	return parsed
}
