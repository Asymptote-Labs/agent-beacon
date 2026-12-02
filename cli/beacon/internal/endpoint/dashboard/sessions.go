package dashboard

import (
	"encoding/json"
	"sort"
	"strconv"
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
}

type SessionDetail struct {
	Session SessionRecord        `json:"session"`
	Events  []SessionEventRecord `json:"events"`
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

func ReadSessionDetail(path, id string) (SessionDetail, bool, error) {
	result, err := ReadEvents(path, EventQuery{Session: id, NoLimit: true})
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
	acc := &sessionAccumulator{record: SessionRecord{ID: id}}
	events := make([]SessionEventRecord, 0, len(records))
	for _, record := range records {
		acc.add(record)
		events = append(events, SessionEventRecord{
			ID:         record.ID,
			Line:       record.Line,
			Event:      record.Event,
			RawEvent:   append(json.RawMessage(nil), record.Raw...),
			Parsed:     record.Parsed,
			WazuhLevel: record.WazuhLevel,
		})
	}
	acc.finish()
	return SessionDetail{Session: acc.record, Events: events}, true, nil
}

type sessionAccumulator struct {
	record SessionRecord
	first  time.Time
	last   time.Time
	// lastActivity and lastShared drive SessionSharing.State: see traceAggregate.
	lastActivity time.Time
	lastShared   time.Time
	share        shareActivity
	// units and prompts recognize a further report of an event the session already counted, as
	// the shared trace's messages do (asymptoteobserve.TraceMessages): one event.id is one event,
	// and the copies of one prompt are folded by asymptoteobserve.PromptFold. units maps an
	// event.id to the event or prompt it reports; flagged holds those counted for review.
	units   map[string]string
	prompts *asymptoteobserve.PromptFold
	flagged map[string]bool
}

// unit names the event or prompt event reports, and whether the session already counted it. An
// event with neither an event.id nor a prompt to fold into is unnamed, "", and never a repeat.
func (acc *sessionAccumulator) unit(event schema.Event) (string, bool) {
	id := event.Event.ID
	if key, ok := acc.units[id]; ok && id != "" {
		return key, true
	}
	key, repeat := id, false
	if event.Event.Category == "prompt" {
		if acc.prompts == nil {
			acc.prompts = asymptoteobserve.NewPromptFold()
		}
		i, first := acc.prompts.Add(asymptoteobserve.PromptReportOf(event))
		key, repeat = "prompt\x00"+strconv.Itoa(i), !first
	}
	if id != "" {
		if acc.units == nil {
			acc.units = map[string]string{}
		}
		acc.units[id] = key
	}
	return key, repeat
}

// noteSharing reads a session.shared record, and otherwise notes when the session last did
// something of its own.
func (acc *sessionAccumulator) noteSharing(record EventRecord) {
	event := record.Event
	counts := acc.share.counts(event)
	if event.Event.Action == "session.shared" {
		url := rawString(event.Raw, "shared_url")
		if url == "" {
			return
		}
		if acc.record.Sharing == nil {
			acc.record.Sharing = &SessionSharing{}
		}
		s := acc.record.Sharing
		s.URL = url
		if v := rawString(event.Raw, "visibility"); v != "" {
			s.Visibility = v
		}
		if v := rawString(event.Raw, "shared_at"); v != "" && s.SharedAt == "" {
			s.SharedAt = v
		}
		if v := rawString(event.Raw, "last_refreshed_at"); v != "" {
			s.LastRefreshedAt = v
		}
		// What the upload covered: the session as read for it (shared_through), or, for a
		// record from before that field, the record's own time.
		covered := record.Parsed
		if through, err := asymptoteobserve.ParseTimestamp(rawString(event.Raw, "shared_through")); err == nil && !through.IsZero() {
			covered = through
		}
		if covered.After(acc.lastShared) {
			acc.lastShared = covered
		}
		return
	}
	if counts && record.Parsed.After(acc.lastActivity) {
		acc.lastActivity = record.Parsed
	}
}

func (acc *sessionAccumulator) finish() {
	s := acc.record.Sharing
	if s == nil {
		return
	}
	s.State = "shared"
	if !acc.lastShared.IsZero() && acc.lastActivity.After(acc.lastShared) {
		s.State = "stale"
	}
	s.RefreshCommand = asymptoteobserve.ShareRefreshCommand(acc.record.Harness, acc.record.ID)
}

func (acc *sessionAccumulator) add(record EventRecord) {
	event := record.Event
	acc.noteSharing(record)
	key, repeat := acc.unit(event)
	if !repeat {
		acc.record.EventCount++
	}
	// An event is counted for review once, when any of its reports is flagged: the copy written
	// first can lack what raised a later copy's severity, such as a failed command's exit code.
	if isNeedsReview(record) && (key == "" || !acc.flagged[key]) {
		acc.record.ReviewCount++
		if key != "" {
			if acc.flagged == nil {
				acc.flagged = map[string]bool{}
			}
			acc.flagged[key] = true
		}
	}
	acc.record.MaxSeverity = maxSeverity(acc.record.MaxSeverity, string(event.Severity))
	if event.Harness.Name != "" && acc.record.Harness == "" {
		acc.record.Harness = event.Harness.Name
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
	if acc.record.OriginalPrompt == "" && isPromptEvent(event) {
		acc.record.OriginalPrompt = promptText(event)
	}
	switch category := event.Event.Category; {
	case repeat: // counted with the report that came first
	case category == "prompt":
		acc.record.PromptCount++
	case category == "tool":
		acc.record.ToolCount++
	case category == "command":
		acc.record.CommandCount++
	case category == "file":
		acc.record.FileCount++
	case category == "mcp":
		acc.record.MCPCount++
	case category == "approval":
		acc.record.ApprovalCount++
	}
	if record.Parsed.IsZero() {
		return
	}
	if acc.first.IsZero() || record.Parsed.Before(acc.first) {
		acc.first = record.Parsed
		acc.record.FirstEventAt = event.Timestamp
	}
	if acc.last.IsZero() || record.Parsed.After(acc.last) || record.Parsed.Equal(acc.last) {
		acc.last = record.Parsed
		acc.record.LastEventAt = event.Timestamp
		acc.record.LastAction = event.Event.Action
		acc.record.LastMessage = event.Message
		acc.record.LastArtifact = sessionArtifact(event)
	}
}

func sessionID(event schema.Event) string {
	if event.Session == nil {
		return ""
	}
	return event.Session.ID
}

func sessionArtifact(event schema.Event) string {
	if event.Prompt != nil && event.Prompt.Text != "" {
		return event.Prompt.Text
	}
	if event.Command != nil && event.Command.Command != "" {
		return event.Command.Command
	}
	if event.File != nil && event.File.Path != "" {
		return event.File.Path
	}
	if event.MCP != nil && (event.MCP.Server != "" || event.MCP.Tool != "") {
		if event.MCP.Server == "" {
			return event.MCP.Tool
		}
		if event.MCP.Tool == "" {
			return event.MCP.Server
		}
		return event.MCP.Server + " / " + event.MCP.Tool
	}
	if event.Tool != nil && event.Tool.Name != "" {
		return event.Tool.Name
	}
	return ""
}

func promptText(event schema.Event) string {
	if event.Prompt != nil && event.Prompt.Text != "" {
		return event.Prompt.Text
	}
	if text := rawString(event.Raw, "first_prompt"); text != "" {
		return text
	}
	if event.Event.Action == "prompt.submitted" {
		return event.Message
	}
	return ""
}

func maxSeverity(a, b string) string {
	if severityRank(b) > severityRank(a) {
		return b
	}
	return a
}

func severityRank(value string) int {
	switch value {
	case "critical":
		return 5
	case "high":
		return 4
	case "medium":
		return 3
	case "low":
		return 2
	case "info":
		return 1
	default:
		return 0
	}
}

func parseSessionTime(value string) time.Time {
	parsed, _ := schema.ParseTimestamp(value)
	return parsed
}
