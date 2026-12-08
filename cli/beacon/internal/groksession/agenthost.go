package groksession

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/cursorsession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionfs"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// Grok Build 2.x is Cursor's agent engine under another name ("agent-host"), and it no longer
// writes the ~/.grok/sessions layout Store reads. Each session has a directory of its own under
// <agent-host>/sessions/<id> holding meta.json (title, workspace, times) and usage.json (token
// usage per turn), and its transcript is a Cursor agent transcript at
// <agent-host>/projects/<workspace slug>/agent-transcripts/<id>/<id>.jsonl. The transcript is read
// with cursorsession's parser and mapped with its mapper under the Grok harness, so the two
// runtimes read one format one way.

// agentHostSource is the source kind the transcript's records are keyed by, which also names it
// in each event's raw block.
const agentHostSource cursorsession.SourceKind = "agent_host"

// DefaultAgentHostDir is where Grok Build 2.x keeps its agent engine's state.
func DefaultAgentHostDir() string {
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return filepath.Join(".", ".grok", "agent-host")
	}
	return filepath.Join(home, ".grok", "agent-host")
}

// AgentHostStore reads Grok Build 2.x sessions from an agent-host directory.
type AgentHostStore struct {
	Dir string
}

func NewAgentHostStore(dir string) *AgentHostStore {
	if strings.TrimSpace(dir) == "" {
		dir = DefaultAgentHostDir()
	}
	return &AgentHostStore{Dir: dir}
}

// AgentHostMeta is a session's meta.json.
type AgentHostMeta struct {
	SessionID      string   `json:"sessionId"`
	Origin         string   `json:"origin"`
	CreatedAtMS    int64    `json:"createdAtMs"`
	UpdatedAtMS    int64    `json:"updatedAtMs"`
	Title          string   `json:"title"`
	IsArchived     bool     `json:"isArchived"`
	WorkspacePaths []string `json:"workspacePaths"`
}

// AgentHostUsage is a session's usage.json: what each turn spent, written when the turn ends.
type AgentHostUsage struct {
	SessionID string               `json:"sessionId"`
	UpdatedAt string               `json:"updatedAt"`
	Turns     []AgentHostTurnUsage `json:"turns"`
}

type AgentHostTurnUsage struct {
	TurnNumber          int    `json:"turnNumber"`
	EndedAt             string `json:"endedAt"`
	TurnID              string `json:"turnId"`
	InputTokens         int64  `json:"inputTokens"`
	OutputTokens        int64  `json:"outputTokens"`
	CachedReadTokens    int64  `json:"cachedReadTokens"`
	CacheCreationTokens int64  `json:"cacheCreationTokens"`
	ReasoningTokens     int64  `json:"reasoningTokens"`
	TotalTokens         int64  `json:"totalTokens"`
	ModelCalls          int64  `json:"modelCalls"`
	PrimaryModelID      string `json:"primaryModelId"`
}

// key names the turn in the collector's record of the turns it has reported. The turn id is the
// one the live hook reports as the prompt id; a turn written without one falls back to its number.
func (t AgentHostTurnUsage) key() string {
	if id := strings.TrimSpace(t.TurnID); id != "" {
		return id
	}
	return "turn:" + strconv.Itoa(t.TurnNumber)
}

type AgentHostRef struct {
	ID        string
	Workspace string
	// SessionDir is <agent-host>/sessions/<id>; TranscriptPath is the session's transcript, empty
	// while Grok has not written one.
	SessionDir     string
	TranscriptPath string
	// ModTimeUnixMS is the latest of meta.json's updatedAtMs and the times the transcript and
	// usage.json were last written: any of the three changing is something new to read.
	ModTimeUnixMS int64
	Meta          AgentHostMeta
}

type AgentHostData struct {
	Ref     AgentHostRef
	Records []cursorsession.Record
	Usage   *AgentHostUsage
}

// List returns every session with a readable meta.json, oldest first.
func (s *AgentHostStore) List() ([]AgentHostRef, error) {
	sessionsDir := filepath.Join(s.Dir, "sessions")
	entries, err := sessionfs.ReadDir(sessionsDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	transcripts := s.transcripts()
	var refs []AgentHostRef
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		dir := filepath.Join(sessionsDir, entry.Name())
		meta, err := readJSONFile[AgentHostMeta](filepath.Join(dir, "meta.json"))
		if err != nil {
			continue
		}
		id := firstNonEmpty(strings.TrimSpace(meta.SessionID), entry.Name())
		ref := AgentHostRef{ID: id, SessionDir: dir, TranscriptPath: transcripts[id], ModTimeUnixMS: meta.UpdatedAtMS, Meta: *meta}
		if len(meta.WorkspacePaths) > 0 {
			ref.Workspace = meta.WorkspacePaths[0]
		}
		for _, path := range []string{ref.TranscriptPath, filepath.Join(dir, "usage.json")} {
			if path == "" {
				continue
			}
			if info, err := sessionfs.Stat(path); err == nil && info.ModTime().UnixMilli() > ref.ModTimeUnixMS {
				ref.ModTimeUnixMS = info.ModTime().UnixMilli()
			}
		}
		refs = append(refs, ref)
	}
	sort.Slice(refs, func(i, j int) bool {
		if refs[i].ModTimeUnixMS == refs[j].ModTimeUnixMS {
			return refs[i].ID < refs[j].ID
		}
		return refs[i].ModTimeUnixMS < refs[j].ModTimeUnixMS
	})
	return refs, nil
}

// transcripts maps each session id to its transcript. A transcript sits under a directory named
// for the session's workspace by a lossy slug, so it is found by its id, the name of both its
// directory and its file, rather than by encoding meta.json's workspace path. Transcripts with no
// session directory beside them (cloud agents' "bc-" transcripts) are never asked for.
func (s *AgentHostStore) transcripts() map[string]string {
	out := map[string]string{}
	projectsDir := filepath.Join(s.Dir, "projects")
	projects, err := sessionfs.ReadDir(projectsDir)
	if err != nil {
		return out
	}
	for _, project := range projects {
		if !project.IsDir() {
			continue
		}
		dir := filepath.Join(projectsDir, project.Name(), "agent-transcripts")
		sessions, err := sessionfs.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, session := range sessions {
			if !session.IsDir() {
				continue
			}
			path := filepath.Join(dir, session.Name(), session.Name()+".jsonl")
			if _, seen := out[session.Name()]; !seen && fileExists(path) {
				out[session.Name()] = path
			}
		}
	}
	return out
}

// Read loads a session's transcript records and its usage. A transcript or usage.json Grok has not
// written yet is an empty one, not an error.
func (s *AgentHostStore) Read(ref AgentHostRef) (AgentHostData, error) {
	data := AgentHostData{Ref: ref}
	if ref.TranscriptPath != "" {
		records, err := cursorsession.ReadAgentTranscript(ref.TranscriptPath, 0)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return data, fmt.Errorf("read %s: %w", ref.TranscriptPath, err)
		}
		data.Records = records
	}
	usage, err := readJSONFile[AgentHostUsage](filepath.Join(ref.SessionDir, "usage.json"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return data, err
	}
	data.Usage = usage
	return data, nil
}

// AgentHostMapOptions carries the collector's cursor into MapAgentHost.
type AgentHostMapOptions struct {
	// MinOrder is the last transcript record already written; records at or below it are skipped.
	MinOrder int
	// SkipStarted suppresses session.started once it has been written.
	SkipStarted bool
	// ReportedTurns holds the turns (AgentHostTurnUsage.key) whose token usage has been written.
	ReportedTurns map[string]bool
	// Rewrites is how many times the transcript came back shorter than MinOrder
	// (AgentHostCursor.TranscriptRewrites). Once non-zero it is part of every transcript event's
	// id, so a record of the rewritten file never takes the id of the old record at its position.
	Rewrites int
}

// MapAgentHost converts one agent-host session into endpoint events: session.started from
// meta.json, the transcript's records through cursorsession's mapper under the Grok harness, and
// one token.usage per turn in usage.json.
func MapAgentHost(data AgentHostData, opts AgentHostMapOptions) []MappedEvent {
	ref := data.Ref
	var out []MappedEvent
	if !opts.SkipStarted {
		out = append(out, MappedEvent{Event: agentHostStarted(ref), SourceKind: SourceSession})
	}
	records, turnOf := prepareAgentHostRecords(data)
	profile := cursorsession.Profile{Harness: Harness, Label: "Grok", RawKey: "grok", EventID: func(key string) string {
		if opts.Rewrites > 0 {
			key += fmt.Sprintf(":rewrite:%d", opts.Rewrites)
		}
		return grokEventID(key)
	}}
	trace := cursorsession.TraceRef{ID: ref.ID, Kind: agentHostSource, SourcePath: ref.TranscriptPath, Title: ref.Meta.Title, Workspace: ref.Workspace, UpdatedAtUnixMS: ref.ModTimeUnixMS, CreatedAtUnixMS: ref.Meta.CreatedAtMS}
	for _, item := range cursorsession.MapTraceAs(profile, trace, records, cursorsession.MapOptions{MinOrder: opts.MinOrder}) {
		ev := item.Event
		if ev.Event.Action == "prompt.submitted" && ev.Prompt != nil {
			ev.Prompt.ID = turnOf[item.SourceOrder]
		}
		out = append(out, MappedEvent{Event: ev, SourceKind: SourceTranscript, SourceLine: item.SourceOrder})
	}
	if data.Usage != nil {
		for i, turn := range data.Usage.Turns {
			if opts.ReportedTurns[turn.key()] {
				continue
			}
			if ev, ok := agentHostTokenUsage(ref, turn); ok {
				out = append(out, MappedEvent{Event: ev, SourceKind: SourceUsage, SourceLine: i + 1, TurnKey: turn.key()})
			}
		}
	}
	return out
}

// prepareAgentHostRecords readies the transcript's records for the mapper. The transcript carries
// no times, so each record is given the best one the session has: a prompt the time Grok wrote in
// its <timestamp> wrapper (which is then removed, as cursorsession removes <user_query>), the rest
// of a turn the time usage.json says the turn ended, anything else the session's last update.
// Times never run backwards, so a prompt stamped to the minute does not sort before the session
// started or before the end of the turn ahead of it.
//
// Turns are matched to prompts by position, and only while the counts agree: one turn per prompt,
// or one fewer while the last turn is still running. The match also gives each prompt the turn id
// the live hook reports as its prompt id (turnOf, by record order) and the turn's model.
func prepareAgentHostRecords(data AgentHostData) ([]cursorsession.Record, map[int]string) {
	records := make([]cursorsession.Record, len(data.Records))
	copy(records, data.Records)
	var turns []AgentHostTurnUsage
	if data.Usage != nil {
		turns = append(turns, data.Usage.Turns...)
		sort.SliceStable(turns, func(i, j int) bool { return turns[i].TurnNumber < turns[j].TurnNumber })
	}
	prompts := 0
	for _, record := range records {
		if record.Type == "user_message" {
			prompts++
		}
	}
	aligned := len(turns) == prompts || len(turns) == prompts-1
	turnOf := map[int]string{}
	last := data.Ref.Meta.CreatedAtMS
	turn := 0
	for i := range records {
		record := &records[i]
		var ts int64
		if record.Type == "user_message" {
			turn++
			record.Content, ts = splitTimestampTag(record.Content)
		}
		var usage *AgentHostTurnUsage
		if aligned && turn > 0 && turn <= len(turns) {
			usage = &turns[turn-1]
		}
		if usage != nil {
			if record.Type == "user_message" {
				turnOf[record.Order] = strings.TrimSpace(usage.TurnID)
			} else {
				ts = parseMillis(usage.EndedAt)
			}
			if record.Model == "" {
				record.Model = usage.PrimaryModelID
			}
		}
		if ts <= 0 {
			ts = record.TimestampMS
		}
		if ts <= 0 {
			ts = data.Ref.ModTimeUnixMS
		}
		if ts < last {
			ts = last
		}
		record.TimestampMS, last = ts, ts
	}
	return records, turnOf
}

var timestampTag = regexp.MustCompile(`(?s)^\s*<timestamp>(.*?)</timestamp>\s*`)

// splitTimestampTag removes the <timestamp> wrapper the agent engine puts ahead of a prompt
// ("<timestamp>Tuesday, Dec 8, 2026, 1:48 PM (UTC-5)</timestamp>") and returns the prompt and the
// time it names, or 0 when it names none Beacon can read.
func splitTimestampTag(text string) (string, int64) {
	m := timestampTag.FindStringSubmatchIndex(text)
	if m == nil {
		return text, 0
	}
	return strings.TrimSpace(text[m[1]:]), parsePromptTimestamp(text[m[2]:m[3]])
}

func parsePromptTimestamp(s string) int64 {
	s = strings.TrimSpace(s)
	open := strings.LastIndex(s, "(")
	if open < 0 || !strings.HasSuffix(s, ")") {
		return 0
	}
	zone := strings.TrimSpace(s[open+1 : len(s)-1])
	offset, ok := utcOffsetSeconds(zone)
	if !ok {
		return 0
	}
	t, err := time.ParseInLocation("Monday, Jan 2, 2006, 3:04 PM", strings.TrimSpace(s[:open]), time.FixedZone(zone, offset))
	if err != nil {
		return 0
	}
	return t.UnixMilli()
}

// utcOffsetSeconds reads a zone written as "UTC", "UTC-5" or "UTC+5:30".
func utcOffsetSeconds(zone string) (int, bool) {
	rest, ok := strings.CutPrefix(zone, "UTC")
	if !ok {
		return 0, false
	}
	if rest == "" {
		return 0, true
	}
	sign := 1
	switch rest[0] {
	case '+':
	case '-':
		sign = -1
	default:
		return 0, false
	}
	hours, minutes, _ := strings.Cut(rest[1:], ":")
	h, err := strconv.Atoi(hours)
	if err != nil {
		return 0, false
	}
	m := 0
	if minutes != "" {
		if m, err = strconv.Atoi(minutes); err != nil {
			return 0, false
		}
	}
	return sign * (h*3600 + m*60), true
}

func agentHostBase(ref AgentHostRef, ts int64, action, category, message string) schema.Event {
	ev := schema.NewEvent(schema.NewEventOptions{
		Action:   action,
		Category: category,
		Severity: schema.SeverityInfo,
		Fidelity: schema.FidelityObserved,
		Message:  message,
		Origin:   schema.OriginLocal,
		Harness: schema.HarnessInfo{
			Name:             Harness,
			CollectionMethod: schema.CollectionMethodPoll,
		},
	})
	if ts > 0 {
		ev.Timestamp = schema.FormatTimestamp(time.UnixMilli(ts))
	}
	ev.Session = &schema.SessionInfo{ID: ref.ID, WorkingDirectory: ref.Workspace}
	return ev
}

func agentHostStarted(ref AgentHostRef) schema.Event {
	ev := agentHostBase(ref, firstPositive(ref.Meta.CreatedAtMS, ref.ModTimeUnixMS), "session.started", "session", "Grok session started")
	ev.Event.ID = grokEventID(fmt.Sprintf("%s:%s:session.started", agentHostSource, ref.ID))
	if title := strings.TrimSpace(ref.Meta.Title); title != "" {
		ev.Raw = map[string]interface{}{"grok": map[string]interface{}{"title": title}}
	}
	return ev
}

// agentHostTokenUsage is the token.usage event for one turn, in the fields the Codex sync fills:
// input_tokens is the input the cache did not serve, beside what it read and what it wrote, so the
// three add up to the turn's input once and are never counted twice. The prompt id is the turn id,
// the prompt id the live hook reports for the prompt that began the turn.
func agentHostTokenUsage(ref AgentHostRef, turn AgentHostTurnUsage) (schema.Event, bool) {
	if turn.InputTokens == 0 && turn.OutputTokens == 0 && turn.CachedReadTokens == 0 && turn.CacheCreationTokens == 0 && turn.ReasoningTokens == 0 {
		return schema.Event{}, false
	}
	ev := agentHostBase(ref, firstPositive(parseMillis(turn.EndedAt), ref.ModTimeUnixMS), "token.usage", "metric", "Grok token usage observed")
	ev.Event.ID = grokEventID(fmt.Sprintf("%s:%s:usage:%s", agentHostSource, ref.ID, turn.key()))
	if turn.PrimaryModelID != "" {
		ev.Model = asymptoteobserve.NormalizeModelName(turn.PrimaryModelID)
	}
	if id := strings.TrimSpace(turn.TurnID); id != "" {
		ev.Prompt = &schema.PromptInfo{ID: id}
	}
	uncached := max(turn.InputTokens-turn.CachedReadTokens-turn.CacheCreationTokens, 0)
	cached := max(turn.CachedReadTokens, 0)
	cacheWrite := max(turn.CacheCreationTokens, 0)
	output := max(turn.OutputTokens, 0)
	reasoning := max(turn.ReasoningTokens, 0)
	ev.GenAI = &schema.GenAIInfo{
		Conversation: &schema.GenAIConversationInfo{ID: ref.ID},
		Usage: &schema.GenAIUsageInfo{
			InputTokens:   &uncached,
			CacheRead:     &schema.GenAIUsageCacheReadInfo{InputTokens: &cached},
			CacheCreation: &schema.GenAIUsageCacheCreationInfo{InputTokens: &cacheWrite},
			OutputTokens:  &output,
			Reasoning:     &schema.GenAIUsageReasoningInfo{OutputTokens: &reasoning},
		},
	}
	ev.Raw = map[string]interface{}{"grok": map[string]interface{}{
		"source":       "agent_host_usage",
		"turn_number":  turn.TurnNumber,
		"turn_id":      turn.TurnID,
		"model_calls":  turn.ModelCalls,
		"total_tokens": turn.TotalTokens,
	}}
	return ev, true
}

func firstPositive(values ...int64) int64 {
	for _, v := range values {
		if v > 0 {
			return v
		}
	}
	return 0
}
