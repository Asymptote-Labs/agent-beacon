package groksession

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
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
// <agent-host>/projects/<workspace slug>/agent-transcripts/<id>/<id>.jsonl. A subagent is a
// session of its own (sessions/<subagent id>/meta.json, and the session id the live hooks report
// for its tool calls) whose transcript sits under its parent's, at
// agent-transcripts/<parent id>/subagents/<subagent id>/<subagent id>.jsonl, and whose turns are
// written to its parent's usage.json. The transcript is read with cursorsession's parser and
// mapped with its mapper under the Grok harness, so the two runtimes read one format one way.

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

// subagentTurnPrefix begins the turn id usage.json gives a subagent's turn
// ("usage:<subagent session id>:71:0:1796758971933"), written to its parent's usage.json beside the
// parent's own turns, numbered from 1 apart from them. Grok writes no other id for such a turn.
const subagentTurnPrefix = "usage:"

// owner is the session a turn belongs to: the subagent its id names, or else the session whose
// usage.json it is in.
func (t AgentHostTurnUsage) owner(fileSession string) string {
	if rest, ok := strings.CutPrefix(strings.TrimSpace(t.TurnID), subagentTurnPrefix); ok {
		if id, _, _ := strings.Cut(rest, ":"); id != "" {
			return id
		}
	}
	return fileSession
}

type AgentHostRef struct {
	ID        string
	Workspace string
	// SessionDir is <agent-host>/sessions/<id>; TranscriptPath is the session's transcript, empty
	// while Grok has not written one.
	SessionDir     string
	TranscriptPath string
	// ParentID is the session a subagent ran under, whose usage.json holds the subagent's turns;
	// empty for a session the user started. Subagents are the subagent sessions whose transcripts
	// sit under this one's, and whose turns are therefore theirs to report rather than this one's.
	ParentID  string
	Subagents []string
	// ModTimeUnixMS is the latest of meta.json's updatedAtMs and the times the transcript and
	// usage.json (the parent's, for a subagent) were last written: any of them changing is
	// something new to read.
	ModTimeUnixMS int64
	Meta          AgentHostMeta
}

type AgentHostData struct {
	Ref     AgentHostRef
	Records []cursorsession.Record
	Usage   *AgentHostUsage
	// UsageUnreadable is set when usage.json is there but cannot be read, as when a sweep catches
	// Grok rewriting it. Usage is then nil, as if Grok had not written it yet.
	UsageUnreadable bool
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
	listed := map[string]bool{}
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
		transcript := transcripts[id]
		ref := AgentHostRef{ID: id, SessionDir: dir, TranscriptPath: transcript.path, ParentID: transcript.parent, ModTimeUnixMS: meta.UpdatedAtMS, Meta: *meta}
		if len(meta.WorkspacePaths) > 0 {
			ref.Workspace = meta.WorkspacePaths[0]
		}
		for _, path := range []string{ref.TranscriptPath, filepath.Join(ref.usageDir(), "usage.json")} {
			if path == "" {
				continue
			}
			if info, err := sessionfs.Stat(path); err == nil && info.ModTime().UnixMilli() > ref.ModTimeUnixMS {
				ref.ModTimeUnixMS = info.ModTime().UnixMilli()
			}
		}
		listed[id] = true
		refs = append(refs, ref)
	}
	// A subagent with no session directory of its own is never read, so its parent keeps reporting
	// its turns.
	for i := range refs {
		for _, ref := range refs {
			if ref.ParentID == refs[i].ID && listed[ref.ID] {
				refs[i].Subagents = append(refs[i].Subagents, ref.ID)
			}
		}
	}
	sort.Slice(refs, func(i, j int) bool {
		if refs[i].ModTimeUnixMS == refs[j].ModTimeUnixMS {
			return refs[i].ID < refs[j].ID
		}
		return refs[i].ModTimeUnixMS < refs[j].ModTimeUnixMS
	})
	return refs, nil
}

// usageDir is the session directory whose usage.json holds the session's turns: its parent's, for a
// subagent.
func (r AgentHostRef) usageDir() string {
	if r.ParentID == "" {
		return r.SessionDir
	}
	return filepath.Join(filepath.Dir(r.SessionDir), r.ParentID)
}

type agentHostTranscript struct {
	path   string
	parent string
}

// transcripts maps each session id to its transcript. A transcript sits under a directory named
// for the session's workspace by a lossy slug, so it is found by its id, the name of both its
// directory and its file, rather than by encoding meta.json's workspace path. A subagent's sits
// under its parent's directory, as subagents/<id>/<id>.jsonl and, in a copy without its tool call
// ids, subagents/<id>.jsonl; the first is read. Cloud agents' transcripts ("bc-") have no session
// directory and are never asked for, and neither are their subagents.
func (s *AgentHostStore) transcripts() map[string]agentHostTranscript {
	out := map[string]agentHostTranscript{}
	add := func(id, path, parent string) {
		if _, seen := out[id]; !seen && fileExists(path) {
			out[id] = agentHostTranscript{path: path, parent: parent}
		}
	}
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
			if !session.IsDir() || strings.HasPrefix(session.Name(), "bc-") {
				continue
			}
			add(session.Name(), filepath.Join(dir, session.Name(), session.Name()+".jsonl"), "")
			subagentsDir := filepath.Join(dir, session.Name(), "subagents")
			subagents, err := sessionfs.ReadDir(subagentsDir)
			if err != nil {
				continue
			}
			for _, subagent := range subagents {
				if subagent.IsDir() {
					add(subagent.Name(), filepath.Join(subagentsDir, subagent.Name(), subagent.Name()+".jsonl"), session.Name())
				}
			}
			for _, subagent := range subagents {
				if id, ok := strings.CutSuffix(subagent.Name(), ".jsonl"); ok && !subagent.IsDir() {
					add(id, filepath.Join(subagentsDir, subagent.Name()), session.Name())
				}
			}
		}
	}
	return out
}

// Read loads a session's transcript records and its usage. A transcript or usage.json Grok has not
// written yet is an empty one, not an error, and so is a usage.json that cannot be read: the
// transcript is still mapped, and data.UsageUnreadable tells the collector to read it again.
func (s *AgentHostStore) Read(ref AgentHostRef) (AgentHostData, error) {
	data := AgentHostData{Ref: ref}
	if ref.TranscriptPath != "" {
		records, err := cursorsession.ReadAgentTranscript(ref.TranscriptPath, 0)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return data, fmt.Errorf("read %s: %w", ref.TranscriptPath, err)
		}
		data.Records = records
	}
	usage, err := readJSONFile[AgentHostUsage](filepath.Join(ref.usageDir(), "usage.json"))
	switch {
	case err == nil:
		data.Usage = usage
	case !errors.Is(err, os.ErrNotExist):
		data.UsageUnreadable = true
	}
	return data, nil
}

// turns returns the usage.json turns that are this session's own, in order, which are matched to
// its prompts, and the turns whose token usage it reports: its own and, for a session the user
// started, those of any subagent Beacon does not read as a session of its own.
func (data AgentHostData) turns() (own, report []AgentHostTurnUsage) {
	if data.Usage == nil {
		return nil, nil
	}
	ref := data.Ref
	fileSession := firstNonEmpty(ref.ParentID, ref.ID)
	for _, turn := range data.Usage.Turns {
		switch owner := turn.owner(fileSession); {
		case owner == ref.ID:
			own = append(own, turn)
			report = append(report, turn)
		case ref.ParentID == "" && !slices.Contains(ref.Subagents, owner):
			report = append(report, turn)
		}
	}
	sort.SliceStable(own, func(i, j int) bool { return own[i].TurnNumber < own[j].TurnNumber })
	return own, report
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
	// Now is the time of the sweep, against which a session's last write is judged settled
	// (pendingTurnSettle). Zero never judges one settled.
	Now time.Time
}

// pendingTurnSettle is how long a session has to go unwritten before a turn usage.json has no entry
// for is taken to be one Grok will never write an entry for, rather than one still running, and its
// records are mapped without a prompt id instead of being held back for it.
const pendingTurnSettle = 24 * time.Hour

// MapAgentHost converts one agent-host session into endpoint events: session.started from
// meta.json, the transcript's records through cursorsession's mapper under the Grok harness, and
// one token.usage per turn in usage.json. heldFrom is the order of the first transcript record held
// back for a turn usage.json does not have yet (prepareAgentHostRecords), or 0 when none is: the
// collector's cursor must stay below it.
func MapAgentHost(data AgentHostData, opts AgentHostMapOptions) (out []MappedEvent, heldFrom int) {
	ref := data.Ref
	if !opts.SkipStarted {
		out = append(out, MappedEvent{Event: agentHostStarted(ref), SourceKind: SourceSession})
	}
	own, report := data.turns()
	records, turnOf, heldFrom := prepareAgentHostRecords(data, own, opts.Now)
	profile := cursorsession.Profile{Harness: Harness, Label: "Grok", RawKey: "grok", EventID: func(key string) string {
		if opts.Rewrites > 0 {
			key += fmt.Sprintf(":rewrite:%d", opts.Rewrites)
		}
		return grokEventID(key)
	}}
	trace := cursorsession.TraceRef{ID: ref.ID, Kind: agentHostSource, SourcePath: ref.TranscriptPath, Title: ref.Meta.Title, Workspace: ref.Workspace, UpdatedAtUnixMS: ref.ModTimeUnixMS, CreatedAtUnixMS: ref.Meta.CreatedAtMS}
	for _, item := range cursorsession.MapTraceAs(profile, trace, records, cursorsession.MapOptions{MinOrder: opts.MinOrder}) {
		ev := item.Event
		if id := turnOf[item.SourceOrder]; id != "" {
			if ev.Prompt == nil {
				ev.Prompt = &schema.PromptInfo{}
			}
			ev.Prompt.ID = id
		}
		out = append(out, MappedEvent{Event: ev, SourceKind: SourceTranscript, SourceLine: item.SourceOrder})
	}
	for i, turn := range report {
		if opts.ReportedTurns[turn.key()] {
			continue
		}
		if ev, ok := agentHostTokenUsage(ref, turn); ok {
			out = append(out, MappedEvent{Event: ev, SourceKind: SourceUsage, SourceLine: i + 1, TurnKey: turn.key()})
		}
	}
	return out, heldFrom
}

// injectedContext begins the user messages the agent engine writes for the model rather than the
// user: the subagent types it lists once a session first starts a subagent. Such a message is no
// prompt and begins no turn, so it is not mapped.
var injectedContext = []string{"<available_subagent_types>"}

func isInjectedContext(record cursorsession.Record) bool {
	if record.Type != "user_message" {
		return false
	}
	content := strings.TrimSpace(record.Content)
	for _, tag := range injectedContext {
		if strings.HasPrefix(content, tag) {
			return true
		}
	}
	return false
}

// prepareAgentHostRecords readies the transcript's records for the mapper. The transcript carries
// no times, so each record is given the best one the session has: a prompt the time Grok wrote in
// its <timestamp> wrapper (which is then removed, as cursorsession removes <user_query>), the rest
// of a turn the time usage.json says the turn ended, anything else the session's last update.
// Times never run backwards, so a prompt stamped to the minute does not sort before the session
// started or before the end of the turn ahead of it.
//
// Turns (the session's own, in order) are matched to prompts by position, and only while the
// counts agree: one turn per prompt, or one fewer while the last turn is still running. Every
// record of a matched turn takes the turn's id as its prompt id (turnOf, by record order) and the
// turn's model.
//
// usage.json gains a turn only when it ends, so the records from the prompt of a running turn on
// are held back (left out, from heldFrom on) until it does, and are then mapped once, with its id
// and end time. Records are held back the same way while usage.json cannot be read, since which
// of them have a turn is not known. Neither holds once the session has gone unwritten for
// pendingTurnSettle: a turn that never ended (Grok quit mid-turn) is mapped without an id rather
// than never.
func prepareAgentHostRecords(data AgentHostData, turns []AgentHostTurnUsage, now time.Time) (records []cursorsession.Record, turnOf map[int]string, heldFrom int) {
	records = make([]cursorsession.Record, 0, len(data.Records))
	prompts, lastPrompt := 0, 0
	for _, record := range data.Records {
		if isInjectedContext(record) {
			continue
		}
		if record.Type == "user_message" {
			prompts++
			lastPrompt = record.Order
		}
		records = append(records, record)
	}
	aligned := len(turns) == prompts || len(turns) == prompts-1
	settled := !now.IsZero() && now.Sub(time.UnixMilli(data.Ref.ModTimeUnixMS)) >= pendingTurnSettle
	switch {
	case settled:
	case data.UsageUnreadable:
		if len(records) > 0 {
			heldFrom = records[0].Order
		}
	case aligned && len(turns) == prompts-1:
		heldFrom = lastPrompt
	}
	if heldFrom > 0 {
		kept := records[:0]
		for _, record := range records {
			if record.Order < heldFrom {
				kept = append(kept, record)
			}
		}
		records = kept
	}
	turnOf = map[int]string{}
	last := data.Ref.Meta.CreatedAtMS
	turn := 0
	for i := range records {
		record := &records[i]
		var ts int64
		if record.Type == "user_message" {
			turn++
			record.Content, ts = splitTimestampTag(record.Content)
		}
		if aligned && turn > 0 && turn <= len(turns) {
			usage := &turns[turn-1]
			turnOf[record.Order] = strings.TrimSpace(usage.TurnID)
			if record.Type != "user_message" {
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
	return records, turnOf, heldFrom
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
// which for a session the user started is the promptId the live hooks report for the prompt that
// began the turn.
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
