package selfhost

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/dashboard"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/learning"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// Memory is one store for every machine. A local Beacon keys a memory's project by the checkout's
// path or remote, which differs from machine to machine (another home directory, ssh or https), so
// here a project is the repository's name: the same lesson is found from any machine that works in
// a checkout of that repository.

// projectFor is the memory project of a repository name.
func projectFor(name, remoteURL, branch string) asymptoteobserve.LearningProjectV1 {
	key := strings.ToLower(strings.TrimSpace(name))
	return asymptoteobserve.LearningProjectV1{
		ID:        learning.ProjectID(asymptoteobserve.LearningProjectV1{Path: key}),
		Path:      key,
		RemoteURL: remoteURL,
		Branch:    branch,
	}
}

// projectMatches reports whether a memory's project is the repository a caller asked for. The
// query may be part of the project's name or remote (`api` finds `my-api`), or a fuller spelling of
// the repository (a remote URL, `org/api`, a checkout path), whose last segment must then be the
// project's name exactly: `rapid-app` and `my-api-v2` are not `api`.
func projectMatches(project asymptoteobserve.LearningProjectV1, repository string) bool {
	repository = strings.ToLower(strings.TrimSpace(repository))
	if repository == "" {
		return true
	}
	path := strings.ToLower(project.Path)
	return strings.Contains(path, repository) ||
		strings.Contains(strings.ToLower(project.RemoteURL), repository) ||
		path != "" && lastRepositorySegment(repository) == path
}

// lastRepositorySegment is the last segment of a repository spelling (a name, `org/name`, a path,
// or an ssh or https remote), without a trailing slash or `.git`.
func lastRepositorySegment(repository string) string {
	name := strings.TrimRight(repository, "/\\")
	name = strings.TrimSuffix(name, ".git")
	if i := strings.LastIndexAny(name, "/\\:"); i >= 0 {
		name = name[i+1:]
	}
	return name
}

// memoryScan is one page of the store, the most learning lists at once.
const memoryScan = 500

// eachPage lists the store a page at a time until a short page, keeping what keep accepts. The
// repository filter is applied here rather than in the store, so it has to see every record: a
// limit applied first would leave out a repository whose memory is older than the newest page.
func eachPage[T any](list func(page int) ([]T, error), keep func(T) bool) ([]T, error) {
	var kept []T
	for page := 1; ; page++ {
		batch, err := list(page)
		if err != nil {
			return nil, err
		}
		for _, item := range batch {
			if keep(item) {
				kept = append(kept, item)
			}
		}
		if len(batch) < memoryScan {
			return kept, nil
		}
	}
}

func (s *Server) memories(a args) ([]asymptoteobserve.LearningMemoryV1, error) {
	query := learning.Query{
		// task is the local memory tools' name for the text query (mcpserver parseMemoryQuery).
		Q:     a.str("query", "q", "task"),
		Match: learning.MatchAll,
		Kind:  a.str("kind"),
		Tags:  a.list("tags", "tag"),
		Limit: memoryScan,
	}
	repository := a.str("repository", "repo", "project")
	return eachPage(func(page int) ([]asymptoteobserve.LearningMemoryV1, error) {
		query.Page = page
		return s.memory.ListMemories(query)
	}, func(memory asymptoteobserve.LearningMemoryV1) bool {
		return projectMatches(memory.Project, repository)
	})
}

func (s *Server) candidates(a args) ([]asymptoteobserve.LearningCandidateV1, error) {
	state := strings.ToLower(a.str("state", "status"))
	switch state {
	case "", "awaiting_review", "awaiting review", "pending":
		state = asymptoteobserve.LearningCandidateStateCandidate
	case "all", "any":
		state = ""
	}
	query := learning.Query{
		State: state,
		Q:     a.str("query", "q"),
		Match: learning.MatchAll,
		Kind:  a.str("kind"),
		Tags:  a.list("tags", "tag"),
		Limit: memoryScan,
	}
	repository := a.str("repository", "repo", "project")
	return eachPage(func(page int) ([]asymptoteobserve.LearningCandidateV1, error) {
		query.Page = page
		return s.memory.ListCandidates(query)
	}, func(candidate asymptoteobserve.LearningCandidateV1) bool {
		return projectMatches(candidate.Project, repository)
	})
}

// currentMemory is an approved memory still in use. A retired or superseded memory is no longer
// guidance, so, as for the local get_memory, it is not found; its replacement is.
func (s *Server) currentMemory(id string) (asymptoteobserve.LearningMemoryV1, error) {
	memory, ok, err := s.memory.GetMemory(id)
	if err != nil {
		return asymptoteobserve.LearningMemoryV1{}, err
	}
	if !ok || memory.SupersededBy != "" || memory.RetiredAt != "" {
		return asymptoteobserve.LearningMemoryV1{}, errors.New("no such memory; find one with beacon_memory_search")
	}
	return memory, nil
}

func (s *Server) memoryTools() []hostedTool {
	lesson := func(props map[string]interface{}) map[string]interface{} {
		props["kind"] = prop("string", "One of "+strings.Join(learning.MemoryKinds, ", ")+".")
		props["title"] = prop("string", "A short title for the lesson.")
		props["body"] = prop("string", "The lesson itself, as the person reviewed it.")
		props["applicability"] = prop("string", "When the lesson applies.")
		props["tags"] = listProp("Tags to find it by.")
		return props
	}
	return []hostedTool{
		{
			name:        "beacon_memory_search",
			description: "Searches approved memory from every machine; every word must match. Memory is reviewed guidance distilled from past sessions: read it before starting work in a repository.",
			props: map[string]interface{}{
				"query":      prop("string", "Words that must all appear in the memory."),
				"repository": prop("string", "Only memory of a repository whose name or remote contains this text."),
				"kind":       prop("string", "Only memory of this kind: "+strings.Join(learning.MemoryKinds, ", ")+"."),
				"tags":       listProp("Only memory carrying every one of these tags."),
				"limit":      prop("integer", "How many memories to return (default 20, at most 100)."),
			},
			run: func(_ context.Context, a args) (interface{}, error) {
				found, err := s.memories(a)
				if err != nil {
					return nil, err
				}
				total := len(found)
				if limit := clampLimit(a.num(0, "limit"), 20, 100); len(found) > limit {
					found = found[:limit]
				}
				return map[string]interface{}{"memories": found, "total": total, "returned": len(found)}, nil
			},
		},
		{
			name:        "beacon_memory_get",
			description: "Returns one approved memory in full.",
			props:       map[string]interface{}{"memory_id": prop("string", "The memory's id.")},
			required:    []string{"memory_id"},
			run: func(_ context.Context, a args) (interface{}, error) {
				return s.currentMemory(a.str("memory_id", "id"))
			},
		},
		{
			name:        "beacon_memory_skill",
			description: "Renders an approved memory as an Agent Skill. Returns the SKILL.md content and the path to write it to in the repository.",
			props:       map[string]interface{}{"memory_id": prop("string", "The memory's id.")},
			required:    []string{"memory_id"},
			run: func(_ context.Context, a args) (interface{}, error) {
				memory, ok, err := s.memory.GetMemory(a.str("memory_id", "id"))
				if err != nil {
					return nil, err
				}
				if !ok {
					return nil, errors.New("no such memory; find one with beacon_memory_search")
				}
				candidate, memory, err := learning.CandidateMemoryForSkill(s.memory, memory.CandidateID)
				if err != nil {
					return nil, err
				}
				slug := learning.SkillSlug(memory)
				return map[string]interface{}{
					"memory_id": memory.ID,
					"slug":      slug,
					"path":      ".agents/skills/" + slug + "/SKILL.md",
					"content":   learning.RenderSkill(candidate, memory),
				}, nil
			},
		},
		{
			name:        "beacon_memory_candidates_list",
			description: "Lists memory candidates by state (candidate, which is awaiting review and the default; approved; rejected; superseded; or all) and repository.",
			props: map[string]interface{}{
				"state":      prop("string", "candidate (default), approved, rejected, superseded or all."),
				"repository": prop("string", "Only candidates of a repository whose name or remote contains this text."),
				"query":      prop("string", "Words that must all appear in the candidate."),
				"limit":      prop("integer", "How many candidates to return (default 20, at most 100)."),
			},
			run: func(_ context.Context, a args) (interface{}, error) {
				found, err := s.candidates(a)
				if err != nil {
					return nil, err
				}
				total := len(found)
				if limit := clampLimit(a.num(0, "limit"), 20, 100); len(found) > limit {
					found = found[:limit]
				}
				return map[string]interface{}{"candidates": found, "total": total, "returned": len(found)}, nil
			},
		},
		{
			name:        "beacon_memory_candidate_get",
			description: "Returns one memory candidate in full, with the session evidence it rests on.",
			props:       map[string]interface{}{"candidate_id": prop("string", "The candidate's id.")},
			required:    []string{"candidate_id"},
			run: func(_ context.Context, a args) (interface{}, error) {
				candidate, ok, err := s.memory.GetCandidate(a.str("candidate_id", "id"))
				if err != nil {
					return nil, err
				}
				if !ok {
					return nil, errors.New("no such candidate; list them with beacon_memory_candidates_list")
				}
				return candidate, nil
			},
		},
		{
			name:        "beacon_memory_candidate_create",
			description: "Files a lesson drafted from one recorded session as a memory candidate. Call it only after the person confirmed the lesson. Filing the same lesson twice returns the candidate that exists.",
			props: lesson(map[string]interface{}{
				"session_id": prop("string", "The session the lesson comes from."),
				"event_ids":  listProp("The events of that session the lesson rests on, by their number in the session."),
				"repository": prop("string", "The repository the lesson belongs to, when it is not the session's own."),
			}),
			required: []string{"session_id", "kind", "title", "body"},
			write:    true,
			run:      s.toolCandidateCreate,
		},
		{
			name:        "beacon_memory_candidate_review",
			description: "Reviews a memory candidate: approve it with the text the person reviewed, reject it, or supersede it with a memory that already exists. Call it only with the person's decision.",
			props: lesson(map[string]interface{}{
				"candidate_id":          prop("string", "The candidate's id."),
				"decision":              prop("string", "approve, reject or supersede."),
				"reason":                prop("string", "Why, in the person's words."),
				"replacement_memory_id": prop("string", "With supersede, the memory that replaces the candidate."),
			}),
			required: []string{"candidate_id", "decision"},
			write:    true,
			run:      s.toolCandidateReview,
		},
	}
}

func (s *Server) toolCandidateCreate(_ context.Context, a args) (interface{}, error) {
	summary, err := s.resolveTrace(a.str("session_id", "sessionId"))
	if err != nil {
		return nil, err
	}
	show, ok, err := dashboard.ShowTrace(s.logPath, summary.ID, dashboard.TraceQuery{EventQuery: dashboard.EventQuery{NoLimit: true}})
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("no session %q", summary.ID)
	}
	// The evidence is the events the caller cited, not the whole session.
	if cited := a.list("event_ids", "eventIds"); len(cited) > 0 {
		want := map[string]bool{}
		for _, id := range cited {
			want[id] = true
		}
		kept := show.Events[:0:0]
		for _, event := range show.Events {
			if want[strconv.Itoa(event.Number)] || want[event.ID] || want[event.SourceEventID] {
				kept = append(kept, event)
			}
		}
		if len(kept) == 0 {
			return nil, fmt.Errorf("session %q has none of the events in event_ids", sessionIDOf(show.Trace))
		}
		show.Events = kept
	} else {
		show.Events = nil
	}
	name := firstNonEmpty(a.str("repository", "repo", "project"), repositoryName(show.Trace))
	if name == "" {
		return nil, errors.New("this session names no repository; pass repository")
	}
	remote, branch := "", ""
	if repo := show.Trace.Repository; repo != nil && strings.EqualFold(lastSegment(repo.RemoteURL), lastSegment(name)) {
		remote, branch = repo.RemoteURL, repo.Branch
	}
	candidate, err := learning.CandidateFromTrace(projectFor(lastSegment(name), remote, branch), show, learning.ApprovalEdits{
		Title:         a.str("title"),
		Body:          a.str("body"),
		Applicability: a.str("applicability"),
		Kind:          a.str("kind"),
		Tags:          a.list("tags", "tag"),
	})
	if err != nil {
		return nil, errors.New(strings.NewReplacer("--kind", "kind", "--title", "title", "; pass --body or --body-file", "").Replace(err.Error()))
	}
	stored, err := s.memory.InsertCandidate(candidate)
	if err != nil {
		return nil, err
	}
	return map[string]interface{}{"candidate": stored, "existing": stored.State != asymptoteobserve.LearningCandidateStateCandidate || stored.UpdatedAt != candidate.UpdatedAt}, nil
}

func (s *Server) toolCandidateReview(_ context.Context, a args) (interface{}, error) {
	id := a.str("candidate_id", "id")
	reason := a.str("reason")
	switch strings.ToLower(a.str("decision")) {
	case "approve", "approved":
		candidate, memory, err := learning.ApproveCandidateWithEdits(s.memory, id, reason, learning.ApprovalEdits{
			Title:         a.str("title"),
			Body:          a.str("body"),
			Applicability: a.str("applicability"),
			Kind:          a.str("kind"),
			Tags:          a.list("tags", "tag"),
		})
		if err != nil {
			return nil, err
		}
		return map[string]interface{}{"candidate": candidate, "memory": memory}, nil
	case "reject", "rejected":
		candidate, err := learning.RejectCandidate(s.memory, id, reason)
		if err != nil {
			return nil, err
		}
		return map[string]interface{}{"candidate": candidate}, nil
	case "supersede", "superseded":
		candidate, err := learning.SupersedeCandidate(s.memory, id, a.str("replacement_memory_id", "replacementMemoryId"), reason)
		if err != nil {
			return nil, err
		}
		return map[string]interface{}{"candidate": candidate}, nil
	}
	return nil, errors.New("decision must be approve, reject or supersede")
}

// --- findings

// On Beacon Cloud, findings come from an hourly analysis of new activity. Here they are what the
// open threat rules (`beacon scan`) find in the unified log: the embedded baseline plus the rules
// installed on the server with `beacon rules`. What the person said about each is kept beside them.

type findingView struct {
	ID        string    `json:"id"`
	Kind      string    `json:"kind"`
	RuleID    string    `json:"rule_id"`
	Title     string    `json:"title"`
	Severity  string    `json:"severity"`
	Posture   string    `json:"posture,omitempty"`
	Status    string    `json:"status"`
	SessionID string    `json:"session_id,omitempty"`
	Harness   string    `json:"harness,omitempty"`
	Device    string    `json:"device,omitempty"`
	Reason    string    `json:"reason,omitempty"`
	At        string    `json:"at,omitempty"`
	Events    int       `json:"events"`
	Helpful   *bool     `json:"helpful,omitempty"`
	Note      string    `json:"note,omitempty"`
	Evidence  []evident `json:"evidence,omitempty"`
}

type evident struct {
	EventID   string `json:"event_id,omitempty"`
	Timestamp string `json:"timestamp,omitempty"`
	Action    string `json:"action,omitempty"`
	Command   string `json:"command,omitempty"`
	File      string `json:"file,omitempty"`
	Tool      string `json:"tool,omitempty"`
}

type scanNotes struct {
	Scanned int      `json:"scanned"`
	Skipped []string `json:"skipped_rules,omitempty"`
	Invalid []string `json:"invalid_rules,omitempty"`
	Failed  int      `json:"rules_that_failed_on_some_events,omitempty"`
}

type findingsCache struct {
	mu    sync.Mutex
	fresh bool
	at    time.Time
	list  []findingView
	notes scanNotes
}

func (c *findingsCache) invalidate() {
	c.mu.Lock()
	c.fresh = false
	c.mu.Unlock()
}

const (
	statusOpen      = "open"
	statusResolved  = "resolved"
	statusDismissed = "dismissed"
	// findingsRescan is the least time between two scans of a log that keeps changing.
	findingsRescan = time.Minute
)

func severityRank(severity string) int {
	switch strings.ToLower(severity) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	}
	return 0
}

// scanFindings runs the active rules over the unified log, at most once a minute while devices
// keep sending, and lays the stored reviews over the result.
func (s *Server) scanFindings() ([]findingView, scanNotes, error) {
	c := &s.findings
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.list == nil || (!c.fresh && s.now().Sub(c.at) >= findingsRescan) {
		response, err := dashboard.RunScan(true, s.logPath, "", "", "")
		if err != nil {
			return nil, scanNotes{}, err
		}
		list := make([]findingView, 0, len(response.Findings))
		for _, finding := range response.Findings {
			view := findingView{
				Kind:      "security",
				RuleID:    finding.RuleID,
				Title:     finding.Title,
				Severity:  string(finding.Severity),
				Posture:   string(finding.Posture),
				SessionID: finding.SessionID,
				Reason:    finding.Reason,
				Events:    len(finding.Events),
			}
			anchor := ""
			for i, event := range finding.Events {
				if i == 0 {
					view.Harness, view.Device, view.At = event.Harness.Name, event.Endpoint.Hostname, event.Timestamp
					anchor = firstNonEmpty(event.Event.ID, event.Timestamp)
				}
				if i < 20 {
					item := evident{EventID: event.Event.ID, Timestamp: event.Timestamp, Action: event.Event.Action}
					if event.Command != nil {
						item.Command = asymptoteobserve.TruncateUTF8(event.Command.Command, 2000)
					}
					if event.File != nil {
						item.File = event.File.Path
					}
					if event.Tool != nil {
						item.Tool = event.Tool.Name
					}
					view.Evidence = append(view.Evidence, item)
				}
			}
			view.ID = "fnd_" + hashSecret(finding.RuleID + "\x00" + finding.SessionID + "\x00" + anchor)[:16]
			list = append(list, view)
		}
		c.list, c.at, c.fresh = list, s.now(), true
		c.notes = scanNotes{Scanned: response.Scanned, Skipped: response.Skipped, Invalid: response.Invalid, Failed: len(response.Failed)}
	}
	out := make([]findingView, len(c.list))
	for i, view := range c.list {
		view.Status = statusOpen
		if review, ok := s.store.findingReview(view.ID); ok {
			view.Helpful, view.Note = review.Helpful, review.Note
			if review.Status != "" {
				view.Status = review.Status
			}
		}
		out[i] = view
	}
	// What still needs review comes first, then the most severe, then the most recent.
	sort.SliceStable(out, func(i, j int) bool {
		if (out[i].Status == statusOpen) != (out[j].Status == statusOpen) {
			return out[i].Status == statusOpen
		}
		if ri, rj := severityRank(out[i].Severity), severityRank(out[j].Severity); ri != rj {
			return ri > rj
		}
		return out[i].At > out[j].At
	})
	return out, c.notes, nil
}

type findingFilter struct{ severity, status, kind, session string }

func (f findingFilter) keep(view findingView) bool {
	switch {
	case f.severity != "" && !strings.EqualFold(f.severity, view.Severity):
		return false
	case f.status != "" && f.status != "all" && !strings.EqualFold(f.status, view.Status):
		return false
	case f.kind != "" && f.kind != "all" && !strings.EqualFold(strings.TrimSuffix(f.kind, "s"), view.Kind) && !strings.EqualFold(f.kind, view.Kind):
		return false
	case f.session != "" && f.session != view.SessionID:
		return false
	}
	return true
}

func validFindingStatus(status string) bool {
	return status == statusOpen || status == statusResolved || status == statusDismissed
}

// reviewFinding records what the person said about a finding the scan currently reports.
func (s *Server) reviewFinding(id, status string, helpful *bool, note string) (findingView, error) {
	if status != "" && !validFindingStatus(status) {
		return findingView{}, errors.New("status must be open, resolved or dismissed")
	}
	all, _, err := s.scanFindings()
	if err != nil {
		return findingView{}, err
	}
	for _, view := range all {
		if view.ID != id {
			continue
		}
		review, _ := s.store.findingReview(id)
		if status != "" {
			review.Status = status
		}
		if helpful != nil {
			review.Helpful = helpful
		}
		if note != "" {
			review.Note = clip(note, 2000)
		}
		review.UpdatedAt = s.now()
		if err := s.store.setFindingReview(id, review); err != nil {
			return findingView{}, err
		}
		view.Helpful, view.Note = review.Helpful, review.Note
		if review.Status != "" {
			view.Status = review.Status
		}
		return view, nil
	}
	return findingView{}, errors.New("no such finding; list them with beacon_findings_list")
}

func (s *Server) findingTools() []hostedTool {
	return []hostedTool{
		{
			name:        "beacon_findings_list",
			description: "Lists findings, the ones that still need review first, filtered by severity, status or session. On this self-hosted server a finding is a match of the open threat rules (`beacon scan`) over every machine's sessions.",
			props: map[string]interface{}{
				"severity":   prop("string", "critical, high, medium, low or info."),
				"status":     prop("string", "open, resolved, dismissed or all (default all)."),
				"kind":       prop("string", "security. Skill and behavior findings are not produced by a self-hosted server."),
				"session_id": prop("string", "Only findings of this session."),
				"limit":      prop("integer", "How many findings to return (default 25, at most 200)."),
			},
			run: func(_ context.Context, a args) (interface{}, error) {
				all, notes, err := s.scanFindings()
				if err != nil {
					return nil, err
				}
				f := findingFilter{severity: a.str("severity"), status: strings.ToLower(a.str("status")), kind: strings.ToLower(a.str("kind")), session: a.str("session_id")}
				rows := []findingView{}
				total := 0
				limit := clampLimit(a.num(0, "limit"), 25, 200)
				for _, view := range all {
					if !f.keep(view) {
						continue
					}
					total++
					if len(rows) < limit {
						view.Evidence = nil
						rows = append(rows, view)
					}
				}
				return map[string]interface{}{"findings": rows, "total": total, "returned": len(rows), "scan": notes}, nil
			},
		},
		{
			name:        "beacon_get_finding",
			description: "Returns one finding in full: the rule, its reason, the session it cites and the events it rests on.",
			props:       map[string]interface{}{"finding_id": prop("string", "The finding's id.")},
			required:    []string{"finding_id"},
			run: func(_ context.Context, a args) (interface{}, error) {
				all, _, err := s.scanFindings()
				if err != nil {
					return nil, err
				}
				id := a.str("finding_id", "id")
				for _, view := range all {
					if view.ID == id {
						return view, nil
					}
				}
				return nil, errors.New("no such finding; list them with beacon_findings_list")
			},
		},
		{
			name:        "beacon_finding_feedback",
			description: "Marks a finding helpful or not helpful with a note, and/or sets it resolved, dismissed or open.",
			props: map[string]interface{}{
				"finding_id": prop("string", "The finding's id."),
				"helpful":    prop("boolean", "Whether the finding was helpful."),
				"note":       prop("string", "A note, in the person's words."),
				"status":     prop("string", "open, resolved or dismissed."),
			},
			required: []string{"finding_id"},
			write:    true,
			run: func(_ context.Context, a args) (interface{}, error) {
				var helpful *bool
				if value, set := a.flag("helpful"); set {
					helpful = &value
				}
				return s.reviewFinding(a.str("finding_id", "id"), strings.ToLower(a.str("status")), helpful, a.str("note"))
			},
		},
	}
}
