package selfhost

import (
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/learning"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

const reviewPageSize = 25

type reviewPager struct {
	Start, End, Total, Page, Pages       int
	Previous, Next, First, Last, Current string
}

// Only carry known filters between tabs, pages and review forms.
func reviewURL(path string, filters url.Values, page int) string {
	q := url.Values{}
	for key := range filters {
		if value := filters.Get(key); value != "" {
			q.Set(key, value)
		}
	}
	if page > 1 {
		q.Set("page", strconv.Itoa(page))
	}
	if len(q) == 0 {
		return path
	}
	return path + "?" + q.Encode()
}

func paginate[T any](rows []T, path string, filters url.Values, requested string) ([]T, reviewPager) {
	n, _ := strconv.Atoi(requested)
	pages := max(1, (len(rows)+reviewPageSize-1)/reviewPageSize)
	n = min(max(1, n), pages)
	start := (n - 1) * reviewPageSize
	end := min(start+reviewPageSize, len(rows))
	link := func(page int) string { return reviewURL(path, filters, page) }
	p := reviewPager{Start: min(start+1, end), End: end, Total: len(rows), Page: n, Pages: pages, Current: link(n)}
	if n > 1 {
		p.Previous = link(n - 1)
		p.First = link(1)
	}
	if n < pages {
		p.Next = link(n + 1)
		p.Last = link(pages)
	}
	return rows[start:end], p
}

func reviewMatches(terms []string, fields ...string) bool {
	if len(terms) == 0 {
		return true
	}
	text := strings.ToLower(strings.Join(fields, "\n"))
	for _, term := range terms {
		if !strings.Contains(text, term) {
			return false
		}
	}
	return true
}

type findingsPage struct {
	Findings                       []findingView
	Open, Total                    int
	Scan                           scanNotes
	Severity, Status, Sort, Search string
	Severities, Statuses           []string
	Pager                          reviewPager
}

func (f findingView) Rating() string {
	if f.Helpful == nil {
		return "Unrated"
	}
	if *f.Helpful {
		return "Yes"
	}
	return "No"
}

func findingResults(all []findingView, notes scanNotes, q url.Values) findingsPage {
	data := findingsPage{Total: len(all), Scan: notes, Severity: q.Get("severity"), Status: q.Get("status"),
		Search: strings.TrimSpace(q.Get("q")), Sort: q.Get("sort"),
		Severities: []string{"critical", "high", "medium", "low", "info"}, Statuses: []string{statusOpen, statusResolved, statusDismissed}}
	f := findingFilter{severity: data.Severity, status: data.Status}
	terms := strings.Fields(strings.ToLower(data.Search))
	rows := make([]findingView, 0, len(all))
	for _, v := range all {
		if v.Status == statusOpen {
			data.Open++
		}
		if !f.keep(v) {
			continue
		}
		v.Harness = firstNonEmpty(asymptoteobserve.HarnessDisplayName(v.Harness), v.Harness)
		if reviewMatches(terms, v.Title, v.RuleID, v.Reason, v.Device, v.Harness, v.SessionID, v.Note, v.ID) {
			rows = append(rows, v)
		}
	}
	switch data.Sort {
	case "newest", "oldest", "severity":
		// Event timestamps can have different offsets or fractional precision.
		times := make(map[string]time.Time, len(rows))
		for _, v := range rows {
			times[v.At], _ = time.Parse(time.RFC3339Nano, v.At)
		}
		sort.SliceStable(rows, func(i, j int) bool {
			a, b := rows[i], rows[j]
			if data.Sort == "severity" && severityRank(a.Severity) != severityRank(b.Severity) {
				return severityRank(a.Severity) > severityRank(b.Severity)
			}
			x, y := times[a.At], times[b.At]
			if x.IsZero() != y.IsZero() {
				return !x.IsZero()
			}
			if x.Equal(y) {
				return a.ID < b.ID
			}
			if data.Sort == "oldest" {
				return x.Before(y)
			}
			return x.After(y)
		})
	default:
		// scanFindings already puts open items first, then severity and recency.
		data.Sort = ""
	}
	filters := url.Values{"severity": {data.Severity}, "status": {data.Status}, "q": {data.Search}, "sort": {data.Sort}}
	data.Findings, data.Pager = paginate(rows, "/dashboard/findings", filters, q.Get("page"))
	return data
}

func (s *Server) bulkReview(visible []findingView, ids []string, status string) (string, string) {
	if !validFindingStatus(status) || len(ids) == 0 || len(ids) > reviewPageSize {
		return "", "Select findings on this page and choose a status."
	}
	allowed := map[string]bool{}
	for _, v := range visible {
		allowed[v.ID] = true
	}
	for _, id := range ids {
		if !allowed[id] {
			return "", "The selection changed. Check this page and try again. No findings were updated."
		}
		delete(allowed, id)
	}
	if err := s.store.updateFindingReviews(ids, FindingReview{Status: status, UpdatedAt: s.now()}); err != nil {
		return "", "The selected findings could not be updated."
	}
	if len(ids) == 1 {
		return "Finding updated.", ""
	}
	return fmt.Sprintf("Updated %d findings.", len(ids)), ""
}

func (s *Server) pageFindings(w http.ResponseWriter, r *http.Request, _ *adminSession) {
	p := page{Title: "Findings", Page: "findings"}
	q := r.URL.Query()
	if r.Method == http.MethodPost {
		form := r.PostForm
		if form.Get("action") == "bulk" {
			all, notes, err := s.scanFindings()
			if err != nil {
				p.Error = "The scan could not run. No findings were updated."
			} else {
				p.Notice, p.Error = s.bulkReview(findingResults(all, notes, q).Findings, form["id"], form.Get("status"))
			}
		} else {
			var helpful *bool
			if v := form.Get("helpful"); v == "yes" || v == "no" {
				value := v == "yes"
				helpful = &value
			}
			if _, err := s.reviewFinding(form.Get("id"), form.Get("status"), helpful, form.Get("note")); err != nil {
				p.Error = "That finding could not be updated."
			} else {
				p.Notice = "Finding updated."
			}
		}
	}
	all, notes, err := s.scanFindings()
	if err != nil {
		p.Error = "The scan could not run: " + err.Error()
	}
	p.Data = findingResults(all, notes, q)
	s.render(w, r, http.StatusOK, "findings", p)
}

// Each history entry represents a recorded change or evaluation. Retired and
// replaced versions belong only in History, never in the active lessons list.
type memoryEntry struct {
	ID, Project, Kind, Title, Body, Applicability, At, Reason, Action string
	Tags                                                              []string
	Evidence                                                          []asymptoteobserve.LearningEvidenceV1
}

type memoryPage struct {
	View, Search, Project                        string
	Projects                                     []string
	Awaiting, Approved                           int
	ReviewURL, ApprovedURL, HistoryURL, ClearURL string
	Entries                                      []memoryEntry
	Pager                                        reviewPager
}

func projectLabel(project asymptoteobserve.LearningProjectV1) string {
	return firstNonEmpty(project.Path, project.ID, "Unassigned")
}

func (s *Server) memoryReviewPage(q url.Values) (memoryPage, error) {
	data := memoryPage{View: q.Get("view"), Search: strings.TrimSpace(q.Get("q")), Project: q.Get("project")}
	if data.View != "approved" && data.View != "history" {
		data.View = ""
	}
	var candidateQuery args
	if data.View == "history" {
		candidateQuery = args{"state": "all"}
	}
	drafts, err := s.candidates(candidateQuery)
	if err != nil {
		return data, err
	}
	var versions []asymptoteobserve.LearningMemoryV1
	if data.View == "history" {
		versions, err = eachPage(func(page int) ([]asymptoteobserve.LearningMemoryV1, error) {
			return s.memory.ListMemoryVersions(page, memoryScan)
		}, func(asymptoteobserve.LearningMemoryV1) bool { return true })
	} else {
		versions, err = s.memories(args{})
	}
	if err != nil {
		return data, err
	}
	terms := strings.Fields(strings.ToLower(data.Search))
	projects := map[string]bool{}
	if data.Project != "" {
		projects[data.Project] = true
	}
	var rows []memoryEntry
	add := func(view string, item memoryEntry) {
		projects[item.Project] = true
		if data.Project != "" && data.Project != item.Project {
			return
		}
		if !reviewMatches(terms, item.Title, item.Body, item.Applicability, item.Project, item.Kind,
			strings.Join(item.Tags, " "), item.Reason, item.Action, item.ID) {
			return
		}
		switch view {
		case "":
			data.Awaiting++
		case "approved":
			data.Approved++
		}
		if data.View == view {
			rows = append(rows, item)
		}
	}
	// An approved candidate and its initial memory describe the same decision.
	// Show the approved body from the stored version, including any reviewer edits.
	reasons := map[string]string{}
	replaced := map[string]string{}
	edited := map[string]bool{}
	for _, m := range versions {
		if m.PreviousVersionID != "" {
			edited[m.PreviousVersionID] = true
		}
	}
	for _, c := range drafts {
		item := memoryEntry{
			ID: c.ID, Project: projectLabel(c.Project), Kind: c.Kind, Title: c.Title, Body: c.Body,
			Tags: c.Tags, Applicability: c.Applicability, Evidence: c.Evidence, At: c.CreatedAt,
		}
		if c.State == asymptoteobserve.LearningCandidateStateCandidate {
			add("", item)
		}
		if data.View != "history" {
			continue
		}
		item.Action = "Proposed"
		add("history", item)
		item.Reason = c.ReviewReason
		if c.SupersededAt != "" {
			replaced[c.ID] = c.ReviewReason
		} else if c.MemoryID != "" {
			reasons[c.MemoryID] = c.ReviewReason
		}
		if c.RejectedAt != "" {
			item.At, item.Action = c.RejectedAt, "Rejected"
			add("history", item)
		}
		if c.SupersededAt != "" && c.MemoryID == "" {
			item.At, item.Action = c.SupersededAt, "Replaced"
			add("history", item)
		}
	}
	for _, m := range versions {
		item := memoryEntry{
			ID: m.ID, Project: projectLabel(m.Project), Kind: m.Kind, Title: m.Title, Body: m.Body,
			Tags: m.Tags, Applicability: m.Applicability, Evidence: m.Evidence, At: m.CreatedAt,
		}
		if m.RetiredAt == "" && m.SupersededBy == "" {
			add("approved", item)
		}
		if data.View != "history" {
			continue
		}
		item.Action, item.Reason = "Approved", reasons[m.ID]
		if m.PreviousVersionID != "" {
			item.Action, item.Reason = "Edited", m.EditReason
		}
		add("history", item)
		if m.RetiredAt != "" {
			item.At, item.Action, item.Reason = m.RetiredAt, "Retired", m.RetiredReason
			add("history", item)
		} else if m.SupersededBy != "" && !edited[m.ID] {
			item.At, item.Action, item.Reason = m.UpdatedAt, "Replaced", replaced[m.CandidateID]
			add("history", item)
		}
	}
	if data.View == "history" {
		evaluations, err := eachPage(func(page int) ([]asymptoteobserve.LearningEvaluationV1, error) {
			return s.memory.ListEvaluations(learning.Query{Page: page, Limit: memoryScan})
		}, func(asymptoteobserve.LearningEvaluationV1) bool { return true })
		if err != nil {
			return data, err
		}
		for _, e := range evaluations {
			entry := memoryEntry{ID: e.ID, Project: projectLabel(e.Project), Title: firstNonEmpty(e.Trace.Title, "Session evaluation"), At: e.UpdatedAt, Action: "Evaluation", Kind: e.Status, Reason: e.Error}
			if e.Status == asymptoteobserve.LearningEvaluationStatusCompleted {
				entry.Body = fmt.Sprintf("Score %g", e.Score)
			}
			if e.Trace.ID != "" {
				entry.Evidence = []asymptoteobserve.LearningEvidenceV1{{TraceID: e.Trace.ID, EventIDs: e.Trace.EventIDs}}
			}
			add("history", entry)
		}
	}
	for project := range projects {
		data.Projects = append(data.Projects, project)
	}
	sort.Strings(data.Projects)
	sort.SliceStable(rows, func(i, j int) bool {
		a, _ := time.Parse(time.RFC3339Nano, rows[i].At)
		b, _ := time.Parse(time.RFC3339Nano, rows[j].At)
		return a.After(b)
	})
	const path = "/dashboard/memory"
	filters := url.Values{"q": {data.Search}, "project": {data.Project}}
	data.ReviewURL = reviewURL(path, filters, 1)
	filters.Set("view", "approved")
	data.ApprovedURL = reviewURL(path, filters, 1)
	filters.Set("view", "history")
	data.HistoryURL = reviewURL(path, filters, 1)
	filters.Set("view", data.View)
	data.ClearURL = reviewURL(path, url.Values{"view": {data.View}}, 1)
	data.Entries, data.Pager = paginate(rows, path, filters, q.Get("page"))
	return data, nil
}
