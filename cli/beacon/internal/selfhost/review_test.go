package selfhost

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

func TestFindingsReviewPages(t *testing.T) {
	f := newFixture(t)
	f.signIn()
	const path = "/dashboard/findings"
	start := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	for i := 0; i < 307; i++ {
		id := fmt.Sprintf("issue-%03d", i)
		f.server.findings.list = append(f.server.findings.list, findingView{
			ID: id, Title: "Review " + id, At: start.Add(time.Duration(i) * time.Minute).Format(time.RFC3339),
			Severity: "high", RuleID: "test.check", Device: "dev laptop",
		})
	}
	f.server.findings.list = append(f.server.findings.list, findingView{ID: "urgent", Title: "Urgent item", Severity: "critical", At: start.Format(time.RFC3339)})
	f.server.findings.fresh = true
	_, body := f.get(f.browser, path+"?sort=severity")
	if !strings.Contains(body, `finding-severity critical`) || !strings.Contains(body, `finding-severity high`) ||
		strings.Index(body, "Urgent item") > strings.Index(body, "Review issue-306") {
		t.Fatal("severity ordering or distinction missing")
	}
	query := "?q=CHECK+laptop&severity=high&status=open&sort=oldest"
	_, body = f.get(f.browser, path+query)
	if strings.Count(body, `class="finding-row"`) != reviewPageSize || !strings.Contains(body, "1–25 of 307") ||
		!strings.Contains(body, `href="/dashboard/findings?page=2&amp;q=CHECK&#43;laptop&amp;severity=high&amp;sort=oldest&amp;status=open"`) {
		t.Fatalf("the first page did not retain its filters: %s", firstLink(body, `rel="next"`))
	}
	_, body = f.get(f.browser, path+query+"&page=13")
	if !strings.Contains(body, "301–307 of 307") || !strings.Contains(body, "Review issue-306") || strings.Contains(body, "Review issue-299") {
		t.Fatal("the last page did not reach beyond 300")
	}
	_, body = f.get(f.browser, path+"?sort=newest&page=-1")
	if !strings.Contains(body, "Review issue-306") || strings.Contains(body, "Review issue-000") {
		t.Fatal("newest page order")
	}
}

func firstLink(body, marker string) string {
	if end := strings.Index(body, marker); end >= 0 {
		return body[max(0, end-135) : end+len(marker)]
	}
	return "missing link"
}

func TestBulkReviewOnlyChangesSelectedFindings(t *testing.T) {
	f := newFixture(t)
	f.signIn()
	const path = "/dashboard/findings?severity=high"
	f.server.findings.list = []findingView{
		{ID: "a", Title: "First", Severity: "high"}, {ID: "b", Title: "Second", Severity: "high"}, {ID: "c", Title: "Other", Severity: "low"},
	}
	f.server.findings.fresh = true
	f.form(path, path, url.Values{"id": {"a"}, "note": {"keep my note"}, "helpful": {"no"}})
	post := func(status string, ids ...string) string {
		_, body := f.form(path, path, url.Values{"action": {"bulk"}, "id": ids, "status": {status}})
		return body
	}
	resp, err := f.browser.PostForm(f.url+path, url.Values{"action": {"bulk"}, "id": {"a"}, "status": {"dismissed"}})
	if err != nil {
		t.Fatal(err)
	}
	f.body(resp)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatal("missing CSRF token was accepted")
	}
	for _, body := range []string{post("resolved", "a", "c"), post("dismissed", "a", "gone"), post("resolved", "a", "a"), post("other", "a"), post("dismissed")} {
		if !strings.Contains(body, `role="alert"`) {
			t.Fatal("invalid batch was accepted")
		}
	}
	if review, _ := f.server.store.findingReview("a"); review.Status != "" {
		t.Fatal("an invalid selection partially changed status")
	}
	if body := post("resolved", "a", "b"); !strings.Contains(body, "Updated 2 findings.") || !strings.Contains(body, "keep my note") {
		t.Fatal("valid review was not reflected on the page")
	}
	if review, _ := f.server.store.findingReview("a"); review.Status != "resolved" || review.Note != "keep my note" || review.Helpful == nil || *review.Helpful {
		t.Fatal("review overwrote prior feedback")
	}
	if _, ok := f.server.store.findingReview("c"); ok {
		t.Fatal("updated an unselected finding")
	}
	for _, status := range []string{"dismissed", "open"} {
		post(status, "a", "b")
		if review, _ := f.server.store.findingReview("b"); review.Status != status {
			t.Fatalf("status=%s", review.Status)
		}
	}
}

func TestMemoryReviewFiltersAndHistory(t *testing.T) {
	f := newFixture(t)
	f.signIn()
	const path = "/dashboard/memory"
	db := f.server.memory
	for i, project := range []string{"api", "api-client", "api"} {
		c := asymptoteobserve.LearningCandidateV1{ID: fmt.Sprintf("draft-%d", i), Title: fmt.Sprintf("Lesson %d", i), Kind: "workflow",
			Project: projectFor(project, "", ""), Body: "Run all checks first", Tags: []string{"release"}, CreatedAt: fmt.Sprintf("2026-01-0%dT00:00:00Z", i+1)}
		if err := db.PutCandidate(c); err != nil {
			t.Fatal(err)
		}
	}
	_, body := f.get(f.browser, path+"?q=RELEASE+check&project=api")
	if !strings.Contains(body, "Awaiting review (2)") || strings.Contains(body, "Lesson 1") || !strings.Contains(body, "Lesson 0") {
		t.Fatal("expected all terms and exact project")
	}
	f.form(path, path, url.Values{"id": {"draft-0"}, "action": {"approve"}, "body": {"Edited before review"}, "reason": {"Useful workflow"}})
	f.form(path, path, url.Values{"id": {"draft-2"}, "action": {"reject"}, "reason": {"Not applicable"}})
	memories, err := f.server.memories(args{})
	if err != nil || len(memories) != 1 {
		t.Fatalf("approved lessons: %d %v", len(memories), err)
	}
	f.form(path, path+"?view=approved", url.Values{"id": {memories[0].ID}, "action": {"retire"}, "reason": {"Outdated command"}})
	if entries, err := f.server.memories(args{}); err != nil || len(entries) != 0 {
		t.Fatal("retired lesson became available for reuse")
	}
	if err := db.PutEvaluation(asymptoteobserve.LearningEvaluationV1{
		ID: "ev1", Project: projectFor("api", "", ""), Trace: asymptoteobserve.LearningTraceRefV1{ID: "trace-1", Title: "Review a release"},
		Status: asymptoteobserve.LearningEvaluationStatusCompleted, Score: 0.75,
	}); err != nil {
		t.Fatal(err)
	}
	resp, _ := f.get(f.browser, "/memory.html?project=api")
	if resp.StatusCode != 303 || resp.Header.Get("Location") != path+"?project=api&view=history" {
		t.Fatal("legacy history link did not lead to the filtered view")
	}
	_, body = f.get(f.browser, path+"?view=history&project=api")
	for _, want := range []string{"Proposed", "Approved", "Rejected", "Retired", "Useful workflow", "Not applicable", "Outdated command", "Edited before review", "Review a release", "Score 0.75"} {
		if !strings.Contains(body, want) {
			t.Errorf("history missing %q", want)
		}
	}
	if strings.Contains(body, "Lesson 1") || strings.Contains(body, `value="approve"`) || strings.Count(body, `data-action="Approved"`) != 1 {
		t.Fatal("history mixed projects, repeated a decision or exposed a write action")
	}
	_, body = f.get(f.browser, path+"?view=history&q=outdated")
	if strings.Count(body, `class="review-item"`) != 1 || !strings.Contains(body, "Outdated command") {
		t.Fatal("review reason not searchable")
	}
}
