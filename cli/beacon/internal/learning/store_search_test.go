package learning

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

func TestLearningSearchPaginatesMatchingRows(t *testing.T) {
	store := Open(filepath.Join(t.TempDir(), "memory.db"))
	rows := []struct {
		id, title, project, candidateState, evaluationState, kind string
	}{
		{"foreign", "Needle recovery", "other-project", "candidate", "completed", "workflow"},
		{"wrong-state", "Needle recovery", "project", "rejected", "failed", "workflow"},
		{"wrong-kind", "Needle recovery", "project", "candidate", "failed", "convention"},
		{"nonmatch-a", "Ordinary task", "project", "candidate", "completed", "workflow"},
		{"match-a", "Needle recovery", "project", "candidate", "completed", "workflow"},
		{"nonmatch-b", "Needle without the other term", "project", "candidate", "completed", "workflow"},
		{"match-b", "Older needle recovery", "project", "candidate", "completed", "workflow"},
	}
	for i, row := range rows {
		putLearningSearchRow(t, store, row.id, row.title, row.project, row.candidateState, row.evaluationState, row.kind, len(rows)-i)
	}

	for _, collection := range learningSearchCollections(store) {
		t.Run(collection.name, func(t *testing.T) {
			for _, tc := range []struct {
				name, query string
				limit, page int
				want        []string
			}{
				{"first match page", "NEEDLE recovery", 1, 1, []string{"match-a"}},
				{"second match page", "NEEDLE recovery", 1, 2, []string{"match-b"}},
				{"beyond last match page", "needle recovery", 1, 3, nil},
				{"default limit", "needle recovery", 0, 1, []string{"match-a", "match-b"}},
				{"zero page", "needle recovery", 1, 0, []string{"match-a"}},
				{"no matches", "absent", 1, 1, nil},
				{"whitespace query", " \t\n ", 1, 2, []string{"match-a"}},
			} {
				t.Run(tc.name, func(t *testing.T) {
					query := collection.query
					query.Q, query.Limit, query.Page = tc.query, tc.limit, tc.page
					got, err := collection.list(query)
					if err != nil {
						t.Fatal(err)
					}
					if !slices.Equal(got, tc.want) {
						t.Fatalf("IDs = %v, want %v", got, tc.want)
					}
				})
			}
		})
	}
}

func TestLearningListsUseTheSameTieBreakWithAndWithoutSearch(t *testing.T) {
	store := Open(filepath.Join(t.TempDir(), "memory.db"))
	for _, id := range []string{"charlie", "alpha", "bravo"} {
		putLearningSearchRow(t, store, id, "Needle recovery", "project", "candidate", "completed", "workflow", 1)
	}
	for _, collection := range learningSearchCollections(store) {
		t.Run(collection.name, func(t *testing.T) {
			for _, term := range []string{"", "needle"} {
				for page, want := range []string{"alpha", "bravo", "charlie"} {
					query := collection.query
					query.Q, query.Limit, query.Page = term, 1, page+1
					ids, err := collection.list(query)
					if err != nil {
						t.Fatal(err)
					}
					if !slices.Equal(ids, []string{want}) {
						t.Fatalf("query %q page %d = %v, want %s", term, page+1, ids, want)
					}
				}
			}
		})
	}
}

func putLearningSearchRow(t *testing.T, store *Store, id, title, project, candidateState, evaluationState, kind string, order int) {
	t.Helper()
	if err := store.PutCandidate(asymptoteobserve.LearningCandidateV1{
		ID: id, Title: title, Project: asymptoteobserve.LearningProjectV1{ID: project}, State: candidateState, Kind: kind,
	}); err != nil {
		t.Fatal(err)
	}
	supersededBy := ""
	if candidateState != "candidate" {
		supersededBy = "replacement"
	}
	if err := store.PutMemory(asymptoteobserve.LearningMemoryV1{
		ID: id, CandidateID: id, Title: title, Project: asymptoteobserve.LearningProjectV1{ID: project}, Kind: kind,
		SupersededBy: supersededBy,
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.PutEvaluation(asymptoteobserve.LearningEvaluationV1{
		ID: id, Project: asymptoteobserve.LearningProjectV1{ID: project}, Status: evaluationState,
		Trace: asymptoteobserve.LearningTraceRefV1{ID: id, Title: title}, RubricHash: "rubric",
	}); err != nil {
		t.Fatal(err)
	}
	db, err := store.db()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(order) * time.Second).Format(time.RFC3339)
	for _, stmt := range []string{
		`UPDATE candidates SET updated_at = ? WHERE id = ?`,
		`UPDATE evaluations SET updated_at = ? WHERE id = ?`,
		`UPDATE memories SET updated_at = ? WHERE id = ?`,
	} {
		if _, err := db.Exec(stmt, at, id); err != nil {
			t.Fatal(err)
		}
	}
}

func learningSearchCollections(store *Store) []struct {
	name  string
	query Query
	list  func(Query) ([]string, error)
} {
	return []struct {
		name  string
		query Query
		list  func(Query) ([]string, error)
	}{
		{"candidates", Query{ProjectID: "project", State: "candidate", Kind: "workflow"}, func(query Query) ([]string, error) {
			values, err := store.ListCandidates(query)
			var ids []string
			for _, value := range values {
				ids = append(ids, value.ID)
			}
			return ids, err
		}},
		{"evaluations", Query{ProjectID: "project", State: "completed"}, func(query Query) ([]string, error) {
			values, err := store.ListEvaluations(query)
			var ids []string
			for _, value := range values {
				ids = append(ids, value.ID)
			}
			return ids, err
		}},
		{"memories", Query{ProjectID: "project", Kind: "workflow", Match: MatchAll}, func(query Query) ([]string, error) {
			values, err := store.ListMemories(query)
			var ids []string
			for _, value := range values {
				ids = append(ids, value.ID)
			}
			return ids, err
		}},
	}
}

// Free-text search finds a memory or candidate by its applicability and tags, but not by the
// default applicability sentence or the beacon tag nearly every record carries.
func TestLearningSearchMatchesApplicabilityAndTags(t *testing.T) {
	store := Open(filepath.Join(t.TempDir(), "memory.db"))
	project := asymptoteobserve.LearningProjectV1{ID: "project"}
	for _, row := range []struct {
		id, kind, applicability string
		tags                    []string
	}{
		{id: "by-applicability", kind: "gotcha", applicability: "when package smoke fails on macOS"},
		{id: "by-tag", kind: "gotcha", tags: []string{"xcode"}},
		// Tags a person chose that happen to start like the defaults.
		{id: "hand-tagged", kind: "gotcha", tags: []string{"beacon", "gotcha", "signing"}},
		{id: "defaults", kind: "workflow", applicability: defaultWorkflowApplicability, tags: defaultTags("workflow", "claude_code")},
	} {
		if err := store.PutCandidate(asymptoteobserve.LearningCandidateV1{
			ID: row.id, Project: project, State: "candidate", Kind: row.kind, Title: "Lesson", Body: "Body",
			Applicability: row.applicability, Tags: row.tags,
		}); err != nil {
			t.Fatal(err)
		}
	}
	// Approved as-is, except the one with default tags, approved under another kind: its kind tag
	// no longer repeats its kind, and its beacon tag must still not match.
	for _, id := range []string{"by-applicability", "by-tag", "hand-tagged"} {
		if _, _, err := ApproveCandidate(store, id, ""); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := ApproveCandidateWithEdits(store, "defaults", "", ApprovalEdits{Kind: "gotcha"}); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct{ query, want string }{
		{"macos", "by-applicability"},
		{"XCODE", "by-tag"},
		{"signing", "hand-tagged"},
		{"claude", "defaults"},
		{"similar agent", ""},
		{"beacon", ""},
	} {
		memories, err := store.ListMemories(Query{ProjectID: "project", Q: tc.query})
		if err != nil {
			t.Fatal(err)
		}
		var memoryFrom []string
		for _, m := range memories {
			memoryFrom = append(memoryFrom, m.CandidateID)
		}
		if got := strings.Join(memoryFrom, ","); got != tc.want {
			t.Errorf("memories for %q came from %q, want %q", tc.query, got, tc.want)
		}
		candidates, err := store.ListCandidates(Query{ProjectID: "project", Q: tc.query})
		if err != nil {
			t.Fatal(err)
		}
		var candidateIDs []string
		for _, c := range candidates {
			candidateIDs = append(candidateIDs, c.ID)
		}
		if got := strings.Join(candidateIDs, ","); got != tc.want {
			t.Errorf("candidates for %q = %q, want %q", tc.query, got, tc.want)
		}
	}
}
