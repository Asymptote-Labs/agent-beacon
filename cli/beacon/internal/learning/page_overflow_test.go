package learning

import (
	"math"
	"path/filepath"
	"testing"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// A page so large that (page-1)*limit overflows an int is past every row. Before the fix a
// memory search panicked with "slice bounds out of range", and a list without a search
// returned the first page because the wrapped offset was negative.
func TestLargePageIsPastTheEnd(t *testing.T) {
	store := Open(filepath.Join(t.TempDir(), "memory.db"))
	for _, id := range []string{"m1", "m2"} {
		if err := store.PutMemory(asymptoteobserve.LearningMemoryV1{
			ID: id, CandidateID: "c-" + id, Kind: asymptoteobserve.LearningMemoryKindGotcha,
			Title: "Run go test", Body: "run go test before pushing",
			Project: asymptoteobserve.LearningProjectV1{ID: "p1"},
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.PutCandidate(asymptoteobserve.LearningCandidateV1{
		ID: "c1", State: "candidate", Kind: asymptoteobserve.LearningMemoryKindGotcha,
		Title: "Run go test", Body: "run go test before pushing",
		Project: asymptoteobserve.LearningProjectV1{ID: "p1"},
	}); err != nil {
		t.Fatal(err)
	}

	for _, page := range []int{math.MaxInt, math.MaxInt/10 + 5} {
		for _, q := range []string{"", "test"} {
			memories, err := store.ListMemories(Query{Page: page, Limit: 50, Q: q})
			if err != nil {
				t.Fatalf("ListMemories(page=%d, q=%q): %v", page, q, err)
			}
			if len(memories) != 0 {
				t.Errorf("ListMemories(page=%d, q=%q) returned %d memories, want none", page, q, len(memories))
			}
			candidates, err := store.ListCandidates(Query{Page: page, Limit: 50, Q: q})
			if err != nil {
				t.Fatalf("ListCandidates(page=%d, q=%q): %v", page, q, err)
			}
			if len(candidates) != 0 {
				t.Errorf("ListCandidates(page=%d, q=%q) returned %d candidates, want none", page, q, len(candidates))
			}
		}
	}

	// Ordinary pages still work.
	first, err := store.ListMemories(Query{Page: 1, Limit: 1})
	if err != nil || len(first) != 1 {
		t.Fatalf("first page = %d memories, err %v; want 1", len(first), err)
	}
	second, err := store.ListMemories(Query{Page: 2, Limit: 1})
	if err != nil || len(second) != 1 || second[0].ID == first[0].ID {
		t.Fatalf("second page = %+v, err %v; want the other memory", second, err)
	}
	third, err := store.ListMemories(Query{Page: 3, Limit: 1})
	if err != nil || len(third) != 0 {
		t.Fatalf("third page = %d memories, err %v; want none", len(third), err)
	}
}
