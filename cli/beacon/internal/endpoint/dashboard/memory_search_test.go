package dashboard

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/learning"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

func TestParseMemoryQueryAcceptsMatch(t *testing.T) {
	request := httptest.NewRequest("GET", "/api/memory?q=dashboard&match=all", nil)
	query := parseMemoryQuery(request)
	if query.Match != learning.MatchAll {
		t.Fatalf("match = %q", query.Match)
	}
}

func TestReadMemoryTreatsZeroByteStoreAsEmpty(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "endpoint", "logs", "runtime.jsonl")
	if err := os.MkdirAll(filepath.Dir(logPath), 0o755); err != nil {
		t.Fatal(err)
	}
	path := learning.PathForRuntimeLog(logPath)
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := ReadMemory(logPath, learning.Query{Q: "dashboard"})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Memories) != 0 || len(result.Candidates) != 0 || len(result.Evaluations) != 0 {
		t.Fatalf("dashboard memory response = %#v", result)
	}
	if info, err := os.Stat(path); err != nil || info.Size() != 0 {
		t.Fatalf("read changed zero-byte store: size=%d err=%v", info.Size(), err)
	}
}

func TestReadMemoryRanksDashboardSearch(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "endpoint", "logs", "runtime.jsonl")
	if err := os.MkdirAll(filepath.Dir(logPath), 0o755); err != nil {
		t.Fatal(err)
	}
	store := learning.Open(learning.PathForRuntimeLog(logPath))
	project := asymptoteobserve.LearningProjectV1{ID: "project"}
	for _, memory := range []asymptoteobserve.LearningMemoryV1{
		{ID: "relevant", CandidateID: "candidate-relevant", Project: project, Kind: asymptoteobserve.LearningMemoryKindDebuggingPattern, Title: "Fix flaky dashboard e2e test", Body: "Stabilize the fixture."},
		{ID: "weak", CandidateID: "candidate-weak", Project: project, Kind: asymptoteobserve.LearningMemoryKindConvention, Title: "Dashboard colors", Body: "Keep colors stable."},
	} {
		if err := store.PutMemory(memory); err != nil {
			t.Fatal(err)
		}
	}
	result, err := ReadMemory(logPath, learning.Query{ProjectID: "project", Q: "fix the flaky dashboard e2e test"})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Memories) != 2 || result.Memories[0].ID != "relevant" {
		t.Fatalf("dashboard memories = %+v", result.Memories)
	}
}
