package learning

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

func TestCandidateFromEvaluationRequiresHighSignal(t *testing.T) {
	eval := testLearningEvaluation()
	eval.Score = 0.3
	if _, ok := CandidateFromEvaluation(eval); ok {
		t.Fatal("low-signal evaluation should not form a candidate")
	}
	eval.Score = 0.9
	candidate, ok := CandidateFromEvaluation(eval)
	if !ok {
		t.Fatal("high-signal evaluation did not form a candidate")
	}
	if candidate.Kind != asymptoteobserve.LearningMemoryKindDebuggingPattern {
		t.Fatalf("kind = %s", candidate.Kind)
	}
	if candidate.SourceEvaluationID != eval.ID || len(candidate.Evidence) != 1 || candidate.Evidence[0].TraceID != eval.Trace.ID {
		t.Fatalf("candidate evidence = %#v", candidate)
	}
}

func TestApproveRejectAndSupersedeCandidate(t *testing.T) {
	store := Open(filepath.Join(t.TempDir(), "memory.db"))
	candidate, ok := CandidateFromEvaluation(testLearningEvaluation())
	if !ok {
		t.Fatal("candidate not created")
	}
	if err := store.PutCandidate(candidate); err != nil {
		t.Fatal(err)
	}
	approved, memory, err := ApproveCandidate(store, candidate.ID, "reviewed")
	if err != nil {
		t.Fatalf("ApproveCandidate: %v", err)
	}
	if approved.State != asymptoteobserve.LearningCandidateStateApproved || approved.MemoryID != memory.ID {
		t.Fatalf("approved candidate = %#v memory=%#v", approved, memory)
	}
	if _, _, err := ApproveCandidate(store, candidate.ID, "again"); err == nil {
		t.Fatal("approving an approved candidate should fail")
	}

	rejectCandidate, ok := CandidateFromEvaluation(testLearningEvaluationWithID("eval-reject", "trace-reject"))
	if !ok {
		t.Fatal("reject candidate not created")
	}
	if err := store.PutCandidate(rejectCandidate); err != nil {
		t.Fatal(err)
	}
	rejected, err := RejectCandidate(store, rejectCandidate.ID, "not reusable")
	if err != nil {
		t.Fatalf("RejectCandidate: %v", err)
	}
	if rejected.State != asymptoteobserve.LearningCandidateStateRejected || rejected.ReviewReason != "not reusable" {
		t.Fatalf("rejected = %#v", rejected)
	}

	supersedeCandidate, ok := CandidateFromEvaluation(testLearningEvaluationWithID("eval-supersede", "trace-supersede"))
	if !ok {
		t.Fatal("supersede candidate not created")
	}
	if err := store.PutCandidate(supersedeCandidate); err != nil {
		t.Fatal(err)
	}
	superseded, err := SupersedeCandidate(store, supersedeCandidate.ID, memory.ID, "covered by approved memory")
	if err != nil {
		t.Fatalf("SupersedeCandidate: %v", err)
	}
	if superseded.State != asymptoteobserve.LearningCandidateStateSuperseded || superseded.SupersededBy != memory.ID {
		t.Fatalf("superseded = %#v", superseded)
	}
}

func TestRetireMemory(t *testing.T) {
	store := Open(filepath.Join(t.TempDir(), "memory.db"))
	candidate, ok := CandidateFromEvaluation(testLearningEvaluation())
	if !ok {
		t.Fatal("candidate not created")
	}
	if err := store.PutCandidate(candidate); err != nil {
		t.Fatal(err)
	}
	_, memory, err := ApproveCandidate(store, candidate.ID, "reviewed")
	if err != nil {
		t.Fatalf("ApproveCandidate: %v", err)
	}
	before, err := store.ListMemories(Query{ProjectID: memory.Project.ID})
	if err != nil {
		t.Fatal(err)
	}
	if len(before) != 1 {
		t.Fatalf("listed %d memories before retire, want 1", len(before))
	}

	retired, err := RetireMemory(store, memory.ID, "obsolete after the API changed")
	if err != nil {
		t.Fatalf("RetireMemory: %v", err)
	}
	if retired.RetiredAt == "" || retired.RetiredReason != "obsolete after the API changed" {
		t.Fatalf("retired = %#v", retired)
	}

	// The record is kept: GetMemory still returns it, carrying the retirement.
	got, ok, err := store.GetMemory(memory.ID)
	if err != nil || !ok {
		t.Fatalf("GetMemory: %v ok=%v", err, ok)
	}
	if got.RetiredAt == "" || got.RetiredReason != "obsolete after the API changed" {
		t.Fatalf("stored memory = %#v", got)
	}

	// It is excluded from list like a superseded memory.
	after, err := store.ListMemories(Query{ProjectID: memory.Project.ID})
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != 0 {
		t.Fatalf("listed %d memories after retire, want 0", len(after))
	}

	// Retiring again keeps the first retirement time and records the new reason.
	again, err := RetireMemory(store, memory.ID, "second reason")
	if err != nil {
		t.Fatalf("RetireMemory again: %v", err)
	}
	if again.RetiredAt != retired.RetiredAt || again.RetiredReason != "second reason" {
		t.Fatalf("re-retired = %#v (first retiredAt %q)", again, retired.RetiredAt)
	}

	if _, err := RetireMemory(store, "memory_missing", "x"); err == nil {
		t.Fatal("retiring an unknown memory should fail")
	}
}

func TestSupersedeRefusesSelfReplacement(t *testing.T) {
	store := Open(filepath.Join(t.TempDir(), "memory.db"))
	candidate, ok := CandidateFromEvaluation(testLearningEvaluation())
	if !ok {
		t.Fatal("candidate not created")
	}
	if err := store.PutCandidate(candidate); err != nil {
		t.Fatal(err)
	}
	approved, memory, err := ApproveCandidate(store, candidate.ID, "reviewed")
	if err != nil {
		t.Fatalf("ApproveCandidate: %v", err)
	}
	// Superseding the candidate with its own approved memory is refused.
	if _, err := SupersedeCandidate(store, approved.ID, memory.ID, "self"); err == nil {
		t.Fatal("superseding a memory with itself should fail")
	}
}

func testLearningEvaluation() asymptoteobserve.LearningEvaluationV1 {
	return testLearningEvaluationWithID("eval-1", "trace-1")
}

func testLearningEvaluationWithID(evalID, traceID string) asymptoteobserve.LearningEvaluationV1 {
	return asymptoteobserve.LearningEvaluationV1{
		SchemaVersion: asymptoteobserve.LearningSchemaVersion,
		ID:            evalID,
		Status:        asymptoteobserve.LearningEvaluationStatusCompleted,
		Score:         0.9,
		Project:       asymptoteobserve.LearningProjectV1{ID: "project-1", Path: "/repo"},
		Trace: asymptoteobserve.LearningTraceRefV1{
			ID:       traceID,
			Title:    "Fix flaky package smoke",
			Harness:  asymptoteobserve.TraceHarnessV1{Name: "cursor"},
			EventIDs: []string{"event-1", "event-2"},
		},
		Questions: []asymptoteobserve.LearningEvaluationQuestionV1{
			{ID: "task_success", Probability: 0.95},
			{ID: "reusable_correction", Probability: 0.90},
			{ID: "evidence_supported", Probability: 0.85},
		},
	}
}

// The evaluator scores traces but writes no lesson, so approval must carry the
// reviewer's text into the memory while leaving the candidate as it was scored.
func TestApproveCandidateWithEditsUsesReviewerText(t *testing.T) {
	store := Open(filepath.Join(t.TempDir(), "memory.db"))
	candidate, ok := CandidateFromEvaluation(testLearningEvaluation())
	if !ok {
		t.Fatal("candidate not created")
	}
	if err := store.PutCandidate(candidate); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ApproveCandidateWithEdits(store, candidate.ID, "", ApprovalEdits{Kind: "lesson"}); err == nil {
		t.Fatal("an unknown kind should be refused")
	}
	approved, memory, err := ApproveCandidateWithEdits(store, candidate.ID, "reviewed", ApprovalEdits{
		Title:         "Run package smoke after build-pkg",
		Body:          "  Build the package before running smoke-endpoint.sh.\n",
		Applicability: "when editing packaging/macos",
		Kind:          asymptoteobserve.LearningMemoryKindWorkflow,
		Tags:          []string{"packaging", " ", "packaging", "macos"},
	})
	if err != nil {
		t.Fatalf("ApproveCandidateWithEdits: %v", err)
	}
	if memory.Title != "Run package smoke after build-pkg" || memory.Body != "Build the package before running smoke-endpoint.sh." {
		t.Fatalf("memory text = %q / %q", memory.Title, memory.Body)
	}
	if memory.Applicability != "when editing packaging/macos" || memory.Kind != asymptoteobserve.LearningMemoryKindWorkflow {
		t.Fatalf("memory = %#v", memory)
	}
	if len(memory.Tags) != 2 || memory.Tags[0] != "packaging" || memory.Tags[1] != "macos" {
		t.Fatalf("tags = %#v", memory.Tags)
	}
	if len(memory.Evidence) != 1 || memory.Evidence[0].TraceID != candidate.Evidence[0].TraceID {
		t.Fatalf("evidence = %#v", memory.Evidence)
	}
	stored, ok, err := store.GetCandidate(candidate.ID)
	if err != nil || !ok {
		t.Fatalf("GetCandidate: %v %v", ok, err)
	}
	if stored.Title != candidate.Title || stored.Body != candidate.Body || stored.MemoryID != approved.MemoryID {
		t.Fatalf("candidate should keep the evaluator's text: %#v", stored)
	}
}

func TestRetireMemoryKeepsReasonWhenRetiredAgainWithoutOne(t *testing.T) {
	store := Open(filepath.Join(t.TempDir(), "memory.db"))
	candidate, _ := CandidateFromEvaluation(testLearningEvaluation())
	if err := store.PutCandidate(candidate); err != nil {
		t.Fatal(err)
	}
	_, memory, err := ApproveCandidate(store, candidate.ID, "reviewed")
	if err != nil {
		t.Fatal(err)
	}
	first, err := RetireMemory(store, memory.ID, "obsolete")
	if err != nil {
		t.Fatal(err)
	}
	again, err := RetireMemory(store, memory.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	if again.RetiredReason != "obsolete" || again.RetiredAt != first.RetiredAt {
		t.Fatalf("repeat retire without a reason changed the record: %#v", again)
	}
	updated, err := RetireMemory(store, memory.ID, "wrong API")
	if err != nil {
		t.Fatal(err)
	}
	if updated.RetiredReason != "wrong API" || updated.RetiredAt != first.RetiredAt {
		t.Fatalf("a new reason should replace the old one and keep the time: %#v", updated)
	}
}

func TestSupersedeRefusesARetiredMemory(t *testing.T) {
	store := Open(filepath.Join(t.TempDir(), "memory.db"))
	candidate, _ := CandidateFromEvaluation(testLearningEvaluation())
	if err := store.PutCandidate(candidate); err != nil {
		t.Fatal(err)
	}
	_, memory, err := ApproveCandidate(store, candidate.ID, "reviewed")
	if err != nil {
		t.Fatal(err)
	}
	other := testLearningEvaluation()
	other.Trace.ID = "session:cursor:other"
	otherCandidate, _ := CandidateFromEvaluation(other)
	if err := store.PutCandidate(otherCandidate); err != nil {
		t.Fatal(err)
	}
	_, replacement, err := ApproveCandidate(store, otherCandidate.ID, "reviewed")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := RetireMemory(store, memory.ID, "obsolete"); err != nil {
		t.Fatal(err)
	}
	if _, err := SupersedeCandidate(store, candidate.ID, replacement.ID, "newer"); err == nil || !strings.Contains(err.Error(), "was retired: obsolete") {
		t.Fatalf("SupersedeCandidate on a retired memory = %v, want a retired error", err)
	}
	got, _, _ := store.GetMemory(memory.ID)
	if got.SupersededBy != "" || got.RetiredReason != "obsolete" {
		t.Fatalf("memory changed by the refused supersede: %#v", got)
	}
}

func TestSupersedeRefusesSupersededReplacement(t *testing.T) {
	store := Open(filepath.Join(t.TempDir(), "memory.db"))
	approve := func(name string) (asymptoteobserve.LearningCandidateV1, asymptoteobserve.LearningMemoryV1) {
		t.Helper()
		candidate, ok := CandidateFromEvaluation(testLearningEvaluationWithID("eval-"+name, "trace-"+name))
		if !ok {
			t.Fatal("candidate not created")
		}
		if err := store.PutCandidate(candidate); err != nil {
			t.Fatal(err)
		}
		approved, memory, err := ApproveCandidate(store, candidate.ID, "reviewed")
		if err != nil {
			t.Fatal(err)
		}
		return approved, memory
	}

	first, firstMemory := approve("first")
	second, secondMemory := approve("second")
	third, thirdMemory := approve("third")

	if _, err := SupersedeCandidate(store, first.ID, secondMemory.ID, "newer"); err != nil {
		t.Fatal(err)
	}

	// A stale memory ID must not turn the replacement chain into a cycle or
	// cause a different lesson to refer to a memory that is no longer active.
	for _, candidate := range []asymptoteobserve.LearningCandidateV1{second, third} {
		_, err := SupersedeCandidate(store, candidate.ID, firstMemory.ID, "stale replacement")
		if err == nil || !strings.Contains(err.Error(), secondMemory.ID) {
			t.Errorf("supersede %s with old memory: %v; want error naming active replacement %s", candidate.ID, err, secondMemory.ID)
		}
		got, ok, err := store.GetCandidate(candidate.ID)
		if err != nil || !ok || got.State != asymptoteobserve.LearningCandidateStateApproved || got.SupersededBy != "" {
			t.Errorf("refused supersede changed candidate: %#v, %v", got, err)
		}
	}
	active, err := store.ListMemories(Query{ProjectID: firstMemory.Project.ID})
	if err != nil {
		t.Fatal(err)
	}
	if len(active) != 2 {
		t.Fatalf("active memory count = %d, want 2", len(active))
	}
	for _, memory := range active {
		if memory.ID != secondMemory.ID && memory.ID != thirdMemory.ID {
			t.Errorf("unexpected active memory: %s", memory.ID)
		}
	}
	if _, err := SupersedeCandidate(store, second.ID, thirdMemory.ID, "newer again"); err != nil {
		t.Fatal(err)
	}
	stored, ok, err := store.GetMemory(firstMemory.ID)
	if err != nil || !ok {
		t.Fatalf("read first memory: found=%v, err=%v", ok, err)
	}
	effective, found, err := memoryInEffect(store, stored)
	if err != nil || !found || effective.ID != thirdMemory.ID {
		t.Fatalf("replacement chain = %s, found=%v, err=%v; want %s", effective.ID, found, err, thirdMemory.ID)
	}
}
