package learning

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// putLessonCandidate stores a pending candidate with the given lesson, learned from traceID.
func putLessonCandidate(t *testing.T, store *Store, projectID, traceID, title, body string) asymptoteobserve.LearningCandidateV1 {
	t.Helper()
	candidate := asymptoteobserve.LearningCandidateV1{
		SchemaVersion: asymptoteobserve.LearningSchemaVersion,
		State:         asymptoteobserve.LearningCandidateStateCandidate,
		Kind:          asymptoteobserve.LearningMemoryKindDebuggingPattern,
		Title:         title,
		Body:          body,
		Tags:          []string{"beacon"},
		Project:       asymptoteobserve.LearningProjectV1{ID: projectID, Path: "/repo"},
		Evidence:      []asymptoteobserve.LearningEvidenceV1{{TraceID: traceID, Summary: title}},
	}
	candidate.ID = CandidateID(candidate)
	if err := store.PutCandidate(candidate); err != nil {
		t.Fatal(err)
	}
	return candidate
}

const (
	smokeTitle = "Rerun package smoke once before changing code"
	smokeBody  = "When package smoke fails with a transient network error, inspect the error and rerun package smoke once before changing any code."
)

func approvedLesson(t *testing.T, store *Store) (asymptoteobserve.LearningCandidateV1, asymptoteobserve.LearningMemoryV1) {
	t.Helper()
	candidate := putLessonCandidate(t, store, "project-1", "trace-1", smokeTitle, smokeBody)
	candidate, memory, err := ApproveCandidate(store, candidate.ID, "reviewed")
	if err != nil {
		t.Fatal(err)
	}
	return candidate, memory
}

// A candidate that says nearly what an approved memory says is flagged as a likely update of it;
// an unrelated lesson, another project's memory and a reviewed candidate are not.
func TestFlagLikelyUpdates(t *testing.T) {
	store := Open(filepath.Join(t.TempDir(), "memory.db"))
	_, memory := approvedLesson(t, store)
	putLessonCandidate(t, store, "project-2", "trace-other-project", smokeTitle+" elsewhere", smokeBody)

	similarTitle := putLessonCandidate(t, store, "project-1", "trace-2", "Rerun package smoke once before changing the code",
		"Network flakes in CI go away on a second attempt.")
	similarBody := putLessonCandidate(t, store, "project-1", "trace-3", "Transient smoke failures",
		"When package smoke fails with a transient network error, rerun package smoke once before changing code.")
	unrelated := putLessonCandidate(t, store, "project-1", "trace-4", "Regenerate FIELDS.md after adding an event field",
		"Run beacon rules fields --markdown so the conformance test passes.")

	candidates, err := store.ListCandidates(Query{ProjectID: "project-1", State: asymptoteobserve.LearningCandidateStateCandidate})
	if err != nil {
		t.Fatal(err)
	}
	flagged, err := FlagLikelyUpdates(store, candidates)
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]FlaggedCandidate{}
	for _, candidate := range flagged {
		byID[candidate.ID] = candidate
	}
	check := func(candidate asymptoteobserve.LearningCandidateV1, reason string) {
		t.Helper()
		got := byID[candidate.ID].LikelyUpdates
		if len(got) != 1 || got[0].MemoryID != memory.ID || got[0].Version != 1 || !containsString(got[0].Reasons, reason) {
			t.Fatalf("%s: likely updates = %#v, want %s for %s", candidate.Title, got, reason, memory.ID)
		}
	}
	check(similarTitle, LikelyUpdateReasonSimilarTitle)
	check(similarBody, LikelyUpdateReasonSimilarBody)
	if got := byID[unrelated.ID].LikelyUpdates; len(got) != 0 {
		t.Fatalf("an unrelated lesson was flagged: %#v", got)
	}

	// The other project's near-copy is compared only with its own project, which has no memory.
	other, err := store.ListCandidates(Query{ProjectID: "project-2"})
	if err != nil {
		t.Fatal(err)
	}
	otherFlagged, err := FlagLikelyUpdates(store, other)
	if err != nil {
		t.Fatal(err)
	}
	if len(otherFlagged) != 1 || len(otherFlagged[0].LikelyUpdates) != 0 {
		t.Fatalf("a candidate was flagged against another project's memory: %#v", otherFlagged)
	}

	// After an edit the flag names the latest version, and a reviewed candidate is not flagged.
	edited, err := EditMemory(store, memory.ID, "", ApprovalEdits{Applicability: "in CI"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := RejectCandidate(store, similarBody.ID, "duplicate"); err != nil {
		t.Fatal(err)
	}
	candidates, err = store.ListCandidates(Query{ProjectID: "project-1"})
	if err != nil {
		t.Fatal(err)
	}
	flagged, err = FlagLikelyUpdates(store, candidates)
	if err != nil {
		t.Fatal(err)
	}
	for _, candidate := range flagged {
		switch candidate.ID {
		case similarTitle.ID:
			if len(candidate.LikelyUpdates) != 1 || candidate.LikelyUpdates[0].MemoryID != edited.ID || candidate.LikelyUpdates[0].Version != 2 {
				t.Fatalf("after the edit: %#v", candidate.LikelyUpdates)
			}
		case similarBody.ID:
			if len(candidate.LikelyUpdates) != 0 {
				t.Fatalf("a rejected candidate was flagged: %#v", candidate.LikelyUpdates)
			}
		}
	}
}

// Approving with --updates writes the candidate as the memory's next version, not a new memory.
func TestApproveCandidateAsUpdate(t *testing.T) {
	store := Open(filepath.Join(t.TempDir(), "memory.db"))
	_, memory := approvedLesson(t, store)
	update := putLessonCandidate(t, store, "project-1", "trace-2", smokeTitle, smokeBody+" Check the proxy too.")

	candidate, next, err := ApproveCandidateAsUpdate(store, update.ID, memory.ID, "same lesson, more detail", ApprovalEdits{})
	if err != nil {
		t.Fatalf("ApproveCandidateAsUpdate: %v", err)
	}
	if next.LineageID != memory.ID || next.Version != 2 || next.PreviousVersionID != memory.ID || next.CandidateID != update.ID {
		t.Fatalf("next version = %#v", next)
	}
	if next.Body != update.Body || next.EditReason != "same lesson, more detail" {
		t.Fatalf("next version text = %#v", next)
	}
	if len(next.Evidence) != 2 || next.Evidence[0].TraceID != "trace-1" || next.Evidence[1].TraceID != "trace-2" {
		t.Fatalf("evidence = %#v, want the memory's then the candidate's", next.Evidence)
	}
	if candidate.State != asymptoteobserve.LearningCandidateStateApproved || candidate.MemoryID != next.ID {
		t.Fatalf("candidate = %#v", candidate)
	}
	listed, err := store.ListMemories(Query{ProjectID: "project-1"})
	if err != nil {
		t.Fatal(err)
	}
	if len(listed) != 1 || listed[0].ID != next.ID {
		t.Fatalf("list = %#v, want only the new version", listed)
	}
	history, _, err := store.MemoryHistory(next.ID)
	if err != nil || len(history) != 2 || history[0].SupersededBy != next.ID {
		t.Fatalf("history = %#v err=%v", history, err)
	}
}

func TestApproveCandidateAsUpdateRefusals(t *testing.T) {
	store := Open(filepath.Join(t.TempDir(), "memory.db"))
	_, memory := approvedLesson(t, store)
	pending := putLessonCandidate(t, store, "project-1", "trace-2", "A related lesson", "Some text.")
	otherProject := putLessonCandidate(t, store, "project-2", "trace-3", "Another project's lesson", "Text.")

	refused := func(name, candidateID, memoryID, want string) {
		t.Helper()
		_, _, err := ApproveCandidateAsUpdate(store, candidateID, memoryID, "", ApprovalEdits{})
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("%s: error %v, want one containing %q", name, err, want)
		}
	}
	refused("no memory", pending.ID, "", "required")
	refused("unknown memory", pending.ID, "memory_missing", "not found")
	refused("unknown candidate", "candidate_missing", memory.ID, "not found")
	refused("another project", otherProject.ID, memory.ID, "different project")

	edited, err := EditMemory(store, memory.ID, "", ApprovalEdits{Title: "Edited"})
	if err != nil {
		t.Fatal(err)
	}
	refused("an earlier version", pending.ID, memory.ID, edited.ID)
	if _, err := RetireMemory(store, edited.ID, "obsolete"); err != nil {
		t.Fatal(err)
	}
	refused("a retired memory", pending.ID, edited.ID, "retired")

	// Nothing refused changed the candidate.
	got, _, err := store.GetCandidate(pending.ID)
	if err != nil || got.State != asymptoteobserve.LearningCandidateStateCandidate {
		t.Fatalf("candidate after refusals = %#v err=%v", got, err)
	}
}

// A skill installed from a memory updated by another candidate is stale, and reinstalling it
// renders the new version with the candidate it came from.
func TestSkillsFollowAnUpdateFromAnotherCandidate(t *testing.T) {
	project := t.TempDir()
	store := Open(filepath.Join(t.TempDir(), "memory.db"))
	first, memory := approvedLesson(t, store)
	if _, err := InstallSkill(project, first, memory, false); err != nil {
		t.Fatal(err)
	}
	update := putLessonCandidate(t, store, "project-1", "trace-2", smokeTitle, smokeBody+" Check the proxy too.")
	_, next, err := ApproveCandidateAsUpdate(store, update.ID, memory.ID, "", ApprovalEdits{})
	if err != nil {
		t.Fatal(err)
	}

	skills, err := ListInstalledSkills(store, project)
	if err != nil {
		t.Fatal(err)
	}
	if len(skills) != 1 || skills[0].Status != SkillStatusStale || skills[0].LatestMemoryID != next.ID || skills[0].CandidateID != update.ID {
		t.Fatalf("skills = %#v", skills)
	}
	// Either candidate resolves to the new version, rendered with the candidate it came from.
	for _, id := range []string{first.ID, update.ID} {
		candidate, latest, err := CandidateMemoryForSkill(store, id)
		if err != nil {
			t.Fatalf("CandidateMemoryForSkill(%s): %v", id, err)
		}
		if candidate.ID != update.ID || latest.ID != next.ID {
			t.Fatalf("CandidateMemoryForSkill(%s) = %s, %s", id, candidate.ID, latest.ID)
		}
	}
	candidate, latest, err := CandidateMemoryForSkill(store, first.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := InstallSkill(project, candidate, latest, true); err != nil {
		t.Fatal(err)
	}
	skills, err = ListInstalledSkills(store, project)
	if err != nil {
		t.Fatal(err)
	}
	if len(skills) != 1 || skills[0].Status != SkillStatusCurrent {
		t.Fatalf("after reinstall skills = %#v", skills)
	}
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}
