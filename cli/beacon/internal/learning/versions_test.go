package learning

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

func approvedTestMemory(t *testing.T, store *Store) (asymptoteobserve.LearningCandidateV1, asymptoteobserve.LearningMemoryV1) {
	t.Helper()
	candidate, ok := CandidateFromEvaluation(testLearningEvaluation())
	if !ok {
		t.Fatal("candidate not created")
	}
	if err := store.PutCandidate(candidate); err != nil {
		t.Fatal(err)
	}
	candidate, memory, err := ApproveCandidate(store, candidate.ID, "reviewed")
	if err != nil {
		t.Fatalf("ApproveCandidate: %v", err)
	}
	return candidate, memory
}

// Editing keeps every earlier version and leaves exactly one latest version, which is the only
// one list and search return.
func TestEditMemoryWritesTheNextVersion(t *testing.T) {
	store := Open(filepath.Join(t.TempDir(), "memory.db"))
	candidate, first := approvedTestMemory(t, store)

	second, err := EditMemory(store, first.ID, "fix a typo", ApprovalEdits{Title: "Sharper title"})
	if err != nil {
		t.Fatalf("EditMemory: %v", err)
	}
	if second.ID == first.ID || second.Version != 2 || second.LineageID != first.ID || second.PreviousVersionID != first.ID {
		t.Fatalf("second version = %#v", second)
	}
	if second.Title != "Sharper title" || second.Body != first.Body || second.Kind != first.Kind || second.CandidateID != candidate.ID {
		t.Fatalf("second version did not keep the unedited fields: %#v", second)
	}
	if second.EditReason != "fix a typo" || second.SupersededBy != "" {
		t.Fatalf("second version = %#v", second)
	}

	third, err := EditMemory(store, second.ID, "", ApprovalEdits{Body: "A clearer lesson.", Tags: []string{"beacon", "smoke"}})
	if err != nil {
		t.Fatalf("EditMemory again: %v", err)
	}
	if third.Version != 3 || third.LineageID != first.ID || third.Title != "Sharper title" || third.Body != "A clearer lesson." {
		t.Fatalf("third version = %#v", third)
	}

	listed, err := store.ListMemories(Query{ProjectID: first.Project.ID})
	if err != nil {
		t.Fatal(err)
	}
	if len(listed) != 1 || listed[0].ID != third.ID {
		t.Fatalf("list returned %#v, want only the latest version", listed)
	}
	searched, err := store.ListMemories(Query{ProjectID: first.Project.ID, Q: "Sharper"})
	if err != nil {
		t.Fatal(err)
	}
	if len(searched) != 1 || searched[0].ID != third.ID {
		t.Fatalf("search returned %#v, want only the latest version", searched)
	}

	// The history is the same from any version, oldest first, with one latest.
	for _, id := range []string{first.ID, second.ID, third.ID} {
		history, ok, err := store.MemoryHistory(id)
		if err != nil || !ok {
			t.Fatalf("MemoryHistory(%s): %v ok=%v", id, err, ok)
		}
		if len(history) != 3 {
			t.Fatalf("history from %s has %d versions", id, len(history))
		}
		latest := 0
		for i, version := range history {
			if _, number := asymptoteobserve.LearningMemoryLineage(version); number != i+1 {
				t.Fatalf("history[%d] is version %d", i, number)
			}
			if version.SupersededBy == "" {
				latest++
			}
		}
		if latest != 1 || history[2].ID != third.ID || history[0].SupersededBy != second.ID || history[1].SupersededBy != third.ID {
			t.Fatalf("history = %#v", history)
		}
		if history[0].Title != first.Title {
			t.Fatalf("the first version's text was changed: %#v", history[0])
		}
	}

	// The status counts one memory.
	status, err := store.Status()
	if err != nil {
		t.Fatal(err)
	}
	if status.ApprovedMemories != 1 {
		t.Fatalf("status counts %d memories, want 1", status.ApprovedMemories)
	}
}

func TestEditMemoryRefusals(t *testing.T) {
	store := Open(filepath.Join(t.TempDir(), "memory.db"))
	_, first := approvedTestMemory(t, store)

	if _, err := EditMemory(store, "memory_missing", "", ApprovalEdits{Title: "x"}); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("editing an unknown memory: %v", err)
	}
	if _, err := EditMemory(store, first.ID, "", ApprovalEdits{}); err == nil || !strings.Contains(err.Error(), "does not change") {
		t.Fatalf("an empty edit: %v", err)
	}
	if _, err := EditMemory(store, first.ID, "", ApprovalEdits{Title: first.Title}); err == nil || !strings.Contains(err.Error(), "does not change") {
		t.Fatalf("an edit to the same text: %v", err)
	}
	if _, err := EditMemory(store, first.ID, "", ApprovalEdits{Kind: "anecdote"}); err == nil || !strings.Contains(err.Error(), "unknown memory kind") {
		t.Fatalf("an unknown kind: %v", err)
	}
	second, err := EditMemory(store, first.ID, "", ApprovalEdits{Title: "New title"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := EditMemory(store, first.ID, "", ApprovalEdits{Title: "Branch"}); err == nil || !strings.Contains(err.Error(), second.ID) {
		t.Fatalf("editing an earlier version must name the latest: %v", err)
	}
	if _, err := RetireMemory(store, second.ID, "obsolete"); err != nil {
		t.Fatal(err)
	}
	if _, err := EditMemory(store, second.ID, "", ApprovalEdits{Title: "Revived"}); err == nil || !strings.Contains(err.Error(), "retired") {
		t.Fatalf("editing a retired memory: %v", err)
	}
	history, _, err := store.MemoryHistory(first.ID)
	if err != nil || len(history) != 2 {
		t.Fatalf("refused edits wrote versions: %d %v", len(history), err)
	}
}

// A skill installed from an earlier version is stale once the memory is edited, and skills
// install renders the latest version from the same candidate.
func TestSkillsFollowMemoryEdits(t *testing.T) {
	project := t.TempDir()
	store := Open(filepath.Join(t.TempDir(), "memory.db"))
	candidate, first := approvedTestMemory(t, store)
	if _, err := InstallSkill(project, candidate, first, false); err != nil {
		t.Fatal(err)
	}
	second, err := EditMemory(store, first.ID, "", ApprovalEdits{Body: "A clearer lesson."})
	if err != nil {
		t.Fatal(err)
	}

	skills, err := ListInstalledSkills(store, project)
	if err != nil {
		t.Fatal(err)
	}
	if len(skills) != 1 || skills[0].Status != SkillStatusStale || skills[0].LatestMemoryID != second.ID || skills[0].CandidateID != candidate.ID {
		t.Fatalf("skills = %#v, want one stale skill naming the latest version", skills)
	}

	gotCandidate, gotMemory, err := CandidateMemoryForSkill(store, candidate.ID)
	if err != nil {
		t.Fatalf("CandidateMemoryForSkill: %v", err)
	}
	if gotCandidate.ID != candidate.ID || gotMemory.ID != second.ID {
		t.Fatalf("skill renders %s from %s, want %s", gotMemory.ID, gotCandidate.ID, second.ID)
	}
	if _, err := InstallSkill(project, gotCandidate, gotMemory, true); err != nil {
		t.Fatal(err)
	}
	skills, err = ListInstalledSkills(store, project)
	if err != nil {
		t.Fatal(err)
	}
	if len(skills) != 1 || skills[0].Status != SkillStatusCurrent || skills[0].MemoryID != second.ID {
		t.Fatalf("after reinstall skills = %#v", skills)
	}

	// Retiring the latest version retires a skill installed from an earlier one.
	if _, err := InstallSkill(project, candidate, first, true); err != nil {
		t.Fatal(err)
	}
	if _, err := RetireMemory(store, second.ID, "obsolete"); err != nil {
		t.Fatal(err)
	}
	skills, err = ListInstalledSkills(store, project)
	if err != nil {
		t.Fatal(err)
	}
	if len(skills) != 1 || skills[0].Status != SkillStatusRetired {
		t.Fatalf("after retiring the latest version skills = %#v", skills)
	}
}

// A schema-2 store has a unique index on memories.candidate_id, which an edited memory (a second
// row with the same candidate) would break. Opening it adds the version columns, replaces the
// index, and reads the existing memory as version 1 of its own lineage.
func TestVersionColumnsAreAddedToASchemaTwoStore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "memory.db")
	memory := asymptoteobserve.LearningMemoryV1{
		SchemaVersion: asymptoteobserve.LearningSchemaVersion,
		ID:            "memory_old",
		CandidateID:   "candidate_old",
		Kind:          asymptoteobserve.LearningMemoryKindGotcha,
		Title:         "Old lesson",
		Body:          "old",
		Project:       asymptoteobserve.LearningProjectV1{ID: "project-1"},
	}
	data, err := json.Marshal(memory)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{
		`PRAGMA journal_mode=WAL`,
		`CREATE TABLE memories (
			id TEXT PRIMARY KEY, candidate_id TEXT NOT NULL, project_id TEXT NOT NULL,
			kind TEXT NOT NULL, title TEXT NOT NULL, created_at TEXT NOT NULL,
			updated_at TEXT NOT NULL, superseded_by TEXT, retired_at TEXT, memory_json TEXT NOT NULL)`,
		`CREATE UNIQUE INDEX memories_by_candidate ON memories (candidate_id)`,
		`PRAGMA user_version = 2`,
	} {
		if _, err := raw.Exec(stmt); err != nil {
			t.Fatalf("setup %q: %v", stmt, err)
		}
	}
	if _, err := raw.Exec(
		`INSERT INTO memories (id, candidate_id, project_id, kind, title, created_at, updated_at, superseded_by, retired_at, memory_json) VALUES (?,?,?,?,?,?,?,?,?,?)`,
		memory.ID, memory.CandidateID, memory.Project.ID, memory.Kind, memory.Title, "", "", "", "", string(data),
	); err != nil {
		t.Fatalf("insert: %v", err)
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}

	store := Open(path)
	edited, err := EditMemory(store, memory.ID, "", ApprovalEdits{Title: "Newer lesson"})
	if err != nil {
		t.Fatalf("EditMemory after migration: %v", err)
	}
	if edited.LineageID != memory.ID || edited.Version != 2 || edited.CandidateID != memory.CandidateID {
		t.Fatalf("edited = %#v", edited)
	}
	history, ok, err := store.MemoryHistory(memory.ID)
	if err != nil || !ok || len(history) != 2 || history[0].ID != memory.ID || history[1].ID != edited.ID {
		t.Fatalf("history = %#v ok=%v err=%v", history, ok, err)
	}

	// A candidate still names one memory per version.
	duplicate := history[0]
	duplicate.ID = "memory_duplicate"
	if err := store.PutMemory(duplicate); err == nil {
		t.Fatal("a second version 1 for the same candidate must be refused")
	}
}

// Edits of the same version racing each other leave exactly one latest version: the review
// transaction takes the write lock at BEGIN, so every edit after the first sees the version
// superseded and is refused instead of writing a second version 2.
func TestConcurrentEditsLeaveOneLatestVersion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "memory.db")
	store := Open(path)
	_, first := approvedTestMemory(t, store)
	const editors = 8
	errs := make(chan error, editors)
	var start sync.WaitGroup
	start.Add(1)
	for i := 0; i < editors; i++ {
		go func(i int) {
			start.Wait()
			_, err := EditMemory(Open(path), first.ID, "", ApprovalEdits{Title: fmt.Sprintf("Title %d", i)})
			errs <- err
		}(i)
	}
	start.Done()
	succeeded := 0
	for i := 0; i < editors; i++ {
		if err := <-errs; err == nil {
			succeeded++
		} else if !strings.Contains(err.Error(), "superseded") {
			t.Fatalf("a losing edit failed for another reason: %v", err)
		}
	}
	if succeeded != 1 {
		t.Fatalf("%d edits succeeded, want exactly 1", succeeded)
	}
	history, _, err := store.MemoryHistory(first.ID)
	if err != nil || len(history) != 2 {
		t.Fatalf("history = %d versions, %v; want 2", len(history), err)
	}
	listed, err := store.ListMemories(Query{ProjectID: first.Project.ID})
	if err != nil || len(listed) != 1 {
		t.Fatalf("listed %d memories, %v; want 1", len(listed), err)
	}
}

// Superseding an approved candidate whose memory was edited supersedes the latest version, keeps
// the earlier versions' links, and refuses a replacement from the same lineage.
func TestSupersedeCandidateAfterAnEditSupersedesTheLatestVersion(t *testing.T) {
	store := Open(filepath.Join(t.TempDir(), "memory.db"))
	candidate, first := approvedTestMemory(t, store)
	second, err := EditMemory(store, first.ID, "sharpen", ApprovalEdits{Title: "Sharper title"})
	if err != nil {
		t.Fatalf("EditMemory: %v", err)
	}

	if _, err := SupersedeCandidate(store, candidate.ID, second.ID, "same lesson"); err == nil || !strings.Contains(err.Error(), "cannot supersede itself") {
		t.Fatalf("a replacement from the same lineage must be refused, got %v", err)
	}

	other := putLessonCandidate(t, store, first.Project.ID, "trace-other", "An unrelated replacement lesson", "Some other body text entirely.")
	_, replacement, err := ApproveCandidate(store, other.ID, "reviewed")
	if err != nil {
		t.Fatalf("ApproveCandidate: %v", err)
	}
	if _, err := SupersedeCandidate(store, candidate.ID, replacement.ID, "replaced"); err != nil {
		t.Fatalf("SupersedeCandidate: %v", err)
	}

	v1, _, _ := store.GetMemory(first.ID)
	if v1.SupersededBy != second.ID {
		t.Fatalf("v1 must still link to v2, superseded_by = %q", v1.SupersededBy)
	}
	v2, _, _ := store.GetMemory(second.ID)
	if v2.SupersededBy != replacement.ID {
		t.Fatalf("the latest version must be superseded by the replacement, superseded_by = %q", v2.SupersededBy)
	}
	listed, err := store.ListMemories(Query{ProjectID: first.Project.ID})
	if err != nil {
		t.Fatal(err)
	}
	if len(listed) != 1 || listed[0].ID != replacement.ID {
		t.Fatalf("only the replacement may be listed, got %v", memoryIDs(listed))
	}
}

// Retiring an earlier version of an edited memory is refused and names the latest version, which
// is the one to retire.
func TestRetireMemoryRefusesAnEarlierVersion(t *testing.T) {
	store := Open(filepath.Join(t.TempDir(), "memory.db"))
	_, first := approvedTestMemory(t, store)
	second, err := EditMemory(store, first.ID, "sharpen", ApprovalEdits{Title: "Sharper title"})
	if err != nil {
		t.Fatalf("EditMemory: %v", err)
	}
	if _, err := RetireMemory(store, first.ID, "obsolete"); err == nil || !strings.Contains(err.Error(), second.ID) {
		t.Fatalf("retiring v1 must be refused naming %s, got %v", second.ID, err)
	}
	if v1, _, _ := store.GetMemory(first.ID); v1.RetiredAt != "" {
		t.Fatal("the refused retire must not change v1")
	}
	if _, err := RetireMemory(store, second.ID, "obsolete"); err != nil {
		t.Fatalf("RetireMemory of the latest version: %v", err)
	}
	listed, err := store.ListMemories(Query{ProjectID: first.Project.ID})
	if err != nil {
		t.Fatal(err)
	}
	if len(listed) != 0 {
		t.Fatalf("nothing may be listed after retiring the latest version, got %v", memoryIDs(listed))
	}
}

// A schema-2 beacon racing the upgrade can create memories_by_candidate again, or insert a memory
// without a lineage, after the store records schema 3. The next open repairs both.
func TestOpeningASchemaThreeStoreRepairsWhatASchemaTwoBeaconWrote(t *testing.T) {
	path := filepath.Join(t.TempDir(), "memory.db")
	store := Open(path)
	_, first := approvedTestMemory(t, store)

	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{
		`CREATE UNIQUE INDEX IF NOT EXISTS memories_by_candidate ON memories (candidate_id)`,
		`UPDATE memories SET lineage_id = NULL`,
	} {
		if _, err := raw.Exec(stmt); err != nil {
			t.Fatalf("%q: %v", stmt, err)
		}
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}

	edited, err := EditMemory(Open(path), first.ID, "", ApprovalEdits{Title: "Sharper title"})
	if err != nil {
		t.Fatalf("EditMemory after a schema-2 beacon wrote: %v", err)
	}
	if edited.Version != 2 || edited.LineageID != first.ID {
		t.Fatalf("edited = %#v", edited)
	}
}

// A store an older beacon last wrote has no version columns, and readers never migrate it: its
// memory's history is the memory alone, and reading it changes nothing.
func TestMemoryHistoryReadsAnUnmigratedStore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "memory.db")
	createSchemaTwoStore(t, path)
	versions, found, err := Open(path).MemoryHistory("memory-old")
	if err != nil || !found || len(versions) != 1 || versions[0].ID != "memory-old" {
		t.Fatalf("history = %v, found %v, err %v", memoryIDs(versions), found, err)
	}
	assertSchemaVersionAndFTS(t, path, 2, false)
}
