package learning

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

func TestPathForRuntimeLogUsesEndpointBaseDir(t *testing.T) {
	got := PathForRuntimeLog(filepath.Join("/tmp", "beacon", "logs", "runtime.jsonl"))
	want := filepath.Join("/tmp", "beacon", "memory.db")
	if got != want {
		t.Fatalf("PathForRuntimeLog = %s, want %s", got, want)
	}
}

// A store created before schema 2 has the memories table without the retired_at column. Opening it
// with the current code adds the column (the first additive migration) and keeps the existing rows,
// so a memory from such a store can still be retired.
func TestRetiredColumnIsAddedToAnExistingStore(t *testing.T) {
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
	// Build a schema-1 store by hand: the memories table without retired_at, user_version 1.
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{
		`CREATE TABLE evaluations (id TEXT PRIMARY KEY, project_id TEXT NOT NULL, trace_id TEXT NOT NULL, status TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL, rubric_hash TEXT NOT NULL, evaluator TEXT NOT NULL, evaluation_json TEXT NOT NULL)`,
		`CREATE TABLE candidates (id TEXT PRIMARY KEY, project_id TEXT NOT NULL, state TEXT NOT NULL, kind TEXT NOT NULL, title TEXT NOT NULL, source_evaluation_id TEXT, memory_id TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL, candidate_json TEXT NOT NULL)`,
		`CREATE TABLE memories (
			id TEXT PRIMARY KEY, candidate_id TEXT NOT NULL, project_id TEXT NOT NULL,
			kind TEXT NOT NULL, title TEXT NOT NULL, created_at TEXT NOT NULL,
			updated_at TEXT NOT NULL, superseded_by TEXT, memory_json TEXT NOT NULL)`,
		`PRAGMA user_version = 1`,
	} {
		if _, err := raw.Exec(stmt); err != nil {
			t.Fatalf("setup %q: %v", stmt, err)
		}
	}
	if _, err := raw.Exec(
		`INSERT INTO memories (id, candidate_id, project_id, kind, title, created_at, updated_at, superseded_by, memory_json) VALUES (?,?,?,?,?,?,?,?,?)`,
		memory.ID, memory.CandidateID, memory.Project.ID, memory.Kind, memory.Title, "", "", "", string(data),
	); err != nil {
		t.Fatalf("insert: %v", err)
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}

	// Read the existing memory without migrating the database.
	store := Open(path)
	got, ok, err := store.GetMemory("memory_old")
	if err != nil || !ok {
		t.Fatalf("GetMemory after migration: %v ok=%v", err, ok)
	}
	if got.Title != "Old lesson" {
		t.Fatalf("migrated memory = %#v", got)
	}
	// Candidate hints must also work before any write migration. The old schema
	// has no retired_at column, but its existing memory is still active.
	pending := asymptoteobserve.LearningCandidateV1{
		ID: "candidate_pending", State: asymptoteobserve.LearningCandidateStateCandidate,
		Title: memory.Title, Body: memory.Body, Project: memory.Project,
	}
	flagged, err := FlagLikelyUpdates(store, []asymptoteobserve.LearningCandidateV1{pending})
	if err != nil {
		t.Fatalf("FlagLikelyUpdates before migration: %v", err)
	}
	if len(flagged) != 1 || len(flagged[0].LikelyUpdates) != 1 || flagged[0].LikelyUpdates[0].MemoryID != memory.ID {
		t.Fatalf("legacy candidate hints = %#v", flagged)
	}
	reader, ok, err := store.readDB()
	if err != nil || !ok {
		t.Fatalf("read legacy store: %v, ok=%v", err, ok)
	}
	var version int
	if err := reader.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil || version != 1 {
		reader.Close()
		t.Fatalf("candidate hints changed schema: version=%d, err=%v", version, err)
	}
	reader.Close()
	// Retiring it now works, which proves the column exists and is written.
	if _, err := RetireMemory(store, "memory_old", "obsolete"); err != nil {
		t.Fatalf("RetireMemory after migration: %v", err)
	}
	after, err := store.ListMemories(Query{ProjectID: "project-1"})
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != 0 {
		t.Fatalf("retired memory still listed after migration: %d", len(after))
	}
	flagged, err = FlagLikelyUpdates(store, []asymptoteobserve.LearningCandidateV1{pending})
	if err != nil || len(flagged) != 1 || len(flagged[0].LikelyUpdates) != 0 {
		t.Fatalf("retired memory still suggested after migration: %#v, %v", flagged, err)
	}
}

// The retired_at migration must not depend only on the version: a store that already has the
// column at user_version 1 (an older interrupted migration) opens, and so do schema-1 stores
// opened by several processes at once.
func TestRetiredColumnMigrationIsIdempotent(t *testing.T) {
	schemaOne := func(t *testing.T, withColumn bool) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), "memory.db")
		raw, err := sql.Open("sqlite", path)
		if err != nil {
			t.Fatal(err)
		}
		defer raw.Close()
		columns := "superseded_by TEXT, memory_json TEXT NOT NULL"
		if withColumn {
			columns = "superseded_by TEXT, retired_at TEXT, memory_json TEXT NOT NULL"
		}
		// A real schema-1 store is already in WAL mode, which every open sets and the file keeps.
		for _, stmt := range []string{
			`PRAGMA journal_mode=WAL`,
			`CREATE TABLE evaluations (id TEXT PRIMARY KEY, project_id TEXT NOT NULL, trace_id TEXT NOT NULL, status TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL, rubric_hash TEXT NOT NULL, evaluator TEXT NOT NULL, evaluation_json TEXT NOT NULL)`,
			`CREATE TABLE candidates (id TEXT PRIMARY KEY, project_id TEXT NOT NULL, state TEXT NOT NULL, kind TEXT NOT NULL, title TEXT NOT NULL, source_evaluation_id TEXT, memory_id TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL, candidate_json TEXT NOT NULL)`,
			`CREATE TABLE memories (
				id TEXT PRIMARY KEY, candidate_id TEXT NOT NULL, project_id TEXT NOT NULL,
				kind TEXT NOT NULL, title TEXT NOT NULL, created_at TEXT NOT NULL,
				updated_at TEXT NOT NULL, ` + columns + `)`,
			`PRAGMA user_version = 1`,
		} {
			if _, err := raw.Exec(stmt); err != nil {
				t.Fatalf("setup %q: %v", stmt, err)
			}
		}
		return path
	}

	t.Run("column already added", func(t *testing.T) {
		store := Open(schemaOne(t, true))
		if err := store.PutEvaluation(asymptoteobserve.LearningEvaluationV1{
			ID: "evaluation", Project: asymptoteobserve.LearningProjectV1{ID: "project"},
			Trace: asymptoteobserve.LearningTraceRefV1{ID: "trace"}, RubricHash: "rubric",
		}); err != nil {
			t.Fatalf("opening a store that already has retired_at: %v", err)
		}
	})

	t.Run("concurrent writers", func(t *testing.T) {
		path := schemaOne(t, false)
		const opens = 8
		errs := make(chan error, opens)
		var start sync.WaitGroup
		start.Add(1)
		for i := 0; i < opens; i++ {
			go func(i int) {
				start.Wait()
				errs <- Open(path).PutEvaluation(asymptoteobserve.LearningEvaluationV1{
					ID: fmt.Sprintf("evaluation-%d", i), Project: asymptoteobserve.LearningProjectV1{ID: "project"},
					Trace: asymptoteobserve.LearningTraceRefV1{ID: fmt.Sprintf("trace-%d", i)}, RubricHash: "rubric",
				})
			}(i)
		}
		start.Done()
		for i := 0; i < opens; i++ {
			if err := <-errs; err != nil {
				t.Fatalf("concurrent writer: %v", err)
			}
		}
	})
}

// A linked worktree's .git is a file pointing at .git/worktrees/<name> in the main
// checkout, whose commondir points back at the shared .git. The worktree must resolve
// to the same project ID as the main checkout, with its own branch.
func TestResolveProjectFollowsLinkedWorktree(t *testing.T) {
	main := t.TempDir()
	mainGit := filepath.Join(main, ".git")
	worktreeGit := filepath.Join(mainGit, "worktrees", "check-brain")
	if err := os.MkdirAll(worktreeGit, 0755); err != nil {
		t.Fatal(err)
	}
	for path, body := range map[string]string{
		filepath.Join(mainGit, "HEAD"):          "ref: refs/heads/main\n",
		filepath.Join(mainGit, "config"):        "[remote \"origin\"]\n\turl = https://github.com/acme/repo.git\n",
		filepath.Join(worktreeGit, "HEAD"):      "ref: refs/heads/lawrence/check-brain\n",
		filepath.Join(worktreeGit, "commondir"): "../..\n",
	} {
		if err := os.WriteFile(path, []byte(body), 0644); err != nil {
			t.Fatal(err)
		}
	}
	worktree := filepath.Join(t.TempDir(), "check-brain")
	if err := os.MkdirAll(filepath.Join(worktree, "server"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(worktree, ".git"), []byte("gitdir: "+worktreeGit+"\n"), 0644); err != nil {
		t.Fatal(err)
	}

	fromMain, err := ResolveProject(main)
	if err != nil {
		t.Fatal(err)
	}
	fromWorktree, err := ResolveProject(filepath.Join(worktree, "server"))
	if err != nil {
		t.Fatal(err)
	}
	if fromWorktree.Path != worktree {
		t.Fatalf("worktree path = %s, want %s", fromWorktree.Path, worktree)
	}
	if fromWorktree.RemoteURL != "https://github.com/acme/repo.git" {
		t.Fatalf("worktree remote = %q", fromWorktree.RemoteURL)
	}
	if fromWorktree.Branch != "lawrence/check-brain" {
		t.Fatalf("worktree branch = %q", fromWorktree.Branch)
	}
	if fromWorktree.ID != fromMain.ID {
		t.Fatalf("worktree project %s should match main checkout %s", fromWorktree.ID, fromMain.ID)
	}
}

func TestResolveProjectUsesGitRootAndOrigin(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, ".git"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".git", "HEAD"), []byte("ref: refs/heads/feature\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".git", "config"), []byte("[remote \"origin\"]\n\turl = https://github.com/acme/repo.git\n"), 0644); err != nil {
		t.Fatal(err)
	}
	child := filepath.Join(root, "sub", "dir")
	if err := os.MkdirAll(child, 0755); err != nil {
		t.Fatal(err)
	}
	project, err := ResolveProject(child)
	if err != nil {
		t.Fatal(err)
	}
	if project.Path != root {
		t.Fatalf("project path = %s, want %s", project.Path, root)
	}
	if project.RemoteURL != "https://github.com/acme/repo.git" {
		t.Fatalf("remote = %q", project.RemoteURL)
	}
	if project.Branch != "feature" {
		t.Fatalf("branch = %q", project.Branch)
	}
	if project.ID == "" {
		t.Fatal("project ID is empty")
	}
}

func TestStorePersistsLearningArtifacts(t *testing.T) {
	store := Open(filepath.Join(t.TempDir(), "memory.db"))
	project := asymptoteobserve.LearningProjectV1{ID: "project-1", Path: "/repo"}
	eval := asymptoteobserve.LearningEvaluationV1{
		ID:            "eval-1",
		Status:        asymptoteobserve.LearningEvaluationStatusCompleted,
		Project:       project,
		RubricVersion: "v1",
		RubricHash:    "sha256:rubric",
		Evaluator:     "jev",
		Trace:         asymptoteobserve.LearningTraceRefV1{ID: "trace-1", Title: "Fixed test flake"},
		Questions: []asymptoteobserve.LearningEvaluationQuestionV1{
			{ID: "task_success", Probability: 0.91, Confidence: 0.88},
		},
		Score: 0.91,
	}
	if err := store.PutEvaluation(eval); err != nil {
		t.Fatalf("PutEvaluation: %v", err)
	}
	gotEval, ok, err := store.GetEvaluation("eval-1")
	if err != nil || !ok {
		t.Fatalf("GetEvaluation ok=%v err=%v", ok, err)
	}
	if gotEval.Trace.ID != "trace-1" || gotEval.SchemaVersion != asymptoteobserve.LearningSchemaVersion {
		t.Fatalf("evaluation round trip = %#v", gotEval)
	}

	candidate := asymptoteobserve.LearningCandidateV1{
		ID:                 "candidate-1",
		State:              asymptoteobserve.LearningCandidateStateCandidate,
		Kind:               asymptoteobserve.LearningMemoryKindDebuggingPattern,
		Title:              "Retry package smoke after flaky network",
		Body:               "When the package smoke fails on a transient fetch, rerun once after checking the error.",
		Project:            project,
		SourceEvaluationID: "eval-1",
		Evidence:           []asymptoteobserve.LearningEvidenceV1{{TraceID: "trace-1", EventIDs: []string{"event-1"}}},
	}
	if err := store.PutCandidate(candidate); err != nil {
		t.Fatalf("PutCandidate: %v", err)
	}
	candidates, err := store.ListCandidates(Query{ProjectID: "project-1", State: asymptoteobserve.LearningCandidateStateCandidate})
	if err != nil {
		t.Fatalf("ListCandidates: %v", err)
	}
	if len(candidates) != 1 || candidates[0].ID != "candidate-1" {
		t.Fatalf("candidates = %#v", candidates)
	}

	memory := asymptoteobserve.LearningMemoryV1{
		ID:          "memory-1",
		CandidateID: "candidate-1",
		Kind:        candidate.Kind,
		Title:       candidate.Title,
		Body:        candidate.Body,
		Project:     project,
		Evidence:    candidate.Evidence,
	}
	if err := store.PutMemory(memory); err != nil {
		t.Fatalf("PutMemory: %v", err)
	}
	memories, err := store.ListMemories(Query{ProjectID: "project-1", Q: "package smoke"})
	if err != nil {
		t.Fatalf("ListMemories: %v", err)
	}
	if len(memories) != 1 || memories[0].ID != "memory-1" {
		t.Fatalf("memories = %#v", memories)
	}
	status, err := store.Status()
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if status.Evaluations != 1 || status.Candidates != 1 || status.ApprovedMemories != 1 {
		t.Fatalf("status = %#v", status)
	}
}

func TestStoreScopesByProject(t *testing.T) {
	store := Open(filepath.Join(t.TempDir(), "memory.db"))
	for _, projectID := range []string{"p1", "p2"} {
		if err := store.PutMemory(asymptoteobserve.LearningMemoryV1{
			ID:          "memory-" + projectID,
			CandidateID: "candidate-" + projectID,
			Kind:        asymptoteobserve.LearningMemoryKindConvention,
			Title:       "Project convention",
			Body:        "Use the local convention.",
			Project:     asymptoteobserve.LearningProjectV1{ID: projectID},
		}); err != nil {
			t.Fatal(err)
		}
	}
	memories, err := store.ListMemories(Query{ProjectID: "p1"})
	if err != nil {
		t.Fatal(err)
	}
	if len(memories) != 1 || memories[0].Project.ID != "p1" {
		t.Fatalf("project scoped memories = %#v", memories)
	}
}

func TestListMemoriesAppliesTextMatchBeforeLimit(t *testing.T) {
	store := Open(filepath.Join(t.TempDir(), "memory.db"))
	project := asymptoteobserve.LearningProjectV1{ID: "project-1"}
	if err := store.PutMemory(asymptoteobserve.LearningMemoryV1{
		ID:          "memory-older-match",
		CandidateID: "candidate-older-match",
		Kind:        asymptoteobserve.LearningMemoryKindDebuggingPattern,
		Title:       "Older matching memory",
		Body:        "Remember the rare unique-needle recovery step.",
		Project:     project,
	}); err != nil {
		t.Fatal(err)
	}
	setMemoryUpdatedAt(t, store, "memory-older-match", "2026-01-01T00:00:00Z")
	for i := 0; i < 5; i++ {
		id := "memory-newer-" + string(rune('a'+i))
		if err := store.PutMemory(asymptoteobserve.LearningMemoryV1{
			ID:          id,
			CandidateID: "candidate-" + id,
			Kind:        asymptoteobserve.LearningMemoryKindConvention,
			Title:       "Newer unrelated memory",
			Body:        "Use the ordinary local workflow.",
			Project:     project,
		}); err != nil {
			t.Fatal(err)
		}
		setMemoryUpdatedAt(t, store, id, "2026-01-02T00:00:0"+string(rune('0'+i))+"Z")
	}
	memories, err := store.ListMemories(Query{ProjectID: "project-1", Q: "unique-needle", Limit: 5})
	if err != nil {
		t.Fatalf("ListMemories: %v", err)
	}
	if len(memories) != 1 || memories[0].ID != "memory-older-match" {
		t.Fatalf("memories = %#v", memories)
	}
}

func TestListMemoriesFiltersByTagBeforePaging(t *testing.T) {
	store := Open(filepath.Join(t.TempDir(), "memory.db"))
	project := asymptoteobserve.LearningProjectV1{ID: "project-1"}
	put := func(id string, updatedAt string, tags ...string) {
		t.Helper()
		if err := store.PutMemory(asymptoteobserve.LearningMemoryV1{
			ID:          id,
			CandidateID: "candidate-" + id,
			Kind:        asymptoteobserve.LearningMemoryKindGotcha,
			Title:       "Memory " + id,
			Body:        "Lesson " + id,
			Tags:        tags,
			Project:     project,
		}); err != nil {
			t.Fatal(err)
		}
		setMemoryUpdatedAt(t, store, id, updatedAt)
	}
	// Three older ci memories sit behind four newer untagged ones, so paging in SQL before the
	// tag filter would return an empty first page.
	put("ci-a", "2026-01-01T00:00:01Z", "beacon", "ci")
	put("ci-b", "2026-01-01T00:00:02Z", "CI", "macos")
	put("ci-c", "2026-01-01T00:00:03Z", "ci", "macos")
	for i := 0; i < 4; i++ {
		put("other-"+string(rune('a'+i)), "2026-01-02T00:00:0"+string(rune('0'+i))+"Z", "beacon", "packaging")
	}

	ids := func(memories []asymptoteobserve.LearningMemoryV1) []string {
		var out []string
		for _, memory := range memories {
			out = append(out, memory.ID)
		}
		return out
	}
	for _, tc := range []struct {
		name  string
		query Query
		want  []string
	}{
		{name: "one tag, first page", query: Query{ProjectID: "project-1", Tags: []string{"ci"}, Limit: 2}, want: []string{"ci-c", "ci-b"}},
		{name: "one tag, second page", query: Query{ProjectID: "project-1", Tags: []string{"ci"}, Limit: 2, Page: 2}, want: []string{"ci-a"}},
		{name: "every tag must match", query: Query{ProjectID: "project-1", Tags: []string{"ci", "macos"}}, want: []string{"ci-c", "ci-b"}},
		{name: "case and spacing ignored", query: Query{ProjectID: "project-1", Tags: []string{" MacOS "}}, want: []string{"ci-c", "ci-b"}},
		{name: "tag with text query", query: Query{ProjectID: "project-1", Tags: []string{"ci"}, Q: "ci-a", Match: MatchAll}, want: []string{"ci-a"}},
		{name: "unknown tag", query: Query{ProjectID: "project-1", Tags: []string{"windows"}}, want: nil},
		{name: "blank tags ignored", query: Query{ProjectID: "project-1", Tags: []string{"", " "}, Limit: 3}, want: []string{"other-d", "other-c", "other-b"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			memories, err := store.ListMemories(tc.query)
			if err != nil {
				t.Fatalf("ListMemories: %v", err)
			}
			if got := ids(memories); strings.Join(got, ",") != strings.Join(tc.want, ",") {
				t.Fatalf("ids = %v, want %v", got, tc.want)
			}
		})
	}
}

func setMemoryUpdatedAt(t *testing.T, store *Store, id, updatedAt string) {
	t.Helper()
	db, err := store.db()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`UPDATE memories SET updated_at = ? WHERE id = ?`, updatedAt, id); err != nil {
		t.Fatal(err)
	}
}

func TestProjectIDForPathMatchesTheMostSpecificKnownProject(t *testing.T) {
	store := Open(filepath.Join(t.TempDir(), "memory.db"))
	// Absolute on every platform, because stored project paths are: ProjectIDForPath makes the
	// relayed path absolute before comparing, and on Windows "/work" gains a drive letter that a
	// stored "/work" never has. Nothing here is created on disk; resolution must not touch it.
	root := t.TempDir()
	outer := asymptoteobserve.LearningProjectV1{ID: "project-outer", Path: filepath.Join(root, "work")}
	inner := asymptoteobserve.LearningProjectV1{ID: "project-inner", Path: filepath.Join(root, "work", "repo")}
	for _, project := range []asymptoteobserve.LearningProjectV1{outer, inner} {
		memory := asymptoteobserve.LearningMemoryV1{
			ID:          "memory-" + project.ID,
			CandidateID: "candidate-" + project.ID,
			Kind:        asymptoteobserve.LearningMemoryKindConvention,
			Title:       "Title for " + project.ID,
			Project:     project,
		}
		if err := store.PutMemory(memory); err != nil {
			t.Fatalf("PutMemory: %v", err)
		}
	}

	got, err := store.ProjectIDForPath(filepath.Join(root, "work", "repo", "cli", "beacon"))
	if err != nil {
		t.Fatalf("ProjectIDForPath: %v", err)
	}
	if got != inner.ID {
		t.Fatalf("project ID = %q, want %q", got, inner.ID)
	}

	elsewhere := filepath.Join(root, "elsewhere")
	unknown, err := store.ProjectIDForPath(elsewhere)
	if err != nil {
		t.Fatalf("ProjectIDForPath: %v", err)
	}
	if want := ProjectID(asymptoteobserve.LearningProjectV1{Path: elsewhere}); unknown != want {
		t.Fatalf("unknown project ID = %q, want the path-derived ID %q", unknown, want)
	}
}

func TestListMemoriesScopesARelayedProjectPathToOneProject(t *testing.T) {
	store := Open(filepath.Join(t.TempDir(), "memory.db"))
	root := t.TempDir() // absolute on every platform; see TestProjectIDForPathMatchesTheMostSpecificKnownProject
	for _, project := range []asymptoteobserve.LearningProjectV1{
		{ID: "project-a", Path: filepath.Join(root, "work", "a")},
		{ID: "project-b", Path: filepath.Join(root, "work", "b")},
	} {
		memory := asymptoteobserve.LearningMemoryV1{
			ID:          "memory-" + project.ID,
			CandidateID: "candidate-" + project.ID,
			Kind:        asymptoteobserve.LearningMemoryKindConvention,
			Title:       "Title for " + project.ID,
			Project:     project,
		}
		if err := store.PutMemory(memory); err != nil {
			t.Fatalf("PutMemory: %v", err)
		}
	}

	memories, err := store.ListMemories(Query{ProjectPath: filepath.Join(root, "work", "a", "sub")})
	if err != nil {
		t.Fatalf("ListMemories: %v", err)
	}
	if len(memories) != 1 || memories[0].Project.ID != "project-a" {
		t.Fatalf("memories = %#v, want only project-a", memories)
	}

	none, err := store.ListMemories(Query{ProjectPath: filepath.Join(root, "work", "c")})
	if err != nil {
		t.Fatalf("ListMemories: %v", err)
	}
	if len(none) != 0 {
		t.Fatalf("unknown project path returned %d memories, want none", len(none))
	}
}

// A relayed ProjectPath arrives in a request, so resolving it must not read
// the filesystem. The store holds the project under the ID its origin URL
// produces; if the query still resolved the path through .git, it would find
// that same ID and return the row.
func TestRelayedProjectPathDoesNotReadGitMetadata(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, ".git"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".git", "HEAD"), []byte("ref: refs/heads/main\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".git", "config"), []byte("[remote \"origin\"]\n\turl = https://github.com/acme/repo.git\n"), 0644); err != nil {
		t.Fatal(err)
	}
	resolved, err := ResolveProject(root)
	if err != nil {
		t.Fatal(err)
	}
	project := asymptoteobserve.LearningProjectV1{ID: resolved.ID, RemoteURL: resolved.RemoteURL}

	store := Open(filepath.Join(t.TempDir(), "memory.db"))
	if err := store.PutMemory(asymptoteobserve.LearningMemoryV1{
		ID:          "memory-1",
		CandidateID: "candidate-1",
		Kind:        asymptoteobserve.LearningMemoryKindConvention,
		Title:       "Recorded against the origin URL",
		Project:     project,
	}); err != nil {
		t.Fatalf("PutMemory: %v", err)
	}

	memories, err := store.ListMemories(Query{ProjectPath: root})
	if err != nil {
		t.Fatalf("ListMemories: %v", err)
	}
	if len(memories) != 0 {
		t.Fatalf("relayed project path resolved through git metadata: %#v", memories)
	}

	byID, err := store.ListMemories(Query{ProjectID: project.ID})
	if err != nil {
		t.Fatalf("ListMemories: %v", err)
	}
	if len(byID) != 1 {
		t.Fatalf("memories by project ID = %d, want 1", len(byID))
	}
}

// Reading a store that was never written answers empty and creates nothing, not even its
// directory: the dashboard and the MCP server only read, and the dashboard is read-only (#1358).
func TestReadingAMissingStoreCreatesNothing(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "endpoint")
	store := Open(filepath.Join(dir, "memory.db"))

	status, err := store.Status()
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if status.Evaluations != 0 || status.Candidates != 0 || status.ApprovedMemories != 0 || status.SizeBytes != 0 {
		t.Fatalf("Status of a missing store = %#v, want zero counts", status)
	}
	if status.Path != store.Path() || status.SchemaVersion != asymptoteobserve.LearningSchemaVersion {
		t.Fatalf("Status of a missing store = %#v, want its path and schema version", status)
	}
	query := Query{ProjectPath: t.TempDir(), Q: "anything"}
	if got, err := store.ListEvaluations(query); err != nil || len(got) != 0 {
		t.Fatalf("ListEvaluations = %v, %v", got, err)
	}
	if got, err := store.ListCandidates(query); err != nil || len(got) != 0 {
		t.Fatalf("ListCandidates = %v, %v", got, err)
	}
	if got, err := store.ListMemories(query); err != nil || len(got) != 0 {
		t.Fatalf("ListMemories = %v, %v", got, err)
	}
	if _, ok, err := store.GetEvaluation("eval-1"); err != nil || ok {
		t.Fatalf("GetEvaluation = %v, %v", ok, err)
	}
	if _, ok, err := store.GetCandidate("candidate-1"); err != nil || ok {
		t.Fatalf("GetCandidate = %v, %v", ok, err)
	}
	if _, ok, err := store.GetMemory("memory-1"); err != nil || ok {
		t.Fatalf("GetMemory = %v, %v", ok, err)
	}
	if got, err := store.KnownProjects(); err != nil || len(got) != 0 {
		t.Fatalf("KnownProjects = %v, %v", got, err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("reading a missing store created %s (stat err = %v)", dir, err)
	}
}

// The store holds what was distilled from session traces, so the first write creates it 0600, as
// the trace history is, whatever the umask (#1358).
func TestStoreIsCreatedPrivate(t *testing.T) {
	testenv.RequirePOSIXFileModes(t)
	path := filepath.Join(t.TempDir(), "endpoint", "memory.db")
	store := Open(path)
	if err := store.PutEvaluation(asymptoteobserve.LearningEvaluationV1{
		ID:      "eval-1",
		Status:  asymptoteobserve.LearningEvaluationStatusCompleted,
		Project: asymptoteobserve.LearningProjectV1{ID: "project-1"},
	}); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{path, path + "-wal", path + "-shm"} {
		info, err := os.Stat(name)
		if os.IsNotExist(err) && name != path {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != 0o600 {
			t.Errorf("%s mode = %o, want 600", filepath.Base(name), got)
		}
	}
	if _, ok, err := store.GetEvaluation("eval-1"); err != nil || !ok {
		t.Fatalf("GetEvaluation after write = %v, %v", ok, err)
	}
}

func TestListsReturnEmptySlicesNotNil(t *testing.T) {
	path := filepath.Join(t.TempDir(), "memory.db")
	store := Open(path)
	query := Query{ProjectID: "project-1"}
	check := func(when string) {
		t.Helper()
		evals, err := store.ListEvaluations(query)
		if err != nil || evals == nil || len(evals) != 0 {
			t.Fatalf("%s: ListEvaluations = %#v, %v; want empty non-nil slice", when, evals, err)
		}
		candidates, err := store.ListCandidates(query)
		if err != nil || candidates == nil || len(candidates) != 0 {
			t.Fatalf("%s: ListCandidates = %#v, %v; want empty non-nil slice", when, candidates, err)
		}
		memories, err := store.ListMemories(query)
		if err != nil || memories == nil || len(memories) != 0 {
			t.Fatalf("%s: ListMemories = %#v, %v; want empty non-nil slice", when, memories, err)
		}
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("memory.db should not exist yet: %v", err)
	}
	check("missing store")

	project := asymptoteobserve.LearningProjectV1{ID: "project-1", Path: "/repo"}
	if err := store.PutEvaluation(asymptoteobserve.LearningEvaluationV1{ID: "eval-1", Project: project, Trace: asymptoteobserve.LearningTraceRefV1{ID: "trace-1", Title: "Fixed test flake"}}); err != nil {
		t.Fatalf("PutEvaluation: %v", err)
	}
	if err := store.PutCandidate(asymptoteobserve.LearningCandidateV1{ID: "cand-1", Project: project, Title: "Lesson", Body: "Body", Kind: asymptoteobserve.LearningMemoryKindGotcha}); err != nil {
		t.Fatalf("PutCandidate: %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("memory.db should exist now: %v", err)
	}
	query.Q = "no record mentions this"
	check("existing store, no match")
}

func TestStoreGetEvaluationByTrace(t *testing.T) {
	path := filepath.Join(t.TempDir(), "memory.db")
	store := Open(path)

	if _, ok, err := store.GetEvaluationByTrace("project-1", "trace-1", "sha256:rubric-1"); err != nil || ok {
		t.Fatalf("missing store: ok=%v err=%v", ok, err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("GetEvaluationByTrace created missing store: stat err=%v", err)
	}

	eval := asymptoteobserve.LearningEvaluationV1{
		Status:     asymptoteobserve.LearningEvaluationStatusCompleted,
		Project:    asymptoteobserve.LearningProjectV1{ID: "project-1", Path: "/repo"},
		RubricHash: "sha256:rubric-1",
		Evaluator:  "jev",
		Trace:      asymptoteobserve.LearningTraceRefV1{ID: "trace-1", Title: "Fixed test flake"},
		Score:      0.85,
	}
	if err := store.PutEvaluation(eval); err != nil {
		t.Fatalf("PutEvaluation: %v", err)
	}

	got, ok, err := store.GetEvaluationByTrace("project-1", "trace-1", "sha256:rubric-1")
	if err != nil || !ok {
		t.Fatalf("GetEvaluationByTrace exact match: ok=%v err=%v", ok, err)
	}
	if got.Status != asymptoteobserve.LearningEvaluationStatusCompleted || got.Trace.ID != "trace-1" || got.Score != 0.85 {
		t.Fatalf("GetEvaluationByTrace = %#v", got)
	}

	for _, tc := range []struct {
		name, projectID, traceID, rubricHash string
	}{
		{"other project", "project-2", "trace-1", "sha256:rubric-1"},
		{"other trace", "project-1", "trace-2", "sha256:rubric-1"},
		{"other rubric", "project-1", "trace-1", "sha256:rubric-2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, ok, err := store.GetEvaluationByTrace(tc.projectID, tc.traceID, tc.rubricHash); err != nil || ok {
				t.Fatalf("GetEvaluationByTrace(%s): ok=%v err=%v, want false, nil", tc.name, ok, err)
			}
		})
	}
}

func TestStorePutEvaluationAndCandidateRollback(t *testing.T) {
	path := filepath.Join(t.TempDir(), "memory.db")
	store := Open(path)
	project := asymptoteobserve.LearningProjectV1{ID: "project-1", Path: "/repo"}

	// Seed schema so we can attach a candidate-insert fault trigger.
	if err := store.PutEvaluation(asymptoteobserve.LearningEvaluationV1{
		Status:     asymptoteobserve.LearningEvaluationStatusFailed,
		Project:    project,
		RubricHash: "sha256:rubric-1",
		Evaluator:  "jev",
		Trace:      asymptoteobserve.LearningTraceRefV1{ID: "trace-1"},
	}); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", store.dsn())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TRIGGER fail_candidate_insert BEFORE INSERT ON candidates BEGIN SELECT RAISE(ABORT, 'candidate write fault'); END`); err != nil {
		t.Fatal(err)
	}

	eval := asymptoteobserve.LearningEvaluationV1{
		Status:     asymptoteobserve.LearningEvaluationStatusCompleted,
		Project:    project,
		RubricHash: "sha256:rubric-1",
		Evaluator:  "jev",
		Trace:      asymptoteobserve.LearningTraceRefV1{ID: "trace-1", Title: "Fixed test flake"},
		Score:      0.85,
	}
	candidate := asymptoteobserve.LearningCandidateV1{
		State:   asymptoteobserve.LearningCandidateStateCandidate,
		Kind:    asymptoteobserve.LearningMemoryKindDebuggingPattern,
		Title:   "Lesson",
		Body:    "Body",
		Project: project,
	}
	if _, _, err := store.PutEvaluationAndCandidate(eval, &candidate); err == nil || !strings.Contains(err.Error(), "candidate write fault") {
		t.Fatalf("PutEvaluationAndCandidate error = %v, want candidate write fault", err)
	}
	got, ok, err := store.GetEvaluationByTrace(project.ID, "trace-1", "sha256:rubric-1")
	if err != nil || !ok {
		t.Fatalf("GetEvaluationByTrace after rollback: ok=%v err=%v", ok, err)
	}
	if got.Status != asymptoteobserve.LearningEvaluationStatusFailed {
		t.Fatalf("evaluation status after rollback = %q, want failed (completed write should have rolled back)", got.Status)
	}

	if _, err := db.Exec(`DROP TRIGGER fail_candidate_insert`); err != nil {
		t.Fatal(err)
	}
	stored, hasCandidate, err := store.PutEvaluationAndCandidate(eval, &candidate)
	if err != nil || !hasCandidate || stored.ID == "" {
		t.Fatalf("PutEvaluationAndCandidate retry = (%#v, %v, %v)", stored, hasCandidate, err)
	}
	got, ok, err = store.GetEvaluationByTrace(project.ID, "trace-1", "sha256:rubric-1")
	if err != nil || !ok || got.Status != asymptoteobserve.LearningEvaluationStatusCompleted {
		t.Fatalf("GetEvaluationByTrace after retry: got=%#v ok=%v err=%v", got, ok, err)
	}
}
