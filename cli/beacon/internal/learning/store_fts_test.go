package learning

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

func TestSQLiteDriverIncludesFTS5(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE VIRTUAL TABLE fts_available USING fts5(text)`); err != nil {
		t.Fatalf("modernc.org/sqlite does not provide FTS5: %v", err)
	}
}

func TestMemorySearchUsesAnyTermAndBM25WithNewestAsTieBreak(t *testing.T) {
	store := Open(filepath.Join(t.TempDir(), "memory.db"))
	project := asymptoteobserve.LearningProjectV1{ID: "project"}
	put := func(id, title, body, updated string) {
		t.Helper()
		if err := store.PutMemory(asymptoteobserve.LearningMemoryV1{
			ID: id, CandidateID: "candidate-" + id, Project: project,
			Kind: asymptoteobserve.LearningMemoryKindDebuggingPattern, Title: title, Body: body,
		}); err != nil {
			t.Fatal(err)
		}
		setMemoryUpdatedAt(t, store, id, updated)
	}
	put("relevant-older", "Fix the flaky dashboard e2e test", "Stabilize the dashboard fixture before rerunning the e2e test.", "2026-01-01T00:00:00Z")
	put("relevant-newer", "Fix the flaky dashboard e2e test", "Stabilize the dashboard fixture before rerunning the e2e test.", "2026-01-02T00:00:00Z")
	put("newest-weak", "Dashboard colors", "Update the newest dashboard theme.", "2026-01-03T00:00:00Z")

	memories, err := store.ListMemories(Query{ProjectID: "project", Q: "fix the flaky dashboard e2e test"})
	if err != nil {
		t.Fatal(err)
	}
	got := memoryIDs(memories)
	if len(got) < 2 || !slices.Equal(got[:2], []string{"relevant-newer", "relevant-older"}) {
		t.Fatalf("ranked IDs = %v, want the equally relevant memories newest first", got)
	}
	if slices.Index(got, "newest-weak") < 2 {
		t.Fatalf("weak newest result outranked stronger matches: %v", got)
	}

	all, err := store.ListMemories(Query{ProjectID: "project", Q: "flaky absent", Match: MatchAll})
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 0 {
		t.Fatalf("legacy all-term search = %v, want no match", memoryIDs(all))
	}
}

func TestMemorySearchQuotesUserTermsAsData(t *testing.T) {
	store := Open(filepath.Join(t.TempDir(), "memory.db"))
	if err := store.PutMemory(asymptoteobserve.LearningMemoryV1{
		ID: "memory", CandidateID: "candidate", Project: asymptoteobserve.LearningProjectV1{ID: "project"},
		Kind: asymptoteobserve.LearningMemoryKindGotcha, Title: "Unicode café dashboard",
		Body: `Treat OR NEAR and * as ordinary user text; quoted "phrases" must be safe.`,
	}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, query string }{
		{"empty", ""},
		{"whitespace", "   "},
		{"quote", `"`},
		{"quoted phrase", `"quoted phrase"`},
		{"operator", "OR"},
		{"near syntax", "NEAR(foo bar)"},
		{"wildcard", "*"},
		{"unicode", "café"},
		{"punctuation", "dash-board/foo"},
		{"mixed syntax", "foo OR * NEAR \\\""},
		{"windows path", `C:\\work\\dashboard_test.go`},
		{"nul", "nul\x00term"},
		{"duplicates", strings.Repeat("duplicate ", 5000)},
		{"huge unicode term", strings.Repeat("界", 10000)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := store.ListMemories(Query{ProjectID: "project", Q: tc.query}); err != nil {
				t.Fatalf("query %q: %v (MATCH expression %q)", tc.query, err, ftsAnyExpression(tc.query))
			}
		})
	}
}

func TestMemorySearchKeepsIDPrefixWordPrefixAndPunctuationSubstring(t *testing.T) {
	store := Open(filepath.Join(t.TempDir(), "memory.db"))
	if err := store.PutMemory(asymptoteobserve.LearningMemoryV1{
		ID: "memory-123", CandidateID: "candidate", Project: asymptoteobserve.LearningProjectV1{ID: "project"},
		Kind: asymptoteobserve.LearningMemoryKindGotcha, Title: "Dashboard !!! recovery", Body: "Use the fixture.",
	}); err != nil {
		t.Fatal(err)
	}
	for _, query := range []string{"memory-123", "memory-", "dash", "!!!"} {
		got, err := store.ListMemories(Query{ProjectID: "project", Q: query})
		if err != nil || !slices.Equal(memoryIDs(got), []string{"memory-123"}) {
			t.Errorf("query %q = %v, %v", query, memoryIDs(got), err)
		}
	}
}

func TestMemorySearchBoostsIDWhenFTSAlsoMatches(t *testing.T) {
	store := Open(filepath.Join(t.TempDir(), "memory.db"))
	project := asymptoteobserve.LearningProjectV1{ID: "project"}
	for _, memory := range []asymptoteobserve.LearningMemoryV1{
		{
			ID: "dashboard", CandidateID: "candidate-dashboard", Project: project,
			Kind: asymptoteobserve.LearningMemoryKindGotcha, Title: "Dashboard recovery", Body: "Use the fixture.",
		},
		{
			ID: "other", CandidateID: "candidate-other", Project: project,
			Kind: asymptoteobserve.LearningMemoryKindGotcha, Title: "Dashboard dashboard dashboard", Body: "Dashboard dashboard.",
		},
	} {
		if err := store.PutMemory(memory); err != nil {
			t.Fatal(err)
		}
	}

	got, err := store.ListMemories(Query{ProjectID: "project", Q: "dashboard"})
	if err != nil {
		t.Fatal(err)
	}
	if ids := memoryIDs(got); len(ids) != 2 || ids[0] != "dashboard" {
		t.Fatalf("ranked IDs = %v, want exact ID match first", ids)
	}
}

func TestMemorySearchFindsInnerCJKWord(t *testing.T) {
	store := Open(filepath.Join(t.TempDir(), "memory.db"))
	if err := store.PutMemory(asymptoteobserve.LearningMemoryV1{
		ID: "memory-cjk", CandidateID: "candidate-cjk", Project: asymptoteobserve.LearningProjectV1{ID: "project"},
		Kind: asymptoteobserve.LearningMemoryKindGotcha, Title: "修复数据库迁移失败",
	}); err != nil {
		t.Fatal(err)
	}

	got, err := store.ListMemories(Query{ProjectID: "project", Q: "数据库"})
	if err != nil {
		t.Fatal(err)
	}
	if ids := memoryIDs(got); !slices.Equal(ids, []string{"memory-cjk"}) {
		t.Fatalf("IDs = %v, want CJK inner-word match", ids)
	}
}

func TestMemorySearchDoesNotBoostEveryIDForShortPrefix(t *testing.T) {
	store := Open(filepath.Join(t.TempDir(), "memory.db"))
	project := asymptoteobserve.LearningProjectV1{ID: "project"}
	for _, memory := range []asymptoteobserve.LearningMemoryV1{
		{ID: "memory_newer", CandidateID: "candidate-newer", Project: project, Kind: asymptoteobserve.LearningMemoryKindGotcha, Title: "Unrelated lesson"},
		{ID: "memory_ranked", CandidateID: "candidate-ranked", Project: project, Kind: asymptoteobserve.LearningMemoryKindGotcha, Title: "Memory recovery"},
	} {
		if err := store.PutMemory(memory); err != nil {
			t.Fatal(err)
		}
	}
	setMemoryUpdatedAt(t, store, "memory_newer", "2026-01-02T00:00:00Z")
	setMemoryUpdatedAt(t, store, "memory_ranked", "2026-01-01T00:00:00Z")

	got, err := store.ListMemories(Query{ProjectID: "project", Q: "mem"})
	if err != nil {
		t.Fatal(err)
	}
	if ids := memoryIDs(got); !slices.Equal(ids, []string{"memory_ranked"}) {
		t.Fatalf("IDs = %v, want only the title match and no generic generated-ID prefix matches", ids)
	}
}

func TestFTSAnyExpressionUsesPrefixesOnlyForThreeRunes(t *testing.T) {
	if got, want := ftsAnyExpression("a go cat 猫猫 猫猫猫"), `"a" OR "go" OR "cat"* OR "猫猫" OR "猫猫猫"*`; got != want {
		t.Fatalf("ftsAnyExpression = %q, want %q", got, want)
	}
}

func TestMemorySearchShortTermsAreExactTokens(t *testing.T) {
	store := Open(filepath.Join(t.TempDir(), "memory.db"))
	project := asymptoteobserve.LearningProjectV1{ID: "project"}
	for _, memory := range []asymptoteobserve.LearningMemoryV1{
		{ID: "exact-a", CandidateID: "candidate-a", Project: project, Kind: asymptoteobserve.LearningMemoryKindGotcha, Title: "A token"},
		{ID: "prefix-a", CandidateID: "candidate-alpha", Project: project, Kind: asymptoteobserve.LearningMemoryKindGotcha, Title: "Alpha token"},
		{ID: "exact-go", CandidateID: "candidate-go", Project: project, Kind: asymptoteobserve.LearningMemoryKindGotcha, Title: "Go token"},
		{ID: "prefix-go", CandidateID: "candidate-going", Project: project, Kind: asymptoteobserve.LearningMemoryKindGotcha, Title: "Going token"},
		{ID: "prefix-cat", CandidateID: "candidate-catalog", Project: project, Kind: asymptoteobserve.LearningMemoryKindGotcha, Title: "Catalog token"},
	} {
		if err := store.PutMemory(memory); err != nil {
			t.Fatal(err)
		}
	}

	for _, tc := range []struct {
		query string
		want  []string
	}{
		{query: "a", want: []string{"exact-a"}},
		{query: "go", want: []string{"exact-go"}},
		{query: "cat", want: []string{"prefix-cat"}},
	} {
		t.Run(tc.query, func(t *testing.T) {
			got, err := store.ListMemories(Query{ProjectID: "project", Q: tc.query})
			if err != nil {
				t.Fatal(err)
			}
			if ids := memoryIDs(got); !slices.Equal(ids, tc.want) {
				t.Fatalf("IDs = %v, want %v", ids, tc.want)
			}
		})
	}
}

func TestMemoryFTSStaysInStepAndExcludesInactiveMemory(t *testing.T) {
	store := Open(filepath.Join(t.TempDir(), "memory.db"))
	memory := asymptoteobserve.LearningMemoryV1{
		ID: "memory", CandidateID: "candidate", Project: asymptoteobserve.LearningProjectV1{ID: "project"},
		Kind: asymptoteobserve.LearningMemoryKindGotcha, Title: "oldneedle", Body: "old body",
	}
	if err := store.PutMemory(memory); err != nil {
		t.Fatal(err)
	}
	memory.Title, memory.Body, memory.Applicability, memory.Kind, memory.Tags =
		"newneedle", "replacement body", "when migrating sqlite", asymptoteobserve.LearningMemoryKindWorkflow, []string{"migration"}
	if err := store.PutMemory(memory); err != nil {
		t.Fatal(err)
	}
	for query, want := range map[string]bool{"oldneedle": false, "newneedle": true, "replacement": true, "migrating": true, "workflow": true, "migration": true} {
		got, err := store.ListMemories(Query{ProjectID: "project", Q: query})
		if err != nil {
			t.Fatal(err)
		}
		if (len(got) == 1) != want {
			t.Errorf("query %q returned %v, want match=%v", query, memoryIDs(got), want)
		}
	}
	if _, err := RetireMemory(store, memory.ID, "obsolete"); err != nil {
		t.Fatal(err)
	}
	if got, err := store.ListMemories(Query{ProjectID: "project", Q: "newneedle"}); err != nil || len(got) != 0 {
		t.Fatalf("retired search = %v, %v", memoryIDs(got), err)
	}

	replacement := asymptoteobserve.LearningMemoryV1{
		ID: "replacement", CandidateID: "replacement-candidate", Project: memory.Project,
		Kind: asymptoteobserve.LearningMemoryKindWorkflow, Title: "Current replacement", Body: "currentneedle",
	}
	if err := store.PutMemory(replacement); err != nil {
		t.Fatal(err)
	}
	candidate := asymptoteobserve.LearningCandidateV1{
		ID: "approved-candidate", Project: memory.Project, State: asymptoteobserve.LearningCandidateStateCandidate,
		Kind: asymptoteobserve.LearningMemoryKindGotcha, Title: "Superseded lesson", Body: "supersededneedle",
	}
	if err := store.PutCandidate(candidate); err != nil {
		t.Fatal(err)
	}
	approved, approvedMemory, err := ApproveCandidate(store, candidate.ID, "reviewed")
	if err != nil || approved.MemoryID == "" {
		t.Fatalf("approve = %#v, %v", approved, err)
	}
	if got, err := store.ListMemories(Query{ProjectID: "project", Q: "supersededneedle"}); err != nil || !slices.Equal(memoryIDs(got), []string{approvedMemory.ID}) {
		t.Fatalf("approved search = %v, %v", memoryIDs(got), err)
	}
	if _, err := SupersedeCandidate(store, candidate.ID, replacement.ID, "replaced"); err != nil {
		t.Fatal(err)
	}
	if got, err := store.ListMemories(Query{ProjectID: "project", Q: "supersededneedle"}); err != nil || len(got) != 0 {
		t.Fatalf("superseded search = %v, %v", memoryIDs(got), err)
	}

	if _, err := store.ListMemories(Query{ProjectID: "project", Q: "current", Match: "sometimes"}); err == nil {
		t.Fatal("invalid match mode succeeded")
	}
}

func TestOldStoreSearchIsReadOnlyUntilFirstWriteMigratesFTS(t *testing.T) {
	path := filepath.Join(t.TempDir(), "memory.db")
	createSchemaTwoStore(t, path)
	// A table left behind without the v3 version marker is not a completed migration.
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE VIRTUAL TABLE memory_fts USING fts5(memory_id UNINDEXED, project_id UNINDEXED, title, body, applicability, kind, tags)`); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	store := Open(path)
	got, err := store.ListMemories(Query{ProjectID: "project", Q: "dashboard e2e"})
	if err != nil || !slices.Equal(memoryIDs(got), []string{"memory-old"}) {
		t.Fatalf("old-store fallback = %v, %v", memoryIDs(got), err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(before, after) {
		t.Fatal("read changed the old memory store")
	}
	assertSchemaVersionAndFTS(t, path, 2, true)

	if err := store.PutEvaluation(asymptoteobserve.LearningEvaluationV1{
		ID: "evaluation", Project: asymptoteobserve.LearningProjectV1{ID: "project"},
	}); err != nil {
		t.Fatal(err)
	}
	assertSchemaVersionAndFTS(t, path, storeSchemaVersion, true)
	got, err = store.ListMemories(Query{ProjectID: "project", Q: "dashboard absent"})
	if err != nil || !slices.Equal(memoryIDs(got), []string{"memory-old"}) {
		t.Fatalf("migrated any-term search = %v, %v", memoryIDs(got), err)
	}
}

func TestMemoryFTSMigrationDoesNotRepeat(t *testing.T) {
	path := filepath.Join(t.TempDir(), "memory.db")
	createSchemaTwoStore(t, path)
	store := Open(path)
	if err := store.PutEvaluation(asymptoteobserve.LearningEvaluationV1{
		ID: "evaluation-one", Project: asymptoteobserve.LearningProjectV1{ID: "project"},
		Trace: asymptoteobserve.LearningTraceRefV1{ID: "trace-one"}, RubricHash: "rubric",
	}); err != nil {
		t.Fatal(err)
	}
	assertSchemaVersionAndFTS(t, path, storeSchemaVersion, true)
	assertMemoryFTSMarker(t, path)

	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO memory_fts(memory_id, project_id, title) VALUES ('migration-sentinel', 'project', 'sentinel')`); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	if err := Open(path).PutEvaluation(asymptoteobserve.LearningEvaluationV1{
		ID: "evaluation-two", Project: asymptoteobserve.LearningProjectV1{ID: "project"},
		Trace: asymptoteobserve.LearningTraceRefV1{ID: "trace-two"}, RubricHash: "rubric",
	}); err != nil {
		t.Fatalf("reopen migrated store: %v", err)
	}
	assertSchemaVersionAndFTS(t, path, storeSchemaVersion, true)
	assertMemoryFTSMarker(t, path)
	db, err = sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var sentinels int
	if err := db.QueryRow(`SELECT count(*) FROM memory_fts WHERE memory_id = 'migration-sentinel'`).Scan(&sentinels); err != nil {
		t.Fatal(err)
	}
	if sentinels != 1 {
		t.Fatal("reopening repeated the destructive FTS backfill")
	}
}

func TestMemoryFTSMigrationIsAtomicAndConcurrent(t *testing.T) {
	t.Run("failure rolls back index and version", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "memory.db")
		createSchemaTwoStore(t, path)
		db, err := sql.Open("sqlite", path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`UPDATE memories SET memory_json = '{'`); err != nil {
			t.Fatal(err)
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
		err = Open(path).PutEvaluation(asymptoteobserve.LearningEvaluationV1{ID: "evaluation", Project: asymptoteobserve.LearningProjectV1{ID: "project"}})
		if err == nil {
			t.Fatal("migration with malformed memory JSON succeeded")
		}
		assertSchemaVersionAndFTS(t, path, 2, false)
	})

	t.Run("concurrent writers backfill once", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "memory.db")
		createSchemaTwoStore(t, path)
		const writers = 8
		var start sync.WaitGroup
		start.Add(1)
		errs := make(chan error, writers)
		for i := 0; i < writers; i++ {
			go func(i int) {
				start.Wait()
				errs <- Open(path).PutEvaluation(asymptoteobserve.LearningEvaluationV1{
					ID: fmt.Sprintf("evaluation-%d", i), Project: asymptoteobserve.LearningProjectV1{ID: "project"},
					Trace: asymptoteobserve.LearningTraceRefV1{ID: fmt.Sprintf("trace-%d", i)}, RubricHash: "rubric",
				})
			}(i)
		}
		start.Done()
		// Every writer finishes before the test can fail: a failure returning early removed the
		// store's directory under writers still mapping its WAL index, which crashed the run.
		var failed error
		for i := 0; i < writers; i++ {
			if err := <-errs; err != nil && failed == nil {
				failed = err
			}
		}
		if failed != nil {
			t.Fatalf("concurrent writer: %v", failed)
		}
		assertSchemaVersionAndFTS(t, path, storeSchemaVersion, true)
		db, err := sql.Open("sqlite", path)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		var rows, distinct, memoryRowID, ftsRowID int
		if err := db.QueryRow(`SELECT count(*), count(DISTINCT memory_id), min(rowid) FROM memory_fts`).Scan(&rows, &distinct, &ftsRowID); err != nil {
			t.Fatal(err)
		}
		if err := db.QueryRow(`SELECT rowid FROM memories WHERE id = 'memory-old'`).Scan(&memoryRowID); err != nil {
			t.Fatal(err)
		}
		if rows != 1 || distinct != 1 || ftsRowID != memoryRowID {
			t.Fatalf("FTS rows=%d distinct=%d rowid=%d, memory rowid=%d", rows, distinct, ftsRowID, memoryRowID)
		}
	})
}

func TestMemoryFTSSQLUsesSearchConstantsAndRowIDs(t *testing.T) {
	if defaultTaskApplicability != "When a future agent works on a similar task in this project." ||
		defaultWorkflowApplicability != "When a future agent in this project hits a similar workflow, regardless of harness." ||
		beaconTag != "beacon" {
		t.Fatalf("search defaults changed: task=%q workflow=%q tag=%q", defaultTaskApplicability, defaultWorkflowApplicability, beaconTag)
	}
	sql := strings.Join(memoryFTSStatements(), "\n")
	for name, value := range map[string]string{
		"task applicability":     defaultTaskApplicability,
		"workflow applicability": defaultWorkflowApplicability,
		"beacon tag":             beaconTag,
	} {
		if !strings.Contains(sql, sqlString(value)) {
			t.Errorf("generated FTS SQL does not contain %s constant %q", name, value)
		}
	}
	if !strings.Contains(sql, "WHERE rowid = old.rowid") || strings.Contains(sql, "WHERE memory_id = old.id") {
		t.Fatalf("FTS trigger is not rowid-keyed:\n%s", sql)
	}
}

func TestZeroByteStoreReadsAsEmpty(t *testing.T) {
	path := filepath.Join(t.TempDir(), "memory.db")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	store := Open(path)
	memories, err := store.ListMemories(Query{Q: "dashboard"})
	if err != nil || len(memories) != 0 {
		t.Fatalf("ListMemories = %v, %v", memories, err)
	}
	if status, err := store.Status(); err != nil || status.ApprovedMemories != 0 {
		t.Fatalf("Status = %#v, %v", status, err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Size() != 0 {
		t.Fatalf("read changed zero-byte store: size=%d err=%v", info.Size(), err)
	}
}

func TestReadRejectsANewerStoreWithoutChangingIt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "memory.db")
	createSchemaTwoStore(t, path)
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`PRAGMA user_version = 99`); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path).ListMemories(Query{}); err == nil {
		t.Fatal("read of a newer memory store succeeded")
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(before, after) {
		t.Fatal("rejected read changed the newer memory store")
	}
}

func createSchemaTwoStore(t *testing.T, path string) {
	t.Helper()
	memory := asymptoteobserve.LearningMemoryV1{
		ID: "memory-old", CandidateID: "candidate-old", Project: asymptoteobserve.LearningProjectV1{ID: "project"},
		Kind: asymptoteobserve.LearningMemoryKindDebuggingPattern, Title: "Dashboard e2e recovery", Body: "Stabilize the fixture.",
	}
	rawMemory, err := json.Marshal(memory)
	if err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, stmt := range []string{
		`CREATE TABLE evaluations (id TEXT PRIMARY KEY, project_id TEXT NOT NULL, trace_id TEXT NOT NULL, status TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL, rubric_hash TEXT NOT NULL, evaluator TEXT NOT NULL, evaluation_json TEXT NOT NULL)`,
		`CREATE TABLE candidates (id TEXT PRIMARY KEY, project_id TEXT NOT NULL, state TEXT NOT NULL, kind TEXT NOT NULL, title TEXT NOT NULL, source_evaluation_id TEXT, memory_id TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL, candidate_json TEXT NOT NULL)`,
		`CREATE TABLE memories (id TEXT PRIMARY KEY, candidate_id TEXT NOT NULL, project_id TEXT NOT NULL, kind TEXT NOT NULL, title TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL, superseded_by TEXT, retired_at TEXT, memory_json TEXT NOT NULL)`,
		`PRAGMA user_version = 2`,
	} {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec(`INSERT INTO memories VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		memory.ID, memory.CandidateID, memory.Project.ID, memory.Kind, memory.Title,
		time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).Format(time.RFC3339),
		time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).Format(time.RFC3339), "", "", string(rawMemory)); err != nil {
		t.Fatal(err)
	}
}

func assertSchemaVersionAndFTS(t *testing.T, path string, wantVersion int, wantFTS bool) {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var version, count int
	if err := db.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'memory_fts'`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if version != wantVersion || (count == 1) != wantFTS {
		t.Fatalf("schema version=%d fts=%v, want version=%d fts=%v", version, count == 1, wantVersion, wantFTS)
	}
}

func assertMemoryFTSMarker(t *testing.T, path string) {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var count int
	if err := db.QueryRow(`SELECT count(*) FROM sqlite_master WHERE
		(type = 'table' AND name = 'memory_fts') OR
		(type = 'trigger' AND name IN ('memories_fts_insert', 'memories_fts_delete', 'memories_fts_update'))`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 4 {
		t.Fatalf("FTS migration marker has %d objects, want table and three triggers", count)
	}
}

func memoryIDs(memories []asymptoteobserve.LearningMemoryV1) []string {
	ids := make([]string, 0, len(memories))
	for _, memory := range memories {
		ids = append(ids, memory.ID)
	}
	return ids
}
