package handoff

import (
	"database/sql"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"

	_ "modernc.org/sqlite"
)

func crushFixture(t *testing.T) (StoreDirs, string, string) {
	t.Helper()
	testenv.SetHome(t, t.TempDir())
	isolateRuntimeEnv(t)

	root := t.TempDir()
	projectDir := filepath.Join(root, "repo")
	dataDir := filepath.Join(projectDir, ".crush")
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(dataDir, "crush.db")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	ddl := `
	CREATE TABLE sessions (
		id TEXT PRIMARY KEY,
		parent_session_id TEXT,
		title TEXT,
		prompt_tokens INTEGER DEFAULT 0,
		completion_tokens INTEGER DEFAULT 0,
		cost REAL DEFAULT 0,
		created_at INTEGER NOT NULL,
		updated_at INTEGER NOT NULL,
		summary_message_id TEXT
	);
	CREATE TABLE messages (
		id TEXT PRIMARY KEY,
		session_id TEXT NOT NULL,
		role TEXT NOT NULL,
		parts TEXT NOT NULL DEFAULT '[]',
		model TEXT,
		provider TEXT,
		model_name TEXT,
		created_at INTEGER NOT NULL,
		updated_at INTEGER NOT NULL,
		finished_at INTEGER,
		is_summary_message INTEGER DEFAULT 0
	);`
	if _, err := db.Exec(ddl); err != nil {
		t.Fatal(err)
	}

	ts := int64(1765000000)
	if _, err := db.Exec(`INSERT INTO sessions (id, title, created_at, updated_at) VALUES ('crush-main', 'Fix auth middleware', ?, ?)`, ts, ts+20); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO sessions (id, parent_session_id, title, created_at, updated_at) VALUES ('crush-sub', 'crush-main', 'Subagent search', ?, ?)`, ts+5, ts+10); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO messages (id, session_id, role, parts, created_at, updated_at, finished_at) VALUES ('m1', 'crush-main', 'user', '[{"type":"text","data":{"text":"fix auth"}}]', ?, ?, ?)`, ts+1, ts+1, ts+1); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO messages (id, session_id, role, parts, created_at, updated_at, finished_at) VALUES ('m2', 'crush-main', 'assistant', '[{"type":"text","data":{"text":"Updated middleware."}}]', ?, ?, ?)`, ts+2, ts+2, ts+2); err != nil {
		t.Fatal(err)
	}

	projectsFile := filepath.Join(root, "projects.json")
	writeFixture(t, projectsFile, `{"projects":[{"path":`+quoteJSON(projectDir)+`,"data_dir":".crush"}]}`)

	return StoreDirs{HarnessCrush: projectsFile}, projectDir, dbPath
}

func quoteJSON(s string) string {
	b := []byte(s)
	out := `"`
	for _, c := range b {
		if c == '\\' || c == '"' {
			out += `\`
		}
		out += string(c)
	}
	return out + `"`
}

func TestListAndEventsReadCrushSessions(t *testing.T) {
	dirs, projectDir, dbPath := crushFixture(t)
	mainSession := Session{
		Harness:    HarnessCrush,
		ID:         "crush-main",
		Title:      "Fix auth middleware",
		Directory:  projectDir,
		SourcePath: dbPath,
		UpdatedAt:  time.Unix(1765000020, 0).UTC(),
	}
	subSession := Session{
		Harness:    HarnessCrush,
		ID:         "crush-sub",
		Title:      "Subagent search",
		Directory:  projectDir,
		SourcePath: dbPath,
		UpdatedAt:  time.Unix(1765000010, 0).UTC(),
		Subagent:   true,
		ParentID:   "crush-main",
	}

	// Default List hides subagent sessions.
	sessions, err := List(DefaultSources(dirs), Filter{Harness: HarnessCrush})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if !reflect.DeepEqual(sessions, []Session{mainSession}) {
		t.Fatalf("default sessions = %+v\nwant %+v", sessions, []Session{mainSession})
	}

	// IncludeSubagents surfaces both parent and child sessions.
	allSessions, err := List(DefaultSources(dirs), Filter{Harness: HarnessCrush, IncludeSubagents: true})
	if err != nil {
		t.Fatalf("List(IncludeSubagents): %v", err)
	}
	if !reflect.DeepEqual(allSessions, []Session{mainSession, subSession}) {
		t.Fatalf("allSessions = %+v\nwant %+v", allSessions, []Session{mainSession, subSession})
	}

	src := &crushSource{dir: dirs[HarnessCrush]}
	events, err := src.Events(sessions[0])
	if err != nil {
		t.Fatalf("Events: %v", err)
	}
	if len(events) != 3 {
		t.Fatalf("len(events) = %d, want 3 (session.started, prompt.submitted, agent.message)", len(events))
	}
}

func TestCrushResumeCommand(t *testing.T) {
	rt, ok := LookupRuntime(HarnessCrush)
	if !ok || rt.Command == nil {
		t.Fatalf("Crush runtime not registered with Command")
	}
	if !rt.Command.ResumesInSessionDir {
		t.Fatalf("expected ResumesInSessionDir=true for Crush")
	}
	if rt.Command.NewSession != nil {
		t.Fatalf("expected NewSession=nil for Crush (crush run is non-interactive)")
	}
	args, ok := rt.Command.Resume(Session{Harness: HarnessCrush, ID: "crush-main"})
	if !ok || !reflect.DeepEqual(args, []string{"--normal", "--session", "crush-main"}) {
		t.Fatalf("Resume(top-level) = %v, %v", args, ok)
	}
	if _, ok := rt.Command.Resume(Session{Harness: HarnessCrush, ID: "crush-sub", Subagent: true}); ok {
		t.Fatalf("expected subagent session not to reopen natively")
	}
	for _, envVar := range []string{"CRUSH_GLOBAL_CONFIG", "CRUSH_GLOBAL_DATA"} {
		if !slices.Contains(carriedEnvNames, envVar) {
			t.Fatalf("carriedEnvNames missing %s for detached Crush handoffs", envVar)
		}
	}
}
