package cmd

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	_ "modernc.org/sqlite"
)

func writeCrushCLIFixture(t *testing.T) (projectsFile, dataDir string) {
	t.Helper()
	tmp := t.TempDir()
	proj := filepath.Join(tmp, "repo")
	dataDir = filepath.Join(proj, ".crush")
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
	if _, err := db.Exec(`INSERT INTO sessions (id, title, prompt_tokens, completion_tokens, cost, created_at, updated_at) VALUES ('cli-s1', 'CLI test', 50, 25, 0.002, ?, ?)`, ts, ts+5); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO messages (id, session_id, role, parts, created_at, updated_at, finished_at) VALUES ('m1', 'cli-s1', 'user', '[{"type":"text","data":{"text":"hello crush"}}]', ?, ?, ?)`, ts+1, ts+1, ts+1); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO messages (id, session_id, role, parts, created_at, updated_at, finished_at) VALUES ('m2', 'cli-s1', 'assistant', '[{"type":"text","data":{"text":"hi there"}}]', ?, ?, ?)`, ts+2, ts+2, ts+2); err != nil {
		t.Fatal(err)
	}

	projectsFile = filepath.Join(tmp, "projects.json")
	idx, err := json.Marshal(map[string]any{
		"projects": []map[string]string{{"path": proj, "data_dir": ".crush"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(projectsFile, idx, 0o600); err != nil {
		t.Fatal(err)
	}
	return projectsFile, dataDir
}

func TestEndpointCrushSyncPrintWritesNothing(t *testing.T) {
	_, dataDir := writeCrushCLIFixture(t)
	tmp := t.TempDir()
	logPath := filepath.Join(tmp, "runtime.jsonl")
	statePath := filepath.Join(tmp, "state.json")

	// Reset package-level flags after test.
	prevOpts := endpointCrushOpts
	t.Cleanup(func() { endpointCrushOpts = prevOpts })

	var out bytes.Buffer
	endpointCrushSyncCmd.SetOut(&out)
	endpointCrushSyncCmd.SetErr(&out)
	endpointCrushOpts.projectsFile = ""
	endpointCrushOpts.dataDir = dataDir
	endpointCrushOpts.logPath = logPath
	endpointCrushOpts.statePath = statePath
	endpointCrushOpts.print = true
	endpointCrushOpts.watch = false

	if err := runEndpointCrushSync(endpointCrushSyncCmd, nil); err != nil {
		t.Fatalf("runEndpointCrushSync --print: %v", err)
	}
	if !strings.Contains(out.String(), `"prompt.submitted"`) || !strings.Contains(out.String(), `"agent.message"`) {
		t.Fatalf("expected JSONL events on stdout, got:\n%s", out.String())
	}
	if _, err := os.Stat(logPath); !os.IsNotExist(err) {
		t.Fatalf("--print must not create log file %s", logPath)
	}
	if _, err := os.Stat(statePath); !os.IsNotExist(err) {
		t.Fatalf("--print must not create state file %s", statePath)
	}
}

func TestEndpointCrushSyncAndStatusJSON(t *testing.T) {
	projectsFile, _ := writeCrushCLIFixture(t)
	tmp := t.TempDir()
	logPath := filepath.Join(tmp, "runtime.jsonl")
	statePath := filepath.Join(tmp, "state.json")

	prevOpts := endpointCrushOpts
	prevJSON := endpointOpts.jsonOutput
	t.Cleanup(func() {
		endpointCrushOpts = prevOpts
		endpointOpts.jsonOutput = prevJSON
	})

	var syncOut bytes.Buffer
	endpointCrushSyncCmd.SetOut(&syncOut)
	endpointCrushSyncCmd.SetErr(&syncOut)
	endpointCrushOpts.projectsFile = projectsFile
	endpointCrushOpts.dataDir = ""
	endpointCrushOpts.logPath = logPath
	endpointCrushOpts.statePath = statePath
	endpointCrushOpts.print = false
	endpointCrushOpts.watch = false
	endpointOpts.jsonOutput = false

	if err := runEndpointCrushSync(endpointCrushSyncCmd, nil); err != nil {
		t.Fatalf("runEndpointCrushSync: %v", err)
	}
	if !strings.Contains(syncOut.String(), "crush sync: 1 sessions, 1 changed") {
		t.Fatalf("unexpected sync output: %s", syncOut.String())
	}

	var statusOut bytes.Buffer
	endpointCrushStatusCmd.SetOut(&statusOut)
	endpointCrushStatusCmd.SetErr(&statusOut)
	endpointOpts.jsonOutput = true

	if err := runEndpointCrushStatus(endpointCrushStatusCmd, nil); err != nil {
		t.Fatalf("runEndpointCrushStatus --json: %v", err)
	}
	var report crushStatusReport
	if err := json.Unmarshal(statusOut.Bytes(), &report); err != nil {
		t.Fatalf("unmarshal status JSON: %v (raw=%s)", err, statusOut.String())
	}
	if report.Databases != 1 || len(report.Sessions) != 1 {
		t.Fatalf("unexpected report: %+v", report)
	}
	if !report.Sessions[0].Collected || report.Sessions[0].SessionID != "cli-s1" {
		t.Fatalf("expected cli-s1 collected=true, got %+v", report.Sessions[0])
	}
}
