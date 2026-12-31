package crushsession

import (
	"bufio"
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/writer"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionfs"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionsync"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"

	_ "modernc.org/sqlite"
)

func createTestCrushDB(t *testing.T, dbPath string) *sql.DB {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o755); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ddl := `
	CREATE TABLE sessions (
		id TEXT PRIMARY KEY,
		parent_session_id TEXT,
		title TEXT,
		message_count INTEGER DEFAULT 0,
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
	return db
}

func writeProjectsJSON(t *testing.T, path string, entries []projectEntry) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(projectsIndex{Projects: entries})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func collectEvents(t *testing.T, opts CollectOptions) (SummaryResult, []schema.Event) {
	t.Helper()
	var buf bytes.Buffer
	if opts.Write {
		if opts.LogPath == "" {
			opts.LogPath = filepath.Join(t.TempDir(), "runtime.jsonl")
		}
		summary, err := CollectOnce(opts)
		if err != nil {
			t.Fatalf("CollectOnce: %v", err)
		}
		raw, err := os.ReadFile(opts.LogPath)
		if err != nil && !os.IsNotExist(err) {
			t.Fatalf("read log: %v", err)
		}
		return summary, decodeJSONLEvents(t, raw)
	}
	opts.Print = true
	opts.Out = &buf
	summary, err := CollectOnce(opts)
	if err != nil {
		t.Fatalf("CollectOnce: %v", err)
	}
	return summary, decodeJSONLEvents(t, buf.Bytes())
}

func decodeJSONLEvents(t *testing.T, raw []byte) []schema.Event {
	t.Helper()
	var events []schema.Event
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var ev schema.Event
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("unmarshal event %q: %v", line, err)
		}
		events = append(events, ev)
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("scan events: %v", err)
	}
	return events
}

func actionsOf(events []schema.Event) []string {
	out := make([]string, len(events))
	for i, ev := range events {
		out[i] = ev.Event.Action
	}
	return out
}

func TestMidTurnUnfinishedAssistantFollowedByToolRowsIsHeldBack(t *testing.T) {
	tmp := t.TempDir()
	projectDir := filepath.Join(tmp, "proj")
	dbPath := filepath.Join(projectDir, ".crush", "crush.db")
	db := createTestCrushDB(t, dbPath)

	projectsFile := filepath.Join(tmp, "projects.json")
	writeProjectsJSON(t, projectsFile, []projectEntry{{Path: projectDir, DataDir: ".crush"}})

	now := int64(1765000000)
	if _, err := db.Exec(`INSERT INTO sessions (id, title, prompt_tokens, completion_tokens, cost, created_at, updated_at) VALUES ('s1', 'Mid-turn test', 100, 50, 0.01, ?, ?)`, now, now+10); err != nil {
		t.Fatal(err)
	}
	// Row 1: user prompt
	if _, err := db.Exec(`INSERT INTO messages (id, session_id, role, parts, created_at, updated_at, finished_at) VALUES ('m1', 's1', 'user', '[{"type":"text","data":{"text":"read README"}}]', ?, ?, ?)`, now+1, now+1, now+1); err != nil {
		t.Fatal(err)
	}
	// Row 2: assistant STILL mid-turn (finished_at IS NULL), with reasoning + text + tool_call
	if _, err := db.Exec(`INSERT INTO messages (id, session_id, role, parts, model, provider, created_at, updated_at, finished_at) VALUES ('m2', 's1', 'assistant', '[{"type":"reasoning","data":{"thinking":"need to inspect README"}},{"type":"text","data":{"text":"Checking README"}},{"type":"tool_call","data":{"id":"tc1","name":"view","input":{"file_path":"README.md"},"started_at_ms":1765000002000}}]', 'claude-sonnet', 'anthropic', ?, ?, NULL)`, now+2, now+2); err != nil {
		t.Fatal(err)
	}
	// Row 3: tool result written BEFORE assistant.finished_at is stamped
	if _, err := db.Exec(`INSERT INTO messages (id, session_id, role, parts, created_at, updated_at, finished_at) VALUES ('m3', 's1', 'tool', '[{"type":"tool_result","data":{"tool_call_id":"tc1","name":"view","content":"# Hello","is_error":false,"finished_at_ms":1765000003000}}]', ?, ?, ?)`, now+3, now+3, now+3); err != nil {
		t.Fatal(err)
	}

	statePath := filepath.Join(tmp, "state.json")
	// Sweep 1: mid-turn — must hold back row 2 AND row 3, emitting only session.started, prompt.submitted, token.usage.
	_, ev1 := collectEvents(t, CollectOptions{
		Options:      sessionsync.Options{Write: true, StatePath: statePath},
		ProjectsFile: projectsFile,
	})
	got1 := actionsOf(ev1)
	want1 := []string{"session.started", "prompt.submitted", "token.usage"}
	if len(got1) != len(want1) {
		t.Fatalf("sweep 1 actions = %v, want %v", got1, want1)
	}
	for i := range want1 {
		if got1[i] != want1[i] {
			t.Fatalf("sweep 1 action[%d] = %q, want %q (all=%v)", i, got1[i], want1[i], got1)
		}
	}

	// Cursor must stay at RowID 1 (not 3!) and UpdatedAtSec must NOT be marked complete yet.
	st, err := LoadState(statePath)
	if err != nil {
		t.Fatal(err)
	}
	cur := st.Sessions[dbPath+"\x00s1"]
	if cur == nil || cur.RowID != 1 {
		t.Fatalf("cursor after mid-turn sweep = %+v, want RowID=1", cur)
	}

	// Now Crush finishes the assistant message (sets finished_at).
	if _, err := db.Exec(`UPDATE messages SET finished_at = ?, updated_at = ? WHERE id = 'm2'`, now+4, now+4); err != nil {
		t.Fatal(err)
	}

	// Sweep 2: must now emit the assistant's reasoning, message, tool.invoked, AND the file.read result.
	_, ev2 := collectEvents(t, CollectOptions{
		Options:      sessionsync.Options{Write: true, StatePath: statePath},
		ProjectsFile: projectsFile,
	})
	got2 := actionsOf(ev2)
	want2 := []string{"agent.reasoning", "agent.message", "tool.invoked", "file.read"}
	if len(got2) != len(want2) {
		t.Fatalf("sweep 2 actions = %v, want %v", got2, want2)
	}
	for i := range want2 {
		if got2[i] != want2[i] {
			t.Fatalf("sweep 2 action[%d] = %q, want %q (all=%v)", i, got2[i], want2[i], got2)
		}
	}

	// Verify relative file_path "README.md" was resolved against projectDir on both tool.invoked and file.read.
	wantPath := filepath.Join(projectDir, "README.md")
	if ev2[2].File == nil || ev2[2].File.Path != wantPath {
		t.Fatalf("tool.invoked file.path = %+v, want %q", ev2[2].File, wantPath)
	}
	if ev2[3].File == nil || ev2[3].File.Path != wantPath || ev2[3].Tool == nil || ev2[3].Tool.Path != wantPath {
		t.Fatalf("file.read paths = file:%+v tool:%+v, want %q", ev2[3].File, ev2[3].Tool, wantPath)
	}
}

func TestAbandonedUnfinishedAssistantDoesNotBlockResumedSession(t *testing.T) {
	tmp := t.TempDir()
	projectDir := filepath.Join(tmp, "proj")
	dbPath := filepath.Join(projectDir, ".crush", "crush.db")
	db := createTestCrushDB(t, dbPath)
	projectsFile := filepath.Join(tmp, "projects.json")
	writeProjectsJSON(t, projectsFile, []projectEntry{{Path: projectDir}})

	now := int64(1765000000)
	if _, err := db.Exec(`INSERT INTO sessions (id, created_at, updated_at) VALUES ('s2', ?, ?)`, now, now+10); err != nil {
		t.Fatal(err)
	}
	// Row 1: user prompt
	if _, err := db.Exec(`INSERT INTO messages (id, session_id, role, parts, created_at, updated_at, finished_at) VALUES ('m1', 's2', 'user', '[{"type":"text","data":{"text":"first"}}]', ?, ?, ?)`, now+1, now+1, now+1); err != nil {
		t.Fatal(err)
	}
	// Row 2: abandoned unfinished assistant reply
	if _, err := db.Exec(`INSERT INTO messages (id, session_id, role, parts, created_at, updated_at, finished_at) VALUES ('m2', 's2', 'assistant', '[{"type":"text","data":{"text":"partial"}}]', ?, ?, NULL)`, now+2, now+2); err != nil {
		t.Fatal(err)
	}
	// Row 3: user resumed with a new prompt
	if _, err := db.Exec(`INSERT INTO messages (id, session_id, role, parts, created_at, updated_at, finished_at) VALUES ('m3', 's2', 'user', '[{"type":"text","data":{"text":"try again"}}]', ?, ?, ?)`, now+3, now+3, now+3); err != nil {
		t.Fatal(err)
	}
	// Row 4: finished assistant reply
	if _, err := db.Exec(`INSERT INTO messages (id, session_id, role, parts, created_at, updated_at, finished_at) VALUES ('m4', 's2', 'assistant', '[{"type":"text","data":{"text":"done"}}]', ?, ?, ?)`, now+4, now+4, now+4); err != nil {
		t.Fatal(err)
	}

	_, evs := collectEvents(t, CollectOptions{
		Options:      sessionsync.Options{Write: true, StatePath: filepath.Join(tmp, "state.json")},
		ProjectsFile: projectsFile,
	})
	got := actionsOf(evs)
	want := []string{"session.started", "prompt.submitted", "prompt.submitted", "agent.message"}
	if len(got) != len(want) {
		t.Fatalf("actions = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("action[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestSubagentCostNotDoubleCountedAndShellVsBashExitCodes(t *testing.T) {
	tmp := t.TempDir()
	projectDir := filepath.Join(tmp, "proj")
	dbPath := filepath.Join(projectDir, ".crush", "crush.db")
	db := createTestCrushDB(t, dbPath)

	now := int64(1765000000)
	if _, err := db.Exec(`INSERT INTO sessions (id, parent_session_id, prompt_tokens, completion_tokens, cost, created_at, updated_at) VALUES ('child1', 'parent1', 500, 200, 0.25, ?, ?)`, now, now+10); err != nil {
		t.Fatal(err)
	}
	// User bang-mode shell_command carries a real exit_code (2)
	if _, err := db.Exec(`INSERT INTO messages (id, session_id, role, parts, created_at, updated_at, finished_at) VALUES ('m1', 'child1', 'user', '[{"type":"shell_command","data":{"command":"false","output":"","exit_code":2}}]', ?, ?, ?)`, now+1, now+1, now+1); err != nil {
		t.Fatal(err)
	}
	// Agent bash call + result: must NEVER fabricate exit_code
	if _, err := db.Exec(`INSERT INTO messages (id, session_id, role, parts, created_at, updated_at, finished_at) VALUES ('m2', 'child1', 'assistant', '[{"type":"tool_call","data":{"id":"b1","name":"bash","input":{"command":"ls"}}}]', ?, ?, ?)`, now+2, now+2, now+2); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO messages (id, session_id, role, parts, created_at, updated_at, finished_at) VALUES ('m3', 'child1', 'tool', '[{"type":"tool_result","data":{"tool_call_id":"b1","name":"bash","content":"README.md","is_error":false}}]', ?, ?, ?)`, now+3, now+3, now+3); err != nil {
		t.Fatal(err)
	}

	_, evs := collectEvents(t, CollectOptions{
		Options: sessionsync.Options{Print: true},
		DataDir: filepath.Dir(dbPath),
	})

	for _, ev := range evs {
		if ev.Event.Action == "token.usage" {
			t.Fatalf("subagent session emitted token.usage; expected skipped to avoid double-counting")
		}
		if ev.Raw["parent_session_id"] != "parent1" {
			t.Fatalf("expected parent_session_id=parent1 on %s, got %v", ev.Event.Action, ev.Raw)
		}
	}

	// evs: session.started, command.executed (bang), tool.invoked (bash), command.executed (bash)
	if len(evs) != 4 {
		t.Fatalf("actions = %v, want 4 events", actionsOf(evs))
	}
	if evs[1].Command == nil || evs[1].Command.ExitCode == nil || *evs[1].Command.ExitCode != 2 {
		t.Fatalf("shell_command exit_code = %+v, want 2", evs[1].Command)
	}
	if evs[3].Command == nil || evs[3].Command.ExitCode != nil {
		t.Fatalf("agent bash exit_code = %+v, want nil (never fabricated)", evs[3].Command)
	}
}

func TestHookPollDeduplicationKeepsPromptsReasoningAndUsage(t *testing.T) {
	tmp := t.TempDir()
	projectDir := filepath.Join(tmp, "proj")
	dbPath := filepath.Join(projectDir, ".crush", "crush.db")
	db := createTestCrushDB(t, dbPath)

	now := int64(1765000000)
	if _, err := db.Exec(`INSERT INTO sessions (id, prompt_tokens, completion_tokens, cost, created_at, updated_at) VALUES ('s3', 40, 20, 0.005, ?, ?)`, now, now+10); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO messages (id, session_id, role, parts, created_at, updated_at, finished_at) VALUES ('m1', 's3', 'user', '[{"type":"text","data":{"text":"hello"}}]', ?, ?, ?)`, now+1, now+1, now+1); err != nil {
		t.Fatal(err)
	}
	// User bang-mode shell_command must NEVER be suppressed by hook coverage.
	if _, err := db.Exec(`INSERT INTO messages (id, session_id, role, parts, created_at, updated_at, finished_at) VALUES ('m1b', 's3', 'user', '[{"type":"shell_command","data":{"command":"pwd","output":"/proj","exit_code":0}}]', ?, ?, ?)`, now+1, now+1, now+1); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO messages (id, session_id, role, parts, created_at, updated_at, finished_at) VALUES ('m2', 's3', 'assistant', '[{"type":"reasoning","data":{"thinking":"plan"}},{"type":"text","data":{"text":"final reply\n"}},{"type":"tool_call","data":{"id":"t1","name":"view","input":{"file_path":"a.go"},"started_at_ms":1765000002000}}]', ?, ?, ?)`, now+2, now+2, now+2); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO messages (id, session_id, role, parts, created_at, updated_at, finished_at) VALUES ('m3', 's3', 'tool', '[{"type":"tool_result","data":{"tool_call_id":"t1","name":"view","content":"package a","is_error":false,"finished_at_ms":1765000003000}}]', ?, ?, ?)`, now+3, now+3, now+3); err != nil {
		t.Fatal(err)
	}

	// TurnEnd hook hashes the raw untrimmed reply (including trailing newline).
	replyHash := asymptoteobserve.ContentMarker("final reply\n").Hash
	coverage := sessionsync.LiveCoverage{
		From:     map[string]time.Time{"s3": time.Unix(now, 0)},
		Messages: map[string]map[string]bool{"s3": {replyHash: true}},
	}
	summary, evs := collectEvents(t, CollectOptions{
		Options:      sessionsync.Options{Print: true},
		DataDir:      filepath.Dir(dbPath),
		LiveCoverage: coverage,
	})

	// Hook-recorded "final reply" (agent.message) is suppressed; user shell_command is kept!
	got := actionsOf(evs)
	want := []string{"prompt.submitted", "command.executed", "agent.reasoning", "token.usage"}
	if len(got) != len(want) {
		t.Fatalf("emitted actions = %v, want %v (suppressed=%d)", got, want, summary.EventsSuppressedLive)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("action[%d] = %q, want %q", i, got[i], want[i])
		}
	}
	if summary.EventsSuppressedLive != 4 { // session.started, agent.message (final reply), tool.invoked, file.read
		t.Fatalf("EventsSuppressedLive = %d, want 4", summary.EventsSuppressedLive)
	}
	// Verify prompt.id is propagated across all turn events and token.usage is cost-only.
	for _, ev := range evs {
		if ev.Prompt == nil || ev.Prompt.ID != "m1" {
			t.Fatalf("expected prompt.id=m1 on %s, got %+v", ev.Event.Action, ev.Prompt)
		}
		if ev.Event.Action == "token.usage" {
			if ev.GenAI == nil || ev.GenAI.Usage == nil || ev.GenAI.Usage.CostUSD == nil || *ev.GenAI.Usage.CostUSD != 0.005 {
				t.Fatalf("expected cost_usd=0.005, got %+v", ev.GenAI)
			}
			if ev.GenAI.Usage.InputTokens != nil || ev.GenAI.Usage.OutputTokens != nil {
				t.Fatalf("Crush usage must be cost-only (tokens are overwritten context levels), got %+v", ev.GenAI.Usage)
			}
		}
	}
}

func TestSameSecondWriteIsCollectedOnNextSweep(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "proj", ".crush", "crush.db")
	db := createTestCrushDB(t, dbPath)

	ts := int64(1765000000)
	if _, err := db.Exec(`INSERT INTO sessions (id, title, cost, created_at, updated_at) VALUES ('same-sec', 'Fast', 0.01, ?, ?)`, ts, ts); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO messages (id, session_id, role, parts, created_at, updated_at, finished_at) VALUES ('m1', 'same-sec', 'user', '[{"type":"text","data":{"text":"hi"}}]', ?, ?, ?)`, ts, ts, ts); err != nil {
		t.Fatal(err)
	}

	statePath := filepath.Join(tmp, "state.json")
	_, ev1 := collectEvents(t, CollectOptions{
		Options: sessionsync.Options{Write: true, StatePath: statePath},
		DataDir: filepath.Dir(dbPath),
	})
	if len(ev1) != 3 { // session.started, prompt.submitted, token.usage
		t.Fatalf("sweep 1 actions = %v, want 3 events", actionsOf(ev1))
	}

	// Second message arrives in the EXACT SAME second (updated_at unchanged).
	if _, err := db.Exec(`INSERT INTO messages (id, session_id, role, parts, created_at, updated_at, finished_at) VALUES ('m2', 'same-sec', 'assistant', '[{"type":"text","data":{"text":"hello back"}}]', ?, ?, ?)`, ts, ts, ts); err != nil {
		t.Fatal(err)
	}
	_, ev2 := collectEvents(t, CollectOptions{
		Options: sessionsync.Options{Write: true, StatePath: statePath},
		DataDir: filepath.Dir(dbPath),
	})
	got2 := actionsOf(ev2)
	if len(got2) != 1 || got2[0] != "agent.message" {
		t.Fatalf("sweep 2 actions = %v, want [agent.message]", got2)
	}
}

func TestRelativeDataDirMatchesProjectsJSONEventIDs(t *testing.T) {
	tmp, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	proj := filepath.Join(tmp, "repo")
	dataDir := filepath.Join(proj, ".crush")
	dbPath := filepath.Join(dataDir, "crush.db")
	db := createTestCrushDB(t, dbPath)

	ts := int64(1765000000)
	if _, err := db.Exec(`INSERT INTO sessions (id, title, created_at, updated_at) VALUES ('rel1', 'Rel', ?, ?)`, ts, ts+1); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO messages (id, session_id, role, parts, created_at, updated_at, finished_at) VALUES ('m1', 'rel1', 'user', '[{"type":"text","data":{"text":"ping"}}]', ?, ?, ?)`, ts+1, ts+1, ts+1); err != nil {
		t.Fatal(err)
	}

	projectsFile := filepath.Join(tmp, "projects.json")
	writeProjectsJSON(t, projectsFile, []projectEntry{{Path: proj, DataDir: ".crush"}})

	_, evProj := collectEvents(t, CollectOptions{
		Options:      sessionsync.Options{Print: true},
		ProjectsFile: projectsFile,
	})

	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(proj); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	_, evRel := collectEvents(t, CollectOptions{
		Options: sessionsync.Options{Print: true},
		DataDir: ".crush",
	})
	if len(evProj) != len(evRel) || len(evProj) == 0 {
		t.Fatalf("event count mismatch: projects=%d rel=%d", len(evProj), len(evRel))
	}
	for i := range evProj {
		if evProj[i].Event.ID != evRel[i].Event.ID {
			t.Fatalf("event[%d] ID mismatch: projects=%s rel=%s", i, evProj[i].Event.ID, evRel[i].Event.ID)
		}
		if evRel[i].Session.WorkingDirectory == "." {
			t.Fatalf("expected absolute working_directory, got '.'")
		}
	}
}

func TestRecordedCrushDBFixture(t *testing.T) {
	fixtureDir := filepath.Join("testdata", "recorded")
	summary, evs := collectEvents(t, CollectOptions{
		Options: sessionsync.Options{Print: true},
		DataDir: fixtureDir,
	})
	if summary.Sessions != 2 || summary.Errors != 0 {
		t.Fatalf("summary = %+v, want 2 sessions, 0 errors", summary)
	}

	var sawMCP, sawFailedTool, sawHandoff, sawUsage, sawSummary bool
	for _, ev := range evs {
		if ev.Event.Action == "mcp.tool_invoked" && ev.MCP != nil && ev.MCP.Server == "time" && ev.MCP.Tool == "get_current_time" {
			sawMCP = true
		}
		if ev.Event.Action == "tool.failed" && ev.Tool != nil && ev.Tool.Name == "edit" {
			sawFailedTool = true
		}
		if ev.Event.Action == "session.handoff" {
			sawHandoff = true
		}
		if ev.Event.Action == "token.usage" {
			if ev.Session.ID == "sess-sub" {
				t.Fatalf("subagent session emitted token.usage")
			}
			sawUsage = true
		}
		if ev.Content != nil && strings.Contains(ev.Message, "Summary of earlier") {
			sawSummary = true
		}
		if ev.Event.Action == "agent.message" && ev.GenAI != nil && ev.GenAI.Output != nil {
			raw, _ := json.Marshal(ev.GenAI.Output)
			if strings.Contains(string(raw), "Summary of earlier conversation") {
				sawSummary = true
			}
		}
	}
	if !sawMCP {
		t.Errorf("expected mcp.tool_invoked for time/get_current_time; actions=%v", actionsOf(evs))
	}
	if !sawFailedTool {
		t.Errorf("expected tool.failed for edit; actions=%v", actionsOf(evs))
	}
	if !sawHandoff {
		t.Errorf("expected session.handoff from [beacon-handoff ...] marker; actions=%v", actionsOf(evs))
	}
	if !sawUsage {
		t.Errorf("expected token.usage on top-level session; actions=%v", actionsOf(evs))
	}
	if sawSummary {
		t.Errorf("summary message (is_summary_message=1) must be skipped")
	}
}

func TestSinceSkipsOlderSessionsWithoutMovingCursor(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "proj", ".crush", "crush.db")
	db := createTestCrushDB(t, dbPath)

	oldTS := int64(1760000000)
	newTS := int64(1765000000)
	if _, err := db.Exec(`INSERT INTO sessions (id, title, created_at, updated_at) VALUES ('old', 'Old', ?, ?), ('new', 'New', ?, ?)`, oldTS, oldTS+10, newTS, newTS+10); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO messages (id, session_id, role, parts, created_at, updated_at, finished_at) VALUES ('m-old', 'old', 'user', '[{"type":"text","data":{"text":"old prompt"}}]', ?, ?, ?), ('m-new', 'new', 'user', '[{"type":"text","data":{"text":"new prompt"}}]', ?, ?, ?)`, oldTS+1, oldTS+1, oldTS+1, newTS+1, newTS+1, newTS+1); err != nil {
		t.Fatal(err)
	}

	statePath := filepath.Join(tmp, "state.json")
	_, evs := collectEvents(t, CollectOptions{
		Options: sessionsync.Options{
			Write:     true,
			StatePath: statePath,
			Since:     time.Unix(1764000000, 0),
		},
		DataDir: filepath.Dir(dbPath),
	})
	for _, ev := range evs {
		if ev.Session.ID == "old" {
			t.Fatalf("expected old session skipped by Since, got event %s", ev.Event.Action)
		}
	}
	st, err := LoadState(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if st.Sessions[dbPath+"\x00old"] != nil {
		t.Fatalf("expected no cursor for skipped old session, got %+v", st.Sessions[dbPath+"\x00old"])
	}
	if st.Sessions[dbPath+"\x00new"] == nil {
		t.Fatalf("expected cursor for collected new session")
	}
}

func TestBudgetStopsCleanlyAndAdvancesCursorOnlyPastWrittenEvents(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "proj", ".crush", "crush.db")
	db := createTestCrushDB(t, dbPath)

	ts := int64(1765000000)
	if _, err := db.Exec(`INSERT INTO sessions (id, title, created_at, updated_at) VALUES ('b1', 'Budget', ?, ?)`, ts, ts+10); err != nil {
		t.Fatal(err)
	}
	big := strings.Repeat("x", 800)
	if _, err := db.Exec(`INSERT INTO messages (id, session_id, role, parts, created_at, updated_at, finished_at) VALUES ('m1', 'b1', 'user', ?, ?, ?, ?), ('m2', 'b1', 'user', ?, ?, ?, ?)`,
		`[{"type":"text","data":{"text":"`+big+`"}}]`, ts+1, ts+1, ts+1,
		`[{"type":"text","data":{"text":"`+big+`"}}]`, ts+2, ts+2, ts+2); err != nil {
		t.Fatal(err)
	}

	statePath := filepath.Join(tmp, "state.json")
	logPath := filepath.Join(tmp, "runtime.jsonl")
	// Budget large enough for session.started + first prompt, too small for second prompt.
	budget := writer.NewBudget(1800)
	summary, err := CollectOnce(CollectOptions{
		Options: sessionsync.Options{
			Write:     true,
			LogPath:   logPath,
			StatePath: statePath,
			Budget:    budget,
		},
		DataDir: filepath.Dir(dbPath),
	})
	if !errors.Is(err, writer.ErrBudgetSpent) {
		t.Fatalf("err = %v, want writer.ErrBudgetSpent (summary=%+v)", err, summary)
	}
	st, err := LoadState(statePath)
	if err != nil {
		t.Fatal(err)
	}
	cur := st.Sessions[dbPath+"\x00b1"]
	if cur == nil || !cur.Started || cur.RowID >= 2 {
		t.Fatalf("cursor after budget stop = %+v, want Started=true and RowID < 2", cur)
	}

	// Second sweep without budget collects the remaining prompt.
	summary2, err := CollectOnce(CollectOptions{
		Options: sessionsync.Options{
			Write:     true,
			LogPath:   logPath,
			StatePath: statePath,
		},
		DataDir: filepath.Dir(dbPath),
	})
	if err != nil {
		t.Fatalf("second CollectOnce: %v", err)
	}
	if summary2.EventsEmitted == 0 {
		t.Fatalf("expected remaining events emitted on second sweep")
	}
}

func TestConfinedSystemSweepSkipsProjectOutsideHome(t *testing.T) {
	home := t.TempDir()
	outside := t.TempDir()

	insideDB := filepath.Join(home, "inproj", ".crush", "crush.db")
	outsideDB := filepath.Join(outside, "outproj", ".crush", "crush.db")
	dbIn := createTestCrushDB(t, insideDB)
	dbOut := createTestCrushDB(t, outsideDB)

	ts := int64(1765000000)
	if _, err := dbIn.Exec(`INSERT INTO sessions (id, title, created_at, updated_at) VALUES ('in1', 'Inside', ?, ?)`, ts, ts+1); err != nil {
		t.Fatal(err)
	}
	if _, err := dbOut.Exec(`INSERT INTO sessions (id, title, created_at, updated_at) VALUES ('out1', 'Outside', ?, ?)`, ts, ts+1); err != nil {
		t.Fatal(err)
	}

	projectsFile := filepath.Join(home, ".local", "share", "crush", "projects.json")
	writeProjectsJSON(t, projectsFile, []projectEntry{
		{Path: filepath.Join(home, "inproj"), DataDir: ".crush"},
		{Path: filepath.Join(outside, "outproj"), DataDir: ".crush"},
	})

	conf, err := sessionfs.Confine(home, os.Getuid(), sessionfs.Options{})
	if err != nil {
		t.Fatalf("sessionfs.Confine: %v", err)
	}
	defer conf.Release()

	summary, evs := collectEvents(t, CollectOptions{
		Options:      sessionsync.Options{Print: true},
		ProjectsFile: projectsFile,
	})
	if summary.SkippedDatabases != 1 {
		t.Fatalf("SkippedDatabases = %d, want 1", summary.SkippedDatabases)
	}
	if summary.Sessions != 1 || len(evs) == 0 {
		t.Fatalf("expected 1 inside session collected, got summary=%+v evs=%d", summary, len(evs))
	}
	for _, ev := range evs {
		if ev.Session.ID == "out1" {
			t.Fatalf("confined sweep read session outside home")
		}
	}
}
