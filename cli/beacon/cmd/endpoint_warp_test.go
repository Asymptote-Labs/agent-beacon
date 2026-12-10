package cmd

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/harness"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/warpsession"
	"github.com/spf13/cobra"
)

// warpCommandFixture is a warp.sqlite holding one conversation of Warp's own agent, built from the
// collector's Warp-encoded task fixtures, and one Warp delegated to Claude Code, with the runtime
// log and cursor in temp directories.
type warpCommandFixture struct {
	dbPath    string
	statePath string
	logPath   string
}

func newWarpCommandFixture(t *testing.T) warpCommandFixture {
	t.Helper()
	root := t.TempDir()
	f := warpCommandFixture{
		dbPath:    filepath.Join(root, "warp-terminal", "warp.sqlite"),
		statePath: filepath.Join(root, "state", "warp-sessions.json"),
		logPath:   filepath.Join(root, "logs", "runtime.jsonl"),
	}
	if err := os.MkdirAll(filepath.Dir(f.dbPath), 0o755); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", f.dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	task := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join("..", "internal", "warpsession", "testdata", name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	for _, stmt := range []string{
		`CREATE TABLE agent_conversations (id INTEGER PRIMARY KEY, conversation_id TEXT NOT NULL UNIQUE, conversation_data TEXT NOT NULL, last_modified_at TIMESTAMP NOT NULL, summary TEXT)`,
		`CREATE TABLE agent_tasks (id INTEGER PRIMARY KEY, conversation_id TEXT NOT NULL, task_id TEXT NOT NULL UNIQUE, task BLOB NOT NULL, last_modified_at TIMESTAMP NOT NULL)`,
		`INSERT INTO agent_conversations (conversation_id, conversation_data, last_modified_at, summary) VALUES
			('conv-own', '{}', '2026-11-03 14:00:00', '{"title":"Fix the flaky test"}'),
			('conv-claude', '{"orchestration_harness_type":"claude"}', '2026-11-03 14:00:00', NULL)`,
	} {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	for _, row := range []struct {
		conv, id, file string
	}{{"conv-own", "task-root", "root.pb"}, {"conv-own", "task-child", "child.pb"}, {"conv-claude", "task-legacy", "legacy.pb"}} {
		if _, err := db.Exec(`INSERT INTO agent_tasks (conversation_id, task_id, task, last_modified_at) VALUES (?, ?, ?, '2026-11-03 14:01:31')`, row.conv, row.id, task(row.file)); err != nil {
			t.Fatal(err)
		}
	}

	endpointWarpOpts.dbPaths = []string{f.dbPath}
	endpointWarpOpts.statePath = f.statePath
	endpointWarpOpts.logPath = f.logPath
	endpointWarpOpts.print = false
	endpointWarpOpts.watch = false
	endpointOpts.jsonOutput = false
	endpointOpts.userMode = true
	endpointOpts.systemMode = false
	t.Cleanup(func() {
		endpointWarpOpts.dbPaths = nil
		endpointWarpOpts.statePath = ""
		endpointWarpOpts.logPath = ""
		endpointWarpOpts.print = false
		endpointOpts.jsonOutput = false
	})
	return f
}

func runWarpCommand(t *testing.T, cmd *cobra.Command, run func(*cobra.Command, []string) error) string {
	t.Helper()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	t.Cleanup(func() {
		cmd.SetOut(nil)
		cmd.SetErr(nil)
	})
	if err := run(cmd, nil); err != nil {
		t.Fatalf("command failed: %v\n%s", err, out.String())
	}
	return out.String()
}

func TestEndpointWarpSyncWritesTheRuntimeLogOnce(t *testing.T) {
	f := newWarpCommandFixture(t)
	output := runWarpCommand(t, endpointWarpSyncCmd, runEndpointWarpSync)
	if !strings.Contains(output, "Warp sync: 2 conversations, 1 changed") || !strings.Contains(output, "1 conversation(s) delegated") {
		t.Fatalf("output:\n%s", output)
	}
	data, err := os.ReadFile(f.logPath)
	if err != nil {
		t.Fatal(err)
	}
	log := string(data)
	for _, want := range []string{`"name":"warp"`, `"collection_method":"poll"`, `"command.executed"`, `"mcp.tool_invoked"`, `"token.usage"`} {
		if !strings.Contains(log, want) {
			t.Errorf("runtime log has no %s", want)
		}
	}
	if strings.Contains(log, "conv-claude") {
		t.Error("a conversation delegated to Claude Code was collected")
	}

	again := runWarpCommand(t, endpointWarpSyncCmd, runEndpointWarpSync)
	if !strings.Contains(again, "0 changed, 0 events") {
		t.Fatalf("a second sync over an unchanged database wrote again:\n%s", again)
	}
	after, _ := os.ReadFile(f.logPath)
	if len(after) != len(data) {
		t.Fatal("the runtime log grew on a second sync")
	}
}

func TestEndpointWarpSyncPrintLeavesNoTrace(t *testing.T) {
	f := newWarpCommandFixture(t)
	endpointWarpOpts.print = true
	output := runWarpCommand(t, endpointWarpSyncCmd, runEndpointWarpSync)
	if !strings.Contains(output, `"warp"`) {
		t.Fatalf("--print printed no events:\n%s", output)
	}
	for _, path := range []string{f.logPath, f.statePath} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Errorf("%s exists after --print", path)
		}
	}
}

func TestEndpointWarpStatusJSONDescribesEachConversation(t *testing.T) {
	newWarpCommandFixture(t)
	runWarpCommand(t, endpointWarpSyncCmd, runEndpointWarpSync)
	endpointOpts.jsonOutput = true
	var report warpStatusReport
	if err := json.Unmarshal([]byte(runWarpCommand(t, endpointWarpStatusCmd, runEndpointWarpStatus)), &report); err != nil {
		t.Fatal(err)
	}
	byID := map[string]warpConversationStatus{}
	for _, c := range report.Conversations {
		byID[c.ConversationID] = c
	}
	own := byID["conv-own"]
	if !own.Collected || own.EventsCollected == 0 || own.Title != "Fix the flaky test" || own.Tasks != 2 || own.Skipped != "" {
		t.Fatalf("conv-own = %+v", own)
	}
	if claude := byID["conv-claude"]; claude.Skipped != "delegated:claude" || claude.Collected {
		t.Fatalf("conv-claude = %+v", claude)
	}
}

func TestEndpointWarpOnAMachineWithoutWarpIsAQuietNoOp(t *testing.T) {
	newWarpCommandFixture(t)
	home := t.TempDir()
	testenv.SetHome(t, home)
	t.Setenv("XDG_STATE_HOME", "")
	t.Setenv("LOCALAPPDATA", "")
	endpointWarpOpts.dbPaths = nil
	if out := runWarpCommand(t, endpointWarpStatusCmd, runEndpointWarpStatus); !strings.Contains(out, "no warp.sqlite found") {
		t.Fatalf("status:\n%s", out)
	}
	if out := runWarpCommand(t, endpointWarpSyncCmd, runEndpointWarpSync); !strings.Contains(out, "no Warp database found") {
		t.Fatalf("sync:\n%s", out)
	}
}

func TestWarpStatePath(t *testing.T) {
	if got := warpsession.CursorFile.Resolve("/explicit/path.json", true); got != "/explicit/path.json" {
		t.Errorf("an explicit --state was overridden: %q", got)
	}
	home := t.TempDir()
	testenv.SetHome(t, home)
	if got, want := warpsession.CursorFile.Resolve("", true), filepath.Join(home, ".beacon", "endpoint", "state", "warp-sessions.json"); got != want {
		t.Errorf("user state = %q, want %q", got, want)
	}
	if got := warpsession.CursorFile.Resolve("", false); filepath.Base(got) != "warp-state.json" {
		t.Errorf("system state = %q, want warp-state.json beside the system log", got)
	}
}

// Doctor names each sweep-only runtime's own collector.
func TestDoctorNamesTheWarpSync(t *testing.T) {
	for name, want := range map[string]string{harness.WarpName: "beacon endpoint warp sync", "fx": "beacon endpoint fx sync"} {
		h := harness.Harness{Name: name, Capability: "session_log", Detected: true, TelemetryStatus: harness.TelemetryDisabled}
		if got := harnessAction(h, true); got != want {
			t.Fatalf("%s: action = %q, want %q", name, got, want)
		}
	}
}

// Warp has no live path, so the scheduled system sweep reads it every run rather than hourly.
func TestWarpIsReadOnEveryScheduledSweep(t *testing.T) {
	for _, runner := range endpointBackfillRunners() {
		if runner.Name == "Warp" {
			if runner.SQLite {
				t.Fatal("Warp is throttled to the hourly SQLite copy")
			}
			return
		}
	}
	t.Fatal("no Warp runner")
}
