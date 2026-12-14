package harness

import (
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/warpsession"
)

// writeWarpDB makes a warp.sqlite under Linux's default state directory holding the given
// conversations, each with one task.
func writeWarpDB(t *testing.T, home string, conversations map[string]string) string {
	t.Helper()
	path := filepath.Join(home, ".local", "state", "warp-terminal", warpsession.DBName)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, stmt := range []string{
		`CREATE TABLE agent_conversations (conversation_id TEXT UNIQUE, conversation_data TEXT, last_modified_at TIMESTAMP, summary TEXT)`,
		`CREATE TABLE agent_tasks (conversation_id TEXT, task_id TEXT UNIQUE, task BLOB, last_modified_at TIMESTAMP)`,
	} {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	for id, data := range conversations {
		if _, err := db.Exec(`INSERT INTO agent_conversations VALUES (?, ?, '2026-11-03 14:00:00', NULL)`, id, data); err != nil {
			t.Fatal(err)
		}
	}
	return path
}

func TestDiscoverWarpReportsCollection(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	t.Setenv("XDG_STATE_HOME", "")
	t.Setenv("PATH", t.TempDir())

	h := DiscoverWarp()
	if h.Detected || h.TelemetryStatus != TelemetryMissing {
		t.Fatalf("no Warp: %+v", h)
	}

	path := writeWarpDB(t, home, map[string]string{"own-1": `{}`, "own-2": `{}`, "delegated": `{"orchestration_harness_type":"codex"}`})
	if got := warpsession.DefaultDBPaths(); len(got) != 1 || got[0] != path {
		t.Skipf("Warp's default database is not under ~/.local/state on this platform: %v", got)
	}
	h = DiscoverWarp()
	if !h.Detected || h.ConfigPath != path || h.TelemetryStatus != TelemetryDisabled || !strings.Contains(h.Message, "2 Warp conversation(s)") {
		t.Fatalf("not yet collected: %+v", h)
	}

	state := &warpsession.State{Version: warpsession.StateVersion, Sessions: map[string]*warpsession.Cursor{
		"own-1": {UpdatedAtMS: 1 << 62, Emitted: map[string]warpsession.EmittedFrom{"x": {}}},
	}}
	if err := state.Save(warpsession.CursorFile.Path(true)); err != nil {
		t.Fatal(err)
	}
	if h = DiscoverWarp(); h.TelemetryStatus != TelemetryEnabled || !strings.Contains(h.Message, "1 of 2") {
		t.Fatalf("half collected: %+v", h)
	}
	state.Sessions["own-2"] = &warpsession.Cursor{UpdatedAtMS: 1 << 62, Emitted: map[string]warpsession.EmittedFrom{"y": {}}}
	if err := state.Save(warpsession.CursorFile.Path(true)); err != nil {
		t.Fatal(err)
	}
	if h = DiscoverWarp(); h.TelemetryStatus != TelemetryEnabled || !strings.Contains(h.Message, "all 2") {
		t.Fatalf("collected: %+v", h)
	}
}
