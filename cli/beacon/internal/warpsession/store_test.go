package warpsession

import (
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"testing"
	"time"
)

func TestStoreListsConversationsWithTheirDetail(t *testing.T) {
	w := newWarpDB(t, t.TempDir())
	w.conversation(t, "conv-1", `{"agent_name":"main","run_id":"run-9","orchestration_harness_type":"oz"}`,
		`{"title":"Fix the flaky test","initial_query":"Fix","initial_working_directory":"/home/dev/shop"}`, at(0))
	w.task(t, "conv-1", "task-root", readFixture(t, "root.pb"), at(90))
	w.task(t, "conv-1", "task-child", readFixture(t, "child.pb"), at(52))
	w.conversation(t, "conv-2", `{}`, "", at(5))
	w.query(t, "conv-2", "/srv/api", at(5))
	w.query(t, "conv-2", "/srv/other", at(6))
	w.conversation(t, "conv-delegated", `{"orchestration_harness_type":"claude","parent_conversation_id":"conv-1"}`, "", at(7))
	w.conversation(t, "conv-legacy-alias", `{"orchestration_avatar_id":"codex"}`, "", at(7))

	refs, err := (&Store{DBPath: w.path}).List()
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]SessionRef{}
	for _, ref := range refs {
		byID[ref.ID] = ref
	}
	if len(byID) != 4 {
		t.Fatalf("refs = %+v", refs)
	}
	one := byID["conv-1"]
	if one.Tasks != 2 || one.DBPath != w.path || one.Summary.Title != "Fix the flaky test" || one.WorkingDirectory != "/home/dev/shop" {
		t.Fatalf("conv-1 = %+v", one)
	}
	// The latest task's time wins over the conversation row's.
	if one.ModTimeUnixMS != at(90).UnixMilli() {
		t.Fatalf("conv-1 modified %v, want %v", time.UnixMilli(one.ModTimeUnixMS).UTC(), at(90))
	}
	if one.Data.AgentName != "main" || one.Data.RunID != "run-9" || one.DelegatedHarness() != "" {
		t.Fatalf("conv-1 data = %+v", one.Data)
	}
	two := byID["conv-2"]
	if two.WorkingDirectory != "/srv/api" || len(two.Queries) != 2 || two.Tasks != 0 || two.ModTimeUnixMS != at(5).UnixMilli() {
		t.Fatalf("conv-2 = %+v", two)
	}
	if byID["conv-delegated"].DelegatedHarness() != "claude" || byID["conv-legacy-alias"].DelegatedHarness() != "codex" {
		t.Fatalf("delegated = %q, %q", byID["conv-delegated"].DelegatedHarness(), byID["conv-legacy-alias"].DelegatedHarness())
	}
}

func TestStoreReadDecodesTasksAndCountsBadOnes(t *testing.T) {
	w := newWarpDB(t, t.TempDir())
	w.conversation(t, "conv-1", `{}`, "", at(0))
	w.task(t, "conv-1", "task-root", readFixture(t, "root.pb"), at(1))
	w.task(t, "conv-1", "task-bad", []byte{0xff, 0xff, 0xff}, at(1))
	insertOversizedTask(t, w)
	w.task(t, "conv-1", "task-child", readFixture(t, "child.pb"), at(1))
	w.task(t, "conv-other", "task-legacy", readFixture(t, "legacy.pb"), at(1))

	store := &Store{DBPath: w.path}
	data, stats, err := store.Read(SessionRef{ID: "conv-1", DBPath: w.path})
	if err != nil {
		t.Fatal(err)
	}
	if stats.Malformed != 1 || stats.Oversized != 1 {
		t.Fatalf("stats = %+v", stats)
	}
	var ids []string
	for _, task := range data.Tasks {
		ids = append(ids, task.ID)
	}
	if !reflect.DeepEqual(ids, []string{"task-root", "task-child"}) {
		t.Fatalf("tasks = %v", ids)
	}
}

func insertOversizedTask(t testing.TB, w *warpDB) {
	t.Helper()
	if _, err := w.db.Exec(`INSERT INTO agent_tasks (conversation_id, task_id, task)
		VALUES ('conv-1', 'oversized', zeroblob(?))`, MaxTaskBytes+1); err != nil {
		t.Fatal(err)
	}
}

func BenchmarkStoreReadOversizedTask(b *testing.B) {
	w := newWarpDB(b, b.TempDir())
	w.task(b, "conv-1", "small", readFixture(b, "root.pb"), at(1))
	insertOversizedTask(b, w)
	store := &Store{DBPath: w.path}
	ref := SessionRef{ID: "conv-1", DBPath: w.path}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		data, stats, err := store.Read(ref)
		if err != nil || stats.Oversized != 1 || stats.Malformed != 0 || len(data.Tasks) != 1 {
			b.Fatalf("got %d tasks, stats %+v, error %v", len(data.Tasks), stats, err)
		}
	}
}

// A database Warp has not finished creating, or one from a Warp without agent tables, holds no
// conversations; neither is an error.
func TestStoreWithoutAgentTablesListsNothing(t *testing.T) {
	dir := t.TempDir()
	w := newWarpDB(t, dir)
	for _, table := range []string{"agent_tasks", "agent_conversations", "ai_queries"} {
		if _, err := w.db.Exec("DROP TABLE " + table); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := w.db.Exec("CREATE TABLE settings (key TEXT)"); err != nil {
		t.Fatal(err)
	}
	refs, err := (&Store{DBPath: w.path}).List()
	if err != nil || len(refs) != 0 {
		t.Fatalf("refs = %v, err = %v", refs, err)
	}
	if refs, err := (&Store{DBPath: filepath.Join(dir, "missing.sqlite")}).List(); err != nil || len(refs) != 0 {
		t.Fatalf("missing database: refs = %v, err = %v", refs, err)
	}
}

// Columns a later Warp drops are read as absent rather than failing the query.
func TestStoreToleratesMissingOptionalColumns(t *testing.T) {
	dir := t.TempDir()
	w := newWarpDB(t, dir)
	for _, stmt := range []string{
		"DROP TABLE agent_conversations",
		"CREATE TABLE agent_conversations (conversation_id TEXT)",
		"DROP TABLE ai_queries",
	} {
		if _, err := w.db.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := w.db.Exec("INSERT INTO agent_conversations VALUES ('conv-x')"); err != nil {
		t.Fatal(err)
	}
	w.task(t, "conv-x", "task-root", readFixture(t, "root.pb"), at(3))
	refs, err := (&Store{DBPath: w.path}).List()
	if err != nil || len(refs) != 1 || refs[0].ID != "conv-x" || refs[0].ModTimeUnixMS != at(3).UnixMilli() {
		t.Fatalf("refs = %+v, err = %v", refs, err)
	}
}

// A conversation in more than one database is read from the copy modified last, where the latest
// activity went; a tie goes to the store listed first.
func TestStoresReadAConversationFromItsMostRecentlyModifiedCopy(t *testing.T) {
	root := t.TempDir()
	app := newWarpDB(t, filepath.Join(root, "warp-terminal"))
	cli := newWarpDB(t, filepath.Join(root, "warp-terminal", "tui"))
	app.conversation(t, "continued-in-cli", `{}`, "", at(0))
	cli.conversation(t, "continued-in-cli", `{}`, "", at(50))
	app.conversation(t, "continued-in-app", `{}`, "", at(70))
	cli.conversation(t, "continued-in-app", `{}`, "", at(20))
	app.conversation(t, "tied", `{}`, "", at(30))
	cli.conversation(t, "tied", `{}`, "", at(30))
	cli.conversation(t, "cli-only", `{}`, "", at(10))
	for _, order := range [][]string{{app.path, cli.path}, {cli.path, app.path}} {
		refs, err := NewStores(order...).List()
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]SessionRef{}
		for _, ref := range refs {
			got[ref.ID] = ref
		}
		if len(refs) != 4 || got["continued-in-cli"].DBPath != cli.path || got["continued-in-app"].DBPath != app.path ||
			got["tied"].DBPath != order[0] || got["cli-only"].DBPath != cli.path {
			t.Fatalf("stores %v: refs = %+v", order, got)
		}
		if got["continued-in-cli"].ModTimeUnixMS != at(50).UnixMilli() || got["continued-in-app"].ModTimeUnixMS != at(70).UnixMilli() {
			t.Fatalf("stores %v: modification times = %+v", order, got)
		}
	}
}

func TestCandidateBases(t *testing.T) {
	env := func(values map[string]string) func(string) string {
		return func(key string) string { return values[key] }
	}
	home := filepath.FromSlash("/home/dev")
	// An absolute path on the host running the test: the XDG check is filepath.IsAbs, and on
	// Windows a path without a drive letter is not absolute.
	xdgState := filepath.Join(t.TempDir(), "xdg", "state")
	tests := []struct {
		goos string
		env  map[string]string
		want []candidateBase
	}{
		{"darwin", nil, []candidateBase{
			{Dir: filepath.Join(home, "Library", "Group Containers", "2BBY89MBSN.dev.warp", "Library", "Application Support"), Prefixes: []string{"dev.warp.Warp"}},
			{Dir: filepath.Join(home, "Library", "Application Support"), Prefixes: []string{"dev.warp.Warp"}},
		}},
		{"linux", nil, []candidateBase{{Dir: filepath.Join(home, ".local", "state"), Prefixes: []string{"warp-terminal", "warp-oss"}}}},
		{"linux", map[string]string{"XDG_STATE_HOME": xdgState}, []candidateBase{{Dir: xdgState, Prefixes: []string{"warp-terminal", "warp-oss"}}}},
		// A relative XDG directory is invalid by the spec and ignored, as the directories crate does.
		{"linux", map[string]string{"XDG_STATE_HOME": "relative"}, []candidateBase{{Dir: filepath.Join(home, ".local", "state"), Prefixes: []string{"warp-terminal", "warp-oss"}}}},
		{"windows", map[string]string{"LOCALAPPDATA": filepath.FromSlash("/appdata/local")}, []candidateBase{{Dir: filepath.Join(filepath.FromSlash("/appdata/local"), "warp"), Prefixes: []string{"Warp"}, Sub: "data"}}},
		{"windows", nil, []candidateBase{{Dir: filepath.Join(home, "AppData", "Local", "warp"), Prefixes: []string{"Warp"}, Sub: "data"}}},
	}
	for _, tc := range tests {
		if got := candidateBases(tc.goos, home, env(tc.env)); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s %v:\n got %+v\nwant %+v", tc.goos, tc.env, got, tc.want)
		}
	}
	if got := candidateBases("darwin", "", env(nil)); got != nil {
		t.Errorf("no home on macOS = %+v", got)
	}
}

// Every channel and data profile directory is found, with the agent CLI's database under tui/,
// and directories of other apps are not.
func TestFindDatabasesFindsEveryChannelAndTheCLI(t *testing.T) {
	base := t.TempDir()
	touch := func(rel string) string {
		path := filepath.Join(base, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	want := []string{
		touch("warp-terminal/warp.sqlite"),
		touch("warp-terminal/tui/warp.sqlite"),
		touch("warp-terminal-preview/warp.sqlite"),
		touch("warp-terminal-work/warp.sqlite"),
		touch("warp-oss/tui/warp.sqlite"),
	}
	touch("warpish/warp.sqlite")
	touch("other-app/warp.sqlite")
	if err := os.MkdirAll(filepath.Join(base, "warp-terminal-dev", DBName), 0o755); err != nil { // a directory, not a database
		t.Fatal(err)
	}
	got := findDatabases(candidateBase{Dir: base, Prefixes: []string{"warp-terminal", "warp-oss"}})
	sort.Strings(got)
	sort.Strings(want)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("found\n %v\nwant\n %v", got, want)
	}

	win := t.TempDir()
	path := filepath.Join(win, "WarpPreview", "data", DBName)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := findDatabases(candidateBase{Dir: win, Prefixes: []string{"Warp"}, Sub: "data"}); !reflect.DeepEqual(got, []string{path}) {
		t.Fatalf("windows found %v", got)
	}
}

func TestParseSQLiteTime(t *testing.T) {
	want := time.Date(2026, 11, 3, 14, 0, 5, 0, time.UTC)
	for _, value := range []string{"2026-11-03 14:00:05", "2026-11-03T14:00:05", "2026-11-03T14:00:05Z", " 2026-11-03 14:00:05 "} {
		if got := parseSQLiteTime(value); !got.Equal(want) {
			t.Errorf("%q = %v", value, got)
		}
	}
	if got := parseSQLiteTime("2026-11-03 14:00:05.250"); !got.Equal(want.Add(250 * time.Millisecond)) {
		t.Errorf("fractional = %v", got)
	}
	for _, value := range []string{"", "yesterday"} {
		if got := parseSQLiteTime(value); !got.IsZero() {
			t.Errorf("%q = %v", value, got)
		}
	}
}
