package dashboard

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// boundedLog is two sessions' reports interleaved: a prompt's export and transcript copies, and a
// command's export, arrive after other phases began, so a phase's last report is far from its first;
// and an Oh My Pi id names two calls.
func boundedLog(t *testing.T) string {
	t.Helper()
	line := func(ts, harness, method, id, action, session, rest string) string {
		return `{"timestamp":"` + ts + `","schema_version":"1","vendor":"asymptote","product":"beacon","severity":"info","event":{"id":"` + id + `","action":"` + action + `"},"harness":{"name":"` + harness + `","collection_method":"` + method + `"},"session":{"id":"` + session + `"}` + rest + `}`
	}
	bash := `,"gen_ai":{"tool":{"call":{"id":"toolu_1"}}},"command":{"command":"go test ./..."`
	read := `,"gen_ai":{"tool":{"call":{"id":"read_12"}}},"tool":{"name":"read"},"file":{"path":"/repo/a.go"}`
	lines := []string{
		line("2026-12-04T10:00:01Z", "claude_code", "hook", "e-p1", "prompt.submitted", "s1", `,"prompt":{"id":"p1","text":"run the tests"}`),
		line("2026-12-04T10:00:02Z", "claude_code", "hook", "e-p2", "prompt.submitted", "s2", `,"prompt":{"id":"p2","text":"fix the build"}`),
		line("2026-12-04T10:00:03Z", "claude_code", "otlp", "e-p1", "prompt.submitted", "s1", `,"prompt":{"id":"p1"}`),
		line("2026-12-04T10:00:04Z", "claude_code", "hook", "e-run", "command.executed", "s1", bash+`,"output":"ok","exit_code":0}`),
		line("2026-12-04T10:00:05Z", "omp", "plugin", "c-1", "tool.invoked", "s2", read),
		line("2026-12-04T10:00:06Z", "omp", "plugin", "r-1", "file.read", "s2", read),
		line("2026-12-04T10:00:07Z", "omp", "plugin", "c-2", "tool.invoked", "s2", read),
		line("2026-12-04T10:00:08Z", "omp", "plugin", "r-2", "file.read", "s2", read),
		line("2026-12-04T10:00:09Z", "claude_code", "otlp", "e-run", "command.executed", "s1", bash+`,"duration_ms":812}`),
		line("2026-12-04T10:05:00Z", "claude_code", "poll", "t-p1", "prompt.submitted", "s1", `,"prompt":{"id":"p1","text":"run the tests"}`),
	}
	path := filepath.Join(t.TempDir(), "runtime.jsonl")
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// ReadEvents reads the log in two passes and never holds it; what it lists, counts and merges is
// what projecting the whole log at once gives, for a page, a filter or a term only one report holds.
func TestReadEventsListsWhatTheWholeLogProjects(t *testing.T) {
	path := boundedLog(t)
	for name, query := range map[string]EventQuery{
		"page of two":   {Limit: 2},
		"page of fifty": {Limit: 50},
		"no limit":      {NoLimit: true},
		"session":       {Session: "s1", NoLimit: true},
		"action":        {Action: "command.executed", Limit: 1},
		"export's term": {Q: "812", Limit: 10},
	} {
		want, _, err := readPhases(path, query)
		if err != nil {
			t.Fatal(err)
		}
		got, err := ReadEvents(path, query)
		if err != nil {
			t.Fatal(err)
		}
		wantJSON, _ := json.Marshal(want)
		gotJSON, _ := json.Marshal(got)
		if string(gotJSON) != string(wantJSON) {
			t.Fatalf("%s: ReadEvents\n%s\nwant\n%s", name, gotJSON, wantJSON)
		}
		if want.TotalMatched == 0 {
			t.Fatalf("%s: matched nothing; the case checks nothing", name)
		}
	}
}

// A phase is found by any of its reports' event.id, with every path's report; an id no line carries
// is not found.
func TestFindPhaseByEventID(t *testing.T) {
	path := boundedLog(t)
	record, ok, err := FindPhase(path, "t-p1")
	if err != nil || !ok {
		t.Fatalf("FindPhase(t-p1) = %v, %v; want the prompt's phase", ok, err)
	}
	if record.Event.Event.ID != "e-p1" || len(record.Phase.Reports) != 3 {
		t.Fatalf("phase %s with %d reports, want e-p1 with the hook's, the export's and the transcript's", record.Event.Event.ID, len(record.Phase.Reports))
	}
	if _, ok, err := FindPhase(path, "no-such-id"); err != nil || ok {
		t.Fatalf("FindPhase(no-such-id) = %v, %v; want not found", ok, err)
	}
}
