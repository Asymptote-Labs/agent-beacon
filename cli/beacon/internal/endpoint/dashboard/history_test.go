package dashboard

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/writer"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// Every test in this package runs with the local history pointed at a path that does not exist,
// so nothing here can read or write a developer's real ~/.beacon/endpoint/history.db. Tests that
// want a history opt in with withHistory.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "beacon-dashboard-test")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	_ = os.Setenv(endpointconfig.HistoryStoreEnv, filepath.Join(dir, "absent", "history.db"))
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

// withHistory points the local history at a fresh path for the rest of the test. The store
// itself is created by the first EnableHistoryStore.
func withHistory(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "history.db")
	t.Setenv(endpointconfig.HistoryStoreEnv, path)
	return path
}

// withoutHistory makes every trace read in the rest of the test take the JSONL scan.
func withoutHistory(t *testing.T) {
	t.Helper()
	t.Setenv(endpointconfig.HistoryStoreEnv, filepath.Join(t.TempDir(), "absent", "history.db"))
}

func newTestLog(t *testing.T, lines [][]byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "logs", "runtime.jsonl")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatalf("mkdir log dir: %v", err)
	}
	writeTestLog(t, path, lines...)
	return path
}

// optIn builds the history from a log. Fixtures are dated in the past, so retention is set far
// beyond them; the retention test sets its own.
func optIn(t *testing.T, path string) {
	t.Helper()
	if _, err := EnableHistoryStore(path, HistoryOptions{RetentionDays: 100 * 365}); err != nil {
		t.Fatalf("EnableHistoryStore: %v", err)
	}
}

// traceStoreIndexedLog writes lines to a new log and opts the test in to a history built from it.
func traceStoreIndexedLog(t *testing.T, lines [][]byte) string {
	t.Helper()
	path := newTestLog(t, lines)
	withHistory(t)
	optIn(t, path)
	return path
}

// traceStoreBlockedLog writes lines to a new log that only the JSONL scan will read.
func traceStoreBlockedLog(t *testing.T, lines [][]byte) string {
	t.Helper()
	withoutHistory(t)
	return newTestLog(t, lines)
}

func mustJSON(t *testing.T, value any) string {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// parityQueries are the search strings the parity test answers both ways: plain words, phrases,
// FTS syntax a naive query would pass through, punctuation, non-ASCII text and IDs.
var parityQueries = []string{
	"", "index", "INDEX LOCAL", "go", "go test", "dashboard go", "endpoint.dashboard", "endpoint/dashboard",
	"(", `"quoted"`, "a-b", "path:/repo", "*", "AND", "NEAR", "ü", "naïve café", "claude_code.token.usage",
	"nothing-matches-this", "  ", "evt", "s1", "codex_cli", "retained answer", "no-near enforce",
}

// followQueries are enough for the tests that compare which events the history holds after
// appends and rotations; query parsing itself is the parity test's job.
var followQueries = []string{"", "late", "event-0003"}

// traceAnswers runs a fixed set of list, search and show queries against a log and returns their
// JSON, keyed by query, so two ways of answering can be compared byte for byte.
func traceAnswers(t *testing.T, path string, showIDs, queries []string) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, q := range queries {
		for _, page := range []int{1, 2} {
			list, err := ReadTraceList(path, TraceQuery{EventQuery: EventQuery{Q: q}, Limit: 3, Page: page})
			if err != nil {
				t.Fatalf("ReadTraceList(%q): %v", q, err)
			}
			out[fmt.Sprintf("list q=%q page=%d", q, page)] = mustJSON(t, list)
		}
		for _, level := range []string{"trace", "event"} {
			search, err := SearchTraces(path, TraceQuery{EventQuery: EventQuery{Q: q}, ResultLevel: level, Limit: 4})
			if err != nil {
				t.Fatalf("SearchTraces(%q, %s): %v", q, level, err)
			}
			out[fmt.Sprintf("search q=%q level=%s", q, level)] = mustJSON(t, search)
		}
		typed, err := SearchTraces(path, TraceQuery{EventQuery: EventQuery{Q: q}, ResultLevel: "event", EventTypes: []string{"command", "agent_text"}, Limit: 50})
		if err != nil {
			t.Fatalf("SearchTraces typed(%q): %v", q, err)
		}
		out[fmt.Sprintf("search q=%q typed", q)] = mustJSON(t, typed)
	}
	for _, state := range []string{"local_only", "LOCAL_ONLY", "shared", "stale"} {
		list, err := ReadTraceList(path, TraceQuery{State: state, Limit: 50})
		if err != nil {
			t.Fatalf("ReadTraceList state=%s: %v", state, err)
		}
		out["list state="+state] = mustJSON(t, list)
	}
	for _, id := range showIDs {
		for name, query := range map[string]TraceQuery{
			"all":      {Limit: 100},
			"page":     {Limit: 2, Offset: 2},
			"past-end": {Limit: 5, Offset: 999},
			"typed":    {Limit: 100, EventTypes: []string{"user_message", "command"}},
			"around":   {AroundEvent: 3, Before: 1, After: 1},
			"agent":    {Limit: 100, EventTypes: []string{"agent_text"}},
			// Lens data reads a whole trace in one call.
			"no-limit":        {EventQuery: EventQuery{NoLimit: true}},
			"no-limit-offset": {EventQuery: EventQuery{NoLimit: true}, Offset: 2},
		} {
			show, ok, err := ShowTrace(path, id, query)
			if err != nil {
				t.Fatalf("ShowTrace(%s, %s): %v", id, name, err)
			}
			out[fmt.Sprintf("show %s %s ok=%v", id, name, ok)] = mustJSON(t, show)
		}
	}
	return out
}

func compareAnswers(t *testing.T, want, got map[string]string) {
	t.Helper()
	for key, w := range want {
		if g, ok := got[key]; !ok || g != w {
			t.Errorf("%s differs\n want %s\n  got %s", key, w, g)
		}
	}
}

// parityFixture is a log with the shapes the projection treats differently: hook and OTLP
// captures, spans, commands with output, file edits, MCP calls, approvals, token usage, metric
// samples the dashboard renames, retained assistant text, sharing metadata in raw, events that
// share an ID, events with no ID, and text in several scripts.
func parityFixture() [][]byte {
	lines := []string{
		`{"timestamp":"2026-06-11T10:00:00Z","event":{"id":"e1","action":"session.started","category":"session"},"harness":{"name":"cursor","collection_method":"hook"},"session":{"id":"s1","working_directory":"/repo/a"},"repository":"repo-a","branch":"main","message":"Session started"}`,
		`{"timestamp":"2026-06-11T10:00:05Z","event":{"id":"e2","action":"prompt.submitted","category":"prompt"},"harness":{"name":"cursor","collection_method":"hook"},"session":{"id":"s1"},"prompt":{"text":"Index local traces for the dashboard, naïve café ü"},"content":{"retention":"full","included":true,"hash":"abc","bytes":40}}`,
		`{"timestamp":"2026-06-11T10:01:00Z","event":{"id":"e3","action":"command.executed","category":"command"},"harness":{"name":"cursor","collection_method":"hook"},"session":{"id":"s1"},"tool":{"name":"Shell","command":"go test ./internal/endpoint/dashboard"},"command":{"command":"go test ./internal/endpoint/dashboard","exit_code":1,"duration_ms":1200,"output":"FAIL a-b path:/repo \"quoted\""}}`,
		`{"timestamp":"2026-06-11T10:01:30Z","event":{"id":"e3","action":"command.executed","category":"command"},"harness":{"name":"cursor","collection_method":"otlp"},"session":{"id":"s1"},"command":{"command":"go test ./internal/endpoint/dashboard","exit_code":0}}`,
		`{"timestamp":"2026-06-11T10:02:00Z","event":{"id":"e4","action":"file.modified","category":"file"},"harness":{"name":"cursor"},"session":{"id":"s1"},"file":{"path":"internal/endpoint/dashboard/traces.go","operation":"modify","language":"go","diff":"+ matchesAllTerms","diff_hash":"dh"}}`,
		`{"timestamp":"2026-06-11T10:02:30Z","event":{"id":"e5","action":"approval.denied","category":"approval"},"harness":{"name":"cursor"},"session":{"id":"s1"},"approval":{"required":true,"decision":"denied","reason":"AND NEAR * not allowed"},"policy":{"id":"no-near","decision":"deny","enforcement":"enforce","reason":"provider denied"}}`,
		`{"timestamp":"2026-06-11T10:03:00Z","event":{"id":"e6","action":"mcp.tool_invoked","category":"mcp"},"harness":{"name":"cursor"},"session":{"id":"s1"},"mcp":{"server":"beacon","tool":"search_sessions","method":{"name":"tools/call"}},"gen_ai":{"tool":{"name":"mcp__beacon__search_sessions","call":{"id":"call-1","arguments":{"query":"index"},"result":"one session"}}},"error":{"type":"mcp_timeout"}}`,
		`{"timestamp":"2026-06-11T10:04:00Z","event":{"action":"session.activity","category":"session"},"harness":{"name":"cursor"},"session":{"id":"s1"},"message":"hook with no event id"}`,
		`{"timestamp":"2026-06-11T11:00:00Z","event":{"id":"o1","action":"tool.invoked","category":"tool"},"harness":{"name":"claude_code","collection_method":"otlp"},"session":{"id":"s2"},"trace":{"id":"t-abc","span_id":"span-1"},"tool":{"name":"Bash"},"message":"root span","model":"claude-opus-5"}`,
		`{"timestamp":"2026-06-11T11:00:01Z","event":{"id":"o2","action":"tool.completed","category":"tool"},"harness":{"name":"claude_code","collection_method":"otlp"},"session":{"id":"s2"},"trace":{"id":"t-abc","span_id":"span-2","parent_span_id":"span-1"},"tool":{"name":"Bash"}}`,
		`{"timestamp":"2026-06-11T11:00:02Z","event":{"id":"o3","action":"token.usage","category":"metric"},"harness":{"name":"claude_code","collection_method":"otlp"},"session":{"id":"s2"},"trace":{"id":"t-abc","span_id":"span-2","parent_span_id":"span-1"},"gen_ai":{"usage":{"input_tokens":120,"output_tokens":30,"cache_read":{"input_tokens":5},"cost_usd":0.0123}},"model":"claude-opus-5"}`,
		`{"timestamp":"2026-06-11T11:00:03Z","event":{"id":"m1","action":"","category":""},"harness":{"name":"claude_code","collection_method":"otlp"},"message":"claude_code.token.usage","raw":{"metric_name":"claude_code.token.usage","otel_signal":"metrics"}}`,
		`{"timestamp":"2026-06-11T11:00:04Z","event":{"id":"m2","action":"metric.observed","category":"metric"},"harness":{"name":"claude_code","collection_method":"otlp"},"message":"claude_code.active_time.total"}`,
		`{"timestamp":"2026-06-11T12:00:00Z","event":{"id":"c1","action":"prompt.submitted","category":"prompt"},"harness":{"name":"codex_cli","collection_method":"hook"},"session":{"id":"s3"},"prompt":{"text":"rotate the flaky fixture"}}`,
		`{"timestamp":"2026-06-11T12:00:10Z","event":{"id":"c2","action":"agent.message","category":"agent"},"harness":{"name":"codex_cli","collection_method":"hook"},"session":{"id":"s3"},"message":"Codex assistant message","gen_ai":{"output":{"messages":[{"role":"assistant","parts":[{"type":"text","content":"the retained answer"},{"type":"reasoning","content":"hidden thought"}]}]}}}`,
		`{"timestamp":"2026-06-11T12:00:11Z","event":{"id":"c3","action":"agent.reasoning","category":"agent"},"harness":{"name":"codex_cli"},"session":{"id":"s3"},"gen_ai":{"output":{"messages":"bare string output"}}}`,
		`{"timestamp":"2026-06-11T12:00:12Z","event":{"id":"c4","action":"session.status","category":"session"},"harness":{"name":"codex_cli"},"session":{"id":"s3"},"raw":{"shared_url":"https://example.test/s3","visibility":"team","remote_event_count":9,"namespace_slug":"acme"}}`,
		`{"timestamp":"not-a-time","event":{"id":"x1","action":"prompt.submitted","category":"prompt"},"harness":{"name":"opencode"},"session":{"id":"s4"},"prompt":{"text":"日本語のプロンプト index"}}`,
		`{"timestamp":"2026-06-11T13:00:00Z","event":{"action":"prompt.submitted","category":"prompt"},"harness":{"name":"opencode"},"session":{"id":"s5"},"prompt":{"text":"no id at all"}}`,
		`not json at all`,
		``,
		// Out of order, as an OpenTelemetry batch lands after the hook events it precedes: this
		// event becomes the first of session s1, which changes the trace's start, its session
		// working directory and its harness version.
		`{"timestamp":"2026-06-11T09:59:59Z","event":{"id":"late1","action":"session.activity","category":"session"},"harness":{"name":"cursor","version":"9.9.9","collection_method":"otlp"},"session":{"id":"s1","working_directory":"/late/first"},"message":"arrived last, happened first"}`,
		// Equal timestamps: unsequenced first, then by sequence, then by position.
		`{"timestamp":"2026-06-11T14:00:00Z","sequence":7,"event":{"id":"q7","action":"tool.invoked","category":"tool"},"harness":{"name":"codex_cli"},"session":{"id":"s6"},"tool":{"name":"seven"}}`,
		`{"timestamp":"2026-06-11T14:00:00Z","sequence":3,"event":{"id":"q3","action":"tool.invoked","category":"tool"},"harness":{"name":"codex_cli"},"session":{"id":"s6"},"tool":{"name":"three"}}`,
		`{"timestamp":"2026-06-11T14:00:00Z","event":{"id":"q0","action":"prompt.submitted","category":"prompt"},"harness":{"name":"codex_cli"},"session":{"id":"s6"},"prompt":{"text":"unsequenced goes first"}}`,
		`{"timestamp":"2026-06-11T13:59:00Z","event":{"id":"q-early","action":"session.started","category":"session"},"harness":{"name":"codex_cli","version":"1.0"},"session":{"id":"s6"}}`,
		`{"timestamp":"2026-06-11T13:00:05Z","event":{"id":"s5b","action":"command.executed","category":"command"},"harness":{"name":"opencode"},"session":{"id":"s5"},"command":{"command":"ls a-b"}}`,
		// Shared with beacon share, then active again: the trace is stale. s8 was shared after
		// its last activity, and the commit link after that does not make it stale.
		`{"timestamp":"2026-06-11T15:00:00Z","event":{"id":"h1","action":"prompt.submitted","category":"prompt"},"harness":{"name":"claude_code","collection_method":"hook"},"session":{"id":"s7"},"prompt":{"text":"share me"}}`,
		`{"timestamp":"2026-06-11T15:01:00Z","event":{"id":"h2","action":"session.shared","category":"session","fidelity":"inferred"},"harness":{"name":"claude_code"},"session":{"id":"s7"},"raw":{"shared_url":"https://beacon.sh/s/s7trace","visibility":"direct","shared_at":"2026-06-11T15:01:00Z","last_refreshed_at":"2026-06-11T15:01:00Z"}}`,
		`{"timestamp":"2026-06-11T15:02:00Z","event":{"id":"h3","action":"command.executed","category":"command"},"harness":{"name":"claude_code","collection_method":"hook"},"session":{"id":"s7"},"command":{"command":"go test ./..."},"message":"later work"}`,
		`{"timestamp":"2026-06-11T16:00:00Z","event":{"id":"k1","action":"prompt.submitted","category":"prompt"},"harness":{"name":"claude_code","collection_method":"hook"},"session":{"id":"s8"},"prompt":{"text":"shared and current"}}`,
		`{"timestamp":"2026-06-11T16:01:00Z","event":{"id":"k2","action":"session.shared","category":"session","fidelity":"inferred"},"harness":{"name":"claude_code"},"session":{"id":"s8"},"raw":{"shared_url":"https://beacon.sh/s/s8trace","visibility":"private","shared_at":"2026-06-11T16:01:00Z","last_refreshed_at":"2026-06-11T16:01:00Z","shared_through":"2026-06-11T16:00:59Z"}}`,
		`{"timestamp":"2026-06-11T16:02:00Z","event":{"id":"k3","action":"session.commit_linked","category":"session","fidelity":"inferred"},"harness":{"name":"claude_code"},"session":{"id":"s8"},"message":"commit linked"}`,
		// The hook reports one prompt twice -- two phases of one path -- and then the export does:
		// the export's report joins the first phase, which alone shows its model.
		`{"timestamp":"2026-06-11T17:00:00Z","event":{"id":"r1","action":"prompt.submitted","category":"prompt"},"harness":{"name":"claude_code","collection_method":"hook"},"session":{"id":"s9"},"prompt":{"id":"6b1d1a0e-3c2f-4b7e-9a8d-1f2e3d4c5b6a","text":"first ask"}}`,
		`{"timestamp":"2026-06-11T17:00:05Z","event":{"id":"r2","action":"prompt.submitted","category":"prompt"},"harness":{"name":"claude_code","collection_method":"hook"},"session":{"id":"s9"},"prompt":{"id":"6b1d1a0e-3c2f-4b7e-9a8d-1f2e3d4c5b6a","text":"second ask"}}`,
		`{"timestamp":"2026-06-11T17:00:09Z","event":{"id":"r3","action":"prompt.submitted","category":"prompt"},"harness":{"name":"claude_code","collection_method":"otlp"},"session":{"id":"s9"},"prompt":{"id":"6b1d1a0e-3c2f-4b7e-9a8d-1f2e3d4c5b6a"},"model":"claude-opus-5"}`,
	}
	out := make([][]byte, len(lines))
	for i, line := range lines {
		out[i] = []byte(line)
	}
	return out
}

var parityShowIDs = []string{
	"session:cursor:s1", "trace:t-abc", "session:codex_cli:s3", "session:opencode:s4", "session:opencode:s5",
	"session:codex_cli:s6", "session:claude_code:s7", "session:claude_code:s8", "session:claude_code:s9", "event:m1", "missing",
}

// The core promise: for the same log, the history answers every list, search and show exactly
// as the JSONL scan does.
func TestHistoryAnswersExactlyLikeTheJSONLScan(t *testing.T) {
	path := newTestLog(t, parityFixture())
	withoutHistory(t)
	want := traceAnswers(t, path, parityShowIDs, parityQueries)

	withHistory(t)
	optIn(t, path)
	compareAnswers(t, want, traceAnswers(t, path, parityShowIDs, parityQueries))
}

func TestHistoryIsNotCreatedWithoutOptIn(t *testing.T) {
	path := newTestLog(t, parityFixture())
	store := endpointconfig.HistoryStorePath()
	if _, err := ReadTraceList(path, TraceQuery{Limit: 10}); err != nil {
		t.Fatal(err)
	}
	if _, err := SearchTraces(path, TraceQuery{EventQuery: EventQuery{Q: "index"}, Limit: 10}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ShowTrace(path, "session:cursor:s1", TraceQuery{Limit: 10}); err != nil {
		t.Fatal(err)
	}
	status, err := TraceStoreStatus(path)
	if err != nil {
		t.Fatal(err)
	}
	if status.Enabled {
		t.Fatalf("status = %#v, want a disabled history", status)
	}
	if HistoryStoreEnabled() {
		t.Fatal("HistoryStoreEnabled reported a store nobody opted in to")
	}
	if _, err := os.Stat(store); !os.IsNotExist(err) {
		t.Fatalf("history store exists after reads without opt-in: %v", err)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(filepath.Dir(path)), "traces.db")); !os.IsNotExist(err) {
		t.Fatalf("a traces.db cache was created: %v", err)
	}
}

func TestHistoryIndexesAndCatchesUp(t *testing.T) {
	prompt := testSchemaEvent("2026-06-11T10:00:00Z", "cursor", "prompt.submitted", "prompt", "repo-a")
	prompt.Event.ID = "evt-prompt"
	prompt.Session = &schema.SessionInfo{ID: "s1", WorkingDirectory: "/repo/a"}
	prompt.Prompt = &schema.PromptInfo{Text: "Index local traces"}
	command := testSchemaEvent("2026-06-11T10:01:00Z", "cursor", "command.executed", "command", "repo-a")
	command.Event.ID = "evt-command"
	command.Session = prompt.Session
	command.Command = &schema.CommandInfo{Command: "go test ./internal/endpoint/dashboard"}
	path := traceStoreIndexedLog(t, marshalEvents(t, prompt, command))

	status, err := TraceStoreStatus(path)
	if err != nil {
		t.Fatal(err)
	}
	if !status.Enabled || status.Path != endpointconfig.HistoryStorePath() || status.Source != traceSourceKey(path) {
		t.Fatalf("status = %#v", status)
	}
	if status.Traces != 1 || status.Events != 2 || status.IndexRows != 3 || status.SizeBytes == 0 {
		t.Fatalf("status = %#v, want 1 trace, 2 events, 3 index rows", status)
	}
	if status.RetentionDays != 100*365 || status.MaxBytes != defaultHistoryMaxBytes {
		t.Fatalf("status settings = %#v", status)
	}
	results, err := SearchTraces(path, TraceQuery{EventQuery: EventQuery{Q: "dashboard"}, ResultLevel: "event", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if results.TotalMatched != 1 || results.Events[0].Event.ID != "evt-command" {
		t.Fatalf("search = %#v", results)
	}

	later := testSchemaEvent("2026-06-11T10:02:00Z", "cursor", "file.modified", "file", "repo-a")
	later.Event.ID = "evt-file"
	later.Session = prompt.Session
	later.File = &schema.FileInfo{Path: "history_store.go", Operation: "modify"}
	writeTestLog(t, path, marshalEvents(t, prompt, command, later)...)

	status, err = TraceStoreStatus(path)
	if err != nil {
		t.Fatal(err)
	}
	if status.Events != 3 || status.IndexRows != 4 {
		t.Fatalf("after append status = %#v, want 3 events and 4 index rows", status)
	}
}

// What the store is for: the log rotates away, the history does not.
func TestHistoryKeepsTracesAfterTheLogIsGone(t *testing.T) {
	path := traceStoreIndexedLog(t, parityFixture())
	for _, archive := range []string{"", ".1", ".2"} {
		_ = os.Remove(path + archive)
	}
	list, err := ReadTraceList(path, TraceQuery{EventQuery: EventQuery{Q: "retained answer"}, Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if list.TotalMatched != 1 || list.Traces[0].ID != "session:codex_cli:s3" {
		t.Fatalf("list after the log was removed = %#v", list)
	}
	show, ok, err := ShowTrace(path, "session:cursor:s1", TraceQuery{Limit: 100})
	if err != nil || !ok || len(show.Events) == 0 {
		t.Fatalf("show after the log was removed ok=%v err=%v events=%d", ok, err, len(show.Events))
	}
}

func TestHistorySearchesLongEventTextInFull(t *testing.T) {
	needle := "needle-after-sixteen-kilobytes"
	prompt := testSchemaEvent("2026-06-11T10:00:00Z", "cursor", "prompt.submitted", "prompt", "repo-a")
	prompt.Event.ID = "evt-prompt"
	prompt.Session = &schema.SessionInfo{ID: "s1"}
	prompt.Prompt = &schema.PromptInfo{Text: strings.Repeat("a", 20*1024) + needle}
	path := traceStoreIndexedLog(t, marshalEvents(t, prompt))
	_ = os.Remove(path) // only the store can answer now
	list, err := ReadTraceList(path, TraceQuery{EventQuery: EventQuery{Q: needle}, Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if list.TotalMatched != 1 {
		t.Fatalf("matched %d traces, want the one whose text holds the needle past 16KB", list.TotalMatched)
	}
}

func TestHistoryKeepsEventsThatShareAnID(t *testing.T) {
	first := testSchemaEvent("2026-06-11T10:00:00Z", "cursor", "command.executed", "command", "repo-a")
	first.Event.ID = "same-event-id"
	first.Session = &schema.SessionInfo{ID: "s1"}
	first.Command = &schema.CommandInfo{Command: "go build ./..."}
	second := first
	second.Timestamp = "2026-06-11T10:00:01Z"
	path := traceStoreIndexedLog(t, marshalEvents(t, first, second))
	status, err := TraceStoreStatus(path)
	if err != nil {
		t.Fatal(err)
	}
	if status.Traces != 1 || status.Events != 2 {
		t.Fatalf("status = %#v, want 1 trace and 2 events", status)
	}
	show, ok, err := ShowTrace(path, "session:cursor:s1", TraceQuery{Limit: 10})
	if err != nil || !ok || len(show.Events) != 2 {
		t.Fatalf("ShowTrace ok=%v err=%v events=%d", ok, err, len(show.Events))
	}
}

// Claude Code's hook and OTLP export both report a Bash call's result, under one call-keyed
// event.id. When the export's report lands after the catch-up that read the hook's, the store still
// sets it aside as the JSONL scan skips it: a catch-up's filter knows what earlier ones read.
func TestHistorySetsAsideARepeatOfALineReadInAnEarlierCatchUp(t *testing.T) {
	report := func(ts, method, session, callID string) schema.Event {
		event := testSchemaEvent(ts, "claude_code", "command.executed", "command", "repo-a")
		event.Event.ID = "executed-" + callID
		event.Harness.CollectionMethod = method
		event.Session = &schema.SessionInfo{ID: session}
		event.Command = &schema.CommandInfo{Command: "go test ./..."}
		event.GenAI = &schema.GenAIInfo{Tool: &schema.GenAIToolInfo{Name: "Bash", Call: &schema.GenAIToolCallInfo{ID: callID}}}
		return event
	}
	hook := report("2026-06-11T10:00:00Z", schema.CollectionMethodHook, "s1", "toolu_1")
	path := traceStoreIndexedLog(t, marshalEvents(t, hook))
	before, err := TraceStoreStatus(path)
	if err != nil {
		t.Fatal(err)
	}
	// The export's report of the hook's call, then another session's call, which shows the second
	// catch-up read past the repeat.
	writeTestLog(t, path, marshalEvents(t, hook,
		report("2026-06-11T10:00:05Z", schema.CollectionMethodOTLP, "s1", "toolu_1"),
		report("2026-06-11T10:01:00Z", schema.CollectionMethodHook, "s2", "toolu_2"))...)
	after, err := TraceStoreStatus(path)
	if err != nil {
		t.Fatal(err)
	}
	if after.Traces != before.Traces+1 || after.Events != before.Events+1 {
		t.Fatalf("status before %#v after %#v, want one more trace and event: s2's call alone", before, after)
	}
	got, ok, err := ShowTrace(path, "session:claude_code:s1", TraceQuery{Limit: 10})
	if err != nil || !ok || len(got.Events) != 1 {
		t.Fatalf("ShowTrace ok=%v err=%v events=%d, want the hook's report alone", ok, err, len(got.Events))
	}
	withoutHistory(t)
	want, _, err := ShowTrace(path, "session:claude_code:s1", TraceQuery{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if mustJSON(t, got) != mustJSON(t, want) {
		t.Fatalf("history\n got %s\nJSONL scan\nwant %s", mustJSON(t, got), mustJSON(t, want))
	}
}

// Two logs can describe the same session. Each is its own source.
func TestHistoryScopesTracesBySourceLog(t *testing.T) {
	withHistory(t)
	dir := filepath.Join(t.TempDir(), "logs")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	shared := testSchemaEvent("2026-06-11T10:00:00Z", "cursor", "prompt.submitted", "prompt", "repo-a")
	shared.Event.ID = "evt-prompt"
	shared.Session = &schema.SessionInfo{ID: "shared-session"}
	shared.Prompt = &schema.PromptInfo{Text: "first log"}
	other := shared
	other.Prompt = &schema.PromptInfo{Text: "second log"}
	first := filepath.Join(dir, "runtime.jsonl")
	second := filepath.Join(dir, "archive.jsonl")
	writeTestLog(t, first, marshalEvents(t, shared)...)
	writeTestLog(t, second, marshalEvents(t, other)...)
	if TraceStorePath(first) != TraceStorePath(second) {
		t.Fatal("both logs should share one history")
	}
	for _, tc := range []struct{ path, want, not string }{{first, "first log", "second log"}, {second, "second log", "first log"}} {
		optIn(t, tc.path)
		status, err := TraceStoreStatus(tc.path)
		if err != nil {
			t.Fatal(err)
		}
		if status.Traces != 1 || status.Events != 1 {
			t.Fatalf("status for %s = %#v", tc.path, status)
		}
		for q, want := range map[string]int{tc.want: 1, tc.not: 0} {
			result, err := SearchTraces(tc.path, TraceQuery{EventQuery: EventQuery{Q: q}, ResultLevel: "event", Limit: 10})
			if err != nil {
				t.Fatal(err)
			}
			if result.TotalMatched != want {
				t.Fatalf("searching %s for %q matched %d, want %d", tc.path, q, result.TotalMatched, want)
			}
		}
	}
}

func TestHistoryTreatsEquivalentLogPathsAsOneSource(t *testing.T) {
	path := traceStoreIndexedLog(t, parityFixture())
	before, err := TraceStoreStatus(path)
	if err != nil {
		t.Fatal(err)
	}
	after, err := TraceStoreStatus(filepath.Join(filepath.Dir(path), ".", "runtime.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if after.Traces != before.Traces || after.Events != before.Events || after.Source != before.Source {
		t.Fatalf("equivalent path status = %#v, want %#v", after, before)
	}
}

// rotatingLog writes every event to a log that rotates at rotateSize and to an unrotated shadow
// log holding every line ever written, so the history over the first can be compared with a JSONL
// scan over the second.
type rotatingLog struct {
	path, shadow string
	rotateSize   int64
	n            int
}

func newRotatingLog(t *testing.T, rotateSize int64) *rotatingLog {
	t.Helper()
	dir := t.TempDir()
	for _, sub := range []string{"logs", "shadow"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return &rotatingLog{path: filepath.Join(dir, "logs", "runtime.jsonl"), shadow: filepath.Join(dir, "shadow", "runtime.jsonl"), rotateSize: rotateSize}
}

// append writes n distinct events. Distinct matters: the writer drops a repeat of a recent event,
// judged against the tail of each file, and the two files' tails differ after a rotation.
func (r *rotatingLog) append(t *testing.T, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		r.n++
		// Every third event is stamped a few seconds before the ones already written, as an
		// OpenTelemetry batch is.
		at := time.Date(2026, 6, 11, 10, 0, 0, 0, time.UTC).Add(time.Duration(r.n) * time.Second)
		if r.n%3 == 0 {
			at = at.Add(-7 * time.Second)
		}
		event := testSchemaEvent(at.Format(time.RFC3339), "cursor", "command.executed", "command", "repo-a")
		event.Session = &schema.SessionInfo{ID: fmt.Sprintf("s%d", r.n%4)}
		event.Command = &schema.CommandInfo{Command: fmt.Sprintf("echo event-%04d %s", r.n, strings.Repeat("x", 120))}
		for _, opts := range []writer.Options{{Path: r.path, RotateSize: r.rotateSize}, {Path: r.shadow, RotateSize: 1 << 40}} {
			if _, err := writer.AppendEvent(event, opts); err != nil {
				t.Fatalf("append: %v", err)
			}
		}
	}
}

// appendRotations appends events until the log has rotated exactly n more times. A rotation is
// seen as the live file shrinking: it only grows until the writer renames it away. (os.SameFile
// cannot tell here on Windows, where it resolves both paths' file IDs when it compares them, after
// the rename, and so always reports the same file.)
func (r *rotatingLog) appendRotations(t *testing.T, n int) {
	t.Helper()
	for rotated, appended := 0, 0; rotated < n; appended++ {
		if appended > 10000 {
			t.Fatalf("log rotated %d times in %d appends, want %d", rotated, appended, n)
		}
		before, beforeErr := os.Stat(r.path)
		r.append(t, 1)
		after, afterErr := os.Stat(r.path)
		if beforeErr == nil && afterErr == nil && after.Size() < before.Size() {
			rotated++
		}
	}
}

func (r *rotatingLog) compare(t *testing.T) {
	t.Helper()
	ids := []string{"session:cursor:s0", "session:cursor:s1", "session:cursor:s2", "session:cursor:s3"}
	history := traceAnswers(t, r.path, ids, followQueries)
	previous := os.Getenv(endpointconfig.HistoryStoreEnv)
	withoutHistory(t)
	want := traceAnswers(t, r.shadow, ids, followQueries)
	t.Setenv(endpointconfig.HistoryStoreEnv, previous)
	compareAnswers(t, want, history)
}

func TestHistoryFollowsTheLogAcrossRotation(t *testing.T) {
	withHistory(t)
	// Three events to a file: a rotation every few appends, and the two appended after a
	// rotation never force another.
	log := newRotatingLog(t, 2*1024)
	log.append(t, 5)
	optIn(t, log.path)
	// One rotation, then three, then more than the local view holds archives between catch-ups:
	// the history reads every file the rotation keeps, not only the view, so the file read last is
	// still there each time and nothing is lost.
	for _, rotations := range []int{1, 3, writer.LocalViewArchives + 2} {
		log.appendRotations(t, rotations)
		log.append(t, 2)
		if _, err := ReadTraceList(log.path, TraceQuery{Limit: 1}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(fmt.Sprintf("%s.%d", log.path, writer.LocalViewArchives+2)); err != nil {
		t.Fatalf("the log never rotated past the local view: %v", err)
	}
	log.compare(t)
	status, err := TraceStoreStatus(log.path)
	if err != nil {
		t.Fatal(err)
	}
	if status.Events != log.n || status.Gaps != 0 || status.GapBytes != 0 {
		t.Fatalf("status = %#v, want %d events and no gap", status, log.n)
	}
}

func TestHistoryRecordsAGapWhenTheLogRotatesPastIt(t *testing.T) {
	withHistory(t)
	log := newRotatingLog(t, 2*1024)
	log.append(t, 3)
	optIn(t, log.path)
	// More rotations with no catch-up than the rotation keeps archives, so files are deleted unread.
	log.appendRotations(t, writer.DefaultRotateArchives+2)
	status, err := TraceStoreStatus(log.path)
	if err != nil {
		t.Fatal(err)
	}
	if status.Gaps == 0 {
		t.Fatalf("status = %#v, want a recorded gap", status)
	}
	if status.Events >= log.n {
		t.Fatalf("history holds %d of %d events after files rotated away unread", status.Events, log.n)
	}
	// Nothing read twice: every stored event is distinct.
	show, ok, err := ShowTrace(log.path, "session:cursor:s1", TraceQuery{Limit: 1000})
	if err != nil || !ok {
		t.Fatalf("ShowTrace ok=%v err=%v", ok, err)
	}
	seen := map[string]bool{}
	for _, event := range show.Events {
		if seen[event.ID] {
			t.Fatalf("event %s stored twice", event.ID)
		}
		seen[event.ID] = true
	}
}

func TestHistoryWaitsForAPartialLine(t *testing.T) {
	withHistory(t)
	lines := parityFixture()
	path := newTestLog(t, lines[:2])
	partial := lines[2][:40]
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(partial); err != nil {
		t.Fatal(err)
	}
	optIn(t, path)
	status, err := TraceStoreStatus(path)
	if err != nil {
		t.Fatal(err)
	}
	if status.Events != 2 {
		t.Fatalf("events = %d, want the two complete lines only", status.Events)
	}
	if _, err := f.Write(append(lines[2][40:], '\n')); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	status, err = TraceStoreStatus(path)
	if err != nil {
		t.Fatal(err)
	}
	if status.Events != 3 {
		t.Fatalf("events = %d, want the completed line read once", status.Events)
	}
}

func TestHistoryTreatsAReplacedOrShrunkFileAsNew(t *testing.T) {
	lines := parityFixture()
	path := traceStoreIndexedLog(t, lines[:5])
	before, err := TraceStoreStatus(path)
	if err != nil {
		t.Fatal(err)
	}
	// Replaced: a new file at the same path, whose first line differs.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	writeTestLog(t, path, lines[13:15]...)
	after, err := TraceStoreStatus(path)
	if err != nil {
		t.Fatal(err)
	}
	if after.Events != before.Events+2 {
		t.Fatalf("after replacement events = %d, want %d", after.Events, before.Events+2)
	}
	// Shrunk in place: shorter than what was read from it.
	writeTestLog(t, path, lines[16])
	shrunk, err := TraceStoreStatus(path)
	if err != nil {
		t.Fatal(err)
	}
	if shrunk.Events != after.Events+1 {
		t.Fatalf("after shrink events = %d, want %d", shrunk.Events, after.Events+1)
	}
}

// Readers and a writer at once, as the MCP server, the CLI and the agents' hooks will be.
func TestHistoryConcurrentWriterAndReaders(t *testing.T) {
	withHistory(t)
	// About four rotations while the readers catch up.
	log := newRotatingLog(t, 8*1024)
	log.append(t, 5)
	optIn(t, log.path)
	done := make(chan struct{})
	var wg sync.WaitGroup
	for reader := 0; reader < 3; reader++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-done:
					return
				default:
				}
				if _, err := ReadTraceList(log.path, TraceQuery{EventQuery: EventQuery{Q: "event"}, Limit: 5}); err != nil {
					t.Errorf("reader: %v", err)
					return
				}
			}
		}()
	}
	log.append(t, 60)
	close(done)
	wg.Wait()
	log.compare(t)
}

func TestHistoryPrunesByRetentionAndSize(t *testing.T) {
	withHistory(t)
	var events []schema.Event
	old := testSchemaEvent("2020-01-01T00:00:00Z", "cursor", "prompt.submitted", "prompt", "repo-a")
	old.Event.ID = "old"
	old.Session = &schema.SessionInfo{ID: "old-session"}
	old.Prompt = &schema.PromptInfo{Text: "an old prompt"}
	events = append(events, old)
	now := time.Now().UTC()
	for i := 0; i < 60; i++ {
		event := testSchemaEvent(now.Add(time.Duration(i-60)*time.Minute).Format(time.RFC3339), "cursor", "prompt.submitted", "prompt", "repo-a")
		event.Event.ID = fmt.Sprintf("recent-%d", i)
		event.Session = &schema.SessionInfo{ID: fmt.Sprintf("recent-%d", i)}
		event.Prompt = &schema.PromptInfo{Text: fmt.Sprintf("recent prompt %d %s", i, noiseText(i, 3000))}
		events = append(events, event)
	}
	path := newTestLog(t, marshalEvents(t, events...))
	status, err := EnableHistoryStore(path, HistoryOptions{RetentionDays: 30})
	if err != nil {
		t.Fatal(err)
	}
	if status.Traces != 60 {
		t.Fatalf("after retention traces = %d, want the 60 recent ones", status.Traces)
	}
	if _, ok, _ := ShowTrace(path, "session:cursor:old-session", TraceQuery{Limit: 10}); ok {
		t.Fatal("a trace past retention is still stored")
	}

	status, err = EnableHistoryStore(path, HistoryOptions{MaxBytes: 256 * 1024})
	if err != nil {
		t.Fatal(err)
	}
	if status.Traces == 0 || status.Traces >= 60 {
		t.Fatalf("after the size cap traces = %d, want some but not all", status.Traces)
	}
	if status.SizeBytes > 256*1024+64*1024 {
		t.Fatalf("store is %d bytes after pruning to a 256KiB cap", status.SizeBytes)
	}
	// The newest trace survives; the oldest recent one does not.
	if _, ok, _ := ShowTrace(path, "session:cursor:recent-59", TraceQuery{Limit: 1}); !ok {
		t.Fatal("the newest trace was pruned")
	}
	if _, ok, _ := ShowTrace(path, "session:cursor:recent-0", TraceQuery{Limit: 1}); ok {
		t.Fatal("the oldest trace survived the size cap")
	}
	// Search stays consistent with what remains.
	result, err := SearchTraces(path, TraceQuery{EventQuery: EventQuery{Q: "recent prompt"}, ResultLevel: "event", Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	if result.TotalMatched != status.Traces {
		t.Fatalf("search matched %d events, want one per remaining trace (%d)", result.TotalMatched, status.Traces)
	}
}

// A pruned trace takes with it the counts of the reports that name no action, a line written
// without an event.id included: they would otherwise outlive retention and the size cap.
func TestHistoryPruneDropsTheCountsOfItsUnnamedReports(t *testing.T) {
	withHistory(t)
	old := testSchemaEvent("2020-01-01T00:00:00Z", "cursor", "session.activity", "session", "repo-a")
	old.Event.ID = ""
	old.Session = &schema.SessionInfo{ID: "old-session"}
	recent := testSchemaEvent(time.Now().UTC().Add(-time.Minute).Format(time.RFC3339), "cursor", "session.activity", "session", "repo-a")
	recent.Event.ID = "recent"
	recent.Session = &schema.SessionInfo{ID: "recent-session"}
	path := newTestLog(t, marshalEvents(t, old, recent))
	if _, err := EnableHistoryStore(path, HistoryOptions{RetentionDays: 30}); err != nil {
		t.Fatal(err)
	}
	store, err := openHistoryStore(false)
	if err != nil {
		t.Fatal(err)
	}
	defer store.close()
	var keys []string
	rows, err := store.db.Query(`SELECT event_key FROM phase_deliveries ORDER BY event_key`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var key string
		if err := rows.Scan(&key); err != nil {
			t.Fatal(err)
		}
		keys = append(keys, key)
	}
	rows.Close()
	if len(keys) != 1 || keys[0] != "recent" {
		t.Fatalf("delivery counts = %v, want only the recent trace's", keys)
	}
}

// A new Beacon version that projects events differently rebuilds what it derives from the stored
// lines rather than serving what the old one derived.
func TestHistoryRebuildsDerivedDataForANewProjection(t *testing.T) {
	path := traceStoreIndexedLog(t, parityFixture())
	withoutHistoryPath := os.Getenv(endpointconfig.HistoryStoreEnv)
	want, _, err := ShowTrace(path, "session:codex_cli:s3", TraceQuery{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	store, err := openHistoryStore(false)
	if err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{
		`UPDATE traces SET aggregate = replace(aggregate, '"title":"rotate the flaky fixture"', '"title":"stale title"')`,
		`UPDATE events SET event_type = 'other', hay = 'stale'`,
		`UPDATE meta SET value = '0' WHERE key = 'derivation_version'`,
	} {
		if _, err := store.db.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	store.close()
	if os.Getenv(endpointconfig.HistoryStoreEnv) != withoutHistoryPath {
		t.Fatal("history path changed")
	}
	got, ok, err := ShowTrace(path, "session:codex_cli:s3", TraceQuery{Limit: 100})
	if err != nil || !ok {
		t.Fatalf("ShowTrace ok=%v err=%v", ok, err)
	}
	if mustJSON(t, got) != mustJSON(t, want) {
		t.Fatalf("after rebuild\n got %s\nwant %s", mustJSON(t, got), mustJSON(t, want))
	}
	result, err := SearchTraces(path, TraceQuery{EventQuery: EventQuery{Q: "retained answer"}, ResultLevel: "event", Limit: 10})
	if err != nil || result.TotalMatched != 1 {
		t.Fatalf("search after rebuild = %#v err=%v", result, err)
	}
}

// historyRepeatLog is a log holding repeats: the hook's and the OTLP export's report of one Bash
// call, and the hook's and a transcript poll's report of one Read under different event IDs. A
// store keeps four of its lines as events: the prompt and one report of each call.
func historyRepeatLog(t *testing.T) [][]byte {
	t.Helper()
	report := func(ts, method, session, id, action, category, callID string) schema.Event {
		event := testSchemaEvent(ts, "claude_code", action, category, "repo-a")
		event.Event.ID = id
		event.Harness.CollectionMethod = method
		event.Session = &schema.SessionInfo{ID: session}
		if callID != "" {
			event.GenAI = &schema.GenAIInfo{Tool: &schema.GenAIToolInfo{Call: &schema.GenAIToolCallInfo{ID: callID}}}
		}
		return event
	}
	command := func(event schema.Event) schema.Event {
		event.Command = &schema.CommandInfo{Command: "go test ./..."}
		return event
	}
	read := func(event schema.Event) schema.Event {
		event.File = &schema.FileInfo{Path: "/repo/a.go"}
		return event
	}
	return marshalEvents(t,
		report("2026-06-11T10:00:00Z", schema.CollectionMethodHook, "s1", "prompt-1", "prompt.submitted", "prompt", ""),
		command(report("2026-06-11T10:00:01Z", schema.CollectionMethodHook, "s1", "executed-toolu_1", "command.executed", "command", "toolu_1")),
		command(report("2026-06-11T10:00:05Z", schema.CollectionMethodOTLP, "s1", "executed-toolu_1", "command.executed", "command", "toolu_1")),
		read(report("2026-06-11T10:00:06Z", schema.CollectionMethodHook, "s1", "read-hook", "file.read", "file", "toolu_2")),
		read(report("2026-06-11T10:00:09Z", schema.CollectionMethodPoll, "s1", "read-poll", "file.read", "file", "toolu_2")),
		command(report("2026-06-11T10:01:00Z", schema.CollectionMethodHook, "s2", "executed-toolu_3", "command.executed", "command", "toolu_3")),
	)
}

// A store derived under older rules may have made a phase of a line the current ones join to
// another phase. The rebuild a new derivation runs places the stored reports again, so the upgraded
// store is the one a fresh catch-up of the log builds, each call's repeats joined to its phase.
func TestHistoryRebuildJoinsRepeatsAnOlderStoreKept(t *testing.T) {
	path := traceStoreIndexedLog(t, historyRepeatLog(t))
	want := historyDump(t)
	wantStatus, err := TraceStoreStatus(path)
	if err != nil || wantStatus.Events != 4 {
		t.Fatalf("fresh store status %#v err=%v, want 4 events: the prompt and one report of each call", wantStatus, err)
	}

	// What older rules left: every line a phase of its own, with derived columns of their own
	// projection, no placing state and no summaries of the current one.
	store, err := openHistoryStore(false)
	if err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{
		`INSERT INTO event_fts (event_fts) VALUES ('delete-all')`,
		`INSERT INTO trace_fts (trace_fts) VALUES ('delete-all')`,
		`INSERT INTO events (id, source_id, record_id, idless, trace_key, seq, event_type, event_id, ts_ns, ord_ts, ord_seq, hay)
			SELECT id, source_id, '', 0, 'stale', 0, 'other', '', 0, 0, 0, 'stale' FROM reports WHERE event_row != id`,
		`UPDATE events SET trace_key = 'stale', seq = 0, event_type = 'other', event_id = '', ts_ns = 0, ord_ts = 0, ord_seq = 0, hay = 'stale'`,
		`UPDATE reports SET event_row = id, repeat_key = '', action_id = '', kind = '', call = 0`,
		`DELETE FROM phase_keys`,
		`DELETE FROM phase_calls`,
		`DELETE FROM phase_deliveries`,
		`DELETE FROM traces`,
		`DELETE FROM trace_checkpoints`,
		`UPDATE meta SET value = '17' WHERE key = 'derivation_version'`,
	} {
		if _, err := store.db.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	store.close()

	gotStatus, err := TraceStoreStatus(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := historyDump(t); got != want {
		t.Fatalf("upgraded store\n%s\nfresh store\n%s", got, want)
	}
	if gotStatus.Events != wantStatus.Events || gotStatus.Traces != wantStatus.Traces {
		t.Fatalf("upgraded status %#v, fresh %#v", gotStatus, wantStatus)
	}
	got, ok, err := ShowTrace(path, "session:claude_code:s1", TraceQuery{Limit: 10})
	if err != nil || !ok {
		t.Fatalf("ShowTrace ok=%v err=%v", ok, err)
	}
	withoutHistory(t)
	scanned, _, err := ShowTrace(path, "session:claude_code:s1", TraceQuery{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if mustJSON(t, got) != mustJSON(t, scanned) {
		t.Fatalf("history\n got %s\nJSONL scan\nwant %s", mustJSON(t, got), mustJSON(t, scanned))
	}
}

// A store whose older rules joined a line to another phase, where the current rules start a phase
// with it, makes it a phase from the report it holds: the rebuild needs no log.
func TestHistoryRebuildStartsAPhaseFromAStoredReport(t *testing.T) {
	path := traceStoreIndexedLog(t, historyRepeatLog(t))
	want := historyDump(t)
	wantStatus, err := TraceStoreStatus(path)
	if err != nil {
		t.Fatal(err)
	}
	// s2's call, the one report of it, joined to the prompt's phase, its events row gone.
	store, err := openHistoryStore(false)
	if err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{
		`UPDATE reports SET event_row = (SELECT min(id) FROM events) WHERE id = (SELECT id FROM events WHERE event_id = 'executed-toolu_3')`,
		`INSERT INTO event_fts (event_fts, rowid, hay) SELECT 'delete', id, hay FROM events WHERE event_id = 'executed-toolu_3'`,
		`DELETE FROM events WHERE event_id = 'executed-toolu_3'`,
		`UPDATE meta SET value = '17' WHERE key = 'derivation_version'`,
	} {
		if _, err := store.db.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	store.close()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}

	gotStatus, err := TraceStoreStatus(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := historyDump(t); got != want {
		t.Fatalf("rebuilt store\n%s\nfresh store\n%s", got, want)
	}
	if gotStatus.Events != wantStatus.Events || gotStatus.Traces != wantStatus.Traces {
		t.Fatalf("rebuilt status %#v, fresh %#v", gotStatus, wantStatus)
	}
}

// A schema-1 store, which kept each line the repeat filter kept as an events row and set the rest
// aside in call_lines, is migrated in place with its log gone: every line becomes a report, and the
// store answers as one a fresh catch-up of the log builds.
func TestHistoryMigratesASchema1Store(t *testing.T) {
	path := traceStoreIndexedLog(t, historyRepeatLog(t))
	want := historyDump(t)
	wantStatus, err := TraceStoreStatus(path)
	if err != nil {
		t.Fatal(err)
	}
	wantTrace, ok, err := ShowTrace(path, "session:claude_code:s1", TraceQuery{Limit: 10})
	if err != nil || !ok {
		t.Fatalf("ShowTrace ok=%v err=%v", ok, err)
	}
	historyToSchema1(t)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}

	gotStatus, err := TraceStoreStatus(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := historyDump(t); got != want {
		t.Fatalf("migrated store\n%s\nfresh store\n%s", got, want)
	}
	if gotStatus.Events != wantStatus.Events || gotStatus.Traces != wantStatus.Traces {
		t.Fatalf("migrated status %#v, fresh %#v", gotStatus, wantStatus)
	}
	got, ok, err := ShowTrace(path, "session:claude_code:s1", TraceQuery{Limit: 10})
	if err != nil || !ok || mustJSON(t, got) != mustJSON(t, wantTrace) {
		t.Fatalf("migrated ShowTrace ok=%v err=%v\n got %s\nwant %s", ok, err, mustJSON(t, got), mustJSON(t, wantTrace))
	}
	store, err := openHistoryStore(false)
	if err != nil {
		t.Fatal(err)
	}
	defer store.close()
	if version, err := store.meta("schema_version"); err != nil || version != strconv.Itoa(historySchemaVersion) {
		t.Fatalf("schema_version=%q err=%v", version, err)
	}
}

// The Stop hook's reply of a turn usually reaches the log before the export's report of it, and
// the history places them in separate catch-ups. It is still one reply, as the JSONL scan shows it.
func TestHistoryJoinsAStopReplyAcrossCatchUps(t *testing.T) {
	path := filepath.Join(t.TempDir(), "logs", "runtime.jsonl")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	reply := func(method, request, text, ts string) schema.Event {
		e := schema.NewEvent(schema.NewEventOptions{Action: "agent.message", Category: "agent", Harness: schema.HarnessInfo{Name: "claude_code", CollectionMethod: method}})
		e.Timestamp = ts
		e.Session = &schema.SessionInfo{ID: "s1"}
		e.GenAI = &schema.GenAIInfo{Output: &schema.GenAIOutputInfo{Messages: asymptoteobserve.TextOutputMessages(text)}}
		if request != "" {
			e.GenAI.Response = &schema.GenAIResponseInfo{ID: request}
		}
		return e
	}
	write := func(events ...schema.Event) {
		for _, e := range events {
			if _, err := writer.AppendEvent(e, writer.Options{Path: path, UserMode: true}); err != nil {
				t.Fatal(err)
			}
		}
	}
	prompt := schema.NewEvent(schema.NewEventOptions{Action: "prompt.submitted", Category: "prompt", Harness: schema.HarnessInfo{Name: "claude_code", CollectionMethod: schema.CollectionMethodHook}})
	prompt.Timestamp, prompt.Session, prompt.Prompt = "2026-06-11T11:00:00Z", &schema.SessionInfo{ID: "s1"}, &schema.PromptInfo{Text: "build it"}
	write(prompt, reply(schema.CollectionMethodHook, "", "All done. The build passes.", "2026-06-11T11:00:05Z"))
	withHistory(t)
	optIn(t, path)
	write(reply(schema.CollectionMethodOTLP, "req_1", "All done. The build passes.", "2026-06-11T11:00:04Z"),
		reply(schema.CollectionMethodPoll, "req_1", "All done.\nThe build passes.", "2026-06-11T11:00:04Z"))

	got, ok, err := ShowTrace(path, "session:claude_code:s1", TraceQuery{Limit: 10})
	if err != nil || !ok {
		t.Fatalf("ShowTrace ok=%v err=%v", ok, err)
	}
	replies := 0
	for _, event := range got.Events {
		if event.Action == "agent.message" {
			replies++
		}
	}
	if replies != 1 {
		t.Fatalf("the trace lists %d replies, want the turn's one: %s", replies, mustJSON(t, got.Events))
	}
	withoutHistory(t)
	want, ok, err := ShowTrace(path, "session:claude_code:s1", TraceQuery{Limit: 10})
	if err != nil || !ok || mustJSON(t, got) != mustJSON(t, want) {
		t.Fatalf("history ShowTrace ok=%v err=%v\n got %s\nwant %s", ok, err, mustJSON(t, got), mustJSON(t, want))
	}
}

// A schema-2 store did not mark the reports a token total counts. Migrated, it marks every one it
// holds, so a trace's total recounted at the next catch-up still counts the usage stored before the
// migration, and the store answers as the log does.
func TestHistoryMigratesASchema2StoreAndKeepsItsTokenTotals(t *testing.T) {
	usage := func(id, ts string, input, output int) []byte {
		return []byte(fmt.Sprintf(`{"timestamp":"%s","event":{"id":"%s","action":"token.usage","category":"metric"},"harness":{"name":"claude_code","collection_method":"otlp"},"session":{"id":"s1"},"gen_ai":{"usage":{"input_tokens":%d,"output_tokens":%d}},"model":"claude-opus-5"}`, ts, id, input, output))
	}
	lines := [][]byte{
		[]byte(`{"timestamp":"2026-06-11T11:00:00Z","event":{"id":"u0","action":"prompt.submitted","category":"prompt"},"harness":{"name":"claude_code","collection_method":"hook"},"session":{"id":"s1"},"prompt":{"text":"count my tokens"}}`),
		usage("u1", "2026-06-11T11:00:01Z", 120, 30),
	}
	path := traceStoreIndexedLog(t, lines)
	historyToSchema2(t)
	writeTestLog(t, path, append(lines, usage("u2", "2026-06-11T11:00:02Z", 200, 50))...)

	got, ok, err := ShowTrace(path, "session:claude_code:s1", TraceQuery{Limit: 10})
	if err != nil || !ok {
		t.Fatalf("ShowTrace ok=%v err=%v", ok, err)
	}
	if usage := got.Trace.TokenUsage; usage == nil || usage.InputTokens != 320 || usage.OutputTokens != 80 {
		t.Fatalf("migrated store's token total = %+v, want both usage reports counted", usage)
	}
	withoutHistory(t)
	want, ok, err := ShowTrace(path, "session:claude_code:s1", TraceQuery{Limit: 10})
	if err != nil || !ok || mustJSON(t, got) != mustJSON(t, want) {
		t.Fatalf("migrated ShowTrace ok=%v err=%v\n got %s\nwant %s", ok, err, mustJSON(t, got), mustJSON(t, want))
	}
}

// A store laid out by a newer Beacon is not read, and not changed: every query reads the log.
func TestHistoryLeavesANewerStoreAlone(t *testing.T) {
	path := traceStoreIndexedLog(t, historyRepeatLog(t))
	newer := map[string]string{"schema_version": strconv.Itoa(historySchemaVersion + 1)}
	for key, version := range historyDerivationVersions {
		newer[key] = strconv.FormatInt(version+1, 10)
	}
	for key, newer := range newer {
		t.Run(key, func(t *testing.T) {
			store, err := openHistoryStore(false)
			if err != nil {
				t.Fatal(err)
			}
			old, err := store.meta(key)
			if err != nil {
				t.Fatal(err)
			}
			if err := store.setMeta(key, newer); err != nil {
				t.Fatal(err)
			}
			store.close()
			if _, err := TraceStoreStatus(path); !errors.Is(err, errHistoryNewer) {
				t.Fatalf("status of a newer store: err=%v, want errHistoryNewer", err)
			}
			got, ok, err := ShowTrace(path, "session:claude_code:s1", TraceQuery{Limit: 10})
			if err != nil || !ok || len(got.Events) != 3 {
				t.Fatalf("ShowTrace beside a newer store ok=%v err=%v events=%d", ok, err, len(got.Events))
			}
			raw, err := sql.Open("sqlite", endpointconfig.HistoryStorePath())
			if err != nil {
				t.Fatal(err)
			}
			var value string
			err = raw.QueryRow(`SELECT value FROM meta WHERE key = ?`, key).Scan(&value)
			if err == nil {
				_, err = raw.Exec(`UPDATE meta SET value = ? WHERE key = ?`, old, key)
			}
			_ = raw.Close()
			if err != nil || value != newer {
				t.Fatalf("newer store changed: %s=%q err=%v", key, value, err)
			}
		})
	}
}

// historyToSchema2 lays the store out as a schema-2 store holds the same log: no report marked as
// one a token total counts.
func historyToSchema2(t *testing.T) {
	t.Helper()
	store, err := openHistoryStore(false)
	if err != nil {
		t.Fatal(err)
	}
	defer store.close()
	for _, stmt := range []string{
		`DROP INDEX reports_tokens_by_event`,
		`ALTER TABLE reports DROP COLUMN counts_tokens`,
		`UPDATE meta SET value = '2' WHERE key = 'schema_version'`,
	} {
		if _, err := store.db.Exec(stmt); err != nil {
			t.Fatalf("%v\n%s", err, stmt)
		}
	}
}

// historyToSchema1 lays the store out as a schema-1 store holds the same log: the head report of
// each phase an events row with its line, every other report a set-aside line in call_lines.
func historyToSchema1(t *testing.T) {
	t.Helper()
	store, err := openHistoryStore(false)
	if err != nil {
		t.Fatal(err)
	}
	defer store.close()
	for _, stmt := range []string{
		`CREATE TABLE events_schema1 (
			id INTEGER PRIMARY KEY, source_id INTEGER NOT NULL, file_key TEXT NOT NULL, offset INTEGER NOT NULL,
			record_id TEXT NOT NULL, line_no INTEGER NOT NULL, idless INTEGER NOT NULL, trace_key TEXT NOT NULL,
			seq INTEGER NOT NULL, event_type TEXT NOT NULL, event_id TEXT NOT NULL, ts_ns INTEGER NOT NULL,
			ord_ts INTEGER NOT NULL, ord_seq INTEGER NOT NULL, span_id TEXT NOT NULL DEFAULT '',
			parent_span_id TEXT NOT NULL DEFAULT '', otel_trace_id TEXT NOT NULL DEFAULT '',
			span_name TEXT NOT NULL DEFAULT '', hay TEXT NOT NULL, line BLOB NOT NULL,
			UNIQUE (source_id, file_key, offset))`,
		// Schema-1 row IDs counted kept lines only.
		`INSERT INTO events_schema1 SELECT row_number() OVER (ORDER BY e.id), e.source_id, r.file_key, r.offset, e.record_id, r.line_no,
			e.idless, e.trace_key, e.seq, e.event_type, e.event_id, e.ts_ns, e.ord_ts, e.ord_seq, e.span_id, e.parent_span_id,
			e.otel_trace_id, e.span_name, e.hay, r.line FROM events e JOIN reports r ON r.id = e.id`,
		`CREATE TABLE call_lines (id INTEGER PRIMARY KEY, source_id INTEGER NOT NULL, call INTEGER NOT NULL,
			event_row INTEGER NOT NULL, file_key TEXT, offset INTEGER, line BLOB)`,
		`INSERT INTO call_lines (source_id, call, event_row, file_key, offset, line)
			SELECT r.source_id, 1, s.id, r.file_key, r.offset, r.line FROM reports r
			JOIN reports h ON h.id = r.event_row JOIN events_schema1 s ON s.file_key = h.file_key AND s.offset = h.offset
			WHERE r.event_row != r.id ORDER BY r.id`,
		`INSERT INTO event_fts (event_fts) VALUES ('delete-all')`,
		`DROP TABLE events`,
		`ALTER TABLE events_schema1 RENAME TO events`,
		`CREATE INDEX events_by_trace ON events (source_id, trace_key, seq)`,
		`CREATE INDEX events_idless ON events (source_id, file_key) WHERE idless = 1`,
		`INSERT INTO event_fts (event_fts) VALUES ('rebuild')`,
		`DROP TABLE reports`,
		`DROP TABLE scan_cache`,
		`DROP TABLE phase_keys`,
		`DROP TABLE phase_calls`,
		`DROP TABLE phase_deliveries`,
		`UPDATE meta SET value = '1' WHERE key = 'schema_version'`,
		`UPDATE meta SET value = '21' WHERE key = 'derivation_version'`,
	} {
		if _, err := store.db.Exec(stmt); err != nil {
			t.Fatalf("%v\n%s", err, stmt)
		}
	}
	var asides int
	if err := store.db.QueryRow(`SELECT COUNT(*) FROM call_lines`).Scan(&asides); err != nil || asides != 2 {
		t.Fatalf("set-aside lines=%d err=%v, want the OTLP report of toolu_1 and the poll's of toolu_2", asides, err)
	}
}

// historyDump is the store's content apart from row IDs: the phases, every report and the phase it
// is in (both by place in the log), what placing remembers, the summaries and the search index. A
// report's line number is left out: a line a schema-1 store set aside has none.
func historyDump(t *testing.T) string {
	t.Helper()
	store, err := openHistoryStore(false)
	if err != nil {
		t.Fatal(err)
	}
	defer store.close()
	var out strings.Builder
	for _, query := range []string{
		`SELECT r.file_key, r.offset, e.record_id, e.idless, e.trace_key, e.seq, e.event_type, e.event_id, e.ts_ns, e.ord_ts, e.ord_seq,
			e.span_id, e.parent_span_id, e.otel_trace_id, e.span_name, e.hay FROM events e JOIN reports r ON r.id = e.id ORDER BY e.id`,
		`SELECT r.file_key, r.offset, p.offset, r.repeat_key, r.action_id, r.kind, r.call, r.counts_tokens, r.session_id, hex(r.line)
			FROM reports r JOIN reports p ON p.id = r.event_row ORDER BY r.id`,
		`SELECT k.key, k.method, r.offset FROM phase_keys k JOIN reports r ON r.id = k.event_row ORDER BY k.key`,
		`SELECT action_id, counts FROM phase_calls ORDER BY action_id`,
		`SELECT event_key, deliveries FROM phase_deliveries ORDER BY event_key`,
		`SELECT trace_key, started_ns, updated_ns, retain_ns, state, visibility, event_count, aggregate, hay FROM traces ORDER BY trace_key`,
		`SELECT r.offset, f.hay FROM event_fts f JOIN reports r ON r.id = f.rowid ORDER BY r.id`,
		`SELECT t.trace_key, f.hay FROM trace_fts f JOIN traces t ON t.id = f.rowid ORDER BY t.trace_key`,
	} {
		rows, err := store.db.Query(query)
		if err != nil {
			t.Fatal(err)
		}
		columns, err := rows.Columns()
		if err != nil {
			t.Fatal(err)
		}
		values := make([]any, len(columns))
		targets := make([]any, len(columns))
		for i := range values {
			targets[i] = &values[i]
		}
		for rows.Next() {
			if err := rows.Scan(targets...); err != nil {
				t.Fatal(err)
			}
			for _, value := range values {
				if raw, ok := value.([]byte); ok {
					value = string(raw)
				}
				fmt.Fprintf(&out, "%v\t", value)
			}
			out.WriteString("\n")
		}
		if err := rows.Close(); err != nil {
			t.Fatal(err)
		}
		out.WriteString("--\n")
	}
	return out.String()
}

func TestHistoryResetRemovesTheStore(t *testing.T) {
	path := traceStoreIndexedLog(t, parityFixture())
	if !HistoryStoreEnabled() {
		t.Fatal("history not enabled after reindex")
	}
	if err := ResetHistoryStore(); err != nil {
		t.Fatal(err)
	}
	if HistoryStoreEnabled() {
		t.Fatal("history still enabled after reset")
	}
	status, err := TraceStoreStatus(path)
	if err != nil || status.Enabled {
		t.Fatalf("status after reset = %#v err=%v", status, err)
	}
}

func TestHistoryStoreIsPrivateToItsOwner(t *testing.T) {
	testenv.RequirePOSIXFileModes(t)
	traceStoreIndexedLog(t, parityFixture())
	info, err := os.Stat(endpointconfig.HistoryStorePath())
	if err != nil {
		t.Fatal(err)
	}
	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Fatalf("history store mode = %o, want 600", mode)
	}
}

func TestHistoryRemovesTheLegacyTraceCache(t *testing.T) {
	path := newTestLog(t, parityFixture())
	legacy := filepath.Join(filepath.Dir(filepath.Dir(path)), "traces.db")
	if err := os.WriteFile(legacy, []byte("old cache"), 0o600); err != nil {
		t.Fatal(err)
	}
	withHistory(t)
	optIn(t, path)
	if _, err := os.Stat(legacy); !os.IsNotExist(err) {
		t.Fatalf("traces.db still present after opting in: %v", err)
	}
}

// On Windows a rename fails while any handle lacks FILE_SHARE_DELETE. A catch-up holding a log
// file must not stop the writer rotating it.
func TestOpenLogFileAllowsTheWriterToRotate(t *testing.T) {
	path := newTestLog(t, parityFixture())
	f, err := openLogFile(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatalf("rename with the log open for reading: %v", err)
	}
}

// noiseText is deterministic text without repeats, so its search index is as large as real text's.
func noiseText(seed, n int) string {
	var b strings.Builder
	sum := sha256.Sum256([]byte(fmt.Sprint(seed)))
	for b.Len() < n {
		sum = sha256.Sum256(sum[:])
		b.WriteString(hex.EncodeToString(sum[:]))
		b.WriteByte(' ')
	}
	return b.String()[:n]
}

// The store keeps only the raw keys in historyRawKeys. A raw key the dashboard reads and the store
// drops would make a rebuilt history differ from the log, so every one must be listed. The trace
// projection the dashboard calls lives in pkg/asymptoteobserve (tracebuild.go), so its reads count.
func TestHistoryKeepsEveryRawKeyTheDashboardReads(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	projection, err := filepath.Glob(filepath.Join("..", "..", "..", "..", "..", "pkg", "asymptoteobserve", "tracebuild*.go"))
	if err != nil || len(projection) == 0 {
		t.Fatalf("trace projection sources not found: %v", err)
	}
	files = append(files, projection...)
	pattern := regexp.MustCompile(`(?:(?:rawString|traceRawString)\([^,]+, |(?:intFromRaw|traceIntFromRaw)\([^,]+, |Raw\[)"([^"]+)"`)
	found := 0
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, match := range pattern.FindAllStringSubmatch(string(data), -1) {
			found++
			if !historyRawKeys[match[1]] {
				t.Errorf("%s reads raw key %q, which the history store drops; add it to historyRawKeys", file, match[1])
			}
		}
	}
	if found < 10 {
		t.Fatalf("found %d raw key reads; the pattern no longer matches the code", found)
	}
}

func TestStoredLineKeepsEverythingButUnreadRawKeys(t *testing.T) {
	line := []byte(`{"timestamp":"t","future_field":{"a":1},"raw":{"metric_name":"m","attributes":{"prompt":"secret"},"shared_url":"u"},"event":{"id":"x"}}`)
	stored, err := storedLine(line)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"event":{"id":"x"},"future_field":{"a":1},"raw":{"metric_name":"m","shared_url":"u"},"timestamp":"t"}`
	if string(stored) != want {
		t.Fatalf("stored line = %s, want %s", stored, want)
	}
	roundTrip, err := decompressLine(compressLine(stored))
	if err != nil || string(roundTrip) != want {
		t.Fatalf("round trip = %s, %v", roundTrip, err)
	}
	onlyUnread, err := storedLine([]byte(`{"raw":{"attributes":{}},"event":{"id":"y"}}`))
	if err != nil || string(onlyUnread) != `{"event":{"id":"y"}}` {
		t.Fatalf("stored line without kept raw keys = %s, %v", onlyUnread, err)
	}
}

// Events that arrive after later ones are folded into their place in the trace, both before the
// first checkpoint and after one, and the trace reads exactly as the JSONL scan reads it.
func TestHistoryRefoldsWhenAnEventArrivesLate(t *testing.T) {
	previousEvery := historyCheckpointEvery
	historyCheckpointEvery = 4
	t.Cleanup(func() { historyCheckpointEvery = previousEvery })
	withHistory(t)
	path := newTestLog(t, nil)
	base := time.Date(2026, 6, 11, 10, 0, 0, 0, time.UTC)
	var lines [][]byte
	appendEvent := func(at time.Time, id, text string) {
		event := testSchemaEvent(at.Format(time.RFC3339Nano), "claude_code", "prompt.submitted", "prompt", "repo-a")
		event.Event.ID = id
		event.Session = &schema.SessionInfo{ID: "long"}
		event.Prompt = &schema.PromptInfo{Text: text}
		lines = append(lines, marshalEvents(t, event)...)
		writeTestLog(t, path, lines...)
	}
	for i := 0; i < 12; i++ {
		appendEvent(base.Add(time.Duration(i)*time.Second), fmt.Sprintf("in-order-%d", i), fmt.Sprintf("prompt %d", i))
	}
	optIn(t, path)
	check := func(label string) {
		t.Helper()
		ids := []string{"session:claude_code:long"}
		history := traceAnswers(t, path, ids, followQueries)
		previous := os.Getenv(endpointconfig.HistoryStoreEnv)
		withoutHistory(t)
		want := traceAnswers(t, path, ids, followQueries)
		t.Setenv(endpointconfig.HistoryStoreEnv, previous)
		for key, w := range want {
			if history[key] != w {
				t.Fatalf("%s: %s differs from the JSONL scan", label, key)
			}
		}
	}
	// Lands after the second checkpoint (event 8).
	appendEvent(base.Add(10*time.Second+time.Millisecond), "late-after-checkpoint", "late near the end")
	check("after a checkpoint")
	// Lands between the first two checkpoints.
	appendEvent(base.Add(5*time.Second+time.Millisecond), "late-mid", "late in the middle")
	check("between checkpoints")
	// Becomes the first event: the trace refolds from its start.
	appendEvent(base.Add(-time.Hour), "late-first", "late and first")
	check("first event")
	show, ok, err := ShowTrace(path, "session:claude_code:long", TraceQuery{Limit: 1})
	if err != nil || !ok || show.Events[0].ID != "late-first" || show.Trace.EventCount != 15 {
		t.Fatalf("show = %#v ok=%v err=%v", show.Range, ok, err)
	}
}

// A late report joins a phase the store folded in an earlier catch-up: the phase is merged again
// and moves to the trace its merged event projects to -- here the session's, once the hook's
// report of a command arrives that the OTLP export put in a trace of its own -- and a trace left
// with no events goes. A reused call id's next call arrives later too. Each step answers as the
// JSONL scan does, and a term only one capture path's report carries finds the phase.
func TestHistoryMergesALateReportIntoAFoldedPhase(t *testing.T) {
	// A checkpoint after every event, so refolding from where a phase left starts from one.
	previousEvery := historyCheckpointEvery
	historyCheckpointEvery = 1
	t.Cleanup(func() { historyCheckpointEvery = previousEvery })
	withHistory(t)
	path := newTestLog(t, nil)
	var lines [][]byte
	appendLines := func(more ...string) {
		for _, line := range more {
			lines = append(lines, []byte(line))
		}
		writeTestLog(t, path, lines...)
	}
	ids := []string{"session:claude_code:s9", "trace:t-move", "session:omp:s10"}
	queries := []string{"", "elusive-marker", "go test", "b.go", "otlp-only-model", "otlp-only-model elusive-marker"}
	check := func(label string) {
		t.Helper()
		history := traceAnswers(t, path, ids, queries)
		previous := os.Getenv(endpointconfig.HistoryStoreEnv)
		withoutHistory(t)
		want := traceAnswers(t, path, ids, queries)
		t.Setenv(endpointconfig.HistoryStoreEnv, previous)
		for key, w := range want {
			if history[key] != w {
				t.Errorf("%s: %s differs from the JSONL scan\n want %s\n  got %s", label, key, w, history[key])
			}
		}
	}
	ompCall := func(ts, action, path string) string {
		file := ""
		if path != "" {
			file = `,"file":{"path":"` + path + `"}`
		}
		return `{"timestamp":"` + ts + `","event":{"id":"` + action + `-` + ts + `","action":"` + action + `","category":"tool"},"harness":{"name":"omp","collection_method":"hook"},"session":{"id":"s10"},"tool":{"name":"read"},"gen_ai":{"tool":{"name":"read","call":{"id":"read_12"}}}` + file + `}`
	}
	appendLines(
		`{"timestamp":"2026-06-11T10:00:00Z","event":{"id":"p9","action":"prompt.submitted","category":"prompt"},"harness":{"name":"claude_code","collection_method":"hook"},"session":{"id":"s9"},"prompt":{"text":"run the tests"}}`,
		`{"timestamp":"2026-06-11T10:00:05Z","event":{"id":"executed-toolu_9","action":"command.executed","category":"command"},"harness":{"name":"claude_code","collection_method":"otlp"},"session":{"id":"s9"},"trace":{"id":"t-move","span_id":"sp-9"},"model":"otlp-only-model","command":{"command":"go test ./...","duration_ms":900},"gen_ai":{"tool":{"name":"Bash","call":{"id":"toolu_9"}}}}`,
		ompCall("2026-06-11T10:01:00Z", "tool.invoked", ""),
		ompCall("2026-06-11T10:01:01Z", "file.read", "a.go"),
	)
	optIn(t, path)
	check("before the hook's report")
	if _, ok, err := ShowTrace(path, "trace:t-move", TraceQuery{Limit: 10}); err != nil || !ok {
		t.Fatalf("before the hook's report the export's command is in its own trace: ok=%v err=%v", ok, err)
	}

	appendLines(
		`{"timestamp":"2026-06-11T10:00:03Z","event":{"id":"executed-toolu_9","action":"command.executed","category":"command"},"harness":{"name":"claude_code","collection_method":"hook"},"session":{"id":"s9"},"command":{"command":"go test ./...","exit_code":1,"output":"FAIL elusive-marker"},"gen_ai":{"tool":{"name":"Bash","call":{"id":"toolu_9"}}}}`,
		ompCall("2026-06-11T10:01:02Z", "tool.invoked", ""),
		ompCall("2026-06-11T10:01:03Z", "file.read", "b.go"),
	)
	check("after the hook's report")
	if _, ok, err := ShowTrace(path, "trace:t-move", TraceQuery{Limit: 10}); err != nil || ok {
		t.Fatalf("trace:t-move is still listed after its only phase moved to the session: ok=%v err=%v", ok, err)
	}
	show, ok, err := ShowTrace(path, "session:claude_code:s9", TraceQuery{Limit: 10})
	if err != nil || !ok || len(show.Events) != 2 {
		t.Fatalf("session trace ok=%v err=%v events=%d", ok, err, len(show.Events))
	}
	command := show.Events[1]
	if command.Timestamp != "2026-06-11T10:00:03Z" || strings.Join(command.CollectionMethods, ",") != "hook,otlp" || command.Command == nil || command.Command.Output == nil {
		t.Fatalf("the command is not merged from both reports: %s", mustJSON(t, command))
	}
	search, err := SearchTraces(path, TraceQuery{EventQuery: EventQuery{Q: "otlp-only-model elusive-marker"}, ResultLevel: "event", Limit: 10})
	if err != nil || search.TotalMatched != 1 {
		t.Fatalf("a phase is found by terms its two reports carry: %s err=%v", mustJSON(t, search), err)
	}
	status, err := TraceStoreStatus(path)
	if err != nil || status.Traces != 2 {
		t.Fatalf("status %#v err=%v, want the session's and omp's traces", status, err)
	}
}

// A retention longer than time.Duration can hold must keep everything, not wrap around and prune
// everything.
func TestHistoryVeryLongRetentionKeepsEverything(t *testing.T) {
	path := newTestLog(t, parityFixture())
	withHistory(t)
	for _, days := range []int{maxHistoryRetentionDays, 365000, 1 << 40} {
		status, err := EnableHistoryStore(path, HistoryOptions{RetentionDays: days})
		if err != nil {
			t.Fatal(err)
		}
		if status.Traces == 0 {
			t.Fatalf("retention of %d days pruned every trace", days)
		}
	}
	if cutoff := retentionCutoff(time.Now(), 1<<40); cutoff != math.MinInt64 {
		t.Fatalf("cutoff for an overflowing retention = %d, want no expiry", cutoff)
	}
}

// An event the writer left without an ID is named by where it sits in the log, and the name
// changes when the file rotates. The store renames it too, so show and search keep matching the
// JSONL path.
func TestHistoryRenamesIDlessEventsWhenTheirFileRotates(t *testing.T) {
	withHistory(t)
	idless := func(ts, session, text string) []byte {
		return []byte(`{"timestamp":"` + ts + `","event":{"action":"prompt.submitted","category":"prompt"},"harness":{"name":"cursor"},"session":{"id":"` + session + `"},"prompt":{"text":"` + text + `"},"trace":{"id":"t-idless","span_id":"sp-` + text + `"}}`)
	}
	path := newTestLog(t, [][]byte{
		idless("2026-06-11T10:00:00Z", "a", "first-idless"),
		[]byte(`{"timestamp":"2026-06-11T10:00:01Z","event":{"id":"with-id","action":"command.executed","category":"command"},"harness":{"name":"cursor"},"session":{"id":"a"},"command":{"command":"ls"}}`),
		idless("2026-06-11T10:00:02Z", "a", "second-idless"),
	})
	optIn(t, path)
	// Rotate: the live file becomes .1 and a new live file starts.
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	writeTestLog(t, path, idless("2026-06-11T10:00:03Z", "a", "third-idless"))
	ids := []string{"trace:t-idless"}
	queries := []string{"", "line-1", "archive-1-line-3", "archive-1", "line-3"}
	history := traceAnswers(t, path, ids, queries)
	previous := os.Getenv(endpointconfig.HistoryStoreEnv)
	withoutHistory(t)
	want := traceAnswers(t, path, ids, queries)
	t.Setenv(endpointconfig.HistoryStoreEnv, previous)
	compareAnswers(t, want, history)
	rotated := want[`search q="archive-1-line-3" level=event`]
	if !strings.Contains(rotated, "archive-1-line-3") {
		t.Fatalf("fixture did not produce a rotated ID: %s", rotated)
	}
}

// An event's error and policy blocks are part of the trace projection, served and searchable on the
// JSONL scan and the history alike. A session-store MCP failure keeps its mcp action and records only
// error.type, so without it no lens could tell the call failed; a command that exited nonzero
// failed (asymptoteobserve.Outcome), and is named so too. Cursor names no call, so its hook and
// export reports of e3 are two phases, and only the one that exited 1 failed.
func TestTraceEventsCarryTheErrorTypeAndPolicyBlock(t *testing.T) {
	path := newTestLog(t, parityFixture())
	for name, setup := range map[string]func(){
		"jsonl":   func() { withoutHistory(t) },
		"history": func() { withHistory(t); optIn(t, path) },
	} {
		setup()
		show, ok, err := ShowTrace(path, "session:cursor:s1", TraceQuery{Limit: 100})
		if err != nil || !ok {
			t.Fatalf("%s: ShowTrace = ok %v, err %v", name, ok, err)
		}
		var policy *TracePolicyV1
		for _, event := range show.Events {
			switch {
			case event.ID == "e6" && (event.Error == nil || event.Error.Type != "mcp_timeout"):
				t.Fatalf("%s: e6 error = %#v, want mcp_timeout", name, event.Error)
			case event.ID == "e3" && event.Command != nil && event.Command.ExitCode != nil && *event.Command.ExitCode != 0:
				if event.Error == nil || event.Error.Type != asymptoteobserve.ToolFailedErrorType {
					t.Fatalf("%s: failed e3 error = %#v, want %s", name, event.Error, asymptoteobserve.ToolFailedErrorType)
				}
			case event.ID != "e6" && event.Error != nil:
				t.Fatalf("%s: %s error = %#v, want none", name, event.ID, event.Error)
			}
			if event.ID == "e5" {
				policy = event.Policy
			}
		}
		want := TracePolicyV1{ID: "no-near", Decision: "deny", Enforcement: "enforce", Reason: "provider denied"}
		if policy == nil || *policy != want {
			t.Fatalf("%s: e5 policy = %#v, want %#v", name, policy, want)
		}
		for q, id := range map[string]string{"mcp_timeout": "e6", "no-near": "e5"} {
			found, err := SearchTraces(path, TraceQuery{EventQuery: EventQuery{Q: q}, ResultLevel: "event", Limit: 10})
			if err != nil || found.TotalMatched != 1 || found.Events[0].Event.ID != id {
				t.Fatalf("%s: search for %q = %+v, %v", name, q, found, err)
			}
		}
	}
}
