package cursorsession

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionsync"
)

func TestCollectGlobalStorageComposer(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "state.vscdb")
	writeCursorDB(t, dbPath, map[string]string{
		"composerData:composer-1": `{
			"composerId":"composer-1",
			"name":"Investigate build",
			"createdAt":"2026-09-19T20:00:00Z",
			"lastUpdatedAt":"2026-09-19T20:00:03Z",
			"modelConfig":{"modelName":"gpt-5.5"},
			"fullConversationHeadersOnly":[
				{"bubbleId":"u1","type":1},
				{"bubbleId":"a1","type":2},
				{"bubbleId":"t1","type":2}
			]
		}`,
		"bubbleId:composer-1:u1": `{"type":1,"text":"run the tests","createdAt":"2026-09-19T20:00:00Z"}`,
		"bubbleId:composer-1:a1": `{"type":2,"text":"Tests are green","createdAt":"2026-09-19T20:00:01Z"}`,
		"bubbleId:composer-1:t1": `{
			"type":2,
			"createdAt":"2026-09-19T20:00:02Z",
			"context_tokens":185000,
			"context_window_size":200000,
			"toolFormerData":{"name":"run_terminal_cmd","params":"{\"command\":\"go test ./...\"}","result":"ok","status":"success"}
		}`,
	})

	var out bytes.Buffer
	summary, err := CollectOnce(CollectOptions{
		Options:      sessionsync.Options{Print: true, Out: &out},
		GlobalDBPath: dbPath,
		ProjectsDir:  filepath.Join(t.TempDir(), "missing-projects"),
	})
	if err != nil {
		t.Fatalf("CollectOnce() error = %v", err)
	}
	if summary.EventsEmitted != 4 {
		t.Fatalf("events emitted = %d, want 4\n%s", summary.EventsEmitted, out.String())
	}
	events := decodeEvents(t, out.String())
	if actions := eventActions(events); strings.Join(actions, ",") != "prompt.submitted,agent.message,tool.invoked,command.executed" {
		t.Fatalf("actions = %v", actions)
	}
	command := events[3]["command"].(map[string]interface{})
	if command["command"] != "go test ./..." {
		t.Fatalf("command = %#v", command)
	}
	if got := nested(events[3], "harness")["collection_method"]; got != "poll" {
		t.Fatalf("collection method = %v, want poll", got)
	}
	context := nested(events[3], "gen_ai", "context")
	if context["used_tokens"] != float64(185000) || context["limit_tokens"] != float64(200000) {
		t.Fatalf("context = %#v, want used/limit tokens", context)
	}
}

func TestCollectTranscriptJSONL(t *testing.T) {
	root := t.TempDir()
	project := filepath.Join(root, "-tmp-cursor-project", "agent-transcripts")
	if err := os.MkdirAll(project, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(project, "session-1.jsonl"), []byte(strings.Join([]string{
		`{"type":"user_message","id":"u1","text":"hello","timestamp":"2026-09-19T20:00:00Z"}`,
		`{"type":"message","id":"a1","contextTokens":42,"contextWindowSize":100,"message":{"role":"assistant","content":[{"type":"reasoning","text":"thinking"},{"type":"text","text":"hi"}],"model":"claude-sonnet-4"},"timestamp":"2026-09-19T20:00:01Z"}`,
		`{"type":"tool_call","id":"c1","toolCall":{"id":"call-1","name":"read_file","args":{"path":"/tmp/a.txt"}},"timestamp":"2026-09-19T20:00:02Z"}`,
	}, "\n")), 0o644); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	summary, err := CollectOnce(CollectOptions{
		Options:      sessionsync.Options{Print: true, Out: &out},
		GlobalDBPath: filepath.Join(t.TempDir(), "missing.vscdb"),
		ProjectsDir:  root,
	})
	if err != nil {
		t.Fatalf("CollectOnce() error = %v", err)
	}
	if summary.EventsEmitted != 4 {
		t.Fatalf("events emitted = %d, want 4\n%s", summary.EventsEmitted, out.String())
	}
	events := decodeEvents(t, out.String())
	if actions := eventActions(events); strings.Join(actions, ",") != "prompt.submitted,agent.reasoning,agent.message,tool.invoked" {
		t.Fatalf("actions = %v", actions)
	}
	if got := nested(events[1], "gen_ai", "output")["messages"]; got == nil {
		t.Fatalf("reasoning event missing gen_ai output: %#v", events[1])
	}
	context := nested(events[1], "gen_ai", "context")
	if context["used_tokens"] != float64(42) || context["limit_tokens"] != float64(100) {
		t.Fatalf("transcript context = %#v, want used/limit tokens", context)
	}
}

// `status` reports a Cursor trace collected once its cursor has passed every record the trace holds
// at the timestamp the trace has: the one a sweep stores, which a sweep itself does not skip.
func TestUpToDateIsTheReadThroughNotTheSweepSkip(t *testing.T) {
	ref := TraceRef{Kind: "composer", ID: "c1", UpdatedAtUnixMS: 1000}
	state := &State{Traces: map[string]*Cursor{StateKey(ref): {UpdatedAtMS: 1000, LastOrder: 3}}}
	if !state.UpToDate(ref, 3) || state.Collected(ref) {
		t.Fatalf("UpToDate = %t, Collected = %t; want a swept, unchanged trace up to date and read again", state.UpToDate(ref, 3), state.Collected(ref))
	}
	if state.UpToDate(ref, 4) {
		t.Fatal("a trace with a record past the cursor is up to date")
	}
	ref.UpdatedAtUnixMS = 1001
	if state.UpToDate(ref, 3) {
		t.Fatal("a trace whose timestamp moved past the cursor's is up to date")
	}
}

func writeCursorDB(t *testing.T, path string, kv map[string]string) {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TABLE cursorDiskKV (key TEXT PRIMARY KEY, value BLOB)`); err != nil {
		t.Fatal(err)
	}
	for key, value := range kv {
		if _, err := db.Exec(`INSERT INTO cursorDiskKV(key, value) VALUES (?, ?)`, key, []byte(value)); err != nil {
			t.Fatal(err)
		}
	}
}

func decodeEvents(t *testing.T, text string) []map[string]interface{} {
	t.Helper()
	var out []map[string]interface{}
	for _, line := range strings.Split(strings.TrimSpace(text), "\n") {
		var event map[string]interface{}
		if err := json.Unmarshal([]byte(line), &event); err != nil {
			t.Fatalf("decode event: %v\n%s", err, line)
		}
		out = append(out, event)
	}
	return out
}

func eventActions(events []map[string]interface{}) []string {
	out := make([]string, 0, len(events))
	for _, event := range events {
		out = append(out, nested(event, "event")["action"].(string))
	}
	return out
}

func nested(root map[string]interface{}, keys ...string) map[string]interface{} {
	current := root
	for _, key := range keys {
		next, _ := current[key].(map[string]interface{})
		current = next
	}
	return current
}
