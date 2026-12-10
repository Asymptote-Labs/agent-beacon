package warpsession

import (
	"database/sql"
	"os"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
)

// The task fixtures in testdata are made-up conversations encoded with Warp's own generated
// protobuf code (warp-proto-apis, apis/multi_agent/v1, rev c70916a6), so the decoder is held to the
// wire format Warp writes rather than to an encoder of Beacon's. Only the encoded bytes are kept
// here. root.pb is a conversation's root task, child.pb the subagent task its tc-sub call starts,
// and legacy.pb a task with a shell result in the pre-command_finished shape and an errored request.

// fixtureBase is the time of the first message of every fixture task.
var fixtureBase = time.Date(2026, 11, 3, 14, 0, 0, 0, time.UTC)

func readFixture(t testing.TB, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func decodeFixture(t testing.TB, name string) Task {
	t.Helper()
	task, err := DecodeTask(readFixture(t, name))
	if err != nil {
		t.Fatalf("decode %s: %v", name, err)
	}
	return task
}

// keepMessages re-encodes a task keeping only its first n messages, the way a conversation looks
// part way through. Every other field is copied as it is.
func keepMessages(t testing.TB, blob []byte, n int) []byte {
	t.Helper()
	var out []byte
	seen := 0
	for b := blob; len(b) > 0; {
		num, typ, tagLen := protowire.ConsumeTag(b)
		if tagLen < 0 {
			t.Fatal("bad tag")
		}
		valLen := protowire.ConsumeFieldValue(num, typ, b[tagLen:])
		if valLen < 0 {
			t.Fatal("bad value")
		}
		whole := b[:tagLen+valLen]
		b = b[tagLen+valLen:]
		if num == taskMessages {
			seen++
			if seen > n {
				continue
			}
		}
		out = append(out, whole...)
	}
	return out
}

// appendField appends one length-delimited field to a message's bytes.
func appendField(b []byte, num protowire.Number, value []byte) []byte {
	b = protowire.AppendTag(b, num, protowire.BytesType)
	return protowire.AppendBytes(b, value)
}

// warpDB is a warp.sqlite with the three tables Beacon reads, in the shape Warp's migrations
// leave them.
type warpDB struct {
	path string
	db   *sql.DB
}

func newWarpDB(t testing.TB, dir string) *warpDB {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, DBName)
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	for _, stmt := range []string{
		`CREATE TABLE agent_conversations (id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, conversation_id TEXT NOT NULL UNIQUE, conversation_data TEXT NOT NULL, last_modified_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, summary TEXT)`,
		`CREATE TABLE agent_tasks (id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, conversation_id TEXT NOT NULL, task_id TEXT NOT NULL UNIQUE, task BLOB NOT NULL, last_modified_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
		`CREATE TABLE ai_queries (id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, exchange_id TEXT NOT NULL, conversation_id TEXT NOT NULL, start_ts DATETIME NOT NULL, input TEXT NOT NULL, working_directory TEXT, output_status TEXT NOT NULL, model_id TEXT NOT NULL DEFAULT '', planning_model_id TEXT NOT NULL DEFAULT '', coding_model_id TEXT NOT NULL DEFAULT '')`,
	} {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	return &warpDB{path: path, db: db}
}

func sqliteTime(t time.Time) string { return t.UTC().Format("2006-01-02 15:04:05") }

func (w *warpDB) conversation(t testing.TB, id, data, summary string, modified time.Time) {
	t.Helper()
	var sum interface{}
	if summary != "" {
		sum = summary
	}
	if _, err := w.db.Exec(`INSERT INTO agent_conversations (conversation_id, conversation_data, last_modified_at, summary) VALUES (?, ?, ?, ?)
		ON CONFLICT(conversation_id) DO UPDATE SET conversation_data = excluded.conversation_data, last_modified_at = excluded.last_modified_at, summary = excluded.summary`,
		id, data, sqliteTime(modified), sum); err != nil {
		t.Fatal(err)
	}
}

// task writes one task the way Warp saves a conversation: an upsert by task id.
func (w *warpDB) task(t testing.TB, conversationID, taskID string, blob []byte, modified time.Time) {
	t.Helper()
	if _, err := w.db.Exec(`INSERT INTO agent_tasks (conversation_id, task_id, task, last_modified_at) VALUES (?, ?, ?, ?)
		ON CONFLICT(task_id) DO UPDATE SET task = excluded.task, last_modified_at = excluded.last_modified_at`,
		conversationID, taskID, blob, sqliteTime(modified)); err != nil {
		t.Fatal(err)
	}
}

func (w *warpDB) deleteTask(t testing.TB, taskID string) {
	t.Helper()
	if _, err := w.db.Exec(`DELETE FROM agent_tasks WHERE task_id = ?`, taskID); err != nil {
		t.Fatal(err)
	}
}

func (w *warpDB) query(t testing.TB, conversationID, wd string, start time.Time) {
	t.Helper()
	var dir interface{}
	if wd != "" {
		dir = wd
	}
	if _, err := w.db.Exec(`INSERT INTO ai_queries (exchange_id, conversation_id, start_ts, input, working_directory, output_status, model_id) VALUES (?, ?, ?, '[]', ?, 'completed', 'auto')`,
		"ex-"+start.Format("150405"), conversationID, sqliteTime(start), dir); err != nil {
		t.Fatal(err)
	}
}
