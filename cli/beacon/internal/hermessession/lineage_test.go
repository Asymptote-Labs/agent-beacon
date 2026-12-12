package hermessession

import (
	"database/sql"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionsync"
	"path/filepath"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
)

// withMessageUIDs adds the message_uid column a current Hermes writes, minted once per message,
// and gives the fixture's three rows their uids.
func withMessageUIDs(t *testing.T, dbPath string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	mustExec(t, db, `ALTER TABLE messages ADD COLUMN message_uid TEXT`)
	mustExec(t, db, `UPDATE messages SET message_uid = 'uid-' || id`)
	return db
}

func mustExec(t *testing.T, db *sql.DB, stmt string, args ...interface{}) {
	t.Helper()
	if _, err := db.Exec(stmt, args...); err != nil {
		t.Fatalf("%s: %v", stmt, err)
	}
}

// copyRows inserts a copy of every row of from into session under a new id, the way Hermes clones
// rows: every column but id and active, message_uid included.
func copyRows(t *testing.T, db *sql.DB, from, session string) {
	t.Helper()
	mustExec(t, db, `INSERT INTO messages (session_id, role, content, tool_call_id, tool_calls, tool_name, timestamp, reasoning_content, finish_reason, active, message_uid)
SELECT ?, role, content, tool_call_id, tool_calls, tool_name, timestamp, reasoning_content, finish_reason, 1, message_uid FROM messages WHERE session_id = ? ORDER BY id`, session, from)
}

func collect(t *testing.T, dbPath, dir string) Summary {
	t.Helper()
	summary, err := CollectOnce(CollectOptions{Options: sessionsync.Options{StatePath: filepath.Join(dir, "state.json"), LogPath: filepath.Join(dir, "runtime.jsonl"), Write: true, UserMode: true}, DBPath: dbPath})
	if err != nil {
		t.Fatalf("CollectOnce: %v", err)
	}
	return summary
}

// In-place compaction, Hermes' default, archives a session's rows and re-inserts the carried tail
// as new rows with new ids and the same message_uid. A sweep past them writes only what is new,
// and a first sweep of the compacted session gives each copy the event id its original had.
func TestInPlaceCompactionWritesNothingNew(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "state.db")
	createHermesFixtureDB(t, dbPath)
	db := withMessageUIDs(t, dbPath)
	collect(t, dbPath, dir)
	original := idsByAction(readEvents(t, filepath.Join(dir, "runtime.jsonl")))

	mustExec(t, db, `UPDATE messages SET active = 0`)
	copyRows(t, db, "hermes-session-1", "hermes-session-1")
	mustExec(t, db, `UPDATE messages SET active = 0 WHERE id <= 3`)
	mustExec(t, db, `INSERT INTO messages (session_id, role, content, timestamp, active, message_uid) VALUES ('hermes-session-1', 'user', 'now lint it', 1780632900.0, 1, 'uid-new')`)

	if summary := collect(t, dbPath, dir); summary.EventsEmitted != 1 {
		t.Fatalf("events after compaction = %d, want only the new prompt", summary.EventsEmitted)
	}
	events := readEvents(t, filepath.Join(dir, "runtime.jsonl"))
	if last := events[len(events)-1]; last.Event.Action != "prompt.submitted" || last.Prompt == nil || last.Prompt.ID != "uid-new" {
		t.Fatalf("new event = %s %#v, want the new prompt under its uid", last.Event.Action, last.Prompt)
	}

	fresh := t.TempDir()
	collect(t, dbPath, fresh)
	var copies []schema.Event
	for _, ev := range readEvents(t, filepath.Join(fresh, "runtime.jsonl")) {
		if ev.Prompt == nil || ev.Prompt.ID != "uid-new" {
			copies = append(copies, ev)
		}
	}
	again := idsByAction(copies)
	for action, id := range original {
		if action == "session.ended" || action == "token.usage" {
			continue
		}
		if again[action] != id {
			t.Errorf("%s from the compacted copy = %q, want its original's %q", action, again[action], id)
		}
	}
}

// A rotation or /branch child starts with a copy of its parent's tail, same message_uid, new rows.
// Its copies are replays of the parent: the copied prompt names the parent's prompt, the copied
// call is marked a copy of the parent's (Hermes reuses call ids, so no id names it), and what the
// child adds is its own.
func TestARotationChildsCopiesAreReplaysOfItsParent(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "state.db")
	createHermesFixtureDB(t, dbPath)
	db := withMessageUIDs(t, dbPath)
	mustExec(t, db, `INSERT INTO sessions (id, source, model, cwd, started_at, parent_session_id) VALUES ('hermes-child', 'cli', 'anthropic/claude-opus-4.6', '/repo', 1780633000.0, 'hermes-session-1')`)
	copyRows(t, db, "hermes-session-1", "hermes-child")
	mustExec(t, db, `INSERT INTO messages (session_id, role, content, timestamp, active, message_uid) VALUES ('hermes-child', 'user', 'continue', 1780633001.0, 1, 'uid-child')`)
	collect(t, dbPath, dir)

	var parentPrompt string
	child := map[string][]schema.Event{}
	for _, ev := range readEvents(t, filepath.Join(dir, "runtime.jsonl")) {
		switch {
		case ev.Session.ID == "hermes-session-1" && ev.Event.Action == "prompt.submitted":
			parentPrompt = ev.Action.ID
		case ev.Session.ID == "hermes-child":
			child[ev.Event.Action] = append(child[ev.Event.Action], ev)
		}
	}
	prompts := child["prompt.submitted"]
	if len(prompts) != 2 {
		t.Fatalf("child prompts = %d, want the copy and its own", len(prompts))
	}
	if copied := prompts[0].Action; copied == nil || copied.ID != parentPrompt || copied.ReplayOf != "hermes-session-1" {
		t.Fatalf("copied prompt action = %+v, want the parent's %s as a replay", copied, parentPrompt)
	}
	if own := prompts[1].Action; own == nil || own.ReplayOf != "" || own.ID == parentPrompt {
		t.Fatalf("child's own prompt action = %+v, want an action of its own", own)
	}
	for _, action := range []string{"tool.invoked", "command.executed"} {
		calls := child[action]
		if len(calls) != 1 || !calls[0].Action.ReplayMark() || calls[0].Action.ReplayOf != "hermes-session-1" {
			t.Fatalf("copied %s = %+v, want a replay mark of the parent's call", action, calls)
		}
	}
}

func idsByAction(events []schema.Event) map[string]string {
	out := map[string]string{}
	for _, ev := range events {
		out[ev.Event.Action] = ev.Event.ID
	}
	return out
}
