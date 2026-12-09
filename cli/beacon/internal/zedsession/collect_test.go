package zedsession

import (
	"database/sql"
	"path/filepath"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/writer"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionsync"
)

func threadJSON(msgs ...string) []byte {
	return []byte(`{"version":"0.3.0","title":"t","model":{"model":"m"},"messages":[` + strings.Join(msgs, ",") + `]}`)
}

func userMsg(id, text string) string {
	return `{"User":{"id":"` + id + `","content":[{"Text":"` + text + `"}]}}`
}

func agentMsg(text string) string {
	return `{"Agent":{"content":[{"Text":"` + text + `"}],"tool_results":{}}}`
}

// upsertThread writes or replaces one thread row in an existing threads.db.
func upsertThread(t *testing.T, dir, id, updatedAt string, data []byte) {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(dir, "threads", "threads.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer db.Close()
	if _, err := db.Exec(`INSERT OR REPLACE INTO threads (id, summary, updated_at, data_type, data) VALUES (?, ?, ?, ?, ?)`,
		id, "t", updatedAt, "zstd", zstdCompress(t, data)); err != nil {
		t.Fatalf("upsert: %v", err)
	}
}

type sweepPaths struct {
	dir   string
	state string
	log   string
}

func newSweep(t *testing.T) sweepPaths {
	t.Helper()
	root := t.TempDir()
	return sweepPaths{dir: filepath.Join(root, "zed"), state: filepath.Join(root, "state.json"), log: filepath.Join(root, "runtime.jsonl")}
}

func (p sweepPaths) run(t *testing.T, budget *writer.Budget) SummaryResult {
	t.Helper()
	summary, err := CollectOnce(CollectOptions{DataDir: p.dir, StatePath: p.state, LogPath: p.log, UserMode: true, Write: true, Budget: budget})
	if err != nil && !sessionsync.Stopped(err) {
		t.Fatalf("collect: %v", err)
	}
	return summary
}

func TestCollectIsIdempotent(t *testing.T) {
	p := newSweep(t)
	writeThreadsDB(t, p.dir, []threadRow{
		{ID: "s", UpdatedAt: "2026-01-01T00:00:00Z", Data: threadJSON(userMsg("u1", "hi"), agentMsg("hello"))},
	})

	first := p.run(t, nil)
	// session.started + prompt(u1) + agent.message = 3.
	if first.EventsEmitted != 3 || first.SessionsChanged != 1 {
		t.Fatalf("first sweep = %d events, %d changed; want 3, 1", first.EventsEmitted, first.SessionsChanged)
	}

	second := p.run(t, nil)
	if second.EventsEmitted != 0 || second.SessionsChanged != 0 {
		t.Fatalf("second sweep re-emitted %d events; a committed thread must not be re-read", second.EventsEmitted)
	}
}

func TestCollectAppendEmitsOnlyNewMessages(t *testing.T) {
	p := newSweep(t)
	writeThreadsDB(t, p.dir, []threadRow{
		{ID: "s", UpdatedAt: "2026-01-01T00:00:00Z", Data: threadJSON(userMsg("u1", "hi"), agentMsg("hello"))},
	})
	p.run(t, nil)

	// A later turn is appended; updated_at advances.
	upsertThread(t, p.dir, "s", "2026-01-01T01:00:00Z", threadJSON(userMsg("u1", "hi"), agentMsg("hello"), userMsg("u2", "more"), agentMsg("ok")))
	got := p.run(t, nil)
	// Only u2's prompt and the new agent.message; no new session.started.
	if got.EventsEmitted != 2 {
		t.Fatalf("append sweep emitted %d events, want 2 (the appended tail only)", got.EventsEmitted)
	}
	if got.SessionsChanged != 1 {
		t.Fatalf("append sweep changed %d sessions, want 1", got.SessionsChanged)
	}
}

func TestCollectEditReemitsRewrittenTail(t *testing.T) {
	p := newSweep(t)
	writeThreadsDB(t, p.dir, []threadRow{
		{ID: "s", UpdatedAt: "2026-01-01T00:00:00Z", Data: threadJSON(userMsg("u1", "hi"), agentMsg("hello"), userMsg("u2", "more"), agentMsg("ok"))},
	})
	p.run(t, nil)

	// The user edits the first agent turn, so Zed rewrites it and drops everything after it. The
	// unchanged prefix is message 0 (u1); messages 1.. are rewritten.
	upsertThread(t, p.dir, "s", "2026-01-01T02:00:00Z", threadJSON(userMsg("u1", "hi"), agentMsg("hello, revised")))
	got := p.run(t, nil)
	// Only the rewritten agent.message at index 1 is re-emitted.
	if got.EventsEmitted != 1 {
		t.Fatalf("edit sweep emitted %d events, want 1 (the rewritten tail only)", got.EventsEmitted)
	}
}

func TestCollectBudgetStopResumes(t *testing.T) {
	p := newSweep(t)
	writeThreadsDB(t, p.dir, []threadRow{
		{ID: "s", UpdatedAt: "2026-01-01T00:00:00Z", Data: threadJSON(userMsg("u1", "hi"), agentMsg("hello"))},
	})

	// A budget of one byte refuses the first append, so the sweep stops having written nothing and
	// commits no progress.
	stopped := p.run(t, writer.NewBudget(1))
	if stopped.EventsEmitted != 0 {
		t.Fatalf("budget-stopped sweep emitted %d events, want 0", stopped.EventsEmitted)
	}

	// With no budget the whole thread is read: the stop left the cursor where it could resume.
	resumed := p.run(t, nil)
	if resumed.EventsEmitted != 3 {
		t.Fatalf("resumed sweep emitted %d events, want 3 (nothing lost to the earlier stop)", resumed.EventsEmitted)
	}
}
