package zedsession

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"os"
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

// Token spend is emitted once per sweep as the delta of the thread's cumulative total since the
// cursor last recorded it: it is captured when it grows (a mid-turn or multi-request sweep), not
// double counted when it is unchanged, and the cursor advances only once the event is written.
func TestEmitTokenUsageEmitsDeltaOncePerGrowth(t *testing.T) {
	data := fixtureSession(t, "thread_current.json", SessionRef{ID: "t", UpdatedAt: "2026-01-02T03:10:00Z"})
	cursor := &Cursor{}
	summary := &SummaryResult{}
	opts := CollectOptions{Print: true, Out: &bytes.Buffer{}}

	changed := false
	if err := emitTokenUsage(data, cursor, opts, summary, &changed); err != nil {
		t.Fatalf("first emit: %v", err)
	}
	if !changed || summary.EventsEmitted != 1 {
		t.Fatalf("first emit: changed=%v events=%d, want true/1", changed, summary.EventsEmitted)
	}
	if cursor.CumulativeTokens == nil || *cursor.CumulativeTokens != data.Thread.CumulativeTokenUsage {
		t.Fatalf("cursor cumulative = %v, want the thread total recorded", cursor.CumulativeTokens)
	}

	// Unchanged total: no re-emit, no double count.
	changed = false
	if err := emitTokenUsage(data, cursor, opts, summary, &changed); err != nil {
		t.Fatalf("second emit: %v", err)
	}
	if changed || summary.EventsEmitted != 1 {
		t.Fatalf("unchanged total re-emitted: changed=%v events=%d", changed, summary.EventsEmitted)
	}

	// The total grows (another request in the turn): the delta is emitted.
	data.Thread.CumulativeTokenUsage.OutputTokens += 250
	changed = false
	if err := emitTokenUsage(data, cursor, opts, summary, &changed); err != nil {
		t.Fatalf("growth emit: %v", err)
	}
	if !changed || summary.EventsEmitted != 2 {
		t.Fatalf("growth emit: changed=%v events=%d, want true/2", changed, summary.EventsEmitted)
	}
}

// When Zed records no cumulative total (cumulative_token_usage is all zero, as its agent leaves it),
// token spend is still emitted, per user turn from request_token_usage: so a Zed session is never left
// without token.usage. Each turn's delta is captured once, the per-turn figure is kept in the cursor,
// and a turn that grows (another request in its tool loop) emits again.
func TestEmitTokenUsageFallsBackToRequestWhenNoCumulative(t *testing.T) {
	data := fixtureSession(t, "thread_zero_cumulative.json", SessionRef{ID: "t", UpdatedAt: "2026-01-02T03:10:00Z"})
	if !data.Thread.CumulativeTokenUsage.empty() {
		t.Fatal("fixture should carry no cumulative total")
	}
	cursor := &Cursor{}
	summary := &SummaryResult{}
	buf := &bytes.Buffer{}
	opts := CollectOptions{Print: true, Out: buf}

	// Both turns' per-request usage is emitted, and tracked per turn in the cursor (not as a cumulative
	// total, so the cumulative path is not entered).
	changed := false
	if err := emitTokenUsage(data, cursor, opts, summary, &changed); err != nil {
		t.Fatalf("first emit: %v", err)
	}
	if !changed || summary.EventsEmitted != 2 {
		t.Fatalf("first emit: changed=%v events=%d, want true/2 (one per turn)", changed, summary.EventsEmitted)
	}
	if cursor.CumulativeTokens != nil {
		t.Error("the request fallback must not record a cumulative total")
	}
	if got := cursor.RequestTokens["u2"]; got != data.Thread.RequestTokenUsage["u2"] {
		t.Errorf("cursor u2 request usage = %v, want the turn's recorded usage", got)
	}

	// A second, unchanged sweep re-emits nothing.
	changed = false
	if err := emitTokenUsage(data, cursor, opts, summary, &changed); err != nil {
		t.Fatalf("second emit: %v", err)
	}
	if changed || summary.EventsEmitted != 2 {
		t.Fatalf("unchanged turns re-emitted: changed=%v events=%d", changed, summary.EventsEmitted)
	}

	// One turn makes another request (its usage grows): only that turn's delta is emitted, and the
	// cursor stays on the request source it started with.
	grown := data.Thread.RequestTokenUsage["u2"]
	grown.OutputTokens += 120
	data.Thread.RequestTokenUsage["u2"] = grown
	changed = false
	if err := emitTokenUsage(data, cursor, opts, summary, &changed); err != nil {
		t.Fatalf("growth emit: %v", err)
	}
	if !changed || summary.EventsEmitted != 3 {
		t.Fatalf("growth emit: changed=%v events=%d, want true/3", changed, summary.EventsEmitted)
	}
	if cursor.CumulativeTokens != nil {
		t.Error("a thread that began on request usage must stay on it, never switching to cumulative")
	}
}

// A thread that began emitting from per-request usage never switches to the cumulative total even if
// Zed later starts recording one, so the two sources never double-count the same spend.
func TestEmitTokenUsageStaysOnRequestSourceWhenCumulativeAppears(t *testing.T) {
	data := fixtureSession(t, "thread_zero_cumulative.json", SessionRef{ID: "t", UpdatedAt: "2026-01-02T03:10:00Z"})
	cursor := &Cursor{}
	summary := &SummaryResult{}
	opts := CollectOptions{Print: true, Out: &bytes.Buffer{}}

	changed := false
	if err := emitTokenUsage(data, cursor, opts, summary, &changed); err != nil {
		t.Fatalf("first emit: %v", err)
	}
	before := summary.EventsEmitted

	// Zed now records a (large) cumulative total. The thread is already on the request source, so the
	// cumulative total is ignored rather than emitted as a second, overlapping figure.
	data.Thread.CumulativeTokenUsage = TokenUsage{InputTokens: 9000, OutputTokens: 4000}
	changed = false
	if err := emitTokenUsage(data, cursor, opts, summary, &changed); err != nil {
		t.Fatalf("second emit: %v", err)
	}
	if changed || summary.EventsEmitted != before {
		t.Fatalf("a cumulative total appearing double-counted spend: changed=%v events=%d want %d", changed, summary.EventsEmitted, before)
	}
}

// A thread in a legacy format this collector cannot decode is skipped: it is not reported as
// collected (no session.started, nothing emitted, counted as skipped), and it is not re-read until
// Zed rewrites it to the current format, at which point it is collected normally.
func TestCollectSkipsLegacyThread(t *testing.T) {
	legacy := []byte(`{"version":"0.2.0","summary":"old","messages":[` +
		`{"id":1,"role":"User","segments":[{"type":"text","text":"hi"}],"tool_uses":[],"tool_results":[]}]}`)
	p := newSweep(t)
	writeThreadsDB(t, p.dir, []threadRow{{ID: "s", UpdatedAt: "2026-01-01T00:00:00Z", Data: legacy}})

	got := p.run(t, nil)
	if got.EventsEmitted != 0 || got.SessionsChanged != 0 {
		t.Fatalf("legacy thread emitted %d events / %d changed, want 0/0", got.EventsEmitted, got.SessionsChanged)
	}
	if got.Skipped != 1 {
		t.Fatalf("legacy thread skipped = %d, want 1", got.Skipped)
	}

	// A second sweep does not re-read it (modification time unchanged).
	again := p.run(t, nil)
	if again.Skipped != 0 || again.EventsEmitted != 0 {
		t.Fatalf("second sweep re-touched the legacy thread: skipped=%d events=%d", again.Skipped, again.EventsEmitted)
	}

	// Zed upgrades the thread to the current format on the next open (updated_at advances): now it is
	// collected and no longer skipped.
	upsertThread(t, p.dir, "s", "2026-01-01T01:00:00Z", threadJSON(userMsg("u1", "hi"), agentMsg("hello")))
	upgraded := p.run(t, nil)
	if upgraded.Skipped != 0 {
		t.Fatalf("upgraded thread still reported skipped = %d", upgraded.Skipped)
	}
	if upgraded.EventsEmitted == 0 || upgraded.SessionsChanged != 1 {
		t.Fatalf("upgraded thread not collected: events=%d changed=%d", upgraded.EventsEmitted, upgraded.SessionsChanged)
	}
}

// A watch or scheduled sweep that reads a turn while it is still streaming, then reads it again once
// it finishes, must not leave readers with two copies of the same command or message. Zed rewrites
// the message as it streams (so the content hash changes and the cursor re-emits the turn), but the
// event ids are keyed by the turn and tool ids, not the content, so the re-emitted copies reuse the
// ids of the first sweep and readers dedupe them. This is the regression the content-hash id caused.
func TestCollectMidTurnReemitReusesEventIDs(t *testing.T) {
	p := newSweep(t)

	// Sweep 1: the agent turn is mid-stream -- a terminal call with no result yet and partial text.
	midTurn := threadJSON(
		userMsg("u1", "run the tests"),
		`{"Agent":{"content":[`+
			`{"Text":"Running the tests"},`+
			`{"ToolUse":{"id":"call-1","name":"terminal","input":{"type":"json","value":{"command":"go test ./..."}}}}`+
			`],"tool_results":{}}}`,
	)
	writeThreadsDB(t, p.dir, []threadRow{{ID: "s", UpdatedAt: "2026-01-01T00:00:00Z", Data: midTurn}})
	p.run(t, nil)

	// Sweep 2: the turn finished -- the text grew and the terminal result arrived. updated_at advances,
	// so the sweep re-reads the rewritten agent message.
	done := threadJSON(
		userMsg("u1", "run the tests"),
		`{"Agent":{"content":[`+
			`{"Text":"Running the tests now and reporting back"},`+
			`{"ToolUse":{"id":"call-1","name":"terminal","input":{"type":"json","value":{"command":"go test ./..."}}}}`+
			`],"tool_results":{"call-1":{"tool_use_id":"call-1","is_error":false,"content":[{"Text":"ok\nCommand executed successfully."}]}}}}`,
	)
	upsertThread(t, p.dir, "s", "2026-01-01T01:00:00Z", done)
	p.run(t, nil)

	// The log holds both sweeps' writes, but each action resolves to one event id, so a reader that
	// keeps the first event per id sees one command and one message, not two.
	ids := logEventIDs(t, p.log)
	for _, action := range []string{"command.executed", "agent.message"} {
		if n := len(ids[action]); n != 1 {
			t.Errorf("%s resolved to %d distinct event ids across the mid-turn and completed sweeps, want 1 (readers must dedupe)", action, n)
		}
	}
}

// logEventIDs reads a runtime log and returns, per event action, the set of distinct event ids seen.
func logEventIDs(t *testing.T, path string) map[string]map[string]bool {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read log: %v", err)
	}
	out := map[string]map[string]bool{}
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var ev struct {
			Event struct {
				ID     string `json:"id"`
				Action string `json:"action"`
			} `json:"event"`
		}
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("decode log line: %v", err)
		}
		if out[ev.Event.Action] == nil {
			out[ev.Event.Action] = map[string]bool{}
		}
		out[ev.Event.Action][ev.Event.ID] = true
	}
	return out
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
