package crushsession

import (
	"bufio"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/integrations"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/writer"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionsync"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// Session ids in the recordings (testdata/recorded/README.md).
const (
	run1ToolsSession = "3d9ef9c6-798e-439b-83e6-a18876d8c841"
	run1InitSession  = "1fb9e29d-d7d5-47c3-bf72-d4dc2e4d2419"
	run2Session      = "19611c73-4cf7-4045-8074-3efd6c0731eb"
)

// run2Actions is what run2.db maps to: one prompt, then for each of the eight scripted calls the
// reply's reasoning, the call and its result, then the closing reasoning and reply, then the cost.
var run2Actions = []string{
	"session.started",
	"prompt.submitted",
	"agent.reasoning", "tool.invoked", "file.read",
	"agent.reasoning", "tool.invoked", "file.modified",
	"agent.reasoning", "tool.invoked", "file.modified",
	"agent.reasoning", "tool.invoked", "command.executed",
	"agent.reasoning", "tool.invoked", "command.executed",
	"agent.reasoning", "tool.invoked", "command.executed",
	"agent.reasoning", "tool.invoked", "tool.failed",
	"agent.reasoning", "tool.invoked", "mcp.tool_invoked",
	"agent.reasoning", "agent.message",
	"token.usage",
}

type fixture struct {
	dataDir   string
	statePath string
	logPath   string
	// database is the project's crush.db, a copy of a recording.
	database string
}

// newFixture lays out Crush's global data directory with a projects.json naming one project whose
// data directory holds a copy of the recorded database.
func newFixture(t *testing.T, recording string) fixture {
	t.Helper()
	root := t.TempDir()
	f := fixture{
		dataDir:   filepath.Join(root, "share", "crush"),
		statePath: filepath.Join(root, "state", "crush.json"),
		logPath:   filepath.Join(root, "logs", "runtime.jsonl"),
		database:  filepath.Join(root, "work", "project", ".crush", "crush.db"),
	}
	copyFile(t, filepath.Join("testdata", "recorded", recording), f.database)
	f.writeProjects(t, `{"projects":[{"path":`+quote(filepath.Dir(filepath.Dir(f.database)))+`,"data_dir":`+quote(filepath.Dir(f.database))+`}]}`)
	return f
}

func (f fixture) writeProjects(t *testing.T, body string) {
	t.Helper()
	if err := os.MkdirAll(f.dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.dataDir, projectsFileName), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (f fixture) options() CollectOptions {
	return CollectOptions{DataDir: f.dataDir, Options: sessionsync.Options{StatePath: f.statePath, LogPath: f.logPath, Write: true, UserMode: true}}
}

func (f fixture) collect(t *testing.T) SummaryResult {
	t.Helper()
	summary, err := CollectOnce(f.options())
	if err != nil {
		t.Fatal(err)
	}
	return summary
}

// exec changes the fixture's database, the way Crush would.
func (f fixture) exec(t *testing.T, query string, args ...interface{}) {
	t.Helper()
	db, err := sql.Open("sqlite", f.database)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(query, args...); err != nil {
		t.Fatal(err)
	}
}

func copyFile(t *testing.T, from, to string) {
	t.Helper()
	data, err := os.ReadFile(from)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(to), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(to, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func quote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func readLog(t *testing.T, path string) []schema.Event {
	t.Helper()
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []schema.Event
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		var ev schema.Event
		if err := json.Unmarshal(scanner.Bytes(), &ev); err != nil {
			t.Fatalf("unmarshal runtime line: %v", err)
		}
		out = append(out, ev)
	}
	return out
}

func actionsOf(events []schema.Event, session string) []string {
	var actions []string
	for _, ev := range events {
		if ev.Session != nil && ev.Session.ID == session {
			actions = append(actions, ev.Event.Action)
		}
	}
	return actions
}

func only(t *testing.T, events []schema.Event, action string) schema.Event {
	t.Helper()
	var found []schema.Event
	for _, ev := range events {
		if ev.Event.Action == action {
			found = append(found, ev)
		}
	}
	if len(found) != 1 {
		t.Fatalf("%d %s events, want 1", len(found), action)
	}
	return found[0]
}

func TestRecordedSessionMapsToExactActions(t *testing.T) {
	f := newFixture(t, "run2.db")
	summary := f.collect(t)
	events := readLog(t, f.logPath)
	if got := actionsOf(events, run2Session); !slices.Equal(got, run2Actions) {
		t.Fatalf("actions =\n%v\nwant\n%v", got, run2Actions)
	}
	if summary.EventsEmitted != len(run2Actions) || summary.Errors != 0 || summary.MalformedParts != 0 {
		t.Fatalf("summary = %+v", summary)
	}
	for _, ev := range events {
		if ev.Harness.Name != Harness || ev.Harness.CollectionMethod != schema.CollectionMethodPoll {
			t.Fatalf("%s harness = %+v, want crush/poll", ev.Event.Action, ev.Harness)
		}
		if ev.Session.WorkingDirectory != filepath.Dir(filepath.Dir(f.database)) {
			t.Fatalf("%s working directory = %q", ev.Event.Action, ev.Session.WorkingDirectory)
		}
	}
}

// The prompt, the reply, reasoning, the shell call and the cost carry what was recorded.
func TestRecordedSessionCarriesItsContent(t *testing.T) {
	f := newFixture(t, "run2.db")
	f.collect(t)
	events := readLog(t, f.logPath)

	prompt := only(t, events, "prompt.submitted")
	if prompt.Prompt == nil || prompt.Prompt.Text != "Exercise your tools" {
		t.Fatalf("prompt = %+v", prompt.Prompt)
	}
	reply := only(t, events, "agent.message")
	if reply.Content == nil || reply.Content.Hash == "" || reply.Model != "mock" {
		t.Fatalf("reply = content %+v model %q", reply.Content, reply.Model)
	}
	cost := only(t, events, "token.usage")
	usage := cost.GenAI.Usage
	if usage.CostUSD == nil || *usage.CostUSD < 0.00104 || *usage.CostUSD > 0.00106 {
		t.Fatalf("cost = %v, want the session's $0.00105", usage.CostUSD)
	}
	if usage.InputTokens != nil || usage.OutputTokens != nil {
		t.Fatalf("token counts recorded (%v/%v); crush.db holds only the latest call's", usage.InputTokens, usage.OutputTokens)
	}
	var shell schema.Event
	for _, ev := range events {
		if ev.Event.Action == "command.executed" && ev.Command.Command == "echo ok" {
			shell = ev
		}
	}
	if shell.Command == nil || !strings.HasPrefix(shell.Command.Output, "ok\n") || shell.Command.ExitCode != nil {
		t.Fatalf("echo ok = %+v, want its output and no exit code", shell.Command)
	}
}

// Every call in run 2 was seen by both paths, so the backfill must give each result the action the
// real hook binary wrote for it, in the same order. run2-hooks.jsonl is that binary's output.
func TestBackfillClassifiesEveryCallAsTheHooksDid(t *testing.T) {
	f := newFixture(t, "run2.db")
	f.collect(t)
	results := func(events []schema.Event) []string {
		var out []string
		for _, action := range actionsOf(events, run2Session) {
			switch action {
			case "file.read", "file.modified", "command.executed", "tool.failed", "mcp.tool_invoked":
				out = append(out, action)
			}
		}
		return out
	}
	backfill, hooks := results(readLog(t, f.logPath)), results(readLog(t, filepath.Join("testdata", "recorded", "run2-hooks.jsonl")))
	if !slices.Equal(backfill, hooks) {
		t.Fatalf("backfill results %v, hooks %v", backfill, hooks)
	}
}

// With the session's hook events in the log, the sweep writes only what hooks cannot carry: the
// prompt, reasoning and the cost. The hooks' TurnEnd recorded the final reply, so it is not
// written twice; the session start and every tool event are theirs too.
func TestHookCoveredSessionGetsOnlyWhatHooksCannotCarry(t *testing.T) {
	f := newFixture(t, "run2.db")
	copyFile(t, filepath.Join("testdata", "recorded", "run2-hooks.jsonl"), f.logPath)
	hookEvents := len(readLog(t, f.logPath))
	opts := f.options()
	opts.LiveCoverage = integrations.HookCoverage(f.logPath, "crush", Harness)
	summary, err := CollectOnce(opts)
	if err != nil {
		t.Fatal(err)
	}
	var written []string
	for _, ev := range readLog(t, f.logPath)[hookEvents:] {
		written = append(written, ev.Event.Action)
	}
	want := []string{"prompt.submitted"}
	for range 9 {
		want = append(want, "agent.reasoning")
	}
	want = append(want, "token.usage")
	if !slices.Equal(written, want) {
		t.Fatalf("written = %v, want %v", written, want)
	}
	if summary.EventsSuppressedLive != len(run2Actions)-len(want) {
		t.Fatalf("suppressed %d, want %d", summary.EventsSuppressedLive, len(run2Actions)-len(want))
	}

	again, err := CollectOnce(opts)
	if err != nil || again.EventsEmitted != 0 || again.EventsSuppressedLive != 0 {
		t.Fatalf("second sweep = %+v, %v; the cursor should be past every suppressed event", again, err)
	}
}

// A denied permission is a failed tool result in crush.db. It is tool.failed, never an approval.
func TestDeniedPermissionIsAFailedToolNotAnApproval(t *testing.T) {
	f := newFixture(t, "run1.db")
	f.collect(t)
	events := readLog(t, f.logPath)
	got := actionsOf(events, run1InitSession)
	if got[len(got)-1] != "tool.failed" {
		t.Fatalf("init session ends %v, want the denied write as tool.failed", got)
	}
	for _, ev := range events {
		if strings.HasPrefix(ev.Event.Action, "approval.") {
			t.Fatalf("approval synthesized from crush.db: %s", ev.Event.Action)
		}
	}
	// run1's model reported no price, so its sessions cost nothing and no usage is written.
	if slices.Contains(actionsOf(events, run1ToolsSession), "token.usage") {
		t.Fatal("token.usage written for a session that cost nothing")
	}
}

func TestSecondSweepWritesNothing(t *testing.T) {
	f := newFixture(t, "run1.db")
	first := f.collect(t)
	if first.Sessions != 2 || first.SessionsChanged != 2 {
		t.Fatalf("first sweep = %+v", first)
	}
	second := f.collect(t)
	if second.EventsEmitted != 0 || second.SessionsChanged != 0 {
		t.Fatalf("second sweep = %+v", second)
	}
}

// A message Crush adds later is the only thing the next sweep writes, and the cost growth with it.
func TestAGrowingSessionYieldsOnlyItsNewMessages(t *testing.T) {
	f := newFixture(t, "run2.db")
	f.collect(t)
	before := len(readLog(t, f.logPath))

	f.exec(t, `INSERT INTO messages (id, session_id, role, parts, model, created_at, updated_at, finished_at)
		VALUES ('m-new', ?, 'assistant', '[{"type":"text","data":{"text":"One more thing."}}]', 'mock', 1796827100, 1796827100, 1796827100)`, run2Session)
	f.exec(t, `UPDATE sessions SET cost = cost + 0.0001, updated_at = 1796827100 WHERE id = ?`, run2Session)
	f.collect(t)

	events := readLog(t, f.logPath)[before:]
	if got := actionsOf(events, run2Session); !slices.Equal(got, []string{"agent.message", "token.usage"}) {
		t.Fatalf("second sweep wrote %v", got)
	}
	if cost := *events[1].GenAI.Usage.CostUSD; cost < 0.000099 || cost > 0.000101 {
		t.Fatalf("cost growth = %v, want 0.0001", cost)
	}
}

// The newest reply waits until Crush finishes it, even with a summary after it.
func TestAnUnfinishedReplyIsHeldBack(t *testing.T) {
	f := newFixture(t, "run2.db")
	lastReply := `(SELECT MAX(rowid) FROM messages WHERE session_id = ? AND role = 'assistant' AND is_summary_message = 0)`
	f.exec(t, `UPDATE messages SET finished_at = NULL WHERE rowid = `+lastReply, run2Session)
	f.exec(t, `INSERT INTO messages (id, session_id, role, parts, created_at, updated_at, is_summary_message)
		VALUES ('trailing-summary', ?, 'assistant', '[]', 1, 1, 1)`, run2Session)
	f.collect(t)
	got := actionsOf(readLog(t, f.logPath), run2Session)
	if slices.Contains(got, "agent.message") {
		t.Fatalf("an unfinished reply was written: %v", got)
	}

	f.exec(t, `UPDATE messages SET finished_at = created_at WHERE rowid = `+lastReply, run2Session)
	f.collect(t)
	if got := actionsOf(readLog(t, f.logPath), run2Session); !slices.Equal(slices.Sorted(slices.Values(got)), slices.Sorted(slices.Values(run2Actions))) {
		t.Fatalf("after the reply finished the log holds %v", got)
	}
}

func TestAnUnfinishedReplyDoesNotBlockAResumedSession(t *testing.T) {
	f := newFixture(t, "run2.db")
	f.collect(t)
	before := len(readLog(t, f.logPath))
	f.exec(t, `INSERT INTO messages (id, session_id, role, parts, created_at, updated_at, finished_at, is_summary_message) VALUES
		('interrupted', ?, 'assistant', '[{"type":"text","data":{"text":"partial reply"}}]', 2, 2, NULL, 0),
		('interrupted-summary', ?, 'assistant', '[]', 2, 2, NULL, 1),
		('resumed-prompt', ?, 'user', '[{"type":"text","data":{"text":"continue"}}]', 3, 3, NULL, 0),
		('resumed-reply', ?, 'assistant', '[{"type":"text","data":{"text":"complete reply"}}]', 3, 3, 3, 0)`,
		run2Session, run2Session, run2Session, run2Session)
	f.collect(t)
	if got := actionsOf(readLog(t, f.logPath)[before:], run2Session); !slices.Equal(got, []string{"prompt.submitted", "agent.message"}) {
		t.Fatalf("resume wrote %v", got)
	}
	assertCollected(t, f, run2Session)
	if got := f.collect(t); got.EventsEmitted != 0 {
		t.Fatalf("unchanged sweep wrote %+v", got)
	}
}

func assertCollected(t *testing.T, f fixture, sessionID string) {
	t.Helper()
	refs, err := NewStore(f.dataDir, "").List()
	if err != nil {
		t.Fatal(err)
	}
	state, err := LoadState(f.statePath)
	if err != nil {
		t.Fatal(err)
	}
	for _, ref := range refs {
		if ref.ID == sessionID {
			if cursor := state.Cursor(ref); !cursor.Collected(ref) {
				t.Fatalf("session %s not collected: cursor %+v, ref %+v", sessionID, cursor, ref)
			}
			return
		}
	}
	t.Fatalf("session %s not found", sessionID)
}

func TestSubagentCostIsReportedOnlyByTheParent(t *testing.T) {
	f := newFixture(t, "run2.db")
	f.exec(t, `UPDATE sessions SET cost = 0.5 WHERE id = ?`, run2Session)
	f.exec(t, `INSERT INTO sessions (id, parent_session_id, title, cost, created_at, updated_at)
		VALUES ('child', ?, 'subagent', 0.125, 2, 2)`, run2Session)
	f.exec(t, `INSERT INTO messages (id, session_id, role, parts, created_at, updated_at, finished_at) VALUES
		('child-prompt', 'child', 'user', '[{"type":"text","data":{"text":"subtask"}}]', 2, 2, NULL),
		('child-reply', 'child', 'assistant', '[{"type":"text","data":{"text":"done"}},{"type":"tool_call","data":{"id":"child-call","name":"view","input":"{}","finished":true}}]', 2, 2, 2)`)
	f.collect(t)
	events := readLog(t, f.logPath)
	if got := actionsOf(events, "child"); !slices.Equal(got, []string{"session.started", "prompt.submitted", "agent.message", "tool.invoked"}) {
		t.Fatalf("child events = %v", got)
	}
	usage := only(t, events, "token.usage")
	if usage.Session.ID != run2Session || usage.GenAI.Usage.CostUSD == nil || *usage.GenAI.Usage.CostUSD != 0.5 {
		t.Fatalf("expected rolled-up cost of $0.50 on the parent, got %+v", usage)
	}
	assertCollected(t, f, "child")
}

// A cost that went down (Crush reset or summarized the session) is a new baseline: nothing
// negative is written, and growth after it is measured from it.
func TestAShrinkingCostWritesNoNegativeUsage(t *testing.T) {
	f := newFixture(t, "run2.db")
	f.collect(t)
	before := len(readLog(t, f.logPath))
	f.exec(t, `UPDATE sessions SET cost = 0.0002, updated_at = updated_at + 10 WHERE id = ?`, run2Session)
	f.collect(t)
	if after := readLog(t, f.logPath)[before:]; len(after) != 0 {
		t.Fatalf("a shrinking cost wrote %v", actionsOf(after, run2Session))
	}
	f.exec(t, `UPDATE sessions SET cost = 0.0005, updated_at = updated_at + 10 WHERE id = ?`, run2Session)
	f.collect(t)
	after := readLog(t, f.logPath)[before:]
	if len(after) != 1 || *after[0].GenAI.Usage.CostUSD < 0.000299 || *after[0].GenAI.Usage.CostUSD > 0.000301 {
		t.Fatalf("growth after the new baseline = %d events", len(after))
	}
}

func TestABudgetStopsTheSweepWithTheCursorPastOnlyWhatWasWritten(t *testing.T) {
	f := newFixture(t, "run2.db")
	opts := f.options()
	opts.Budget = writer.NewBudget(4096)
	summary, err := CollectOnce(opts)
	if !errors.Is(err, writer.ErrBudgetSpent) {
		t.Fatalf("err = %v, want ErrBudgetSpent", err)
	}
	if summary.EventsEmitted == 0 || summary.EventsEmitted >= len(run2Actions) {
		t.Fatalf("budgeted sweep = %+v", summary)
	}
	f.collect(t)
	ids := map[string]int{}
	for _, ev := range readLog(t, f.logPath) {
		ids[ev.Event.ID]++
	}
	if len(ids) != len(run2Actions) {
		t.Fatalf("log holds %d distinct events, want %d", len(ids), len(run2Actions))
	}
	// Re-mapping the message the budget cut repeats only the events of it that were written,
	// under the same ids, so each event is in the log at most twice and the repeats are no more
	// than the first sweep wrote.
	repeats := 0
	for id, n := range ids {
		if n > 2 {
			t.Fatalf("event %s written %d times", id, n)
		}
		repeats += n - 1
	}
	if repeats > summary.EventsEmitted {
		t.Fatalf("%d repeated events after a sweep that wrote %d", repeats, summary.EventsEmitted)
	}
}

// A compaction summary restates the session for the model and is not recorded. Crush deletes a
// failed one, and the next message may reuse its rowid; that message is still read.
func TestASummaryIsSkippedAndItsReusedRowIDIsStillRead(t *testing.T) {
	f := newFixture(t, "run2.db")
	f.exec(t, `INSERT INTO messages (id, session_id, role, parts, created_at, updated_at, finished_at, is_summary_message)
		VALUES ('summary-1', ?, 'assistant', '[{"type":"text","data":{"text":"summary of the session"}}]', 1, 1, NULL, 1)`, run2Session)
	f.collect(t)
	assertCollected(t, f, run2Session)
	for _, ev := range readLog(t, f.logPath) {
		if carries(ev, "summary of the session") {
			t.Fatalf("the summary was recorded as %s", ev.Event.Action)
		}
	}
	before := len(readLog(t, f.logPath))
	f.exec(t, `DELETE FROM messages WHERE id = 'summary-1'`)
	f.exec(t, `INSERT INTO messages (id, session_id, role, parts, created_at, updated_at)
		VALUES ('prompt-after', ?, 'user', '[{"type":"text","data":{"text":"a prompt after the failed compaction"}}]', 2, 2)`, run2Session)
	f.collect(t)
	after := readLog(t, f.logPath)[before:]
	if got := actionsOf(after, run2Session); !slices.Equal(got, []string{"prompt.submitted"}) {
		t.Fatalf("the message that reused the summary's rowid gave %v", got)
	}
}

// A tool call the model never finished sending was never run, so it is not recorded; the finished
// call beside it is.
func TestAnUnfinishedToolCallIsNotRecorded(t *testing.T) {
	f := newFixture(t, "run2.db")
	f.exec(t, `INSERT INTO messages (id, session_id, role, parts, model, created_at, updated_at, finished_at)
		VALUES ('cut-short', ?, 'assistant', '[{"type":"tool_call","data":{"id":"call-done","name":"bash","input":"{\"command\":\"echo done\"}","finished":true}},{"type":"tool_call","data":{"id":"call-cut","name":"bash","input":"{\"command\":\"rm","finished":false}}]', 'mock', 2, 2, 2)`, run2Session)
	f.collect(t)
	var commands []string
	for _, ev := range readLog(t, f.logPath) {
		if id := callID(ev); ev.Event.Action == "tool.invoked" && (id == "call-done" || id == "call-cut") {
			commands = append(commands, id)
		}
	}
	if !slices.Equal(commands, []string{"call-done"}) {
		t.Fatalf("recorded calls %v, want only the finished one", commands)
	}
}

// Parts are mapped in the order Crush stored them: reasoning after a call stays after it.
func TestPartsKeepTheirStoredOrder(t *testing.T) {
	f := newFixture(t, "run2.db")
	f.exec(t, `INSERT INTO messages (id, session_id, role, parts, model, created_at, updated_at, finished_at)
		VALUES ('ordered', ?, 'assistant', '[{"type":"text","data":{"text":"first I say this"}},{"type":"tool_call","data":{"id":"call-mid","name":"view","input":"{\"file_path\":\"a.go\"}","finished":true}},{"type":"reasoning","data":{"thinking":"then I think"}}]', 'mock', 2, 2, 2)`, run2Session)
	f.collect(t)
	var got []string
	for _, ev := range readLog(t, f.logPath) {
		switch {
		case carries(ev, "first I say this"):
			got = append(got, "text")
		case callID(ev) == "call-mid" && ev.Event.Action == "tool.invoked":
			got = append(got, "call")
		case carries(ev, "then I think"):
			got = append(got, "reasoning")
		}
	}
	if !slices.Equal(got, []string{"text", "call", "reasoning"}) {
		t.Fatalf("parts mapped in order %v", got)
	}
}

func TestDiscovery(t *testing.T) {
	t.Run("no projects.json is nothing to read, not an error", func(t *testing.T) {
		summary, err := CollectOnce(CollectOptions{DataDir: t.TempDir(), Options: sessionsync.Options{StatePath: filepath.Join(t.TempDir(), "s.json"), Write: true, UserMode: true, LogPath: filepath.Join(t.TempDir(), "r.jsonl")}})
		if err != nil || summary.Sessions != 0 {
			t.Fatalf("summary %+v, err %v", summary, err)
		}
	})
	t.Run("a project whose database is gone is passed over", func(t *testing.T) {
		f := newFixture(t, "run2.db")
		gone := filepath.Join(t.TempDir(), "gone")
		f.writeProjects(t, `{"projects":[{"path":`+quote(gone)+`,"data_dir":`+quote(filepath.Join(gone, ".crush"))+`},{"path":`+quote(filepath.Dir(filepath.Dir(f.database)))+`,"data_dir":`+quote(filepath.Dir(f.database))+`}]}`)
		if summary := f.collect(t); summary.Sessions != 1 || summary.Errors != 0 {
			t.Fatalf("summary = %+v", summary)
		}
	})
	t.Run("a database two projects share names no working directory", func(t *testing.T) {
		f := newFixture(t, "run2.db")
		dataDir := quote(filepath.Dir(f.database))
		f.writeProjects(t, `{"projects":[{"path":"/project-a","data_dir":`+dataDir+`},{"path":"/project-b","data_dir":`+dataDir+`}]}`)
		if summary := f.collect(t); summary.Sessions != 1 {
			t.Fatalf("summary = %+v", summary)
		}
		for _, ev := range readLog(t, f.logPath) {
			if ev.Session.WorkingDirectory != "" {
				t.Fatalf("%s working directory = %q, want none", ev.Event.Action, ev.Session.WorkingDirectory)
			}
		}
	})
	t.Run("a project without data_dir uses .crush under its path", func(t *testing.T) {
		f := newFixture(t, "run2.db")
		f.writeProjects(t, `{"projects":[{"path":`+quote(filepath.Dir(filepath.Dir(f.database)))+`}]}`)
		if summary := f.collect(t); summary.Sessions != 1 {
			t.Fatalf("summary = %+v", summary)
		}
	})
	t.Run("a relative data_dir is resolved under the project", func(t *testing.T) {
		f := newFixture(t, "run2.db")
		project := filepath.Dir(filepath.Dir(f.database))
		copyFile(t, f.database, filepath.Join(project, "custom-data", databaseFileName))
		f.writeProjects(t, `{"projects":[{"path":`+quote(project)+`,"data_dir":"custom-data"}]}`)
		if summary := f.collect(t); summary.Sessions != 1 || summary.EventsEmitted != len(run2Actions) {
			t.Fatalf("summary = %+v", summary)
		}
	})
	t.Run("a moved data_directory is read where projects.json says", func(t *testing.T) {
		f := newFixture(t, "run2.db")
		moved := filepath.Join(t.TempDir(), "state")
		copyFile(t, f.database, filepath.Join(moved, databaseFileName))
		f.writeProjects(t, `{"projects":[{"path":"/elsewhere","data_dir":`+quote(moved)+`}]}`)
		f.collect(t)
		if ev := readLog(t, f.logPath)[0]; ev.Session.WorkingDirectory != "/elsewhere" {
			t.Fatalf("working directory = %q, want the project path", ev.Session.WorkingDirectory)
		}
	})
	t.Run("an unreadable projects.json is an error", func(t *testing.T) {
		f := newFixture(t, "run2.db")
		f.writeProjects(t, `{not json`)
		if _, err := CollectOnce(f.options()); err == nil {
			t.Fatal("no error for a projects.json that does not decode")
		}
	})
	t.Run("a database that is not SQLite fails alone", func(t *testing.T) {
		f := newFixture(t, "run2.db")
		bad := filepath.Join(t.TempDir(), "bad", ".crush")
		if err := os.MkdirAll(bad, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(bad, databaseFileName), []byte("not a database"), 0o600); err != nil {
			t.Fatal(err)
		}
		f.writeProjects(t, `{"projects":[{"path":"/bad","data_dir":`+quote(bad)+`},{"path":`+quote(filepath.Dir(filepath.Dir(f.database)))+`,"data_dir":`+quote(filepath.Dir(f.database))+`}]}`)
		summary, err := CollectOnce(f.options())
		if err == nil || summary.Sessions != 1 || summary.EventsEmitted != len(run2Actions) {
			t.Fatalf("summary %+v, err %v: the good database should still be read", summary, err)
		}
	})
}

func TestDefaultDataDirFollowsCrush(t *testing.T) {
	t.Setenv("CRUSH_GLOBAL_DATA", "/custom/crush")
	if got := DefaultDataDir(); got != "/custom/crush" {
		t.Fatalf("with CRUSH_GLOBAL_DATA: %q", got)
	}
	t.Setenv("CRUSH_GLOBAL_DATA", "")
	t.Setenv("XDG_DATA_HOME", "/xdg")
	if got := DefaultDataDir(); got != filepath.Join("/xdg", "crush") {
		t.Fatalf("with XDG_DATA_HOME: %q", got)
	}
}

// Crush's timestamps are whole seconds, so a message and a cost recorded in the same second as
// the last sweep leave every updated_at as it was. The sweep must still see them.
func TestAChangeInTheSameSecondIsNotSkipped(t *testing.T) {
	f := newFixture(t, "run2.db")
	f.collect(t)
	before := len(readLog(t, f.logPath))

	// Crush's triggers stamp the current second on every update; drop them so the change keeps
	// the second the first sweep saw.
	f.exec(t, `DROP TRIGGER update_sessions_updated_at`)
	f.exec(t, `DROP TRIGGER update_messages_updated_at`)
	f.exec(t, `INSERT INTO messages (id, session_id, role, parts, model, created_at, updated_at, finished_at)
		SELECT 'm-same-second', id, 'assistant', '[{"type":"text","data":{"text":"Same second."}}]', 'mock', updated_at, updated_at, updated_at
		FROM sessions WHERE id = ?`, run2Session)
	f.exec(t, `UPDATE sessions SET cost = cost + 0.0001 WHERE id = ?`, run2Session)
	f.collect(t)

	if got := actionsOf(readLog(t, f.logPath)[before:], run2Session); !slices.Equal(got, []string{"agent.message", "token.usage"}) {
		t.Fatalf("a same-second change wrote %v", got)
	}
}

// carries says the event's retained content is exactly text.
func carries(ev schema.Event, text string) bool {
	return ev.Content != nil && ev.Content.Hash == asymptoteobserve.ContentMarker(text).Hash
}

// callID is the tool call id an event names, if any.
func callID(ev schema.Event) string {
	if ev.GenAI == nil || ev.GenAI.Tool == nil || ev.GenAI.Tool.Call == nil {
		return ""
	}
	return ev.GenAI.Tool.Call.ID
}
