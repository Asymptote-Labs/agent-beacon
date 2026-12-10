package warpsession

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/writer"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionsync/sessionsynctest"
)

type collectFixture struct {
	w         *warpDB
	statePath string
	logPath   string
}

func newCollectFixture(t *testing.T) collectFixture {
	dir := t.TempDir()
	return collectFixture{
		w:         newWarpDB(t, filepath.Join(dir, "warp-terminal")),
		statePath: filepath.Join(dir, "state", "warp-sessions.json"),
		logPath:   filepath.Join(dir, "logs", "runtime.jsonl"),
	}
}

func (f collectFixture) opts(now time.Time) CollectOptions {
	return CollectOptions{DBPaths: []string{f.w.path}, StatePath: f.statePath, LogPath: f.logPath, Write: true, UserMode: true, Now: now}
}

func (f collectFixture) collect(t *testing.T, now time.Time) Summary {
	t.Helper()
	summary, err := CollectOnce(f.opts(now))
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	return summary
}

func (f collectFixture) logged(t *testing.T) []schema.Event {
	t.Helper()
	return sessionsynctest.RetainedEvents(t, f.logPath)
}

// noRepeats fails when the log holds one event id twice.
func noRepeats(t *testing.T, events []schema.Event) map[string]schema.Event {
	t.Helper()
	byID := map[string]schema.Event{}
	for _, ev := range events {
		if _, dup := byID[ev.Event.ID]; dup {
			t.Fatalf("event %s (%s) written twice", ev.Event.ID, ev.Event.Action)
		}
		byID[ev.Event.ID] = ev
	}
	return byID
}

// A conversation grows the way Warp saves one: the whole task is rewritten each time, and a
// subagent's task appears alongside. Each sweep writes only what is new.
func TestCollectOnceWritesEachEventOnceAsAConversationGrows(t *testing.T) {
	f := newCollectFixture(t)
	root := readFixture(t, "root.pb")
	f.w.conversation(t, "conv-1", `{}`, `{"title":"Fix the flaky test"}`, at(0))
	f.w.task(t, "conv-1", "task-root", keepMessages(t, root, 13), at(16))

	first := f.collect(t, at(16).Add(time.Hour))
	if first.Sessions != 1 || first.SessionsChanged != 1 || first.EventsEmitted == 0 || first.Errors != 0 {
		t.Fatalf("first = %+v", first)
	}
	if again := f.collect(t, at(16).Add(time.Hour)); again.EventsEmitted != 0 || again.SessionsChanged != 0 {
		t.Fatalf("an unchanged conversation wrote again: %+v", again)
	}

	f.w.task(t, "conv-1", "task-root", root, at(90))
	f.w.task(t, "conv-1", "task-child", readFixture(t, "child.pb"), at(52))
	second := f.collect(t, at(90).Add(time.Hour))
	if second.EventsEmitted == 0 {
		t.Fatalf("second = %+v", second)
	}

	logged := noRepeats(t, f.logged(t))
	full := MapSession(SessionData{Ref: SessionRef{ID: "conv-1"}, Tasks: fixtureTasks(t)}, MapOptions{Now: at(10000)})
	if len(logged) != len(full) || first.EventsEmitted+second.EventsEmitted != len(full) {
		t.Fatalf("logged %d events over %d+%d, one mapping of the whole conversation has %d",
			len(logged), first.EventsEmitted, second.EventsEmitted, len(full))
	}
	for _, me := range full {
		if _, ok := logged[me.Event.Event.ID]; !ok {
			t.Fatalf("%s %s is missing from the log", me.MessageID, me.Event.Event.Action)
		}
	}
	for _, ev := range logged {
		if ev.Harness.Name != "warp" || ev.Harness.CollectionMethod != "poll" {
			t.Fatalf("harness = %+v", ev.Harness)
		}
	}
}

// While a reply streams the conversation is pending: what has settled is written, the rest waits,
// and a later sweep writes it once the conversation has been quiet, without Warp touching it again.
func TestCollectOnceHoldsBackAReplyUntilTheConversationIsQuiet(t *testing.T) {
	f := newCollectFixture(t)
	f.w.conversation(t, "conv-1", `{}`, "", at(0))
	f.w.task(t, "conv-1", "task-root", readFixture(t, "root.pb"), at(91))
	f.w.task(t, "conv-1", "task-child", readFixture(t, "child.pb"), at(52))

	busy := f.collect(t, at(95))
	if busy.PendingSessions != 1 {
		t.Fatalf("busy = %+v", busy)
	}
	for _, ev := range f.logged(t) {
		if ev.Event.Action == "agent.message" && strings.Contains(ev.Message+fmt.Sprint(ev.GenAI), "Opening a PR") {
			t.Fatal("a streaming reply was written")
		}
	}
	quiet := f.collect(t, at(91).Add(QuietPeriod))
	if quiet.EventsEmitted != 1 || quiet.PendingSessions != 0 {
		t.Fatalf("quiet = %+v, want only the held reply", quiet)
	}
	noRepeats(t, f.logged(t))
	if after := f.collect(t, at(91).Add(time.Hour)); after.EventsEmitted != 0 || after.SessionsChanged != 0 {
		t.Fatalf("after = %+v", after)
	}
}

// A rewind deletes messages. Nothing is written for it, and the cursor forgets ids Warp no longer
// holds so it stays proportional to the conversation.
func TestCollectOnceForgetsRewoundMessages(t *testing.T) {
	f := newCollectFixture(t)
	root := readFixture(t, "root.pb")
	f.w.conversation(t, "conv-1", `{}`, "", at(0))
	f.w.task(t, "conv-1", "task-root", root, at(90))
	f.w.task(t, "conv-1", "task-child", readFixture(t, "child.pb"), at(52))
	f.collect(t, at(90).Add(time.Hour))
	state, err := LoadState(f.statePath)
	if err != nil {
		t.Fatal(err)
	}
	before := len(state.Sessions["conv-1"].Emitted)

	f.w.task(t, "conv-1", "task-root", keepMessages(t, root, 5), at(200))
	f.w.deleteTask(t, "task-child")
	rewound := f.collect(t, at(200).Add(time.Hour))
	if rewound.EventsEmitted != 0 {
		t.Fatalf("a rewind wrote %d events", rewound.EventsEmitted)
	}
	state, err = LoadState(f.statePath)
	if err != nil {
		t.Fatal(err)
	}
	// The root task's ids are pruned to session.started, the prompt, reasoning, message and call.
	// The subagent's task is gone as a whole; a task the read does not return keeps its ids, since
	// that is also how a task Warp has not written back yet looks.
	childTask := decodeFixture(t, "child.pb").ID
	after, childIDs := 0, 0
	for _, from := range state.Sessions["conv-1"].Emitted {
		if from.Task == childTask {
			childIDs++
		} else {
			after++
		}
	}
	if after >= before || after != 5 || childIDs == 0 {
		t.Fatalf("cursor held %d ids before the rewind and %d (+%d of the subagent) after", before, after, childIDs)
	}

	// Messages written after the rewind are new, and are written.
	f.w.task(t, "conv-1", "task-root", keepMessages(t, root, 8), at(300))
	if grown := f.collect(t, at(300).Add(time.Hour)); grown.EventsEmitted == 0 {
		t.Fatalf("grown = %+v", grown)
	}
}

// A read that finds a conversation's tasks gone (Warp between deleting and rewriting them) keeps
// the cursor, so the next read does not write the conversation again.
func TestCollectOnceKeepsTheCursorWhenTasksAreMomentarilyGone(t *testing.T) {
	f := newCollectFixture(t)
	root := readFixture(t, "root.pb")
	f.w.conversation(t, "conv-1", `{}`, "", at(0))
	f.w.task(t, "conv-1", "task-root", root, at(90))
	first := f.collect(t, at(90).Add(time.Hour))

	f.w.deleteTask(t, "task-root")
	f.w.conversation(t, "conv-1", `{}`, "", at(100))
	f.collect(t, at(100).Add(time.Hour))
	f.w.task(t, "conv-1", "task-root", root, at(110))
	if again := f.collect(t, at(110).Add(time.Hour)); again.EventsEmitted != 0 {
		t.Fatalf("rewrote %d of %d events after the tasks came back", again.EventsEmitted, first.EventsEmitted)
	}
}

// A message released only by the quiet period is held back again when the conversation changes.
// Its id stays in the cursor meanwhile, so it is not written a second time once the conversation is
// quiet again.
func TestCollectOnceKeepsHeldBackMessagesWrittenOnce(t *testing.T) {
	f := newCollectFixture(t)
	root, child := readFixture(t, "root.pb"), readFixture(t, "child.pb")
	f.w.conversation(t, "conv-1", `{}`, "", at(0))
	f.w.task(t, "conv-1", "task-root", root, at(91))
	f.w.task(t, "conv-1", "task-child", child, at(52))
	f.collect(t, at(91).Add(QuietPeriod))

	for i, touched := range []time.Time{at(200), at(400)} {
		f.w.conversation(t, "conv-1", `{}`, "", touched)
		f.w.task(t, "conv-1", "task-root", root, touched)
		if busy := f.collect(t, touched.Add(10*time.Second)); busy.EventsEmitted != 0 || busy.PendingSessions != 1 {
			t.Fatalf("change %d, busy = %+v", i, busy)
		}
		if quiet := f.collect(t, touched.Add(QuietPeriod)); quiet.EventsEmitted != 0 {
			t.Fatalf("change %d wrote %d events again once quiet", i, quiet.EventsEmitted)
		}
	}
	noRepeats(t, f.logged(t))
}

// A read that returns some of a conversation's tasks -- Warp part way through writing them back,
// or one skipped as malformed -- keeps the ids of the rest, so they are not written again when
// the missing task returns.
func TestCollectOnceKeepsTheIDsOfTasksAReadMissed(t *testing.T) {
	f := newCollectFixture(t)
	root, child := readFixture(t, "root.pb"), readFixture(t, "child.pb")
	f.w.conversation(t, "conv-1", `{}`, "", at(0))
	f.w.task(t, "conv-1", "task-root", root, at(90))
	f.w.task(t, "conv-1", "task-child", child, at(52))
	f.collect(t, at(90).Add(time.Hour))

	f.w.deleteTask(t, "task-child")
	f.w.task(t, "conv-1", "task-root", root, at(200))
	if partial := f.collect(t, at(200).Add(time.Hour)); partial.EventsEmitted != 0 {
		t.Fatalf("partial = %+v", partial)
	}
	f.w.task(t, "conv-1", "task-child", []byte{0xff, 0xff}, at(210))
	if malformed := f.collect(t, at(210).Add(time.Hour)); malformed.EventsEmitted != 0 || malformed.MalformedTasks != 1 {
		t.Fatalf("malformed = %+v", malformed)
	}
	f.w.task(t, "conv-1", "task-child", child, at(220))
	if whole := f.collect(t, at(220).Add(time.Hour)); whole.EventsEmitted != 0 {
		t.Fatalf("the returning task wrote %d events again", whole.EventsEmitted)
	}
	noRepeats(t, f.logged(t))
}

// A conversation continued in a second client (the agent CLI, or Preview after Stable) is read
// from that client's copy once it is the newer one, and what was added there is written.
func TestCollectOnceFollowsAConversationIntoAnotherClient(t *testing.T) {
	f := newCollectFixture(t)
	cli := newWarpDB(t, filepath.Join(filepath.Dir(f.w.path), "tui"))
	root := readFixture(t, "root.pb")
	f.w.conversation(t, "conv-1", `{}`, "", at(0))
	f.w.task(t, "conv-1", "task-root", keepMessages(t, root, 13), at(16))
	cli.conversation(t, "conv-1", `{}`, "", at(0))
	cli.task(t, "conv-1", "task-root", keepMessages(t, root, 13), at(10))
	opts := f.opts(at(16).Add(time.Hour))
	opts.DBPaths = []string{f.w.path, cli.path}
	first, err := CollectOnce(opts)
	if err != nil || first.EventsEmitted == 0 {
		t.Fatalf("first = %+v, err = %v", first, err)
	}

	cli.task(t, "conv-1", "task-root", root, at(90))
	cli.task(t, "conv-1", "task-child", readFixture(t, "child.pb"), at(52))
	opts.Now = at(90).Add(time.Hour)
	second, err := CollectOnce(opts)
	if err != nil || second.EventsEmitted == 0 {
		t.Fatalf("second = %+v, err = %v", second, err)
	}
	full := MapSession(SessionData{Ref: SessionRef{ID: "conv-1"}, Tasks: fixtureTasks(t)}, MapOptions{Now: at(10000)})
	if logged := noRepeats(t, f.logged(t)); len(logged) != len(full) {
		t.Fatalf("logged %d events, the conversation maps to %d", len(logged), len(full))
	}
}

func TestCollectOnceSkipsDelegatedAndRemoteConversations(t *testing.T) {
	f := newCollectFixture(t)
	root := readFixture(t, "root.pb")
	f.w.conversation(t, "conv-own", `{"orchestration_harness_type":"oz"}`, "", at(0))
	f.w.task(t, "conv-own", "t-own", root, at(1))
	f.w.conversation(t, "conv-claude", `{"orchestration_harness_type":"claude"}`, "", at(0))
	f.w.task(t, "conv-claude", "t-claude", root, at(1))
	f.w.conversation(t, "conv-remote", `{"is_remote_child":true}`, "", at(0))
	f.w.task(t, "conv-remote", "t-remote", root, at(1))

	summary := f.collect(t, at(1000))
	if summary.Sessions != 3 || summary.DelegatedSessions != 2 || summary.SessionsChanged != 1 {
		t.Fatalf("summary = %+v", summary)
	}
	for _, ev := range f.logged(t) {
		if ev.Session.ID != "conv-own" {
			t.Fatalf("wrote an event for %s", ev.Session.ID)
		}
	}
}

func TestCollectOnceCountsAMalformedTaskAndReadsTheRest(t *testing.T) {
	f := newCollectFixture(t)
	f.w.conversation(t, "conv-1", `{}`, "", at(0))
	f.w.task(t, "conv-1", "task-legacy", readFixture(t, "legacy.pb"), at(5))
	f.w.task(t, "conv-1", "task-broken", []byte{0x2a, 0x10, 0x01}, at(5))
	summary := f.collect(t, at(1000))
	if summary.MalformedTasks != 1 || summary.Errors != 0 || summary.EventsEmitted == 0 {
		t.Fatalf("summary = %+v", summary)
	}
}

func TestCollectOncePrintWritesNothing(t *testing.T) {
	f := newCollectFixture(t)
	f.w.conversation(t, "conv-1", `{}`, "", at(0))
	f.w.task(t, "conv-1", "task-legacy", readFixture(t, "legacy.pb"), at(5))
	var out bytes.Buffer
	opts := f.opts(at(1000))
	opts.Write, opts.Print, opts.Out = false, true, &out
	summary, err := CollectOnce(opts)
	if err != nil {
		t.Fatal(err)
	}
	if summary.EventsEmitted == 0 || strings.Count(out.String(), "\n") != summary.EventsEmitted {
		t.Fatalf("printed %d lines for %d events", strings.Count(out.String(), "\n"), summary.EventsEmitted)
	}
	for _, path := range []string{f.logPath, f.statePath} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("%s exists after --print", path)
		}
	}
}

// The install backfill's window: an old conversation is neither read nor given a cursor, so a later
// sync still collects it.
func TestCollectOnceSinceLeavesOldConversationsForLater(t *testing.T) {
	f := newCollectFixture(t)
	legacy := readFixture(t, "legacy.pb")
	f.w.conversation(t, "old", `{}`, "", at(0))
	f.w.task(t, "old", "t-old", legacy, at(0))
	f.w.conversation(t, "new", `{}`, "", at(0))
	f.w.task(t, "new", "t-new", legacy, at(0).Add(48*time.Hour))

	opts := f.opts(at(0).Add(72 * time.Hour))
	opts.Since = at(0).Add(24 * time.Hour)
	summary, err := CollectOnce(opts)
	if err != nil {
		t.Fatal(err)
	}
	if summary.Sessions != 1 || summary.SessionsChanged != 1 {
		t.Fatalf("summary = %+v", summary)
	}
	state, err := LoadState(f.statePath)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := state.Sessions["old"]; ok {
		t.Fatal("the old conversation got a cursor")
	}
	if later := f.collect(t, at(0).Add(72*time.Hour)); later.SessionsChanged != 1 {
		t.Fatalf("later = %+v", later)
	}
}

func TestABudgetStopsTheSweepAndTheNextOneFinishesWithoutRepeats(t *testing.T) {
	f := newCollectFixture(t)
	for i := 0; i < 5; i++ {
		id := fmt.Sprintf("conv-%d", i)
		f.w.conversation(t, id, `{}`, "", at(i))
		f.w.task(t, id, "root-"+id, readFixture(t, "root.pb"), at(90+i))
	}
	opts := f.opts(at(10000))
	opts.Budget = writer.NewBudget(8 << 10)
	if _, err := CollectOnce(opts); !errors.Is(err, writer.ErrBudgetSpent) {
		t.Fatalf("err = %v, want the budget spent", err)
	}
	stopped := len(f.logged(t))
	rest := f.collect(t, at(10000))
	logged := noRepeats(t, f.logged(t))
	one := MapSession(SessionData{Ref: SessionRef{ID: "x"}, Tasks: []Task{decodeFixture(t, "root.pb")}}, MapOptions{Now: at(10000)})
	if stopped == 0 || rest.EventsEmitted == 0 || len(logged) != 5*len(one) {
		t.Fatalf("budgeted sweep wrote %d, the next %d, log holds %d, want %d", stopped, rest.EventsEmitted, len(logged), 5*len(one))
	}
}

func TestCollectOnceKeepsItsOutputInTheRetentionWindow(t *testing.T) {
	f := newCollectFixture(t)
	for i := 0; i < 20; i++ {
		id := fmt.Sprintf("conv-%02d", i)
		f.w.conversation(t, id, `{}`, "", at(i))
		f.w.task(t, id, "root-"+id, readFixture(t, "root.pb"), at(90+i))
		f.w.task(t, id, "child-"+id, readFixture(t, "child.pb"), at(52+i))
	}
	opts := f.opts(at(10000))
	sessionsynctest.CheckSweepKeepsItsOutput(t, func(statePath, logPath string, rotateBytes int64) (sessionsynctest.Result, error) {
		opts.StatePath, opts.LogPath, opts.RotateBytes = statePath, logPath, rotateBytes
		s, err := CollectOnce(opts)
		return sessionsynctest.Result{EventsEmitted: s.EventsEmitted, Errors: s.Errors, Retention: s.Retention}, err
	})
}

func TestCollectOnceWithNoDatabaseIsQuiet(t *testing.T) {
	dir := t.TempDir()
	summary, err := CollectOnce(CollectOptions{DBPaths: []string{filepath.Join(dir, "warp.sqlite")}, StatePath: filepath.Join(dir, "s.json"), LogPath: filepath.Join(dir, "r.jsonl"), Write: true, UserMode: true})
	if err != nil || summary.Sessions != 0 || summary.EventsEmitted != 0 {
		t.Fatalf("summary = %+v, err = %v", summary, err)
	}
}
