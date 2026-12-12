package groksession

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionsync"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
)

// testdata/grok-1.0.106-session is a session directory Grok's shell route wrote: the native grok
// 1.0.106 build (the same source as Grok Build 2.0.15, whose CLI runs the daemon route instead)
// driving three headless turns in a scratch repository -- `ls -1A`, a read of README.md, a reply;
// a resumed turn with reasoning and `cat notes.txt`; a resumed turn that writes a plan and fails
// to read a missing file. The model was a local OpenAI-compatible stand-in that returned those
// tool calls, so the tools ran and Grok recorded them as it records any model's. Kept are
// summary.json, updates.jsonl, chat_history.jsonl, events.jsonl, prompt_context.json,
// signals.json, usage.json and the terminal logs; the only edit is /Users/dev for the capturing
// home directory in the skill paths chat_history.jsonl lists.
const (
	shellSessionDir     = "testdata/grok-1.0.106-session"
	shellSessionID      = "01a25736-56ba-7f83-affd-681b8e21da86"
	shellSessionPrompt1 = "8a84063b-67bb-4864-bbe3-a163794c8693"
	shellSessionPrompt2 = "73c2e2c5-66cd-4080-ad25-97a418405e7e"
	shellSessionPrompt3 = "10db56ed-1589-4132-9767-59498791a474"
)

func TestRealGrokShellSessionMapsFromItsUpdateStream(t *testing.T) {
	store := &Store{Dir: shellSessionDir}
	refs, err := store.List()
	if err != nil || len(refs) != 1 {
		t.Fatalf("List() = %d refs, %v; want the one recorded session", len(refs), err)
	}
	data, stats, err := store.Read(refs[0])
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if stats.Malformed != 0 {
		t.Fatalf("%d malformed lines in files Grok wrote", stats.Malformed)
	}
	mapped := MapSession(data, MapOptions{})

	var got []string
	for _, item := range mapped {
		got = append(got, item.Event.Event.Action)
		if item.Event.Session == nil || item.Event.Session.ID != shellSessionID {
			t.Fatalf("%s carries session %+v, want %s", item.Event.Event.Action, item.Event.Session, shellSessionID)
		}
		if item.Event.Harness.Name != Harness {
			t.Fatalf("%s harness = %q", item.Event.Event.Action, item.Event.Harness.Name)
		}
	}
	// Approvals come from events.jsonl, everything else from updates.jsonl, interleaved by time.
	// Nothing comes from chat_history.jsonl, whose system reminders and <user_info> block would
	// otherwise read as prompts of their own.
	want := []string{
		"session.started",
		"prompt.submitted", "tool.invoked", "approval.requested", "approval.allowed", "command.executed",
		"tool.invoked", "approval.requested", "approval.allowed", "file.read", "agent.message",
		"session.context", "token.usage",
		"prompt.submitted", "agent.reasoning", "agent.message", "tool.invoked", "approval.requested", "approval.allowed",
		"command.executed", "agent.message", "session.context", "token.usage",
		"prompt.submitted", "tool.invoked", "approval.requested", "approval.allowed", "tool.completed",
		"session.context", "tool.invoked", "approval.requested", "approval.allowed", "tool.failed", "agent.message",
		"session.context", "token.usage",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("actions:\n got %v\nwant %v", got, want)
	}

	byAction := map[string][]schema.Event{}
	for _, item := range mapped {
		byAction[item.Event.Event.Action] = append(byAction[item.Event.Event.Action], item.Event)
	}
	// Each prompt carries the prompt id the live UserPromptSubmit hook reported for it and the
	// time Grok wrote it, not the time of the sync.
	prompts := byAction["prompt.submitted"]
	wantPrompts := []struct{ id, text, ts string }{
		{shellSessionPrompt1, "Run the shell command ls -1A, then read README.md, then answer in one sentence what the README says.", "2026-12-08T19:51:49.070321000Z"},
		{shellSessionPrompt2, "Now show me what is in the notes file.", "2026-12-08T19:51:52.090995000Z"},
		{shellSessionPrompt3, "Make a plan, then read missing.txt and tell me what it says.", "2026-12-08T19:51:55.295481000Z"},
	}
	for i, w := range wantPrompts {
		p := prompts[i]
		if p.Prompt.ID != w.id || p.Prompt.Text != w.text || p.Timestamp != w.ts {
			t.Fatalf("prompt %d = {%q %q %s}, want {%q %q %s}", i, p.Prompt.ID, p.Prompt.Text, p.Timestamp, w.id, w.text, w.ts)
		}
	}
	if reasoning := byAction["agent.reasoning"][0]; reasoning.Timestamp != "2026-12-08T19:51:52.588032000Z" {
		t.Fatalf("reasoning stamped %s", reasoning.Timestamp)
	}

	ls := byAction["command.executed"][0]
	if ls.Command.Command != "ls -1A" || !strings.Contains(ls.Command.Output, "README.md\nnotes.txt") {
		t.Fatalf("ls = %+v", ls.Command)
	}
	if ls.Command.ExitCode == nil || *ls.Command.ExitCode != 0 {
		t.Fatalf("ls exit code = %v, want 0 from the tool's output", ls.Command.ExitCode)
	}
	if read := byAction["file.read"][0]; read.File == nil || read.File.Path != "README.md" {
		t.Fatalf("read = %+v", read.File)
	}
	// The read that failed is tool.failed, keeping the file it tried to read.
	failures := byAction["tool.failed"]
	if len(failures) != 1 {
		t.Fatalf("%d tool.failed events, want the failed read", len(failures))
	}
	failed := failures[0]
	if result, _ := failed.GenAI.Tool.Call.Result.(string); failed.Tool.Name != "read_file" || failed.File == nil || failed.File.Operation != "read" || failed.Severity != schema.SeverityHigh || failed.Error == nil || failed.Error.Type != "tool_execution_failed" || !strings.Contains(result, "missing.txt does not exist") {
		t.Fatalf("failed read = %+v %+v error %+v", failed.Tool, failed.GenAI.Tool.Call, failed.Error)
	}

	// One token.usage per turn, from turn_completed. Grok's input count includes the cache reads,
	// so input_tokens is what the cache did not serve: 3600 - 3000.
	usage := byAction["token.usage"]
	if len(usage) != 3 {
		t.Fatalf("token.usage events = %d, want one per turn", len(usage))
	}
	first := usage[0]
	if first.Prompt == nil || first.Prompt.ID != shellSessionPrompt1 || first.Model != "mock-coder" {
		t.Fatalf("first turn usage prompt/model = %+v %q", first.Prompt, first.Model)
	}
	u := first.GenAI.Usage
	if *u.InputTokens != 600 || *u.CacheRead.InputTokens != 3000 || u.CacheCreation != nil || *u.OutputTokens != 120 || u.Reasoning != nil {
		t.Fatalf("first turn usage = %+v, want in 600, cache read 3000, out 120, no cache write or reasoning", u)
	}
	if got := *usage[1].GenAI.Usage.Reasoning.OutputTokens; got != 8 {
		t.Fatalf("second turn reasoning tokens = %d, want 8", got)
	}
	if turnEnd := rawGrokDetail(t, mapped, "session.context", "turn_ended"); turnEnd == nil || turnEnd["stop_reason"] != "end_turn" || turnEnd["prompt_id"] != shellSessionPrompt1 {
		t.Fatalf("turn end = %v", turnEnd)
	}
	if plan := rawGrokDetail(t, mapped, "session.context", "plan"); plan == nil || len(plan["entries"].([]interface{})) != 2 {
		t.Fatalf("plan = %v", plan)
	}

	// Every event read from updates.jsonl is named by where it was read, and no two share a name;
	// the rest are named by the writer from their bytes.
	seen := map[string]bool{}
	for _, item := range mapped {
		if item.SourceKind != SourceUpdates {
			continue
		}
		if item.Event.Event.ID == "" || seen[item.Event.Event.ID] {
			t.Fatalf("%s at line %d has id %q, empty or used twice", item.Event.Event.Action, item.SourceLine, item.Event.Event.ID)
		}
		seen[item.Event.Event.ID] = true
	}
	// Every event read from updates.jsonl carries the prompt id of its turn, as the live hooks
	// record it, not only the prompt and its usage.
	for _, item := range mapped {
		if item.SourceKind == SourceUpdates && (item.Event.Prompt == nil || item.Event.Prompt.ID == "") {
			t.Fatalf("%s at line %d has no prompt id", item.Event.Event.Action, item.SourceLine)
		}
	}
	if failed.Prompt == nil || failed.Prompt.ID != shellSessionPrompt3 {
		t.Fatalf("failed read prompt = %+v, want the third turn's", failed.Prompt)
	}
}

func TestCollectOnceReadsARealShellSessionOnce(t *testing.T) {
	root := copyTree(t, shellSessionDir)
	opts := CollectOptions{Options: sessionsync.Options{StatePath: filepath.Join(t.TempDir(), "state.json"), LogPath: filepath.Join(t.TempDir(), "runtime.jsonl"), Write: true, UserMode: true}, SessionsDir: root}
	first, err := CollectOnce(opts)
	if err != nil {
		t.Fatalf("first sweep: %v", err)
	}
	if first.EventsEmitted != 36 {
		t.Fatalf("first sweep wrote %d events, want 36", first.EventsEmitted)
	}
	touchNewer(t, filepath.Dir(sessionUpdatesPath(t, root)))
	second, err := CollectOnce(opts)
	if err != nil {
		t.Fatalf("second sweep: %v", err)
	}
	if second.EventsEmitted != 0 {
		t.Fatalf("a sweep of the unchanged session wrote %d more events", second.EventsEmitted)
	}
	if counts := logActions(t, opts.LogPath); counts["prompt.submitted"] != 3 || counts["token.usage"] != 3 {
		t.Fatalf("log = %v", counts)
	}
}

// A reply streams as agent_message_chunk lines. The last run in the file may still be growing, so
// it waits for the line after it, and then is one message, written once.
func TestStreamedReplyIsOneMessageWrittenOnceItEnds(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, urlPathEscape("/tmp/stream"), "s-stream")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "summary.json"), `{"created_at":"2026-12-08T19:00:00Z","current_model_id":"grok-4.7","session_kind":"headless"}`)
	updates := filepath.Join(dir, "updates.jsonl")
	writeFile(t, updates,
		`{"timestamp":1796756400,"timestamp_us":1796756400000000,"method":"_x.ai/session/update","params":{"update":{"sessionUpdate":"hook_execution","event_name":"user_prompt_submit","prompt_id":"p-1"},"_meta":{"eventId":"s-stream-1"}}}`+"\n"+
			`{"timestamp":1796756400,"timestamp_us":1796756400100000,"method":"session/update","params":{"update":{"sessionUpdate":"user_message_chunk","content":{"type":"text","text":"say hello"},"_meta":{"modelId":"grok-4.7"}},"_meta":{"eventId":"s-stream-2"}}}`+"\n"+
			`{"timestamp":1796756401,"timestamp_us":1796756401000000,"method":"session/update","params":{"update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"Hel"}},"_meta":{"eventId":"s-stream-3","promptId":"p-1"}}}`+"\n"+
			`{"timestamp":1796756401,"timestamp_us":1796756401200000,"method":"session/update","params":{"update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"lo"}},"_meta":{"eventId":"s-stream-4","promptId":"p-1"}}}`+"\n")
	opts := CollectOptions{Options: sessionsync.Options{StatePath: filepath.Join(t.TempDir(), "state.json"), LogPath: filepath.Join(t.TempDir(), "runtime.jsonl"), Write: true, UserMode: true}, SessionsDir: root}
	if _, err := CollectOnce(opts); err != nil {
		t.Fatal(err)
	}
	if counts := logActions(t, opts.LogPath); counts["agent.message"] != 0 || counts["prompt.submitted"] != 1 {
		t.Fatalf("while the reply streams: %v", counts)
	}

	appendLine(t, updates, `{"timestamp":1796756401,"timestamp_us":1796756401300000,"method":"session/update","params":{"update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"!"}},"_meta":{"eventId":"s-stream-5","promptId":"p-1"}}}`)
	appendLine(t, updates, `{"timestamp":1796756401,"timestamp_us":1796756401400000,"method":"_x.ai/session/update","params":{"update":{"sessionUpdate":"turn_completed","prompt_id":"p-1","stop_reason":"end_turn","usage":{"inputTokens":100,"outputTokens":3,"totalTokens":103,"cachedReadTokens":40,"modelCalls":1,"modelUsage":{"grok-4.7":{}}}},"_meta":{"eventId":"s-stream-6"}}}`)
	touchNewer(t, dir)
	if _, err := CollectOnce(opts); err != nil {
		t.Fatal(err)
	}
	touchNewer(t, dir)
	if _, err := CollectOnce(opts); err != nil {
		t.Fatal(err)
	}
	events := eventsByAction(readLogEvents(t, opts.LogPath))
	if len(events["agent.message"]) != 1 || len(events["prompt.submitted"]) != 1 || len(events["token.usage"]) != 1 {
		t.Fatalf("after the turn ended: %d messages, %d prompts, %d usage", len(events["agent.message"]), len(events["prompt.submitted"]), len(events["token.usage"]))
	}
	msg := events["agent.message"][0]
	messages, _ := msg.GenAI.Output.Messages.([]interface{})
	var text interface{}
	if len(messages) == 1 {
		if parts, _ := messages[0].(map[string]interface{})["parts"].([]interface{}); len(parts) == 1 {
			text = parts[0].(map[string]interface{})["content"]
		}
	}
	if text != "Hello!" || msg.Timestamp != "2026-12-08T19:00:01.000000000Z" {
		t.Fatalf("message = %v at %s, want the chunks joined, stamped at the first", msg.GenAI.Output.Messages, msg.Timestamp)
	}
	if p := events["prompt.submitted"][0].Prompt; p.ID != "p-1" {
		t.Fatalf("prompt id = %q, want the hook's", p.ID)
	}
	if u := events["token.usage"][0].GenAI.Usage; *u.InputTokens != 60 || *u.CacheRead.InputTokens != 40 {
		t.Fatalf("usage = in %d, cache read %d", *u.InputTokens, *u.CacheRead.InputTokens)
	}
}

// A session Beacon collected from chat_history.jsonl before it read updates.jsonl stays on
// chat_history.jsonl, so the conversation it already wrote is not written again from the other
// file.
func TestASessionCollectedFromChatHistoryStaysThere(t *testing.T) {
	root := t.TempDir()
	dir := writeFixtureSession(t, root, "/tmp/project", "session-chat")
	opts := CollectOptions{Options: sessionsync.Options{StatePath: filepath.Join(t.TempDir(), "state.json"), LogPath: filepath.Join(t.TempDir(), "runtime.jsonl"), Write: true, UserMode: true}, SessionsDir: root}
	if _, err := CollectOnce(opts); err != nil {
		t.Fatal(err)
	}
	before := countLines(t, opts.LogPath)
	writeFile(t, filepath.Join(dir, "updates.jsonl"), `{"timestamp":1779382165,"timestamp_us":1779382165601000,"method":"session/update","params":{"update":{"sessionUpdate":"user_message_chunk","content":{"type":"text","text":"run ls token=secret"}},"_meta":{"eventId":"session-chat-1"}}}`+"\n"+
		`{"timestamp":1779382225,"timestamp_us":1779382225814000,"method":"_x.ai/session/update","params":{"update":{"sessionUpdate":"turn_completed","stop_reason":"end_turn"},"_meta":{"eventId":"session-chat-2"}}}`+"\n")
	touchNewer(t, dir)
	again, err := CollectOnce(opts)
	if err != nil {
		t.Fatal(err)
	}
	if again.EventsEmitted != 0 || countLines(t, opts.LogPath) != before {
		t.Fatalf("updates.jsonl appearing beside a collected chat history wrote %d events", again.EventsEmitted)
	}
	if SyncedMapOptions("session-chat", opts.StatePath).Conversation != ConversationChat {
		t.Fatal("SyncedMapOptions does not say the session is read from chat_history.jsonl")
	}
}

// Grok rewrites updates.jsonl when it compacts a session. A file that comes back shorter than the
// cursor is read again from its first line, and its events take ids of their own.
func TestARewrittenUpdateStreamIsReadAgainUnderNewIDs(t *testing.T) {
	root := copyTree(t, shellSessionDir)
	updates := sessionUpdatesPath(t, root)
	opts := CollectOptions{Options: sessionsync.Options{StatePath: filepath.Join(t.TempDir(), "state.json"), LogPath: filepath.Join(t.TempDir(), "runtime.jsonl"), Write: true, UserMode: true}, SessionsDir: root}
	if _, err := CollectOnce(opts); err != nil {
		t.Fatal(err)
	}
	writeFile(t, updates, `{"timestamp":1796759600,"timestamp_us":1796759600000000,"method":"session/update","params":{"update":{"sessionUpdate":"user_message_chunk","content":{"type":"text","text":"after compaction"}},"_meta":{"eventId":"x-1"}}}`+"\n"+
		`{"timestamp":1796759601,"timestamp_us":1796759601000000,"method":"_x.ai/session/update","params":{"update":{"sessionUpdate":"turn_completed","stop_reason":"end_turn"},"_meta":{"eventId":"x-2"}}}`+"\n")
	touchNewer(t, filepath.Dir(updates))
	if _, err := CollectOnce(opts); err != nil {
		t.Fatal(err)
	}
	prompts, collisions := logPrompts(t, opts.LogPath)
	if len(collisions) > 0 {
		t.Fatalf("ids naming two different prompts: %v", collisions)
	}
	if _, ok := prompts["after compaction"]; !ok {
		t.Fatalf("the rewritten file's prompt was not collected: %v", prompts)
	}
}

// A chat session's compaction can leave a chat_history.jsonl that maps to no event, which puts the
// chat position back to zero. The session still stays on chat_history.jsonl rather than writing
// its whole conversation again from updates.jsonl.
func TestAChatSessionStaysOnChatHistoryAfterARewriteThatWritesNothing(t *testing.T) {
	root := t.TempDir()
	dir := writeFixtureSession(t, root, "/tmp/project", "session-chat")
	opts := CollectOptions{Options: sessionsync.Options{StatePath: filepath.Join(t.TempDir(), "state.json"), LogPath: filepath.Join(t.TempDir(), "runtime.jsonl"), Write: true, UserMode: true}, SessionsDir: root}
	if _, err := CollectOnce(opts); err != nil {
		t.Fatal(err)
	}
	before := countLines(t, opts.LogPath)
	writeFile(t, filepath.Join(dir, "updates.jsonl"), `{"timestamp":1779382165,"timestamp_us":1779382165601000,"method":"session/update","params":{"update":{"sessionUpdate":"user_message_chunk","content":{"type":"text","text":"run ls token=secret"}},"_meta":{"eventId":"session-chat-1"}}}`+"\n"+
		`{"timestamp":1779382225,"timestamp_us":1779382225814000,"method":"_x.ai/session/update","params":{"update":{"sessionUpdate":"turn_completed","stop_reason":"end_turn"},"_meta":{"eventId":"session-chat-2"}}}`+"\n")
	// Compacted to a summary, which is no prompt of the person's.
	writeFile(t, filepath.Join(dir, "chat_history.jsonl"), `{"type":"user","content":"Summary of the conversation so far","synthetic_reason":"compaction"}`+"\n")
	for range 2 {
		touchNewer(t, dir)
		if _, err := CollectOnce(opts); err != nil {
			t.Fatal(err)
		}
	}
	if after := countLines(t, opts.LogPath); after != before {
		t.Fatalf("the rewrite wrote %d events, the conversation again from updates.jsonl", after-before)
	}
	if got := SyncedMapOptions("session-chat", opts.StatePath).Conversation; got != ConversationChat {
		t.Fatalf("conversation = %q after the rewrite, want chat_history", got)
	}

	// A cursor saved before Beacon recorded the file, its chat position already reset by a
	// rewrite, is read as a chat session too.
	if got := (&Cursor{ChatRewrites: 1}).conversation(); got != ConversationChat {
		t.Fatalf("legacy rewritten cursor conversation = %q", got)
	}
}

// A session collected from updates.jsonl stays on it while the file reads as empty, rather than
// writing its conversation again from chat_history.jsonl.
func TestAnUpdatesSessionMapsNothingWhileItsUpdateStreamReadsEmpty(t *testing.T) {
	root := copyTree(t, shellSessionDir)
	updates := sessionUpdatesPath(t, root)
	opts := CollectOptions{Options: sessionsync.Options{StatePath: filepath.Join(t.TempDir(), "state.json"), LogPath: filepath.Join(t.TempDir(), "runtime.jsonl"), Write: true, UserMode: true}, SessionsDir: root}
	if _, err := CollectOnce(opts); err != nil {
		t.Fatal(err)
	}
	writeFile(t, updates, "")
	touchNewer(t, filepath.Dir(updates))
	again, err := CollectOnce(opts)
	if err != nil {
		t.Fatal(err)
	}
	if again.EventsEmitted != 0 {
		t.Fatalf("an empty updates.jsonl wrote %d events from chat_history.jsonl", again.EventsEmitted)
	}
}

// events.jsonl rows are left out only where updates.jsonl reports the same thing: a call's failed
// update, a completed turn's turn_completed. A cancelled call or turn, and a turn with no
// turn_completed, are still reported from their rows, once the turn is over: Grok writes a row
// before the update that reports the same thing, so the rows of a turn still running wait. A
// turn's turn_ended row says it is over -- a turn cancelled and then quit is not held for a day.
func TestLifecycleRowsUpdatesDoNotReportAreKept(t *testing.T) {
	store := &Store{Dir: shellSessionDir}
	refs, err := store.List()
	if err != nil || len(refs) != 1 {
		t.Fatalf("List() = %d refs, %v", len(refs), err)
	}
	data, _, err := store.Read(refs[0])
	if err != nil {
		t.Fatal(err)
	}
	lifecycle := func(mapped []MappedEvent, action string) []MappedEvent {
		var out []MappedEvent
		for _, item := range mapped {
			if item.SourceKind == SourceLifecycle && item.Event.Event.Action == action {
				out = append(out, item)
			}
		}
		return out
	}
	mapped := MapSession(data, MapOptions{})
	if len(lifecycle(mapped, "tool.failed")) != 0 || len(lifecycle(mapped, "session.context")) != 0 {
		t.Fatal("rows updates.jsonl reports were mapped twice")
	}
	approvals := len(lifecycle(mapped, "approval.requested"))
	settled := MapOptions{Now: time.UnixMilli(data.Ref.ModTimeUnixMS).Add(pendingTurnSettle)}

	// A turn cancelled mid-tool, with no update for either.
	cancelled := data
	last := data.LifecycleLines
	cancelled.Lifecycle = append(append([]LifecycleEvent(nil), data.Lifecycle...),
		LifecycleEvent{Type: "turn_started", TS: "2026-12-08T19:52:00.000Z", Index: last + 1},
		LifecycleEvent{Type: "permission_requested", TS: "2026-12-08T19:52:00.500Z", ToolName: "run_terminal_command", Index: last + 2},
		LifecycleEvent{Type: "tool_completed", TS: "2026-12-08T19:52:01.000Z", ToolName: "run_terminal_command", Outcome: "cancelled", ToolCallID: "call_cut_off", Index: last + 3},
		LifecycleEvent{Type: "turn_ended", TS: "2026-12-08T19:52:02.000Z", Outcome: "cancelled", CancellationCategory: "user_interrupt", Index: last + 4},
	)
	cancelled.LifecycleLines = last + 4
	// The same turn before its turn_ended row: still running.
	running := cancelled
	running.Lifecycle, running.LifecycleLines = cancelled.Lifecycle[:len(cancelled.Lifecycle)-1], last+3
	open := mapSession(running, MapOptions{})
	if !open.held || len(lifecycle(open.out, "tool.failed")) != 0 || len(lifecycle(open.out, "approval.requested")) != approvals+1 {
		t.Fatalf("while the turn runs: held %v, %d tool.failed, %d approvals; want the rows from the call on held", open.held, len(lifecycle(open.out, "tool.failed")), len(lifecycle(open.out, "approval.requested")))
	}
	for _, c := range []struct {
		name     string
		data     SessionData
		opts     MapOptions
		turnEnds int
	}{
		{"turn_ended row", cancelled, MapOptions{}, 1},
		{"settled", running, settled, 0},
		{"next turn", withNextTurn(running), MapOptions{}, 0},
	} {
		mapped := mapSession(c.data, c.opts)
		if mapped.held || len(lifecycle(mapped.out, "tool.failed")) != 1 {
			t.Fatalf("%s: a cancelled call with no failed update was not reported once its turn was over", c.name)
		}
		turns := lifecycle(mapped.out, "session.context")
		if len(turns) != c.turnEnds || (c.turnEnds == 1 && rawGrokDetail(t, turns, "session.context", "turn_ended")["cancellation_category"] != "user_interrupt") {
			t.Fatalf("%s: the cancelled turn = %d rows", c.name, len(turns))
		}
	}

	unfinished := data
	unfinished.Updates = nil
	for _, u := range data.Updates {
		if u.Params.Update.SessionUpdate != "turn_completed" {
			unfinished.Updates = append(unfinished.Updates, u)
		}
	}
	if got := len(lifecycle(MapSession(unfinished, MapOptions{}), "session.context")); got != 2 {
		t.Fatalf("turn_ended rows of earlier turns without turn_completed mapped %d times, want 2", got)
	}
	if got := len(lifecycle(MapSession(unfinished, settled), "session.context")); got != 3 {
		t.Fatalf("turn_ended rows of a settled session without turn_completed mapped %d times, want 3", got)
	}
}

// withNextTurn is data with one more turn started after its last row.
func withNextTurn(data SessionData) SessionData {
	next := data.LifecycleLines + 1
	data.Lifecycle = append(append([]LifecycleEvent(nil), data.Lifecycle...), LifecycleEvent{Type: "turn_started", TS: "2026-12-08T19:53:00.000Z", Index: next})
	data.LifecycleLines = next
	return data
}

// A reply cut off mid-stream (Grok killed) is never followed by another line. It is held while it
// may still be streaming, the session read again every sweep, and written once the session has
// gone unwritten for pendingTurnSettle.
func TestAReplyCutOffMidStreamIsWrittenOnceTheSessionSettles(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, urlPathEscape("/tmp/stream"), "s-cut")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "summary.json"), `{"created_at":"2026-12-08T19:00:00Z","current_model_id":"grok-4.7","session_kind":"headless"}`)
	updates := filepath.Join(dir, "updates.jsonl")
	writeFile(t, updates,
		`{"timestamp":1796756400,"timestamp_us":1796756400000000,"method":"_x.ai/session/update","params":{"update":{"sessionUpdate":"hook_execution","event_name":"user_prompt_submit","prompt_id":"p-1"},"_meta":{"eventId":"s-cut-1"}}}`+"\n"+
			`{"timestamp":1796756400,"timestamp_us":1796756400100000,"method":"session/update","params":{"update":{"sessionUpdate":"user_message_chunk","content":{"type":"text","text":"say hello"}},"_meta":{"eventId":"s-cut-2"}}}`+"\n"+
			`{"timestamp":1796756401,"timestamp_us":1796756401000000,"method":"session/update","params":{"update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"Hel"}},"_meta":{"eventId":"s-cut-3","promptId":"p-1"}}}`+"\n")
	opts := CollectOptions{Options: sessionsync.Options{StatePath: filepath.Join(t.TempDir(), "state.json"), LogPath: filepath.Join(t.TempDir(), "runtime.jsonl"), Write: true, UserMode: true}, SessionsDir: root}
	if _, err := CollectOnce(opts); err != nil {
		t.Fatal(err)
	}
	if counts := logActions(t, opts.LogPath); counts["agent.message"] != 0 || counts["prompt.submitted"] != 1 {
		t.Fatalf("while the reply may stream: %v", counts)
	}
	// Nothing is written to the session again; its last write is now a day and more ago. Its time
	// goes back, not forward, so only a session the sweep did not mark read is read again.
	old := time.Now().Add(-pendingTurnSettle - time.Hour)
	for _, path := range []string{updates, dir} {
		if err := os.Chtimes(path, old, old); err != nil {
			t.Fatal(err)
		}
	}
	for range 2 {
		if _, err := CollectOnce(opts); err != nil {
			t.Fatal(err)
		}
	}
	messages := eventsByAction(readLogEvents(t, opts.LogPath))["agent.message"]
	if len(messages) != 1 {
		t.Fatalf("the cut-off reply was written %d times, want once", len(messages))
	}
	if messages[0].Prompt == nil || messages[0].Prompt.ID != "p-1" {
		t.Fatalf("cut-off reply prompt = %+v", messages[0].Prompt)
	}
}

// The handoff and share read a session with the options of whichever sync has read it: the
// per-user one first, then the system one.
func TestSyncedMapOptionsReadsTheFirstStateThatHasTheSession(t *testing.T) {
	user, system := filepath.Join(t.TempDir(), "user.json"), filepath.Join(t.TempDir(), "system.json")
	state := &State{Version: StateVersion, Sessions: map[string]*Cursor{"s-1": {ChatLine: 4, ChatRewrites: 2}}}
	if err := state.Save(system); err != nil {
		t.Fatal(err)
	}
	opts := SyncedMapOptions("s-1", user, system)
	if opts.Conversation != ConversationChat || opts.ChatRewrites != 2 || opts.Now.IsZero() {
		t.Fatalf("options = %+v, want the system sync's chat session", opts)
	}
}

// A Grok 1.x session shared before Beacon read updates.jsonl names its events by
// chat_history.jsonl's lines. Its alternate mapping is exactly that one, so the trace can be
// continued.
func TestAlternateMapOptionsMapsTheOtherConversationFile(t *testing.T) {
	store := &Store{Dir: shellSessionDir}
	refs, err := store.List()
	if err != nil || len(refs) != 1 {
		t.Fatalf("List() = %d refs, %v", len(refs), err)
	}
	data, _, err := store.Read(refs[0])
	if err != nil {
		t.Fatal(err)
	}
	alternate, ok := AlternateMapOptions(data, MapOptions{})
	if !ok || alternate.Conversation != ConversationChat {
		t.Fatalf("alternate = %+v, %v; want chat_history", alternate, ok)
	}
	chatOnly := data
	chatOnly.Updates, chatOnly.UpdatesLines = nil, 0
	want := map[string]bool{}
	for _, item := range MapSession(chatOnly, MapOptions{}) {
		if item.SourceKind == SourceChat {
			want[item.Event.Event.ID] = true
		}
	}
	got := 0
	for _, item := range MapSession(data, alternate) {
		if item.SourceKind == SourceChat {
			if !want[item.Event.Event.ID] {
				t.Fatalf("%s id %s is not the one the session had before updates.jsonl was read", item.Event.Event.Action, item.Event.Event.ID)
			}
			got++
		}
	}
	if got == 0 || got != len(want) {
		t.Fatalf("alternate mapping named %d chat events, want %d", got, len(want))
	}
	if _, ok := AlternateMapOptions(chatOnly, MapOptions{}); ok {
		t.Fatal("a session with only chat_history.jsonl has an alternate")
	}
}

// The tool_call_update that completes a call carries its output several times, rawOutput.output as
// an array of byte values, so a few hundred kilobytes of output make a line past a megabyte. It is
// still read, and the call's result and exit code recorded.
func TestALongToolCompletionLineIsStillMapped(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, urlPathEscape("/tmp/big"), "s-big")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "summary.json"), `{"created_at":"2026-12-08T19:00:00Z","current_model_id":"grok-4.7"}`)
	output := strings.Repeat("a line of build output\n", 20000) // 460 KB
	byteValues := make([]int, len(output))
	for i := range len(output) {
		byteValues[i] = int(output[i])
	}
	line := func(v any) string {
		data, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return string(data) + "\n"
	}
	update := func(us int64, body map[string]any) string {
		return line(map[string]any{"timestamp": us / 1e6, "timestamp_us": us, "method": "session/update", "params": map[string]any{"update": body, "_meta": map[string]any{"promptId": "p-1"}}})
	}
	completion := update(1796756402000000, map[string]any{
		"sessionUpdate": "tool_call_update", "toolCallId": "call-big", "status": "completed",
		"content":   []any{map[string]any{"type": "content", "content": map[string]any{"type": "text", "text": output}}},
		"rawOutput": map[string]any{"type": "Bash", "output": byteValues, "output_for_prompt": "exit: 3\n" + output, "exit_code": 3, "command": "make"},
	})
	if len(completion) <= maxLineBytes {
		t.Fatalf("completion line is %d bytes, want one past the general line cap", len(completion))
	}
	writeFile(t, filepath.Join(dir, "updates.jsonl"),
		update(1796756400000000, map[string]any{"sessionUpdate": "user_message_chunk", "content": map[string]any{"type": "text", "text": "build it"}})+
			update(1796756401000000, map[string]any{"sessionUpdate": "tool_call", "toolCallId": "call-big", "title": "run_terminal_command", "rawInput": map[string]any{"command": "make"}, "_meta": map[string]any{"x.ai/tool": map[string]any{"name": "run_terminal_command"}}})+
			completion+
			update(1796756403000000, map[string]any{"sessionUpdate": "turn_completed", "prompt_id": "p-1", "stop_reason": "end_turn"}))

	store := &Store{Dir: root}
	refs, err := store.List()
	if err != nil || len(refs) != 1 {
		t.Fatalf("List() = %d refs, %v", len(refs), err)
	}
	data, stats, err := store.Read(refs[0])
	if err != nil || stats.Malformed != 0 {
		t.Fatalf("Read: %d malformed, %v", stats.Malformed, err)
	}
	var result *schema.Event
	for _, item := range MapSession(data, MapOptions{}) {
		if item.Event.Event.Action == "command.executed" {
			result = &item.Event
		}
	}
	if result == nil || result.Command == nil {
		t.Fatal("the long completion line mapped no command result")
	}
	if result.Command.ExitCode == nil || *result.Command.ExitCode != 3 || result.Command.Output != output {
		t.Fatalf("command result exit %v, %d bytes of output; want exit 3 and the whole output", result.Command.ExitCode, len(result.Command.Output))
	}
}

// A rewrite of updates.jsonl that keeps earlier turn_completed lines reads them again under new
// ids, but their token usage was written already and is not counted twice -- also for a kept line
// Grok stamped anew. A turn that ends after the rewrite is counted.
func TestARewriteThatKeepsTurnsDoesNotCountTheirUsageTwice(t *testing.T) {
	root := copyTree(t, shellSessionDir)
	updates := sessionUpdatesPath(t, root)
	opts := CollectOptions{Options: sessionsync.Options{StatePath: filepath.Join(t.TempDir(), "state.json"), LogPath: filepath.Join(t.TempDir(), "runtime.jsonl"), Write: true, UserMode: true}, SessionsDir: root}
	if _, err := CollectOnce(opts); err != nil {
		t.Fatal(err)
	}
	if got := logActions(t, opts.LogPath)["token.usage"]; got != 3 {
		t.Fatalf("first sweep wrote %d token.usage, want 3", got)
	}
	raw, err := os.ReadFile(updates)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.SplitAfter(string(raw), "\n")[:32] // the first two turns, through turn_completed
	var second map[string]any
	if err := json.Unmarshal([]byte(lines[31]), &second); err != nil {
		t.Fatal(err)
	}
	second["timestamp_us"] = int64(1796759600000000) // stamped anew, after every turn reported
	restamped, err := json.Marshal(second)
	if err != nil {
		t.Fatal(err)
	}
	lines[31] = string(restamped) + "\n"
	writeFile(t, updates, strings.Join(lines, "")+
		`{"timestamp":1796759700,"timestamp_us":1796759700000000,"method":"session/update","params":{"update":{"sessionUpdate":"user_message_chunk","content":{"type":"text","text":"after compaction"}}}}`+"\n"+
		`{"timestamp":1796759701,"timestamp_us":1796759701000000,"method":"_x.ai/session/update","params":{"update":{"sessionUpdate":"turn_completed","stop_reason":"end_turn","usage":{"inputTokens":50,"outputTokens":5,"totalTokens":55,"modelCalls":1,"modelUsage":{"mock-coder":{}}}}}}`+"\n")
	touchNewer(t, filepath.Dir(updates))
	if _, err := CollectOnce(opts); err != nil {
		t.Fatal(err)
	}
	if got := logActions(t, opts.LogPath)["token.usage"]; got != 4 {
		t.Fatalf("after the rewrite the log holds %d token.usage, want the 3 turns once and the new one", got)
	}
}

// A grok 1.x session swept after Grok wrote its first chat_history.jsonl lines and before its first
// updates.jsonl line is not pinned to chat_history.jsonl: nothing of its conversation is written
// until it can be told, and it is then read from updates.jsonl. A session that never gets one is
// read from chat_history.jsonl once the session has settled.
func TestANewSessionIsNotPinnedToChatHistoryBeforeItsUpdateStream(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, urlPathEscape("/tmp/new"), "s-new")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "summary.json"), `{"created_at":"2026-12-08T19:00:00Z","current_model_id":"grok-4.7"}`)
	chat := filepath.Join(dir, "chat_history.jsonl")
	writeFile(t, chat, `{"type":"system","content":"You are Grok."}`+"\n"+
		`{"type":"user","content":[{"type":"text","text":"<user_info>\nOS Version: macos\n</user_info>"}]}`+"\n")
	statePath := filepath.Join(t.TempDir(), "state.json")
	opts := CollectOptions{Options: sessionsync.Options{StatePath: statePath, LogPath: filepath.Join(t.TempDir(), "runtime.jsonl"), Write: true, UserMode: true}, SessionsDir: root}
	if _, err := CollectOnce(opts); err != nil {
		t.Fatal(err)
	}
	if got := logActions(t, opts.LogPath)["prompt.submitted"]; got != 0 {
		t.Fatalf("before updates.jsonl, %d prompts were written from chat_history.jsonl", got)
	}
	if got := SyncedMapOptions("s-new", statePath).Conversation; got != "" {
		t.Fatalf("conversation pinned to %q before it could be told", got)
	}

	writeFile(t, filepath.Join(dir, "updates.jsonl"),
		`{"timestamp":1796756400,"timestamp_us":1796756400000000,"method":"_x.ai/session/update","params":{"update":{"sessionUpdate":"hook_execution","event_name":"user_prompt_submit","prompt_id":"p-1"}}}`+"\n"+
			`{"timestamp":1796756400,"timestamp_us":1796756400100000,"method":"session/update","params":{"update":{"sessionUpdate":"user_message_chunk","content":{"type":"text","text":"say hello"}}}}`+"\n"+
			`{"timestamp":1796756401,"timestamp_us":1796756401000000,"method":"_x.ai/session/update","params":{"update":{"sessionUpdate":"turn_completed","prompt_id":"p-1","stop_reason":"end_turn"}}}`+"\n")
	appendLine(t, chat, `{"type":"user","content":[{"type":"text","text":"<user_query>\nsay hello\n</user_query>"}],"prompt_index":0}`)
	appendLine(t, chat, `{"type":"assistant","content":"Hello!","model_id":"grok-4.7"}`)
	touchNewer(t, dir)
	if _, err := CollectOnce(opts); err != nil {
		t.Fatal(err)
	}
	prompts := eventsByAction(readLogEvents(t, opts.LogPath))["prompt.submitted"]
	if len(prompts) != 1 || prompts[0].Prompt.Text != "say hello" || prompts[0].Prompt.ID != "p-1" {
		t.Fatalf("prompts = %+v, want the one from updates.jsonl", prompts)
	}
	if got := SyncedMapOptions("s-new", statePath).Conversation; got != ConversationUpdates {
		t.Fatalf("conversation = %q, want updates", got)
	}
}

// A session that never gets updates.jsonl and holds no reply -- a Grok that predates the file, its
// prompt unanswered -- is read from chat_history.jsonl once it has gone unwritten for
// pendingTurnSettle, and stays there.
func TestASettledSessionWithoutAnUpdateStreamIsReadFromChatHistory(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, urlPathEscape("/tmp/old"), "s-old")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "summary.json"), `{"created_at":"2026-01-08T19:00:00Z","current_model_id":"grok-4"}`)
	writeFile(t, filepath.Join(dir, "chat_history.jsonl"), `{"type":"user","content":[{"type":"text","text":"an unanswered prompt"}]}`+"\n")
	old := time.Now().Add(-pendingTurnSettle - time.Hour)
	if err := os.Chtimes(dir, old, old); err != nil {
		t.Fatal(err)
	}
	statePath := filepath.Join(t.TempDir(), "state.json")
	opts := CollectOptions{Options: sessionsync.Options{StatePath: statePath, LogPath: filepath.Join(t.TempDir(), "runtime.jsonl"), Write: true, UserMode: true}, SessionsDir: root}
	if _, err := CollectOnce(opts); err != nil {
		t.Fatal(err)
	}
	if got := logActions(t, opts.LogPath)["prompt.submitted"]; got != 1 {
		t.Fatalf("settled session wrote %d prompts, want its one", got)
	}
	if got := SyncedMapOptions("s-old", statePath).Conversation; got != ConversationChat {
		t.Fatalf("conversation = %q, want chat_history", got)
	}
}

// A command Grok marks failed (a non-zero exit) is tool.failed, as every failed call is, and keeps
// what it was: its command block with the exit code, high severity, error tool_execution_failed and
// the outcome. Its events.jsonl row says nothing more and is not mapped too.
func TestAFailedGrokCommandIsToolFailedAndKeepsItsCommand(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, urlPathEscape("/tmp/fail"), "s-fail")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "summary.json"), `{"created_at":"2026-12-08T19:00:00Z","current_model_id":"grok-4.7"}`)
	writeFile(t, filepath.Join(dir, "events.jsonl"),
		`{"ts":"2026-12-08T19:00:00.000Z","type":"turn_started","turn_number":0}`+"\n"+
			`{"ts":"2026-12-08T19:00:02.000Z","type":"tool_completed","tool_name":"run_terminal_command","outcome":"error","tool_call_id":"call-make"}`+"\n"+
			`{"ts":"2026-12-08T19:00:05.000Z","type":"turn_ended","outcome":"completed"}`+"\n")
	writeFile(t, filepath.Join(dir, "updates.jsonl"),
		`{"timestamp_us":1796756400000000,"method":"session/update","params":{"update":{"sessionUpdate":"user_message_chunk","content":{"type":"text","text":"build it"}},"_meta":{"promptId":"p-1"}}}`+"\n"+
			`{"timestamp_us":1796756401000000,"method":"session/update","params":{"update":{"sessionUpdate":"tool_call","toolCallId":"call-make","title":"run_terminal_command","rawInput":{"command":"make"},"_meta":{"x.ai/tool":{"name":"run_terminal_command"}}}}}`+"\n"+
			`{"timestamp_us":1796756402100000,"method":"session/update","params":{"update":{"sessionUpdate":"tool_call_update","toolCallId":"call-make","status":"failed","content":[{"type":"content","content":{"type":"text","text":"make: *** [all] Error 2"}}],"rawOutput":{"type":"Bash","exit_code":2}}}}`+"\n"+
			`{"timestamp_us":1796756403000000,"method":"session/update","params":{"update":{"sessionUpdate":"tool_call","toolCallId":"call-todo","title":"todo_write","rawInput":{"todos":[]},"_meta":{"x.ai/tool":{"name":"todo_write"}}}}}`+"\n"+
			`{"timestamp_us":1796756404000000,"method":"session/update","params":{"update":{"sessionUpdate":"tool_call_update","toolCallId":"call-todo","status":"failed","content":"invalid todos"}}}`+"\n"+
			`{"timestamp_us":1796756405100000,"method":"_x.ai/session/update","params":{"update":{"sessionUpdate":"turn_completed","prompt_id":"p-1","stop_reason":"end_turn"}}}`+"\n")
	store := &Store{Dir: root}
	refs, err := store.List()
	if err != nil || len(refs) != 1 {
		t.Fatalf("List() = %d refs, %v", len(refs), err)
	}
	data, _, err := store.Read(refs[0])
	if err != nil {
		t.Fatal(err)
	}
	byAction := map[string][]MappedEvent{}
	for _, item := range MapSession(data, MapOptions{}) {
		byAction[item.Event.Event.Action] = append(byAction[item.Event.Event.Action], item)
	}
	if n := len(byAction["command.executed"]); n != 0 {
		t.Fatalf("%d command.executed events, want the failed make as tool.failed", n)
	}
	failures := byAction["tool.failed"]
	if len(failures) != 2 {
		t.Fatalf("tool.failed = %+v, want the make and the todo_write", failures)
	}
	run := failures[0].Event
	if run.Command == nil || run.Command.Command != "make" || run.Command.ExitCode == nil || *run.Command.ExitCode != 2 {
		t.Fatalf("failed make command = %+v", run.Command)
	}
	if run.Severity != schema.SeverityHigh || run.Error == nil || run.Error.Type != "tool_execution_failed" {
		t.Fatalf("failed make severity %s, error %+v; want the failure marked", run.Severity, run.Error)
	}
	if grok, _ := run.Raw["grok"].(map[string]interface{}); grok["outcome"] != "failed" {
		t.Fatalf("failed make raw = %v", run.Raw)
	}
	if todo := failures[1]; todo.SourceKind != SourceUpdates || todo.Event.Tool.Name != "todo_write" || todo.Event.Error == nil || todo.Event.Command != nil {
		t.Fatalf("todo_write = %+v, want a plain tool failure from updates.jsonl", todo)
	}
}

// While an events.jsonl row is held, nothing that happened at or after it is mapped: a share that
// names its last event would otherwise be past the held row and never upload it, and the sync's
// cursor would pass it. Once the turn is over, the row and everything after it are mapped once.
func TestNothingAfterAHeldRowIsMapped(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, urlPathEscape("/tmp/held"), "s-held")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "summary.json"), `{"created_at":"2026-12-08T19:00:00Z","current_model_id":"grok-4.7"}`)
	writeFile(t, filepath.Join(dir, "events.jsonl"),
		`{"ts":"2026-12-08T19:00:00.000Z","type":"turn_started","turn_number":0}`+"\n"+
			// Grok marks the call completed in updates.jsonl, so whether this row is reported there
			// cannot be told until the turn ends.
			`{"ts":"2026-12-08T19:00:02.050Z","type":"tool_completed","tool_name":"run_terminal_command","outcome":"error","tool_call_id":"call-x"}`+"\n")
	updates := filepath.Join(dir, "updates.jsonl")
	writeFile(t, updates,
		`{"timestamp_us":1796756400100000,"method":"session/update","params":{"update":{"sessionUpdate":"user_message_chunk","content":{"type":"text","text":"run it"}},"_meta":{"promptId":"p-1"}}}`+"\n"+
			`{"timestamp_us":1796756401000000,"method":"session/update","params":{"update":{"sessionUpdate":"tool_call","toolCallId":"call-x","title":"run_terminal_command","rawInput":{"command":"false"},"_meta":{"x.ai/tool":{"name":"run_terminal_command"}}}}}`+"\n"+
			`{"timestamp_us":1796756402000000,"method":"session/update","params":{"update":{"sessionUpdate":"tool_call_update","toolCallId":"call-x","status":"completed","rawOutput":{"exit_code":1}}}}`+"\n"+
			`{"timestamp_us":1796756403000000,"method":"session/update","params":{"update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"It failed."}},"_meta":{"promptId":"p-1"}}}`+"\n"+
			`{"timestamp_us":1796756403500000,"method":"_x.ai/session/update","params":{"update":{"sessionUpdate":"hook_execution","event_name":"stop"}}}`+"\n")
	store := &Store{Dir: root}
	refs, err := store.List()
	if err != nil || len(refs) != 1 {
		t.Fatalf("List() = %d refs, %v", len(refs), err)
	}
	data, _, err := store.Read(refs[0])
	if err != nil {
		t.Fatal(err)
	}
	heldAt := parseTime("2026-12-08T19:00:02.050Z")
	for _, item := range MapSession(data, MapOptions{Now: time.Now()}) {
		if at := parseTime(item.Event.Timestamp); !at.Before(heldAt) && item.SourceKind != SourceSession {
			t.Fatalf("%s stamped %s, at or after the held row", item.Event.Event.Action, item.Event.Timestamp)
		}
	}

	opts := CollectOptions{Options: sessionsync.Options{StatePath: filepath.Join(t.TempDir(), "state.json"), LogPath: filepath.Join(t.TempDir(), "runtime.jsonl"), Write: true, UserMode: true}, SessionsDir: root}
	if _, err := CollectOnce(opts); err != nil {
		t.Fatal(err)
	}
	if counts := logActions(t, opts.LogPath); counts["command.executed"] != 1 || counts["agent.message"] != 0 || counts["tool.failed"] != 0 {
		t.Fatalf("while the row is held: %v", counts)
	}
	appendLine(t, updates, `{"timestamp_us":1796756404000000,"method":"_x.ai/session/update","params":{"update":{"sessionUpdate":"turn_completed","prompt_id":"p-1","stop_reason":"end_turn"}}}`)
	touchNewer(t, dir)
	for range 2 {
		if _, err := CollectOnce(opts); err != nil {
			t.Fatal(err)
		}
	}
	if counts := logActions(t, opts.LogPath); counts["command.executed"] != 1 || counts["agent.message"] != 1 || counts["tool.failed"] != 1 {
		t.Fatalf("once the turn is over: %v", counts)
	}
}

// The events.jsonl cursor passes the rows left out because updates.jsonl reports them, so a
// rewrite of updates.jsonl that drops those reports does not write the rows as new events.
func TestRowsLeftOutStayOutAfterAnUpdateStreamRewrite(t *testing.T) {
	root := copyTree(t, shellSessionDir)
	updates := sessionUpdatesPath(t, root)
	statePath := filepath.Join(t.TempDir(), "state.json")
	opts := CollectOptions{Options: sessionsync.Options{StatePath: statePath, LogPath: filepath.Join(t.TempDir(), "runtime.jsonl"), Write: true, UserMode: true}, SessionsDir: root}
	if _, err := CollectOnce(opts); err != nil {
		t.Fatal(err)
	}
	state, err := LoadState(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if cursor := state.Sessions[shellSessionID]; cursor == nil || cursor.LifecycleLine != countLines(t, filepath.Join(filepath.Dir(updates), "events.jsonl")) {
		t.Fatalf("lifecycle cursor %+v, want it past every decided row", cursor)
	}
	// Compacted: the turns' turn_completed lines and the failed read's update are gone.
	raw, err := os.ReadFile(updates)
	if err != nil {
		t.Fatal(err)
	}
	var kept []string
	for _, line := range strings.SplitAfter(string(raw), "\n") {
		if !strings.Contains(line, `"turn_completed"`) && !strings.Contains(line, `"status":"failed"`) {
			kept = append(kept, line)
		}
	}
	writeFile(t, updates, strings.Join(kept, ""))
	touchNewer(t, filepath.Dir(updates))
	if _, err := CollectOnce(opts); err != nil {
		t.Fatal(err)
	}
	// The failed read the first sweep wrote is the one tool.failed; a second would be the row the
	// rewrite left out.
	failures := 0
	for _, ev := range readLogEvents(t, opts.LogPath) {
		grok, _ := ev.Raw["grok"].(map[string]interface{})
		if ev.Event.Action == "tool.failed" {
			failures++
		}
		if failures > 1 || (ev.Event.Action == "session.context" && grok["outcome"] != nil) {
			t.Fatalf("a row left out was written after the rewrite: %s %v", ev.Event.Action, grok)
		}
	}
}

func copyTree(t *testing.T, src string) string {
	t.Helper()
	dst := t.TempDir()
	err := filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, path)
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, 0o644)
	})
	if err != nil {
		t.Fatalf("copy %s: %v", src, err)
	}
	return dst
}

func sessionUpdatesPath(t *testing.T, root string) string {
	t.Helper()
	matches, err := filepath.Glob(filepath.Join(root, "*", shellSessionID, "updates.jsonl"))
	if err != nil || len(matches) != 1 {
		t.Fatalf("updates.jsonl under %s: %v %v", root, matches, err)
	}
	return matches[0]
}
