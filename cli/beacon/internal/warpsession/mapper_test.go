package warpsession

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
)

// fixtureTasks is the root task and its subagent's, in the order Warp's database lists them.
func fixtureTasks(t *testing.T) []Task {
	return []Task{decodeFixture(t, "root.pb"), decodeFixture(t, "child.pb")}
}

// busyRef is the fixture conversation as read 10 s after its last change: the request still
// streaming at the end (req-11) has not settled.
func busyRef() (SessionRef, time.Time) {
	now := at(100)
	return SessionRef{ID: "conv-1", DBPath: "/state/warp-terminal/warp.sqlite", ModTimeUnixMS: now.Add(-10 * time.Second).UnixMilli()}, now
}

type step struct{ msg, action string }

func steps(mapped []MappedEvent) []step {
	out := make([]step, len(mapped))
	for i, me := range mapped {
		out[i] = step{me.MessageID, me.Event.Event.Action}
	}
	return out
}

func findEvent(t *testing.T, mapped []MappedEvent, msg, action string) schema.Event {
	t.Helper()
	for _, me := range mapped {
		if me.MessageID == msg && me.Event.Event.Action == action {
			return me.Event
		}
	}
	t.Fatalf("no %s event from message %q", action, msg)
	return schema.Event{}
}

func TestMapSessionMapsAConversationInOrder(t *testing.T) {
	ref, now := busyRef()
	mapped := MapSession(SessionData{Ref: ref, Tasks: fixtureTasks(t)}, MapOptions{Now: now})
	want := []step{
		{"", "session.started"},
		{"m01", "prompt.submitted"},
		{"m03", "agent.reasoning"},
		{"m04", "agent.message"},
		{"m05", "tool.invoked"},
		{"m06", "token.usage"},
		{"m07", "command.executed"},
		{"m08", "tool.invoked"},
		{"m09", "file.read"},
		{"m09", "file.read"},
		{"m10", "tool.invoked"},
		{"m11", "file.modified"},
		{"m11", "file.created"},
		{"m11", "file.deleted"},
		{"m12", "tool.invoked"},
		{"m13", "mcp.tool_invoked"},
		{"m14", "tool.invoked"},
		// m15 is a snapshot of a command still running: nothing is recorded until it finishes.
		{"m16", "tool.invoked"},
		{"m17", "command.executed"},
		{"m18", "tool.invoked"},
		// The subagent's task is read right after the call that started it.
		{"c01", "tool.invoked"},
		{"c02", "command.executed"},
		{"c03", "agent.message"},
		{"c04", "token.usage"},
		{"m19", "tool.completed"},
		{"m20", "tool.invoked"},
		{"m21", "tool.failed"},
		{"m22", "tool.invoked"},
		{"m23", "tool.failed"},
		{"m24", "session.compacting"},
		{"m25", "token.usage"},
		{"m26", "prompt.submitted"},
		// m27, the reply to m26, is still streaming and is held back.
	}
	if got := steps(mapped); !reflect.DeepEqual(got, want) {
		t.Fatalf("events =\n%v\nwant\n%v", got, want)
	}

	seen := map[string]bool{}
	for _, me := range mapped {
		ev := me.Event
		if ev.Harness.Name != Harness || ev.Harness.CollectionMethod != "poll" {
			t.Fatalf("%s harness = %+v", ev.Event.Action, ev.Harness)
		}
		if ev.Session == nil || ev.Session.ID != "conv-1" {
			t.Fatalf("%s session = %+v", ev.Event.Action, ev.Session)
		}
		if ev.Event.ID == "" || seen[ev.Event.ID] {
			t.Fatalf("event id %q is empty or repeated", ev.Event.ID)
		}
		seen[ev.Event.ID] = true
		if err := ev.Validate(); err != nil {
			t.Fatalf("%s does not validate: %v", ev.Event.Action, err)
		}
	}
}

func TestMapSessionCarriesThePromptAndWorkingDirectory(t *testing.T) {
	ref, now := busyRef()
	mapped := MapSession(SessionData{Ref: ref, Tasks: fixtureTasks(t)}, MapOptions{Now: now})
	prompt := findEvent(t, mapped, "m01", "prompt.submitted")
	if prompt.Prompt == nil || prompt.Prompt.ID != "m01" || prompt.Prompt.Text != "Fix the flaky test in the payments package" {
		t.Fatalf("prompt = %+v", prompt.Prompt)
	}
	if prompt.Content == nil || !prompt.Content.Included || prompt.Content.Hash == "" {
		t.Fatalf("prompt content = %+v", prompt.Content)
	}
	for _, me := range mapped {
		if me.MessageID == "" {
			continue
		}
		want := "m01"
		if me.MessageID >= "m26" && me.MessageID[0] == 'm' {
			want = "m26"
		}
		if me.Event.Prompt == nil || me.Event.Prompt.ID != want {
			t.Fatalf("%s %s prompt id = %+v, want %s", me.MessageID, me.Event.Event.Action, me.Event.Prompt, want)
		}
		if me.Event.Session.WorkingDirectory != "/home/dev/shop" {
			t.Fatalf("%s working directory = %q", me.MessageID, me.Event.Session.WorkingDirectory)
		}
	}
	if ev := findEvent(t, mapped, "m03", "agent.reasoning"); ev.GenAI == nil || ev.GenAI.Output == nil || ev.GenAI.Output.Messages == nil {
		t.Fatalf("reasoning gen_ai = %+v", ev.GenAI)
	}
}

func TestMapSessionMapsCommands(t *testing.T) {
	ref, now := busyRef()
	mapped := MapSession(SessionData{Ref: ref, Tasks: fixtureTasks(t)}, MapOptions{Now: now})

	cmd := findEvent(t, mapped, "m07", "command.executed")
	if cmd.Command == nil || cmd.Command.Command != "go test ./payments/..." || cmd.Command.ExitCode == nil || *cmd.Command.ExitCode != 1 ||
		cmd.Command.DurationMS != 3000 || cmd.Command.Output != "--- FAIL: TestRefund\nFAIL" {
		t.Fatalf("command = %+v", cmd.Command)
	}
	if cmd.GenAI == nil || cmd.GenAI.Tool == nil || cmd.GenAI.Tool.Call == nil || cmd.GenAI.Tool.Call.ID != "tc-shell" {
		t.Fatalf("command tool call = %+v", cmd.GenAI)
	}

	// The long-running command is recorded once, from the result that reports it finished, under
	// the command the original call ran.
	long := findEvent(t, mapped, "m17", "command.executed")
	if long.Command.Command != "npm run dev" || *long.Command.ExitCode != 2 || long.Command.DurationMS != 21000 ||
		long.Command.Output != "starting server\nerror: port in use" {
		t.Fatalf("long-running command = %+v", long.Command)
	}
	if long.Tool == nil || long.Tool.Name != "run_shell_command" {
		t.Fatalf("long-running tool = %+v", long.Tool)
	}
	count := 0
	for _, me := range mapped {
		if me.Event.Event.Action == "command.executed" && me.Event.Command.Command == "npm run dev" {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("npm run dev recorded %d times", count)
	}
}

func TestMapSessionMapsFilesAndMCP(t *testing.T) {
	ref, now := busyRef()
	mapped := MapSession(SessionData{Ref: ref, Tasks: fixtureTasks(t)}, MapOptions{Now: now})

	var reads []string
	for _, me := range mapped {
		if me.Event.Event.Action == "file.read" {
			reads = append(reads, me.Event.File.Path)
		}
	}
	if !reflect.DeepEqual(reads, []string{"payments/refund_test.go", "payments/refund.go"}) {
		t.Fatalf("reads = %v", reads)
	}
	modified := findEvent(t, mapped, "m11", "file.modified")
	if modified.File.Path != "payments/refund_test.go" || modified.File.Operation != "modify" || modified.File.Language != "go" || modified.File.DiffHash == "" {
		t.Fatalf("modified = %+v", modified.File)
	}
	created := findEvent(t, mapped, "m11", "file.created")
	if created.File.Path != "payments/clock.go" || !strings.Contains(created.File.Diff, "realClock") {
		t.Fatalf("created = %+v", created.File)
	}
	if deleted := findEvent(t, mapped, "m11", "file.deleted"); deleted.File.Path != "payments/old_test.go" {
		t.Fatalf("deleted = %+v", deleted.File)
	}

	mcp := findEvent(t, mapped, "m13", "mcp.tool_invoked")
	if mcp.MCP == nil || mcp.MCP.Server != "GitHub" || mcp.MCP.Tool != "search_issues" {
		t.Fatalf("mcp = %+v", mcp.MCP)
	}
	if mcp.GenAI == nil || mcp.GenAI.Tool == nil || mcp.GenAI.Tool.Call == nil || mcp.GenAI.Tool.Call.ID != "tc-mcp" {
		t.Fatalf("mcp gen_ai = %+v", mcp.GenAI)
	}
}

func TestMapSessionMapsFailures(t *testing.T) {
	ref, now := busyRef()
	mapped := MapSession(SessionData{Ref: ref, Tasks: fixtureTasks(t)}, MapOptions{Now: now})
	cancelled := findEvent(t, mapped, "m21", "tool.failed")
	if cancelled.Error == nil || cancelled.Error.Type != "cancelled" || cancelled.Tool.Command != "rm -rf build" {
		t.Fatalf("cancelled = %+v %+v", cancelled.Error, cancelled.Tool)
	}
	denied := findEvent(t, mapped, "m23", "tool.failed")
	if denied.Error == nil || denied.Error.Type != "denied_by_hook" || denied.Tool.Name != "grep" {
		t.Fatalf("denied = %+v %+v", denied.Error, denied.Tool)
	}
	// A cancelled command never ran: no command.executed for it.
	for _, me := range mapped {
		if me.Event.Event.Action == "command.executed" && me.Event.Command.Command == "rm -rf build" {
			t.Fatal("a cancelled command was recorded as executed")
		}
	}

	legacy := MapSession(SessionData{Ref: SessionRef{ID: "conv-legacy"}, Tasks: []Task{decodeFixture(t, "legacy.pb")}}, MapOptions{Now: at(1000)})
	ls := findEvent(t, legacy, "l03", "command.executed")
	if ls.Command.Command != "ls" || ls.Command.ExitCode == nil || *ls.Command.ExitCode != 0 || ls.Command.Output != "README.md" {
		t.Fatalf("legacy command = %+v", ls.Command)
	}
	if ev := findEvent(t, legacy, "l05", "tool.failed"); ev.Error.Type != "error" || ev.MCP == nil && ev.Tool.Name != "call_mcp_tool" {
		t.Fatalf("mcp failure = %+v", ev)
	}
	findEvent(t, legacy, "l06", "session.error")
}

func TestMapSessionRecordsUsageAndOnlyReportedCost(t *testing.T) {
	ref, now := busyRef()
	mapped := MapSession(SessionData{Ref: ref, Tasks: fixtureTasks(t)}, MapOptions{Now: now})
	charged := findEvent(t, mapped, "m06", "token.usage")
	u := charged.GenAI.Usage
	if charged.Model != "claude-4-sonnet" || i64(u.InputTokens) != 1200 || i64(u.OutputTokens) != 300 {
		t.Fatalf("usage = %+v model %q", u, charged.Model)
	}
	if u.CacheRead == nil || i64(u.CacheRead.InputTokens) != 800 || u.CacheCreation == nil || i64(u.CacheCreation.InputTokens) != 100 {
		t.Fatalf("cache = %+v %+v", u.CacheRead, u.CacheCreation)
	}
	if u.CostUSD == nil || *u.CostUSD != 0.03 {
		t.Fatalf("cost = %v, want the 3 cents Warp reported", u.CostUSD)
	}
	estimated := findEvent(t, mapped, "m25", "token.usage")
	if estimated.Model != "gpt-5" || estimated.GenAI.Usage.CostUSD != nil {
		t.Fatalf("an estimate was recorded as a cost: %+v", estimated.GenAI.Usage)
	}
}

func TestMapSessionHoldsBackStreamingMessagesUntilQuiet(t *testing.T) {
	ref, now := busyRef()
	tasks := fixtureTasks(t)
	busy := MapSession(SessionData{Ref: ref, Tasks: tasks}, MapOptions{Now: now})
	for _, me := range busy {
		if me.MessageID == "m27" {
			t.Fatal("a reply still streaming was mapped")
		}
	}
	quiet := MapSession(SessionData{Ref: ref, Tasks: tasks}, MapOptions{Now: now.Add(QuietPeriod)})
	reply := findEvent(t, quiet, "m27", "agent.message")
	if len(quiet) != len(busy)+1 {
		t.Fatalf("quiet mapped %d events, busy %d: only the held reply should differ", len(quiet), len(busy))
	}
	// Ids do not depend on when the conversation was read.
	byID := map[string]bool{}
	for _, me := range busy {
		byID[me.Event.Event.ID] = true
	}
	for _, me := range quiet {
		if me.MessageID != "m27" && !byID[me.Event.Event.ID] {
			t.Fatalf("%s %s got a new id when the conversation went quiet", me.MessageID, me.Event.Event.Action)
		}
	}
	if reply.Prompt == nil || reply.Prompt.ID != "m26" {
		t.Fatalf("reply prompt = %+v", reply.Prompt)
	}
}

// A request is settled when its metadata says it is complete or when a later request has started
// in the same task, even while the conversation is still busy.
func TestMapSessionSettledRules(t *testing.T) {
	now := at(100)
	ref := SessionRef{ID: "conv-s", ModTimeUnixMS: now.UnixMilli()}
	output := func(id, req string) Message {
		return Message{ID: id, TaskID: "t", RequestID: req, Time: at(1), Kind: KindAgentOutput, Text: "reply " + id}
	}
	task := Task{ID: "t", Messages: []Message{
		{ID: "q", TaskID: "t", RequestID: "r1", Time: at(0), Kind: KindUserQuery, Query: "go"},
		output("o1", "r1"),
		{ID: "meta1", TaskID: "t", RequestID: "r1", Kind: KindRequestMetadata, Metadata: &RequestMetadata{Incomplete: true}},
		output("o2", "r2"),
		{ID: "meta2", TaskID: "t", RequestID: "r2", Kind: KindRequestMetadata, Metadata: &RequestMetadata{Outcome: 1}},
		output("o3", "r3"),
	}}
	mapped := MapSession(SessionData{Ref: ref, Tasks: []Task{task}}, MapOptions{Now: now})
	got := map[string]bool{}
	for _, me := range mapped {
		if me.Event.Event.Action == "agent.message" {
			got[me.MessageID] = true
		}
	}
	// o1: its metadata says incomplete, but r2 started after it. o2: complete. o3: neither.
	if !got["o1"] || !got["o2"] || got["o3"] {
		t.Fatalf("settled replies = %v, want o1 and o2", got)
	}
}

func TestMapSessionNeverRecordsACommandThatDidNotFinish(t *testing.T) {
	blob := keepMessages(t, readFixture(t, "root.pb"), 16) // up to the poll call, before its result
	task, err := DecodeTask(blob)
	if err != nil {
		t.Fatal(err)
	}
	mapped := MapSession(SessionData{Ref: SessionRef{ID: "c"}, Tasks: []Task{task}}, MapOptions{Now: at(10000)})
	for _, me := range mapped {
		if me.Event.Event.Action == "command.executed" && me.Event.Command.Command == "npm run dev" {
			t.Fatal("a command still running was recorded as executed")
		}
	}
	findEvent(t, mapped, "m14", "tool.invoked")
}

func TestMapSessionRecordsAHandoffMarker(t *testing.T) {
	task := Task{ID: "t", Messages: []Message{{
		ID: "q", TaskID: "t", RequestID: "r", Time: at(0), Kind: KindUserQuery,
		Query: "Continue this work.\n\n[beacon-handoff from=claude_code session=abc-123]",
	}}}
	mapped := MapSession(SessionData{Ref: SessionRef{ID: "c"}, Tasks: []Task{task}}, MapOptions{Now: at(1000)})
	link := findEvent(t, mapped, "q", "session.handoff")
	if link.Handoff == nil || link.Handoff.SourceHarness != "claude_code" || link.Handoff.SourceSessionID != "abc-123" {
		t.Fatalf("handoff = %+v", link.Handoff)
	}
}

func TestMapSessionStartRecordsSurfaceAndConversationDetail(t *testing.T) {
	task := Task{ID: "t", Messages: []Message{{ID: "q", TaskID: "t", RequestID: "r", Time: at(0), Kind: KindUserQuery, Query: "hi"}}}
	for _, tc := range []struct{ path, surface string }{
		{"/home/dev/.local/state/warp-terminal/warp.sqlite", "app"},
		{"/home/dev/.local/state/warp-terminal/tui/warp.sqlite", "cli"},
	} {
		ref := SessionRef{ID: "c", DBPath: tc.path, Summary: ConversationSummary{Title: "Say hi"},
			Data: ConversationData{ParentConversationID: "parent", AgentName: "helper", RunID: "run-1"}}
		start := MapSession(SessionData{Ref: ref, Tasks: []Task{task}}, MapOptions{Now: at(1000)})[0].Event
		if start.Event.Action != "session.started" || start.Timestamp != "2026-11-03T14:00:00.000000000Z" {
			t.Fatalf("start = %s at %v", start.Event.Action, start.Timestamp)
		}
		want := map[string]interface{}{"title": "Say hi", "parent_conversation_id": "parent", "agent_name": "helper", "run_id": "run-1", "surface": tc.surface}
		if !reflect.DeepEqual(start.Raw["warp"], want) {
			t.Fatalf("raw.warp = %+v", start.Raw["warp"])
		}
	}
}

func TestMapSessionIDsAreStableAndScopedToTheConversation(t *testing.T) {
	ref, now := busyRef()
	a := MapSession(SessionData{Ref: ref, Tasks: fixtureTasks(t)}, MapOptions{Now: now})
	b := MapSession(SessionData{Ref: ref, Tasks: fixtureTasks(t)}, MapOptions{Now: now})
	for i := range a {
		if a[i].Event.Event.ID != b[i].Event.Event.ID {
			t.Fatal("ids differ between two mappings of one conversation")
		}
	}
	other := ref
	other.ID = "conv-2"
	c := MapSession(SessionData{Ref: other, Tasks: fixtureTasks(t)}, MapOptions{Now: now})
	for i := range a {
		if a[i].Event.Event.ID == c[i].Event.Event.ID {
			t.Fatal("two conversations share an event id")
		}
	}
	// A conversation's first change of id is a contract: pin one.
	if got := a[0].Event.Event.ID; got != warpEventID("conv-1:session.started") {
		t.Fatalf("session.started id = %s", got)
	}
}

func TestMapSessionOfNoTasksIsEmpty(t *testing.T) {
	if got := MapSession(SessionData{Ref: SessionRef{ID: "c"}}, MapOptions{}); len(got) != 0 {
		t.Fatalf("mapped %d events from no tasks", len(got))
	}
	if got := MapSession(SessionData{Ref: SessionRef{ID: "c"}, Tasks: []Task{{ID: "empty"}}}, MapOptions{}); len(got) != 0 {
		t.Fatalf("mapped %d events from an empty task", len(got))
	}
}

// Parent links that loop must not loop the reader.
func TestFlattenSurvivesParentCycles(t *testing.T) {
	a := Task{ID: "a", ParentTaskID: "b", Messages: []Message{{ID: "1", Kind: KindUserQuery, Query: "x", RequestID: "r"}}}
	b := Task{ID: "b", ParentTaskID: "a", Messages: []Message{{ID: "2", Kind: KindUserQuery, Query: "y", RequestID: "r"}}}
	c := Task{ID: "c", ParentTaskID: "c", Messages: []Message{{ID: "3", Kind: KindUserQuery, Query: "z", RequestID: "r"}}}
	entries := flatten([]Task{a, b, c})
	ids := map[string]int{}
	for _, e := range entries {
		ids[e.msg.ID]++
	}
	if len(entries) != 3 || ids["1"] != 1 || ids["2"] != 1 || ids["3"] != 1 {
		t.Fatalf("flatten = %v", ids)
	}
}

func i64(p *int64) int64 {
	if p == nil {
		return -1
	}
	return *p
}

// A request's usage and outcome are written while it streams, under an id that does not change
// when Warp fills them in, so they are mapped only once the request is settled.
func TestMapSessionWaitsForARequestsFinalUsage(t *testing.T) {
	now := at(100)
	ref := SessionRef{ID: "conv-u", ModTimeUnixMS: now.UnixMilli()}
	task := func(meta RequestMetadata) []Task {
		return []Task{{ID: "t", Messages: []Message{
			{ID: "q", TaskID: "t", RequestID: "r1", Time: at(0), Kind: KindUserQuery, Query: "go"},
			{ID: "o1", TaskID: "t", RequestID: "r1", Time: at(1), Kind: KindAgentOutput, Text: "working"},
			{ID: "meta1", TaskID: "t", RequestID: "r1", Time: at(2), Kind: KindRequestMetadata, Metadata: &meta},
		}}}
	}
	actions := func(mapped []MappedEvent) map[string]schema.Event {
		out := map[string]schema.Event{}
		for _, me := range mapped {
			if me.MessageID == "meta1" {
				out[me.Event.Event.Action] = me.Event
			}
		}
		return out
	}
	partial := RequestMetadata{Incomplete: true, Outcome: 3, Usage: []ModelUsage{{Model: "m", Input: 10, Output: 1, CostCents: 1, HasCost: true}}}
	if got := actions(MapSession(SessionData{Ref: ref, Tasks: task(partial)}, MapOptions{Now: now})); len(got) != 0 {
		t.Fatalf("a streaming request mapped %v", got)
	}
	final := RequestMetadata{Outcome: 3, Usage: []ModelUsage{{Model: "m", Input: 500, Output: 80, CostCents: 4, HasCost: true}}}
	busy := actions(MapSession(SessionData{Ref: ref, Tasks: task(final)}, MapOptions{Now: now}))
	usage, ok := busy["token.usage"]
	if !ok || i64(usage.GenAI.Usage.InputTokens) != 500 || i64(usage.GenAI.Usage.OutputTokens) != 80 || *usage.GenAI.Usage.CostUSD != 0.04 {
		t.Fatalf("finished request mapped %+v", busy)
	}
	if _, ok := busy["session.error"]; !ok {
		t.Fatalf("an errored request mapped no error: %v", busy)
	}
	// A request Warp never finished is mapped as it stands once the conversation is quiet.
	quiet := actions(MapSession(SessionData{Ref: ref, Tasks: task(partial)}, MapOptions{Now: now.Add(QuietPeriod)}))
	if u, ok := quiet["token.usage"]; !ok || i64(u.GenAI.Usage.InputTokens) != 10 {
		t.Fatalf("quiet = %v", quiet)
	}
}
