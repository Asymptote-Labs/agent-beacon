package zedsession

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
)

func fixtureSession(t *testing.T, name string, ref SessionRef) SessionData {
	t.Helper()
	thread, err := decodeThread(loadFixture(t, name))
	if err != nil {
		t.Fatalf("decode %s: %v", name, err)
	}
	return SessionData{Ref: ref, Thread: thread}
}

func mapOne(events []MappedEvent, action string) *schema.Event {
	for i := range events {
		if events[i].Event.Event.Action == action {
			return &events[i].Event
		}
	}
	return nil
}

func TestMapSessionCurrentThread(t *testing.T) {
	ref := SessionRef{
		ID:               "thread-123",
		Title:            "Add retry to the HTTP client",
		WorkingDirectory: "/home/dev/project",
		CreatedAt:        "2026-01-02T03:04:05Z",
		UpdatedAt:        "2026-01-02T03:10:00Z",
		ModTimeUnixMS:    parseMillis("2026-01-02T03:10:00Z"),
	}
	events := MapSession(fixtureSession(t, "thread_current.json", ref), MapOptions{})

	// Every event carries the harness, the poll method, observed fidelity, the session and the model.
	for _, m := range events {
		ev := m.Event
		if ev.Harness.Name != Harness {
			t.Errorf("%s: harness = %q, want %q", ev.Event.Action, ev.Harness.Name, Harness)
		}
		if ev.Harness.CollectionMethod != schema.CollectionMethodPoll {
			t.Errorf("%s: collection method = %q, want poll", ev.Event.Action, ev.Harness.CollectionMethod)
		}
		if ev.Event.Fidelity != schema.FidelityObserved {
			t.Errorf("%s: fidelity = %q, want observed", ev.Event.Action, ev.Event.Fidelity)
		}
		if ev.Session == nil || ev.Session.ID != "thread-123" {
			t.Errorf("%s: session id not set", ev.Event.Action)
		}
		if ev.Model != "claude-sonnet-4-5" {
			t.Errorf("%s: model = %q, want claude-sonnet-4-5", ev.Event.Action, ev.Model)
		}
		if ev.Event.ID == "" {
			t.Errorf("%s: event id empty", ev.Event.Action)
		}
	}

	start := mapOne(events, "session.started")
	if start == nil {
		t.Fatal("no session.started")
	}
	if start.Timestamp != schema.FormatTimestamp(mustParse(t, "2026-01-02T03:04:05Z")) {
		t.Errorf("session.started timestamp = %q, want the thread created_at", start.Timestamp)
	}

	prompt := mapOne(events, "prompt.submitted")
	if prompt == nil || prompt.Prompt == nil {
		t.Fatal("no prompt.submitted")
	}
	if prompt.Prompt.ID != "u1" {
		t.Errorf("prompt id = %q, want u1", prompt.Prompt.ID)
	}
	if prompt.Prompt.Text != "Add a retry with backoff to the HTTP client" {
		t.Errorf("prompt text = %q", prompt.Prompt.Text)
	}
	// The mention is recorded as a reference, not inlined as the file's content.
	if got := rawMentions(prompt); len(got) != 1 || got[0] != "file:///home/dev/project/client.go" {
		t.Errorf("prompt mentions = %v, want the file reference only", got)
	}
	if prompt.Timestamp != schema.FormatTimestamp(mustParse(t, "2026-01-02T03:10:00Z")) {
		t.Errorf("message event timestamp = %q, want the thread updated_at", prompt.Timestamp)
	}

	// token.usage is not a message event: the collector emits it from the thread's cumulative total
	// (see TestCollectEmitsCumulativeTokenUsageDelta), so MapSession produces none.
	if mapOne(events, "token.usage") != nil {
		t.Error("MapSession must not emit token.usage; it is emitted per sweep from cumulative usage")
	}

	reasoning := mapOne(events, "agent.reasoning")
	if reasoning == nil || reasoning.Prompt == nil || reasoning.Prompt.ID != "u1" {
		t.Fatal("agent.reasoning missing or not joined to u1")
	}
	message := mapOne(events, "agent.message")
	if message == nil || message.Prompt == nil || message.Prompt.ID != "u1" {
		t.Fatal("agent.message missing or not joined to u1")
	}

	read := mapOne(events, "file.read")
	if read == nil || read.File == nil {
		t.Fatal("no file.read")
	}
	if read.File.Path != "client.go" || read.File.Operation != "read" {
		t.Errorf("file.read file = %+v", read.File)
	}
	if read.GenAI == nil || read.GenAI.Tool == nil || read.GenAI.Tool.Call == nil || read.GenAI.Tool.Call.ID != "t1" {
		t.Errorf("file.read tool call id not t1")
	}

	cmd := mapOne(events, "command.executed")
	if cmd == nil || cmd.Command == nil {
		t.Fatal("no command.executed")
	}
	if cmd.Command.Command != "go test ./..." {
		t.Errorf("command = %q", cmd.Command.Command)
	}
	if cmd.Command.ExitCode == nil || *cmd.Command.ExitCode != 1 {
		t.Errorf("exit code = %v, want 1 parsed from the failure line", cmd.Command.ExitCode)
	}

	edit := mapOne(events, "file.modified")
	if edit == nil || edit.File == nil || edit.File.Path != "client.go" || edit.File.Operation != "modify" {
		t.Errorf("file.modified = %+v", edit)
	}

	// The unknown tool (not a Zed built-in, and Zed's store gives no marker that it is an MCP tool)
	// is recorded as tool.invoked rather than mcp.tool_invoked.
	invoked := mapOne(events, "tool.invoked")
	if invoked == nil || invoked.Tool == nil || invoked.Tool.Name != "search_docs" {
		t.Errorf("tool.invoked = %+v", invoked)
	}
	if mapOne(events, "mcp.tool_invoked") != nil {
		t.Error("an unknown tool must not be claimed as an MCP tool")
	}

	// Both user prompts are present, in order.
	var promptIDs []string
	for _, m := range events {
		if m.Event.Event.Action == "prompt.submitted" {
			promptIDs = append(promptIDs, m.Event.Prompt.ID)
		}
	}
	if len(promptIDs) != 2 || promptIDs[1] != "u2" {
		t.Errorf("prompt ids = %v, want [u1 u2]", promptIDs)
	}
}

// Token spend is read from the thread's cumulative total, not by summing request_token_usage: Zed
// overwrites a turn's request entry with each request of its tool loop, so the per-turn map holds
// only the last request and undercounts. The fixture's cumulative (3000/900/700/4096) is distinct
// from its single request entry (1200/340/500/2048) so this pins which one is used.
func TestTokenUsageEventUsesCumulative(t *testing.T) {
	ref := SessionRef{ID: "thread-123", UpdatedAt: "2026-01-02T03:10:00Z"}
	data := fixtureSession(t, "thread_current.json", ref)
	cumulative := data.Thread.CumulativeTokenUsage

	ev := TokenUsageEvent(data, cumulative.minus(TokenUsage{}), cumulative, lastPromptID(data))
	if ev.GenAI == nil || ev.GenAI.Usage == nil {
		t.Fatal("token.usage carries no usage")
	}
	assertInt64(t, "input", ev.GenAI.Usage.InputTokens, 3000)
	assertInt64(t, "output", ev.GenAI.Usage.OutputTokens, 900)
	if ev.GenAI.Usage.CacheCreation == nil || ev.GenAI.Usage.CacheRead == nil {
		t.Fatal("cache usage missing")
	}
	assertInt64(t, "cache_creation", ev.GenAI.Usage.CacheCreation.InputTokens, 700)
	assertInt64(t, "cache_read", ev.GenAI.Usage.CacheRead.InputTokens, 4096)
	// Attributed to the latest turn, and keyed by the cumulative total so a resend reuses the id.
	if ev.Prompt == nil || ev.Prompt.ID != "u2" {
		t.Errorf("token.usage prompt id = %v, want u2 (the latest turn)", ev.Prompt)
	}
	again := TokenUsageEvent(data, cumulative.minus(TokenUsage{}), cumulative, lastPromptID(data))
	if again.Event.ID != ev.Event.ID {
		t.Error("the same cumulative total must produce the same event id")
	}
	grown := cumulative
	grown.OutputTokens += 1
	if TokenUsageEvent(data, grown.minus(cumulative), grown, lastPromptID(data)).Event.ID == ev.Event.ID {
		t.Error("a grown cumulative total must produce a new event id")
	}
}

// A turn's message events are keyed by the turn's user-message id, not by the message's content hash.
// So while the turn streams (its text grows but the id is unchanged) its events keep their ids and
// readers dedupe the copies successive sweeps emit; when the user edits the prompt, Zed reassigns the
// turn a new id, so the edited turn's events get fresh ids rather than reuse the pre-edit ones.
func TestMessageEventIDStableWhileStreamingFreshOnEdit(t *testing.T) {
	ids := func(agentText, userID string) map[string]string {
		thread := Thread{Messages: []Message{
			{Kind: MessageUser, User: &UserMessage{ID: userID, Content: []UserContent{{Text: "hi"}}}},
			{Kind: MessageAgent, Agent: &AgentMessage{Content: []AgentContent{{Kind: AgentText, Text: agentText}}}},
		}}
		out := map[string]string{}
		for _, m := range MapSession(SessionData{Ref: SessionRef{ID: "t"}, Thread: thread}, MapOptions{}) {
			out[m.Event.Event.Action] = m.Event.Event.ID
		}
		return out
	}
	partial := ids("Hel", "u1")
	streamed := ids("Hello world", "u1")
	edited := ids("Hello world", "u2") // Zed gives the edited prompt a new id.

	if partial["agent.message"] != streamed["agent.message"] {
		t.Error("a turn that only streamed more text must keep its event ids so readers dedupe")
	}
	if partial["prompt.submitted"] != streamed["prompt.submitted"] {
		t.Error("an unchanged prompt must keep its event id")
	}
	if streamed["agent.message"] == edited["agent.message"] {
		t.Error("an edited turn (new user id) must get a fresh agent.message id")
	}
	if streamed["prompt.submitted"] == edited["prompt.submitted"] {
		t.Error("an edited prompt (new id) must get a fresh prompt event id")
	}
}

// A tool event is keyed by the tool-use id, which does not change when the call's result arrives. So
// the copy a mid-turn sweep emits (the call with no result yet) and the copy a later sweep emits (the
// call with its result) share an id and dedupe, rather than double-counting the command.
func TestToolEventIDStableWhenResultArrives(t *testing.T) {
	id := func(withResult bool) string {
		agent := &AgentMessage{Content: []AgentContent{{Kind: AgentToolUse, ToolUse: &ToolUse{
			ID: "call-1", Name: "terminal", Input: json.RawMessage(`{"type":"json","value":{"command":"ls"}}`),
		}}}}
		if withResult {
			agent.ToolResults = map[string]ToolResult{"call-1": {
				ToolUseID: "call-1",
				Content:   resultContent{json.RawMessage(`{"Text":"Command executed successfully."}`)},
			}}
		}
		thread := Thread{Messages: []Message{
			{Kind: MessageUser, User: &UserMessage{ID: "u1", Content: []UserContent{{Text: "run"}}}},
			{Kind: MessageAgent, Agent: agent},
		}}
		cmd := mapOne(MapSession(SessionData{Ref: SessionRef{ID: "t"}, Thread: thread}, MapOptions{}), "command.executed")
		if cmd == nil {
			t.Fatal("no command.executed")
		}
		return cmd.Event.ID
	}
	if id(false) != id(true) {
		t.Error("a tool call must keep its id when its result arrives, so the partial and complete copies dedupe")
	}
}

// Two message parts of the same kind in one turn get distinct, stable ids, numbered in document order
// so a later part is not mistaken for an earlier one.
func TestRepeatedMessagePartsGetDistinctStableIDs(t *testing.T) {
	thread := Thread{Messages: []Message{
		{Kind: MessageUser, User: &UserMessage{ID: "u1", Content: []UserContent{{Text: "hi"}}}},
		{Kind: MessageAgent, Agent: &AgentMessage{Content: []AgentContent{
			{Kind: AgentText, Text: "first"},
			{Kind: AgentThinking, Thinking: "pondering"},
			{Kind: AgentText, Text: "second"},
		}}},
	}}
	run := func() []string {
		var out []string
		for _, m := range MapSession(SessionData{Ref: SessionRef{ID: "t"}, Thread: thread}, MapOptions{}) {
			if m.Event.Event.Action == "agent.message" {
				out = append(out, m.Event.Event.ID)
			}
		}
		return out
	}
	a, b := run(), run()
	if len(a) != 2 {
		t.Fatalf("got %d agent.message events, want 2", len(a))
	}
	if a[0] == a[1] {
		t.Error("two message parts in a turn must not share an id")
	}
	if a[0] != b[0] || a[1] != b[1] {
		t.Error("message part ids must be stable across sweeps")
	}
}

// A terminal command's exit code is read only from Zed's own status line (a line beginning
// `Command ... failed with exit code N`), never from the phrase appearing anywhere in the output,
// so a successful command whose output quotes a nested failure is not recorded as failed.
func TestParseTerminalResultAnchorsToStatusLine(t *testing.T) {
	// Output quotes a nested failure but Zed's own status line reports success.
	out, code := parseTerminalResult("running tests\nmake[1]: *** [all] failed with exit code 2\nCommand executed successfully.")
	if code == nil || *code != 0 {
		t.Fatalf("exit code = %v, want 0 (the nested phrase is not Zed's status line)", code)
	}
	if !strings.Contains(out, "failed with exit code 2") {
		t.Error("the command output should be preserved verbatim")
	}
	// A real Zed failure status line is still read.
	if _, code := parseTerminalResult(`Command "go build" failed with exit code 3.`); code == nil || *code != 3 {
		t.Fatalf("exit code = %v, want 3 from Zed's status line", code)
	}
	// Bare output with no status line gets no fabricated code.
	if _, code := parseTerminalResult("just some output\nnothing to report"); code != nil {
		t.Fatalf("exit code = %v, want none", code)
	}
}

func TestMapSessionIsDeterministic(t *testing.T) {
	ref := SessionRef{ID: "thread-123", UpdatedAt: "2026-01-02T03:10:00Z"}
	a := MapSession(fixtureSession(t, "thread_current.json", ref), MapOptions{})
	b := MapSession(fixtureSession(t, "thread_current.json", ref), MapOptions{})
	if len(a) != len(b) {
		t.Fatalf("event counts differ: %d vs %d", len(a), len(b))
	}
	seen := map[string]bool{}
	for i := range a {
		if a[i].Event.Event.ID != b[i].Event.Event.ID {
			t.Errorf("event %d id differs between runs", i)
		}
		if seen[a[i].Event.Event.ID] {
			t.Errorf("duplicate event id %s", a[i].Event.Event.ID)
		}
		seen[a[i].Event.Event.ID] = true
	}
}

func TestMapSessionSkipStartedAndFromMessage(t *testing.T) {
	ref := SessionRef{ID: "thread-123", UpdatedAt: "2026-01-02T03:10:00Z"}
	data := fixtureSession(t, "thread_current.json", ref)
	events := MapSession(data, MapOptions{SkipStarted: true, FromMessage: 2})
	if mapOne(events, "session.started") != nil {
		t.Error("SkipStarted must suppress session.started")
	}
	// Messages 0 (user u1) and 1 (agent) are before FromMessage=2, so only u2's prompt remains.
	for _, m := range events {
		if m.MessageIndex < 2 {
			t.Errorf("event from message %d emitted despite FromMessage=2", m.MessageIndex)
		}
	}
	if p := mapOne(events, "prompt.submitted"); p == nil || p.Prompt.ID != "u2" {
		t.Error("expected only u2's prompt past FromMessage=2")
	}
}

func rawMentions(ev *schema.Event) []string {
	zed, ok := ev.Raw["zed"].(map[string]interface{})
	if !ok {
		return nil
	}
	list, ok := zed["mentions"].([]string)
	if !ok {
		return nil
	}
	return list
}

func assertInt64(t *testing.T, name string, got *int64, want int64) {
	t.Helper()
	if got == nil {
		t.Errorf("%s token count is nil, want %d", name, want)
		return
	}
	if *got != want {
		t.Errorf("%s token count = %d, want %d", name, *got, want)
	}
}
