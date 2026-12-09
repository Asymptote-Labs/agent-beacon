package zedsession

import (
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

	usage := mapOne(events, "token.usage")
	if usage == nil || usage.GenAI == nil || usage.GenAI.Usage == nil {
		t.Fatal("no token.usage")
	}
	if usage.Prompt == nil || usage.Prompt.ID != "u1" {
		t.Errorf("token.usage prompt id not u1")
	}
	assertInt64(t, "input", usage.GenAI.Usage.InputTokens, 1200)
	assertInt64(t, "output", usage.GenAI.Usage.OutputTokens, 340)
	if usage.GenAI.Usage.CacheRead == nil {
		t.Fatal("cache read usage missing")
	}
	assertInt64(t, "cache_read", usage.GenAI.Usage.CacheRead.InputTokens, 2048)
	if usage.GenAI.Usage.CacheCreation == nil {
		t.Fatal("cache creation usage missing")
	}
	assertInt64(t, "cache_creation", usage.GenAI.Usage.CacheCreation.InputTokens, 500)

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

	// The second user prompt is present; its turn had no recorded usage, so no token.usage for it.
	var promptIDs []string
	usageCount := 0
	for _, m := range events {
		switch m.Event.Event.Action {
		case "prompt.submitted":
			promptIDs = append(promptIDs, m.Event.Prompt.ID)
		case "token.usage":
			usageCount++
		}
	}
	if len(promptIDs) != 2 || promptIDs[1] != "u2" {
		t.Errorf("prompt ids = %v, want [u1 u2]", promptIDs)
	}
	if usageCount != 1 {
		t.Errorf("token.usage count = %d, want 1 (u2 had none)", usageCount)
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
