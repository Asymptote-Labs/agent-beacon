package claudesession

import (
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// withRequest stamps the request id Claude Code writes on every block record of a response.
func withRequest(line, requestID string) string {
	return strings.Replace(line, `"type":"assistant"`, `"type":"assistant","requestId":`+quote(requestID), 1)
}

// asReplay marks a copied record the way Claude Code does: requestSessionId on a fork's assistant
// records, and on a /branch copy also forkedFrom.
func asReplay(line, origin string, branch bool) string {
	marker := `"requestSessionId":` + quote(origin)
	if branch {
		marker += `,"forkedFrom":{"sessionId":` + quote(origin) + `,"messageUuid":"u1"}`
	}
	return strings.Replace(line, `"parentUuid"`, marker+`,"parentUuid"`, 1)
}

func mappedEvents(ref SessionRef, lines []string, t *testing.T) []asymptoteobserve.Event {
	t.Helper()
	var out []asymptoteobserve.Event
	for _, item := range MapSession(ref, decodeFixture(t, lines), MapOptions{SkipSessionStarted: true}) {
		ev := item.Event
		asymptoteobserve.StampAction(&ev)
		out = append(out, ev)
	}
	return out
}

func byAction(t *testing.T, events []asymptoteobserve.Event, action, callID string) asymptoteobserve.Event {
	t.Helper()
	for _, ev := range events {
		if ev.Event.Action == action && (callID == "" || asymptoteobserve.ToolCallID(&ev) == callID) {
			return ev
		}
	}
	t.Fatalf("no %s %s event", action, callID)
	return asymptoteobserve.Event{}
}

// A fork (--fork-session) or /branch copies the conversation into a new session. The copies are
// the original session's actions, not work done again: each joins the original's action and is
// marked as a replay of it, while the fork's own work stays its own.
func TestForkAndBranchCopiesNameTheOriginalAction(t *testing.T) {
	original := mappedEvents(SessionRef{ID: "orig", Path: "/tmp/orig.jsonl", ProjectPath: "/tmp/repo"}, []string{
		withPromptID(userLine("orig", "u1", "run the tests"), "p-1"),
		withRequest(assistantLine("orig", "a1"), "req_1"),
		withPromptID(toolResultLine("orig", "r1", "toolu_bash", "ok", false), "p-1"),
	}, t)
	fork := mappedEvents(SessionRef{ID: "fork", Path: "/tmp/fork.jsonl", ProjectPath: "/tmp/repo"}, []string{
		// The fork copies the prompt and the tool result with no marker; only the assistant record
		// says where it came from.
		withPromptID(userLine("fork", "u1", "run the tests"), "p-1"),
		asReplay(withRequest(assistantLine("fork", "a1"), "req_1"), "orig", false),
		withPromptID(toolResultLine("fork", "r1", "toolu_bash", "ok", false), "p-1"),
		// The fork's own work.
		withPromptID(userLine("fork", "u2", "now lint"), "p-2"),
		strings.ReplaceAll(withRequest(assistantLine("fork", "a2"), "req_2"), "toolu_bash", "toolu_lint"),
		withPromptID(toolResultLine("fork", "r2", "toolu_lint", "clean", false), "p-2"),
	}, t)
	branch := mappedEvents(SessionRef{ID: "branch", Path: "/tmp/branch.jsonl", ProjectPath: "/tmp/repo"}, []string{
		asReplay(withPromptID(userLine("branch", "u1", "run the tests"), "p-1"), "orig", true),
		asReplay(withRequest(assistantLine("branch", "a1"), "req_1"), "orig", true),
		asReplay(withPromptID(toolResultLine("branch", "r1", "toolu_bash", "ok", false), "p-1"), "orig", true),
	}, t)

	for name, copies := range map[string][]asymptoteobserve.Event{"fork": fork, "branch": branch} {
		for _, pair := range []struct{ action, call string }{
			{"tool.invoked", "toolu_bash"}, {"command.executed", "toolu_bash"}, {"token.usage", ""},
		} {
			orig, copied := byAction(t, original, pair.action, pair.call), byAction(t, copies, pair.action, pair.call)
			if copied.Action == nil || copied.Action.ID != orig.Action.ID || copied.Action.ReplayOf != "orig" {
				t.Fatalf("%s %s copy = %+v, want the original's %s marked as a replay of orig", name, pair.action, copied.Action, orig.Action.ID)
			}
			if copied.Session.ID != name {
				t.Fatalf("%s %s copy moved to session %q", name, pair.action, copied.Session.ID)
			}
		}
	}
	// Both copy the prompt: /branch marks it, and a fork's copy belongs to the copied reply after it.
	want := byAction(t, original, "prompt.submitted", "").Action
	for name, copies := range map[string][]asymptoteobserve.Event{"fork": fork, "branch": branch} {
		if got := byAction(t, copies, "prompt.submitted", "").Action; got == nil || got.ID != want.ID || got.ReplayOf != "orig" {
			t.Fatalf("%s prompt copy = %+v, want %s as a replay of orig", name, got, want.ID)
		}
	}
	own := []asymptoteobserve.Event{byAction(t, fork, "tool.invoked", "toolu_lint"), byAction(t, fork, "command.executed", "toolu_lint")}
	for _, ev := range fork {
		if ev.Prompt != nil && ev.Prompt.ID == "p-2" && ev.Event.Action == "prompt.submitted" {
			own = append(own, ev)
		}
	}
	if len(own) != 3 {
		t.Fatalf("fork's own prompt p-2 not mapped")
	}
	for _, ev := range own {
		if ev.Action == nil || ev.Action.ReplayOf != "" {
			t.Fatalf("fork's own %s = %+v, want an action of its own", ev.Event.Action, ev.Action)
		}
	}

	// Read together, the copies add no prompt or tool call: the original's and the fork's own.
	calls, prompts := map[string]asymptoteobserve.Event{}, 0
	for _, view := range asymptoteobserve.Project(append(append(append([]asymptoteobserve.Event{}, original...), fork...), branch...)) {
		switch view.Kind {
		case asymptoteobserve.ActionKindToolCall:
			calls[asymptoteobserve.ToolCallID(&view.Event)] = view.Event
		case asymptoteobserve.ActionKindPrompt:
			prompts++
		}
	}
	if len(calls) != 2 || prompts != 2 {
		t.Fatalf("tool calls = %d, prompts = %d, want the original's and the fork's own of each", len(calls), prompts)
	}
	if merged := calls["toolu_bash"]; merged.Session.ID != "orig" || merged.Action.ReplayOf != "" {
		t.Fatalf("merged call session %q replay_of %q, want the original's, not a copy", merged.Session.ID, merged.Action.ReplayOf)
	}
}
