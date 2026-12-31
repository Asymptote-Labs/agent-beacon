package claudesession

import (
	"strings"
	"testing"
)

// withPromptID stamps promptId on a transcript line the way Claude Code does on prompts and tool
// results.
func withPromptID(line, promptID string) string {
	return strings.Replace(line, `{"parentUuid"`, `{"promptId":`+quote(promptID)+`,"parentUuid"`, 1)
}

// Claude Code stamps promptId on the prompt and its tool results but not on assistant entries.
// Every event a prompt led to -- the assistant's message, its tool call, the usage it reported,
// the command's result -- carries that prompt's id, and the next prompt starts a new one.
func TestMappedEventsCarryTheirPromptsID(t *testing.T) {
	ref := SessionRef{ID: "sess-1", Path: "/tmp/sess-1.jsonl", ProjectPath: "/tmp/repo"}
	records := decodeFixture(t, []string{
		withPromptID(userLine("sess-1", "u1", "add a health endpoint"), "p-1"),
		assistantLine("sess-1", "a1"),
		withPromptID(toolResultLine("sess-1", "r1", "toolu_bash", "ok", false), "p-1"),
		withPromptID(userLine("sess-1", "u2", "now document it"), "p-2"),
	})

	mapped := MapSession(ref, records, MapOptions{})
	var got []string
	for _, item := range mapped {
		id := ""
		if item.Event.Prompt != nil {
			id = item.Event.Prompt.ID
		}
		got = append(got, item.Event.Event.Action+"="+id)
	}
	want := []string{
		"session.started=",
		"prompt.submitted=p-1",
		"tool.invoked=p-1",
		"token.usage=p-1",
		"agent.message=p-1",
		"command.executed=p-1",
		"prompt.submitted=p-2",
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("prompt ids = %v, want %v", got, want)
	}
	prompt := findAction(t, mapped, "prompt.submitted")
	if prompt.Prompt.Text != "add a health endpoint" {
		t.Fatalf("prompt text = %q, want it beside the id", prompt.Prompt.Text)
	}
}

// A sync reads the whole file and emits only past its cursor, so the first records past the cursor
// still learn which prompt they belong to from the records before it.
func TestIncrementalMapKeepsThePromptFromBeforeTheCursor(t *testing.T) {
	ref := SessionRef{ID: "sess-1", Path: "/tmp/sess-1.jsonl", ProjectPath: "/tmp/repo"}
	records := decodeFixture(t, []string{
		withPromptID(userLine("sess-1", "u1", "add a health endpoint"), "p-1"),
		assistantLine("sess-1", "a1"),
	})

	mapped := MapSession(ref, records, MapOptions{MinLine: 1, SkipSessionStarted: true})
	if len(mapped) == 0 {
		t.Fatal("no events mapped past the cursor")
	}
	for _, item := range mapped {
		if item.Event.Prompt == nil || item.Event.Prompt.ID != "p-1" {
			t.Fatalf("%s prompt = %#v, want p-1", item.Event.Event.Action, item.Event.Prompt)
		}
	}
}

// A message the user queues while a turn runs keeps the turn's promptId, and is told apart by its
// record uuid, the message.uuid its OTLP user_prompt carries; the prompt's first message carries
// none, so every path names it by the prompt id alone. A sync resumed past the first message still
// knows a later one is queued.
func TestAQueuedMessageIsNamedByItsRecordUUID(t *testing.T) {
	ref := SessionRef{ID: "sess-1", Path: "/tmp/sess-1.jsonl", ProjectPath: "/tmp/repo"}
	records := decodeFixture(t, []string{
		withPromptID(userLine("sess-1", "u1", "add a health endpoint"), "p-1"),
		assistantLine("sess-1", "a1"),
		withPromptID(userLine("sess-1", "u2", "and test it"), "p-1"),
		withPromptID(userLine("sess-1", "u3", "now document it"), "p-2"),
	})
	for _, minLine := range []int{0, 2} {
		var got []string
		for _, item := range MapSession(ref, records, MapOptions{MinLine: minLine, SkipSessionStarted: true}) {
			if item.Event.Event.Action == "prompt.submitted" {
				got = append(got, item.Event.Prompt.ID+"/"+item.Event.Prompt.MessageID)
			}
		}
		want := []string{"p-1/", "p-1/u2", "p-2/"}
		if minLine > 0 {
			want = want[1:]
		}
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Fatalf("from line %d: prompts = %v, want %v", minLine, got, want)
		}
	}
}

// Claude Code writes user records of its own inside a turn: the marker an interrupt leaves, and the
// summary a compacted conversation continues from. Neither is a prompt or a queued message, and a
// message the user queues after them is still the turn's first queued one.
func TestClaudesOwnUserRecordsAreNotPrompts(t *testing.T) {
	ref := SessionRef{ID: "sess-1", Path: "/tmp/sess-1.jsonl", ProjectPath: "/tmp/repo"}
	compacted := strings.Replace(userLine("sess-1", "c1", "This session is being continued from a previous conversation."), `"type":"user"`, `"type":"user","isCompactSummary":true`, 1)
	records := decodeFixture(t, []string{
		withPromptID(userLine("sess-1", "u1", "add a health endpoint"), "p-1"),
		assistantLine("sess-1", "a1"),
		withPromptID(userLine("sess-1", "i1", "[Request interrupted by user for tool use]"), "p-1"),
		withPromptID(compacted, "p-1"),
		withPromptID(userLine("sess-1", "u2", "and test it"), "p-1"),
	})
	var got []string
	for _, item := range MapSession(ref, records, MapOptions{SkipSessionStarted: true}) {
		if item.Event.Event.Action == "prompt.submitted" {
			got = append(got, item.Event.Prompt.ID+"/"+item.Event.Prompt.MessageID)
		}
	}
	if want := []string{"p-1/", "p-1/u2"}; strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("prompts = %v, want the typed prompt and the queued message only", got)
	}
}

// A buffered reply is emitted when the record after it is read, such as the next prompt. It still
// carries the prompt id of the turn it answered, both on a whole-file read and on a sweep resuming
// at that next prompt, while the next prompt carries its own id.
func TestCompletedReplyKeepsThePromptItAnswered(t *testing.T) {
	ref := SessionRef{ID: "sess-1", Path: "/tmp/sess-1.jsonl", ProjectPath: "/tmp/repo"}
	records := decodeFixture(t, []string{
		withPromptID(userLine("sess-1", "u1", "first question"), "p-1"),
		streamed{session: "sess-1", uuid: "a1", msgID: "msg_1", requestID: "req_1", block: textBlock("answer one"), output: 10}.line(),
		withPromptID(userLine("sess-1", "u2", "second question"), "p-2"),
	})
	for _, tc := range []struct {
		name        string
		opts        MapOptions
		wantPrompts []string
	}{
		{name: "whole file", opts: MapOptions{}, wantPrompts: []string{"p-1", "p-2"}},
		{name: "sweep at next prompt", opts: MapOptions{MinLine: 2, SkipSessionStarted: true, Sweep: true}, wantPrompts: []string{"p-2"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mapped := MapSession(ref, records, tc.opts)
			reply := findAction(t, mapped, "agent.message")
			if reply.Prompt == nil || reply.Prompt.ID != "p-1" {
				t.Fatalf("agent.message prompt = %#v, want p-1", reply.Prompt)
			}
			var gotPrompts []string
			for _, item := range mapped {
				if item.Event.Event.Action == "prompt.submitted" && item.Event.Prompt != nil {
					gotPrompts = append(gotPrompts, item.Event.Prompt.ID)
				}
			}
			if strings.Join(gotPrompts, ",") != strings.Join(tc.wantPrompts, ",") {
				t.Fatalf("prompt.submitted ids = %v, want %v", gotPrompts, tc.wantPrompts)
			}
		})
	}
}
