package claudesession

import (
	"encoding/json"
	"testing"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// Claude Code writes each content block of a response as a record of its own, and its OTLP
// assistant_response carries the request's whole text. So session sync writes one reply per
// request, every text block of it joined, on its first text record under that record's event id,
// and names it by the request id the export's report carries. A request's thinking and tool calls
// are not part of its reply, and a later request is a reply of its own.
func TestARequestsTextBlocksAreOneReply(t *testing.T) {
	ref := SessionRef{ID: "sess-1", Path: "/tmp/sess-1.jsonl", ProjectPath: "/tmp/repo"}
	records := decodeFixture(t, []string{
		userLine("sess-1", "u1", "fix the build"),
		streamed{session: "sess-1", uuid: "r1-think", msgID: "msg_1", requestID: "req_1", block: thinkingBlock("Look first."), output: 40}.line(),
		streamed{session: "sess-1", uuid: "r1-text1", msgID: "msg_1", requestID: "req_1", block: textBlock("First."), output: 40}.line(),
		streamed{session: "sess-1", uuid: "r1-tool", msgID: "msg_1", requestID: "req_1", block: bashBlock("toolu_1", "make"), output: 40}.line(),
		streamed{session: "sess-1", uuid: "r1-text2", msgID: "msg_1", requestID: "req_1", block: textBlock("Second."), output: 40}.line(),
		toolResultLine("sess-1", "r1-result", "toolu_1", "ok", false),
		streamed{session: "sess-1", uuid: "r2-text", msgID: "msg_2", requestID: "req_2", block: textBlock("Done."), output: 5}.line(),
		turnStoppedLine("sess-1", "stop-1"),
	})

	var replies []MappedEvent
	for _, item := range MapSession(ref, records, MapOptions{}) {
		if item.Event.Event.Action == "agent.message" {
			replies = append(replies, item)
		}
	}
	want := []struct{ uuid, request, text string }{
		{"r1-text1", "req_1", "First.\nSecond."},
		{"r2-text", "req_2", "Done."},
	}
	if len(replies) != len(want) {
		t.Fatalf("replies = %d, want %d", len(replies), len(want))
	}
	for i, w := range want {
		got := replies[i].Event
		if got.Event.ID != claudeEventID(w.uuid+":agent.message") {
			t.Errorf("reply %d event id = %q, want the id of its first text record %s", i, got.Event.ID, w.uuid)
		}
		if got.GenAI == nil || got.GenAI.Response == nil || got.GenAI.Response.ID != w.request {
			t.Fatalf("reply %d response = %#v, want %s", i, got.GenAI, w.request)
		}
		text, _ := json.Marshal(got.GenAI.Output.Messages)
		if expected, _ := json.Marshal(asymptoteobserve.TextOutputMessages(w.text)); string(text) != string(expected) {
			t.Errorf("reply %d messages = %s, want %s", i, text, expected)
		}
		if action := asymptoteobserve.ActionOf(got); action == nil || action.Kind != asymptoteobserve.ActionKindReply {
			t.Errorf("reply %d action = %+v, want a reply", i, action)
		}
	}
}

// Each block of a response is its own append, so a sweep can land between two of them. The reply
// waits until a record that is not the request's follows, and the sweep that reads that record
// writes the whole reply once; until then no sweep writes a part of it.
func TestASweepBetweenTwoBlocksWritesTheWholeReplyOnce(t *testing.T) {
	ref := SessionRef{ID: "sess-1", Path: "/tmp/sess-1.jsonl", ProjectPath: "/tmp/repo"}
	lines := []string{
		userLine("sess-1", "u1", "fix the build"),
		streamed{session: "sess-1", uuid: "r1-text1", msgID: "msg_1", requestID: "req_1", block: textBlock("First."), output: 40}.line(),
		streamed{session: "sess-1", uuid: "r1-tool", msgID: "msg_1", requestID: "req_1", block: bashBlock("toolu_1", "make"), output: 40}.line(),
		streamed{session: "sess-1", uuid: "r1-text2", msgID: "msg_1", requestID: "req_1", block: textBlock("Second."), output: 40}.line(),
		toolResultLine("sess-1", "r1-result", "toolu_1", "ok", false),
	}
	replies := func(records []Record, minLine int) []string {
		var out []string
		for _, item := range MapSession(ref, records, MapOptions{MinLine: minLine, Sweep: true}) {
			if item.Event.Event.Action == "agent.message" {
				text, _ := json.Marshal(item.Event.GenAI.Output.Messages)
				out = append(out, string(text))
			}
		}
		return out
	}
	// The first sweep reads up to the tool call: the request may still have blocks to come.
	if got := replies(decodeFixture(t, lines[:3]), 0); len(got) != 0 {
		t.Fatalf("a sweep inside the request wrote replies %v, want none yet", got)
	}
	// The next sweep reads the rest, from past the cursor the first left.
	got := replies(decodeFixture(t, lines), 3)
	want, _ := json.Marshal(asymptoteobserve.TextOutputMessages("First.\nSecond."))
	if len(got) != 1 || got[0] != string(want) {
		t.Fatalf("the sweep that completes the request wrote %v, want the whole reply %s once", got, want)
	}
}

// turnStoppedLine is the system record Claude Code writes when a turn stops.
func turnStoppedLine(session, uuid string) string {
	return `{"type":"system","subtype":"stop_hook_summary","sessionId":"` + session + `","uuid":"` + uuid + `","timestamp":"2026-06-11T10:00:59Z"}`
}
