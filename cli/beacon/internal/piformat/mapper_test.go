package piformat

import "testing"

// An event's id names its place in the session, not the transcript's path, so a store that moves
// -- an agent directory pointed elsewhere, a home restored to a new disk -- does not write its
// sessions to the log a second time.
func TestMapSessionIDsSurviveAMovedStore(t *testing.T) {
	header := map[string]interface{}{"type": "session", "id": "session-1", "cwd": "/work"}
	entries := []Entry{
		{Line: 1, Data: header},
		{Line: 2, Data: map[string]interface{}{"type": "message", "message": map[string]interface{}{
			"role": "user", "content": []interface{}{map[string]interface{}{"text": "hello"}},
		}}},
	}
	before := testRuntime.MapSession(SessionRef{ID: "session-1", Path: "/home/me/.pi/agent/sessions/a.jsonl", Header: header}, entries, MapOptions{})
	after := testRuntime.MapSession(SessionRef{ID: "session-1", Path: "/mnt/old-home/.pi/agent/sessions/a.jsonl", Header: header}, entries, MapOptions{})
	if len(before) != 2 || len(after) != len(before) {
		t.Fatalf("mapped %d and %d events, want 2 each", len(before), len(after))
	}
	for i := range before {
		if before[i].Event.Event.ID != after[i].Event.Event.ID {
			t.Fatalf("%s id changed with the path: %s, then %s", before[i].Event.Event.Action, before[i].Event.Event.ID, after[i].Event.Event.ID)
		}
	}
}

// Pi writes an entry's timestamp as RFC 3339 text and a message's as epoch milliseconds; both are
// the time of the record.
func TestMapSessionReadsBothTimestampSpellings(t *testing.T) {
	header := map[string]interface{}{"type": "session", "id": "session-1", "timestamp": "2026-09-19T01:00:00.000Z"}
	entries := []Entry{
		{Line: 1, Data: header},
		{Line: 2, Data: map[string]interface{}{"type": "compaction", "timestamp": "2026-09-19T01:05:00Z", "summary": "kept"}},
		{Line: 3, Data: map[string]interface{}{"type": "message", "timestamp": "2026-09-19T01:06:00Z", "message": map[string]interface{}{
			"role": "user", "timestamp": "1789779960000", "content": "hello",
		}}},
	}
	mapped := testRuntime.MapSession(SessionRef{ID: "session-1", Header: header}, entries, MapOptions{})
	want := []string{"2026-09-19T01:00:00.000000000Z", "2026-09-19T01:05:00.000000000Z", "2026-09-19T01:06:00.000000000Z"}
	if len(mapped) != len(want) {
		t.Fatalf("mapped %d events, want %d", len(mapped), len(want))
	}
	for i, ts := range want {
		if mapped[i].Event.Timestamp != ts {
			t.Fatalf("%s timestamp = %s, want %s", mapped[i].Event.Event.Action, mapped[i].Event.Timestamp, ts)
		}
	}
}

// The collector records an Oh My Pi `write xd://<tool>` as the device call it carries, and a URI
// target as no file, the rules the live hook applies, so the two records of one call agree.
func TestMapSessionResolvesDeviceCallsAndURITargets(t *testing.T) {
	header := map[string]interface{}{"type": "session", "id": "session-1", "cwd": "/work"}
	call := func(id, name string, args map[string]interface{}) map[string]interface{} {
		return map[string]interface{}{"type": "toolCall", "id": id, "name": name, "arguments": args}
	}
	entries := []Entry{
		{Line: 1, Data: header},
		{Line: 2, Data: map[string]interface{}{"type": "message", "message": map[string]interface{}{"role": "assistant", "content": []interface{}{
			call("c1", "write", map[string]interface{}{"path": "xd://mcp__docs__search", "content": `{"q":"x"}`}),
			call("c2", "read", map[string]interface{}{"path": "artifact://3"}),
		}}}},
		{Line: 3, Data: map[string]interface{}{"type": "message", "message": map[string]interface{}{
			"role": "toolResult", "toolCallId": "c1", "toolName": "write", "content": "ok",
			"details": map[string]interface{}{"xdev": map[string]interface{}{"mode": "execute", "args": map[string]interface{}{"q": "y"}}},
		}}},
	}
	mapped := testRuntime.MapSession(SessionRef{ID: "session-1", Header: header}, entries, MapOptions{SkipStarted: true})
	if len(mapped) != 3 {
		t.Fatalf("mapped %d events, want 3", len(mapped))
	}
	for _, i := range []int{0, 2} {
		ev := mapped[i].Event
		if ev.Tool == nil || ev.Tool.Name != "mcp__docs__search" || ev.File != nil {
			t.Fatalf("%s tool = %+v file = %+v, want the device call and no file", ev.Event.Action, ev.Tool, ev.File)
		}
	}
	if args, _ := mapped[2].Event.GenAI.Tool.Call.Arguments.(map[string]interface{}); args["q"] != "y" {
		t.Fatalf("result arguments = %v, want the runtime's validated q=y", args)
	}
	if ev := mapped[1].Event; ev.File != nil || ev.Tool.Path != "artifact://3" {
		t.Fatalf("read artifact:// file = %+v path = %q, want no file and the target kept", ev.File, ev.Tool.Path)
	}
}
