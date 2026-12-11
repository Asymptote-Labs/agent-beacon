package asymptoteobserve

import (
	"encoding/json"
	"regexp"
	"testing"
)

// callLine is one endpoint event the runtime named itself, with the parts the
// call identity is derived from left as parameters and everything else varying
// freely, so a test can say exactly which difference it is testing.
func callLine(harness, timestamp, callID, command string) []byte {
	return []byte(`{"timestamp":"` + timestamp + `","event":{"action":"command.executed"},` +
		`"harness":{"name":"` + harness + `"},"session":{"id":"s1","working_directory":"/repo"},` +
		`"command":{"command":"` + command + `"},"gen_ai":{"tool":{"call":{"id":"` + callID + `"}}},` +
		`"message":"Shell command executed"}`)
}

var uuidV5Pattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

func TestEventIDForLineIsAVersion5UUID(t *testing.T) {
	for name, line := range map[string][]byte{
		"call identity":    callLine("claude_code", "2026-08-21T18:00:01Z", "toolu_1", "echo hi"),
		"content identity": []byte(`{"timestamp":"2026-08-21T18:00:01Z","event":{"action":"session.activity"},"session":{"id":"s1"}}`),
		"unparseable":      []byte(`not json at all`),
	} {
		if id := EventIDForLine(line); !uuidV5Pattern.MatchString(id) {
			t.Errorf("%s: EventIDForLine = %q, want an RFC 4122 version 5 UUID", name, id)
		}
	}
}

// The point of the call identity: the hook writes when the tool runs and the collector writes
// when its batch flushes, so the two reports of one call agree on almost nothing except the call
// ID. They must still name one event -- across two installations too (Cursor running a Claude
// Code hook records the call under both names), wherever each runtime's key contract trusts the id.
func TestEventIDForLineIgnoresWhatTheTwoCapturePathsDisagreeOn(t *testing.T) {
	for name, pair := range map[string][2]string{
		"harness and timestamp": {
			string(callLine("claude_code", "2026-08-21T18:00:01Z", "toolu_1", "echo hi")),
			string(callLine("cursor", "2026-08-21T18:00:07Z", "toolu_1", "echo hi")),
		},
		// The hook records a Claude Code Write as "modify", the collector as "create".
		"operation name": {
			`{"timestamp":"2026-08-21T18:00:01Z","event":{"action":"file.modified"},"harness":{"name":"claude_code"},"session":{"id":"s1","working_directory":"/repo"},"file":{"path":"/repo/notes.md","operation":"modify"},"gen_ai":{"tool":{"call":{"id":"toolu_w"}}}}`,
			`{"timestamp":"2026-08-21T18:00:07Z","event":{"action":"file.modified"},"harness":{"name":"claude_code"},"session":{"id":"s1","working_directory":"/repo"},"file":{"path":"/repo/notes.md","operation":"create"},"gen_ai":{"tool":{"call":{"id":"toolu_w"}}}}`,
		},
		// harness.collection_method and event.fidelity differ between the two paths by design. If
		// either reached the call identity, one action would derive two IDs again -- exactly how
		// the August dedup regression happened.
		"provenance markers": {
			`{"timestamp":"2026-08-21T18:00:01Z","event":{"action":"command.executed","fidelity":"observed"},"harness":{"name":"claude_code","collection_method":"hook"},"session":{"id":"s1","working_directory":"/repo"},"command":{"command":"echo hi"},"gen_ai":{"tool":{"call":{"id":"toolu_1"}}}}`,
			`{"timestamp":"2026-08-21T18:00:07Z","event":{"action":"command.executed","fidelity":"inferred"},"harness":{"name":"claude_code","collection_method":"otlp"},"session":{"id":"s1","working_directory":"/repo"},"command":{"command":"echo hi"},"gen_ai":{"tool":{"call":{"id":"toolu_1"}}}}`,
		},
	} {
		if hook, other := EventIDForLine([]byte(pair[0])), EventIDForLine([]byte(pair[1])); hook != other {
			t.Errorf("%s: one call reported twice derived two IDs: %s and %s", name, hook, other)
		}
	}
}

func TestEventIDForLineSeparatesDistinctCalls(t *testing.T) {
	first := EventIDForLine(callLine("claude_code", "2026-08-21T18:00:01Z", "toolu_1", "echo hi"))
	for name, other := range map[string][]byte{
		"another call":   callLine("claude_code", "2026-08-21T18:00:01Z", "toolu_2", "echo hi"),
		"another target": callLine("claude_code", "2026-08-21T18:00:01Z", "toolu_1", "rm -rf /"),
	} {
		if id := EventIDForLine(other); id == first {
			t.Errorf("%s derived the same ID as the original call: %s", name, id)
		}
	}
}

// A call id keys an event only as far as its runtime's key contract trusts it to name one call, the
// same reading ActionOf and the writer's duplicate check take: two reports a second apart share an
// id only when the call they name is one call.
func TestEventIDForLineKeysOnlyATrustedCall(t *testing.T) {
	line := func(harness, ts, callID, uid string) []byte {
		return []byte(`{"timestamp":"` + ts + `","event":{"action":"file.read"},"harness":{"name":"` + harness + `"},` +
			`"session":{"id":"s1"},"file":{"path":"a.go"},"gen_ai":{"tool":{"call":{"id":"` + callID + `","uid":"` + uid + `"}}}}`)
	}
	for name, tc := range map[string]struct {
		harness, callID, uid, otherUID string
		same                           bool
	}{
		"unique id":                  {"claude_code", "toolu_1", "", "", true},
		"runtime with no contract":   {"factory", "call_1", "", "", false},
		"constant the runtime mints": {"claude_code", "toolu_plugin_check", "", "", false},
		"reused id without uid":      {"devin-cli", "read_12", "", "", false},
		"reused id, same uid":        {"omp", "read_12", "u1", "u1", true},
		"reused id, another uid":     {"omp", "read_12", "u1", "u2", false},
		"uid the contract ignores":   {"claude_code", "toolu_1", "u1", "u2", true},
	} {
		first := line(tc.harness, "2026-08-21T18:00:01Z", tc.callID, tc.uid)
		later := line(tc.harness, "2026-08-21T18:00:02Z", tc.callID, tc.otherUID)
		if same := EventIDForLine(first) == EventIDForLine(later); same != tc.same {
			t.Errorf("%s: two reports share an id = %t, want %t", name, same, tc.same)
		}
		var event Event
		if err := json.Unmarshal(first, &event); err != nil {
			t.Fatal(err)
		}
		written, err := json.Marshal(event)
		if err != nil {
			t.Fatal(err)
		}
		if EventID(event) != EventIDForLine(written) {
			t.Errorf("%s: EventID and EventIDForLine disagree", name)
		}
	}
}

// A harness-less session keeps its empty segment, so a session id holding a colon cannot read as
// another harness's session.
func TestSessionTraceID(t *testing.T) {
	for _, tc := range []struct{ harness, session, want string }{
		{"claude", " s1 ", "session:claude_code:s1"},
		{"MyAgent", "s1", "session:myagent:s1"},
		{"", "a:b", "session::a:b"},
		{"a", "b", "session:a:b"},
		{"cursor", "  ", ""},
	} {
		if got := SessionTraceID(tc.harness, tc.session); got != tc.want {
			t.Errorf("SessionTraceID(%q, %q) = %q, want %q", tc.harness, tc.session, got, tc.want)
		}
	}
}

// Without a call ID there is nothing to identify the event by but the event, so
// the ID has to move when any of it does -- and stay put when none of it does,
// which is what makes re-reading a log derive the IDs it already had.
func TestEventIDForLineFallsBackToTheEventItself(t *testing.T) {
	line := []byte(`{"timestamp":"2026-08-21T18:00:01Z","event":{"action":"session.activity"},"session":{"id":"s1"},"message":"Hook executed"}`)
	later := []byte(`{"timestamp":"2026-08-21T18:00:02Z","event":{"action":"session.activity"},"session":{"id":"s1"},"message":"Hook executed"}`)
	if EventIDForLine(line) != EventIDForLine(line) {
		t.Fatal("the same line derived two IDs")
	}
	if EventIDForLine(line) == EventIDForLine(later) {
		t.Fatal("events a second apart derived one ID")
	}
}

// A content digest and a call identity must not be able to collide, because
// they mean different things: see EventIDForLine.
func TestEventIDForLineKeepsTheTwoIdentityModesApart(t *testing.T) {
	if eventUUID("call", "x") == eventUUID("content", "x") {
		t.Fatal("the call and content identity spaces overlap")
	}
}

// The namespace and the derivation are a written contract: an event's ID has to
// survive a release, or nothing downstream can address it across two of them.
func TestEventIDForLineIsStableAcrossReleases(t *testing.T) {
	const want = "244a6772-0cbe-5230-9f79-37cb62ce25ee"
	got := EventIDForLine(callLine("claude_code", "2026-08-21T18:00:01Z", "toolu_1", "echo hi"))
	if got != want {
		t.Fatalf("EventIDForLine = %s, want %s -- if this is deliberate, every ID Beacon has "+
			"ever written just changed meaning", got, want)
	}
}

// Cursor's export is the only path that carries a Grok Bot tool-call id, and it carries it under
// a vendor-prefixed key no other runtime writes. The alias belongs in this list rather than in
// the exporter's Grok Bot normalizer so that gen_ai.tool.call.id is promoted the same way on
// every capture path, which is the property the list exists for.
func TestToolCallIDKeysIncludeCursorGrokBotSpelling(t *testing.T) {
	for _, key := range ToolCallIDKeys {
		if key == "cursor.grok_bot.tool_call.id" {
			return
		}
	}
	t.Fatal("ToolCallIDKeys does not include cursor.grok_bot.tool_call.id")
}
