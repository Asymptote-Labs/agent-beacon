package codexsession

import (
	"fmt"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// uuidV7At is a version 7 UUID minted at ts, as Codex mints turn ids.
func uuidV7At(t *testing.T, ts string) string {
	t.Helper()
	at, err := time.Parse(time.RFC3339, ts)
	if err != nil {
		t.Fatal(err)
	}
	ms := at.UnixMilli()
	return fmt.Sprintf("%08x-%04x-7000-8000-000000000000", ms>>16, ms&0xffff)
}

func forkMetaLine(id, parent, at string) string {
	return `{"timestamp":` + quote(at) + `,"type":"session_meta","payload":{"session_id":"root","id":` + quote(id) + `,"forked_from_id":` + quote(parent) + `,"timestamp":` + quote(at) + `,"cwd":"/tmp/fork","originator":"codex-tui","cli_version":"0.160.0","source":"cli"}}`
}

func settingsAppliedLine(threadID string) string {
	return `{"timestamp":"2026-09-19T23:00:00.000Z","type":"event_msg","payload":{"type":"thread_settings_applied","thread_id":` + quote(threadID) + `,"thread_settings":{}}}`
}

func shellCallLines(callID, command string) []string {
	return []string{
		`{"timestamp":"2026-09-19T22:00:03.000Z","type":"response_item","payload":{"type":"function_call","name":"shell_command","arguments":` + quote(`{"command":`+quote(command)+`}`) + `,"call_id":` + quote(callID) + `}}`,
		`{"timestamp":"2026-09-19T22:00:04.000Z","type":"response_item","payload":{"type":"function_call_output","call_id":` + quote(callID) + `,"output":"ok"}}`,
	}
}

// A Codex fork copies its parent's history, the parent's session_meta with it, ahead of its own
// work. The copied calls are the parent's actions, marked as replays of it; the fork's own calls
// are its own; and every event stays in the fork's session, however many session_meta lines the
// copy carries. Builds that write thread_settings_applied end the copy there; older builds end it
// at the first turn begun after the fork.
func TestForkedRolloutCopiesNameTheParentsActions(t *testing.T) {
	const forkedAt = "2026-09-19T22:30:00Z"
	parentTurn := turnContextLine(uuidV7At(t, "2026-09-19T22:00:00Z"), "gpt-6")
	ownTurn := turnContextLine(uuidV7At(t, "2026-09-19T22:31:00Z"), "gpt-6")
	copied := append([]string{sessionMetaLine("parent", "/tmp/repo"), parentTurn}, shellCallLines("call_parent", "go test ./...")...)
	own := shellCallLines("call_own", "go vet ./...")

	for name, lines := range map[string][]string{
		"settings boundary": append(append(append([]string{forkMetaLine("child", "parent", forkedAt)}, copied...), settingsAppliedLine("child"), ownTurn), own...),
		"turn boundary":     append(append(append([]string{forkMetaLine("child", "parent", forkedAt)}, copied...), ownTurn), own...),
	} {
		t.Run(name, func(t *testing.T) {
			mapped := MapSession(SessionRef{ID: "child", Path: "/tmp/child.jsonl"}, decodeFixture(t, lines), MapOptions{})
			for _, item := range mapped {
				ev := item.Event
				if ev.Session == nil || ev.Session.ID != "child" {
					t.Fatalf("%s session = %+v, want the fork's own", ev.Event.Action, ev.Session)
				}
				callID := asymptoteobserve.ToolCallID(&ev)
				if callID == "" {
					continue
				}
				original := ev
				original.Action = nil
				original.Session = &asymptoteobserve.SessionInfo{ID: "parent"}
				switch {
				case callID == "call_parent" && (ev.Action == nil || ev.Action.ReplayOf != "parent" || ev.Action.ID != asymptoteobserve.ActionOf(original).ID):
					t.Fatalf("copied %s action = %+v, want the parent's, marked as a replay", ev.Event.Action, ev.Action)
				case callID == "call_own" && ev.Action != nil:
					t.Fatalf("own %s action = %+v, want it named by the writer as the fork's own", ev.Event.Action, ev.Action)
				}
			}
			if len(mapped) < 5 {
				t.Fatalf("mapped %d events, want the session start and both calls' reports", len(mapped))
			}
		})
	}
}

// A fork of a fork copies its parent's history, which holds the grandparent's copied history and
// the parent's own fork point. On builds that write no thread_settings_applied, each thread's turns
// are told apart by when they began: the grandparent's calls are its replays, the parent's own
// calls are the parent's replays, and only the fork's own calls are its own.
func TestForkOfAForkNamesEachThreadsCalls(t *testing.T) {
	at := func(ts string) string { return turnContextLine(uuidV7At(t, ts), "gpt-6") }
	var lines []string
	lines = append(lines, forkMetaLine("child", "parent", "2026-09-19T23:00:00Z"))
	lines = append(lines, forkMetaLine("parent", "grand", "2026-09-19T22:30:00Z"), sessionMetaLine("grand", "/tmp/repo"))
	lines = append(append(lines, at("2026-09-19T22:00:00Z")), shellCallLines("call_grand", "go test ./...")...)
	lines = append(append(lines, at("2026-09-19T22:40:00Z")), shellCallLines("call_parent", "go build ./...")...)
	lines = append(append(lines, at("2026-09-19T23:10:00Z")), shellCallLines("call_own", "go vet ./...")...)

	want := map[string]string{"call_grand": "grand", "call_parent": "parent", "call_own": ""}
	seen := map[string]bool{}
	for _, item := range MapSession(SessionRef{ID: "child", Path: "/tmp/child.jsonl"}, decodeFixture(t, lines), MapOptions{}) {
		ev := item.Event
		if ev.Session == nil || ev.Session.ID != "child" {
			t.Fatalf("%s session = %+v, want the fork's own", ev.Event.Action, ev.Session)
		}
		callID := asymptoteobserve.ToolCallID(&ev)
		origin, ok := want[callID]
		if !ok {
			continue
		}
		seen[callID] = true
		if origin == "" {
			if ev.Action != nil {
				t.Errorf("own %s action = %+v, want it named by the writer as the fork's own", ev.Event.Action, ev.Action)
			}
			continue
		}
		original := ev
		original.Action = nil
		original.Session = &asymptoteobserve.SessionInfo{ID: origin}
		if ev.Action == nil || ev.Action.ReplayOf != origin || ev.Action.ID != asymptoteobserve.ActionOf(original).ID {
			t.Errorf("%s %s action = %+v, want %s's action, marked as a replay of it", callID, ev.Event.Action, ev.Action, origin)
		}
	}
	if len(seen) != len(want) {
		t.Fatalf("calls mapped = %v, want all of %v", seen, want)
	}
}

// A token_usage_record the fork copied from its parent carries the parent's session id; it names
// the parent as the writer of what follows, never moves the fork's events into the parent's session.
func TestForkedRolloutCopiedTokenUsageRecordKeepsTheForksSession(t *testing.T) {
	const forkedAt = "2026-09-19T22:30:00Z"
	parentTurn := turnContextLine(uuidV7At(t, "2026-09-19T22:00:00Z"), "gpt-6")
	ownTurn := turnContextLine(uuidV7At(t, "2026-09-19T22:31:00Z"), "gpt-6")
	usage := `{"timestamp":"2026-09-19T22:00:05.000Z","type":"token_usage_record","payload":{"thread_id":"parent","session_id":"parent","turn_id":"t1","usage":{"input_tokens":3,"output_tokens":4,"total_tokens":7}}}`
	copied := append(append([]string{sessionMetaLine("parent", "/tmp/repo"), parentTurn}, shellCallLines("call_parent", "go test ./...")...), usage)
	own := shellCallLines("call_own", "go vet ./...")

	for name, lines := range map[string][]string{
		"settings boundary": append(append(append([]string{forkMetaLine("child", "parent", forkedAt)}, copied...), settingsAppliedLine("child"), ownTurn), own...),
		"turn boundary":     append(append(append([]string{forkMetaLine("child", "parent", forkedAt)}, copied...), ownTurn), own...),
	} {
		t.Run(name, func(t *testing.T) {
			mapped := MapSession(SessionRef{ID: "child", Path: "/tmp/child.jsonl"}, decodeFixture(t, lines), MapOptions{})
			sawUsage, sawOwn := false, false
			for _, item := range mapped {
				ev := item.Event
				if ev.Session == nil || ev.Session.ID != "child" {
					t.Fatalf("%s session = %+v, want the fork's own", ev.Event.Action, ev.Session)
				}
				if ev.Event.Action == "token.usage" {
					sawUsage = true
				}
				switch asymptoteobserve.ToolCallID(&ev) {
				case "call_parent":
					if ev.Action == nil || ev.Action.ReplayOf != "parent" {
						t.Fatalf("copied %s action = %+v, want a replay of the parent", ev.Event.Action, ev.Action)
					}
				case "call_own":
					sawOwn = true
					if ev.Action != nil {
						t.Fatalf("own %s action = %+v, want no replay stamp", ev.Event.Action, ev.Action)
					}
				}
			}
			if !sawUsage || !sawOwn {
				t.Fatalf("mapped %d events without the copied usage or the fork's own call", len(mapped))
			}
		})
	}
}
