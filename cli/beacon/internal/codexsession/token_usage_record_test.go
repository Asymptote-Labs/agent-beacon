package codexsession

import (
	"fmt"
	"testing"
)

// usageJSON is a Codex TokenUsage object.
func usageJSON(input, cached, output int64) string {
	return fmt.Sprintf(`{"input_tokens":%d,"cached_input_tokens":%d,"cache_write_input_tokens":0,"output_tokens":%d,"reasoning_output_tokens":0,"total_tokens":%d}`, input, cached, output, input+output)
}

// responseUsageLine is a token_usage_record as Codex writes it, one per completed response: usage
// is the response's own, turn_token_usage the turn's running total.
func responseUsageLine(turnID, responseID string, usage, turn [3]int64) string {
	return `{"timestamp":"2026-09-19T22:00:04.000Z","type":"token_usage_record","payload":{"thread_id":"sess-1","turn_id":` + quote(turnID) +
		`,"session_id":"sess-1","root_turn_id":` + quote(turnID) + `,"response_id":` + quote(responseID) +
		`,"usage":` + usageJSON(usage[0], usage[1], usage[2]) +
		`,"turn_token_usage":` + usageJSON(turn[0], turn[1], turn[2]) +
		`,"thread_token_usage":` + usageJSON(turn[0], turn[1], turn[2]) + `}}`
}

// turnOnlyUsageLine is a token_usage_record that carries only the turn's running total.
func turnOnlyUsageLine(turnID string, turn [3]int64) string {
	return `{"timestamp":"2026-09-19T22:00:04.000Z","type":"token_usage_record","payload":{"thread_id":"sess-1","turn_id":` + quote(turnID) +
		`,"session_id":"sess-1","response_id":"resp_x","turn_token_usage":` + usageJSON(turn[0], turn[1], turn[2]) + `}}`
}

type mappedUsage struct {
	input, cached, output int64
	responseID            string
}

func usageEvents(t *testing.T, mapped []MappedEvent) []mappedUsage {
	t.Helper()
	var out []mappedUsage
	for _, item := range mapped {
		ev := item.Event
		if ev.Event.Action != "token.usage" {
			continue
		}
		if ev.GenAI == nil || ev.GenAI.Usage == nil {
			t.Fatalf("token.usage without usage: %+v", ev.GenAI)
		}
		u := ev.GenAI.Usage
		var got mappedUsage
		if u.InputTokens != nil {
			got.input = *u.InputTokens
		}
		if u.CacheRead != nil && u.CacheRead.InputTokens != nil {
			got.cached = *u.CacheRead.InputTokens
		}
		if u.OutputTokens != nil {
			got.output = *u.OutputTokens
		}
		if ev.GenAI.Response != nil {
			got.responseID = ev.GenAI.Response.ID
		}
		out = append(out, got)
	}
	return out
}

// TestTokenUsageRecordCountsEachResponseOnce: Codex writes a token_usage_record per completed
// response, each with the turn's running total beside the response's own usage. Adding up the
// running totals counted every earlier response of the turn again, so a turn of n responses was
// reported at about n/2 times its tokens. Each record is its response's usage, and the turn's
// records add up to the turn's total, also when a sweep starts in the middle of the turn.
func TestTokenUsageRecordCountsEachResponseOnce(t *testing.T) {
	ref := SessionRef{ID: "sess-1", Path: "/tmp/codex.jsonl", Workspace: "/tmp/repo"}
	lines := []string{
		sessionMetaLine("sess-1", "/tmp/repo"),
		turnContextLine("turn-1", "gpt-6-astra"),
		responseUsageLine("turn-1", "resp_a", [3]int64{100, 80, 10}, [3]int64{100, 80, 10}),
		responseUsageLine("turn-1", "resp_b", [3]int64{120, 100, 12}, [3]int64{220, 180, 22}),
		responseUsageLine("turn-1", "resp_c", [3]int64{130, 110, 5}, [3]int64{350, 290, 27}),
	}
	// Input is reported without the cached part, as everywhere else in Codex usage.
	all := []mappedUsage{{20, 80, 10, "resp_a"}, {20, 100, 12, "resp_b"}, {20, 110, 5, "resp_c"}}
	for name, tc := range map[string]struct {
		opts MapOptions
		want []mappedUsage
	}{
		"whole file":       {MapOptions{}, all},
		"resumed mid-turn": {MapOptions{MinLine: 4, SkipSessionStarted: true}, all[2:]},
	} {
		t.Run(name, func(t *testing.T) {
			got := usageEvents(t, MapSession(ref, decodeFixture(t, lines), tc.opts))
			if fmt.Sprint(got) != fmt.Sprint(tc.want) {
				t.Fatalf("usage = %v, want %v", got, tc.want)
			}
		})
	}
	var sum mappedUsage
	for _, u := range usageEvents(t, MapSession(ref, decodeFixture(t, lines), MapOptions{})) {
		sum.input += u.input
		sum.cached += u.cached
		sum.output += u.output
	}
	if sum.input+sum.cached != 350 || sum.cached != 290 || sum.output != 27 {
		t.Fatalf("turn adds up to input %d, cached %d, output %d; want the turn total 350, 290, 27", sum.input+sum.cached, sum.cached, sum.output)
	}
}

// TestTokenUsageRecordWithOnlyTheTurnTotal: a record that carries no usage of its own reports what
// the turn's running total grew by since the turn's previous record, never the running total
// itself, and names no response.
func TestTokenUsageRecordWithOnlyTheTurnTotal(t *testing.T) {
	ref := SessionRef{ID: "sess-1", Path: "/tmp/codex.jsonl", Workspace: "/tmp/repo"}
	lines := []string{
		sessionMetaLine("sess-1", "/tmp/repo"),
		turnContextLine("turn-1", "gpt-6-astra"),
		turnOnlyUsageLine("turn-1", [3]int64{100, 80, 10}),
		turnOnlyUsageLine("turn-1", [3]int64{220, 180, 22}),
		turnContextLine("turn-2", "gpt-6-astra"),
		turnOnlyUsageLine("turn-2", [3]int64{50, 0, 4}),
		// No turn_id of its own: it is turn-2's, the turn the rollout is in.
		turnOnlyUsageLine("", [3]int64{70, 0, 9}),
	}
	all := []mappedUsage{{20, 80, 10, ""}, {20, 100, 12, ""}, {50, 0, 4, ""}, {20, 0, 5, ""}}
	for name, tc := range map[string]struct {
		opts MapOptions
		want []mappedUsage
	}{
		"whole file":       {MapOptions{}, all},
		"resumed mid-turn": {MapOptions{MinLine: 3, SkipSessionStarted: true}, all[1:]},
	} {
		t.Run(name, func(t *testing.T) {
			got := usageEvents(t, MapSession(ref, decodeFixture(t, lines), tc.opts))
			if fmt.Sprint(got) != fmt.Sprint(tc.want) {
				t.Fatalf("usage = %v, want %v", got, tc.want)
			}
		})
	}
}
