package dashboard

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A Claude Code session several capture paths reported: the export's text-less prompt was written
// before the hook's copy, a Bash call came from the hook and the export, and one request's usage
// from the transcript poll and the export. The dashboard lists each phase once under its first
// line, with what every path said of it, and counts the request once.
func TestDashboardSessionListsPhasesFromEveryCapturePath(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	line := func(ts, method, id, action, rest string) string {
		return `{"timestamp":"` + ts + `","schema_version":"1","vendor":"asymptote","product":"beacon","severity":"info","event":{"id":"` + id + `","action":"` + action + `","category":"session"},"harness":{"name":"claude_code","collection_method":"` + method + `"},"session":{"id":"s-paths"},"model":"claude-opus-4-6"` + rest + `}`
	}
	lines := []string{
		line("2026-12-04T10:00:00Z", "otlp", "evt-prompt", "prompt.submitted", `,"prompt":{"id":"prompt-1"}`),
		line("2026-12-04T10:00:01Z", "hook", "evt-prompt", "prompt.submitted", `,"prompt":{"id":"prompt-1","text":"run the tests"}`),
		line("2026-12-04T10:00:02Z", "hook", "evt-call", "command.executed", `,"command":{"command":"go test ./...","output":"ok","exit_code":0},"gen_ai":{"tool":{"call":{"id":"toolu_1"}}}`),
		line("2026-12-04T10:00:03Z", "poll", "evt-usage-poll", "token.usage", `,"gen_ai":{"usage":{"input_tokens":6,"output_tokens":120}}`),
		line("2026-12-04T10:00:07Z", "otlp", "evt-call", "command.executed", `,"command":{"command":"go test ./...","duration_ms":812},"gen_ai":{"tool":{"call":{"id":"toolu_1"}}}`),
		line("2026-12-04T10:00:08Z", "otlp", "evt-usage-otlp", "token.usage", `,"gen_ai":{"usage":{"input_tokens":6,"output_tokens":120}}`),
	}
	// An earlier session started by the same prompt, its text-less export written first as well.
	earlier := func(l string) string { return strings.Replace(l, `"s-paths"`, `"s-earlier"`, 1) }
	lines = append(lines,
		earlier(line("2026-12-03T09:00:00Z", "otlp", "evt-prompt-0", "prompt.submitted", `,"prompt":{"id":"prompt-0"}`)),
		earlier(line("2026-12-03T09:00:01Z", "hook", "evt-prompt-0", "prompt.submitted", `,"prompt":{"id":"prompt-0","text":"run the tests"}`)),
	)
	if err := os.WriteFile(logPath, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	handler, err := Handler(Options{UserMode: true, LogPath: logPath})
	if err != nil {
		t.Fatal(err)
	}
	get := func(path string, out any) {
		t.Helper()
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d: %s", path, rec.Code, rec.Body.String())
		}
		if err := json.Unmarshal(rec.Body.Bytes(), out); err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
	}
	type report struct {
		ID               string `json:"id"`
		EventID          string `json:"event_id"`
		CollectionMethod string `json:"collection_method"`
	}
	type row struct {
		ID    string `json:"id"`
		Event struct {
			Event   struct{ Action string } `json:"event"`
			Prompt  *struct{ Text string }  `json:"prompt"`
			Command *struct {
				Output     string `json:"output"`
				DurationMS int64  `json:"duration_ms"`
			} `json:"command"`
		} `json:"event"`
		Phase *struct {
			ActionID string   `json:"action_id"`
			Outcome  string   `json:"outcome"`
			Reports  []report `json:"reports"`
		} `json:"phase"`
	}
	methods := func(r row) string {
		var out []string
		for _, report := range r.Phase.Reports {
			out = append(out, report.CollectionMethod+":"+report.ID)
		}
		return strings.Join(out, ",")
	}

	// The list counts phases, names the session by the prompt only the hook's copy kept, and finds
	// the earlier session that prompt started too.
	var sessions struct {
		Sessions []struct {
			ID              string `json:"id"`
			EventCount      int    `json:"event_count"`
			OriginalPrompt  string `json:"original_prompt"`
			RecurrenceCount int    `json:"recurrence_count"`
		} `json:"sessions"`
	}
	get("/api/sessions", &sessions)
	if len(sessions.Sessions) != 2 {
		t.Fatalf("sessions = %+v, want two", sessions.Sessions)
	}
	if got := sessions.Sessions[0]; got.ID != "s-paths" || got.EventCount != 4 || got.OriginalPrompt != "run the tests" || got.RecurrenceCount != 2 {
		t.Fatalf("session = %+v, want 4 events named by the hook's prompt and recurring with the earlier session", got)
	}

	var detail struct {
		Events     []row `json:"events"`
		TokenUsage *struct {
			Totals struct {
				OutputTokens int64 `json:"output_tokens"`
			} `json:"totals"`
		} `json:"token_usage"`
	}
	get("/api/session?id=s-paths", &detail)
	if len(detail.Events) != 4 {
		t.Fatalf("session events = %d, want the prompt, the call and two usage reports", len(detail.Events))
	}
	prompt, call := detail.Events[0], detail.Events[1]
	if prompt.ID != "line-1" || prompt.Event.Prompt == nil || prompt.Event.Prompt.Text != "run the tests" {
		t.Fatalf("prompt row = %+v, want the export's line with the hook's text", prompt)
	}
	if got := methods(prompt); got != "otlp:line-1,hook:line-2" {
		t.Fatalf("prompt reports = %s, want both paths in written order", got)
	}
	if call.ID != "line-3" || call.Event.Command == nil || call.Event.Command.Output != "ok" || call.Event.Command.DurationMS != 812 {
		t.Fatalf("call row = %+v, want the hook's line with the hook's output and the export's duration", call)
	}
	if got := methods(call); got != "hook:line-3,otlp:line-5" || call.Phase.ActionID == "" || call.Phase.Outcome != "succeeded" {
		t.Fatalf("call phase = %+v (%s), want both reports, an action id and a succeeded outcome", call.Phase, got)
	}
	if detail.TokenUsage == nil || detail.TokenUsage.Totals.OutputTokens != 120 {
		t.Fatalf("token_usage = %+v, want the request the poll and the export both reported counted once", detail.TokenUsage)
	}

	// The event list and the event lookup read the same phases.
	var events struct {
		TotalMatched int   `json:"total_matched"`
		Events       []row `json:"events"`
	}
	get("/api/events?session=s-paths&q=812", &events)
	if events.TotalMatched != 1 || events.Events[0].ID != "line-3" {
		t.Fatalf("q=812 matched %d events %+v, want the call by the export's duration", events.TotalMatched, events.Events)
	}
	var found row
	get("/api/event?id=line-5", &found)
	if found.ID != "line-3" || found.Event.Command == nil || found.Event.Command.Output != "ok" {
		t.Fatalf("/api/event?id=line-5 = %+v, want the call's phase", found)
	}
}
