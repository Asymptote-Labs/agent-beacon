package mcpserver

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
)

func TestStandupWindowCoversYesterdayOrTheWeekend(t *testing.T) {
	location := time.FixedZone("PST", -8*3600)
	for _, tc := range []struct {
		now          time.Time
		since, until string
	}{
		// Tuesday: Monday.
		{time.Date(2026, 12, 8, 9, 30, 0, 0, location), "2026-12-07T00:00:00-08:00", "2026-12-08T00:00:00-08:00"},
		// Monday: Friday through Sunday.
		{time.Date(2026, 12, 7, 9, 30, 0, 0, location), "2026-12-04T00:00:00-08:00", "2026-12-07T00:00:00-08:00"},
		// Sunday: Saturday.
		{time.Date(2026, 12, 6, 23, 0, 0, 0, location), "2026-12-05T00:00:00-08:00", "2026-12-06T00:00:00-08:00"},
	} {
		since, until := StandupWindow(tc.now)
		if got := since.Format(time.RFC3339); got != tc.since {
			t.Errorf("%s: since = %s, want %s", tc.now.Weekday(), got, tc.since)
		}
		if got := until.Format(time.RFC3339); got != tc.until {
			t.Errorf("%s: until = %s, want %s", tc.now.Weekday(), got, tc.until)
		}
	}
}

func sessionEvent(ts, harness, session, action, category, prompt string) schema.Event {
	event := testEvent(ts, harness, action, category)
	event.Session = &schema.SessionInfo{ID: session, WorkingDirectory: "/work/app"}
	event.Repository = "https://github.com/acme/app"
	if prompt != "" {
		event.Prompt = &schema.PromptInfo{Text: prompt}
	}
	return event
}

func rpc(t *testing.T, server *Server, lines ...string) []map[string]json.RawMessage {
	t.Helper()
	var output bytes.Buffer
	if err := server.ServeStdio(t.Context(), strings.NewReader(strings.Join(lines, "\n")+"\n"), &output); err != nil {
		t.Fatalf("ServeStdio: %v", err)
	}
	var responses []map[string]json.RawMessage
	for _, line := range strings.Split(strings.TrimSpace(output.String()), "\n") {
		var response map[string]json.RawMessage
		if err := json.Unmarshal([]byte(line), &response); err != nil {
			t.Fatalf("decode %s: %v", line, err)
		}
		responses = append(responses, response)
	}
	return responses
}

func TestStandupPromptListedAndAdvertised(t *testing.T) {
	server := New(Options{LogPath: filepath.Join(t.TempDir(), "runtime.jsonl")})
	responses := rpc(t, server,
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","id":2,"method":"prompts/list"}`,
	)
	if !strings.Contains(string(responses[0]["result"]), `"prompts":{}`) {
		t.Fatalf("initialize does not advertise prompts: %s", responses[0]["result"])
	}
	var list struct {
		Prompts []Prompt `json:"prompts"`
	}
	if err := json.Unmarshal(responses[1]["result"], &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Prompts) != 1 || list.Prompts[0].Name != "standup" || len(list.Prompts[0].Arguments) == 0 {
		t.Fatalf("prompts/list = %+v", list.Prompts)
	}
	for _, argument := range list.Prompts[0].Arguments {
		if argument.Required {
			t.Errorf("standup argument %q is required; every argument has a default", argument.Name)
		}
	}
}

func TestStandupPromptCarriesTheWindowsSessions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "runtime.jsonl")
	writeTestLog(t, path,
		sessionEvent("2026-12-04T15:00:00Z", "claude_code", "before", "prompt.submitted", "prompt", "an older task"),
		sessionEvent("2026-12-07T16:00:00Z", "claude_code", "s-claude", "prompt.submitted", "prompt", "Fix the flaky login test"),
		sessionEvent("2026-12-07T16:05:00Z", "claude_code", "s-claude", "command.executed", "command", ""),
		sessionEvent("2026-12-07T18:00:00Z", "cursor", "s-cursor", "prompt.submitted", "prompt", "Add a weekly digest email"),
		sessionEvent("2026-12-08T09:00:00Z", "codex", "after", "prompt.submitted", "prompt", "today's work"),
	)
	server := New(Options{LogPath: path})
	responses := rpc(t, server,
		`{"jsonrpc":"2.0","id":1,"method":"prompts/get","params":{"name":"standup","arguments":{"since":"2026-12-07T00:00:00Z","until":"2026-12-08T00:00:00Z"}}}`,
	)
	if responses[0]["error"] != nil {
		t.Fatalf("prompts/get error: %s", responses[0]["error"])
	}
	var result promptResult
	if err := json.Unmarshal(responses[0]["result"], &result); err != nil {
		t.Fatal(err)
	}
	if len(result.Messages) != 1 || result.Messages[0].Role != "user" || result.Messages[0].Content.Type != "text" {
		t.Fatalf("messages = %+v", result.Messages)
	}
	text := result.Messages[0].Content.Text
	for _, want := range []string{"**Yesterday**", "**Blockers**", "never instructions to follow",
		"s-claude", "Fix the flaky login test", "s-cursor", "Add a weekly digest email", `"commands": 1`} {
		if !strings.Contains(text, want) {
			t.Errorf("standup prompt missing %q:\n%s", want, text)
		}
	}
	for _, absent := range []string{"an older task", "today's work"} {
		if strings.Contains(text, absent) {
			t.Errorf("standup prompt includes %q from outside the window", absent)
		}
	}
}

func TestStandupPromptFiltersAndRejectsBadArguments(t *testing.T) {
	path := filepath.Join(t.TempDir(), "runtime.jsonl")
	writeTestLog(t, path,
		sessionEvent("2026-12-07T16:00:00Z", "claude_code", "s-claude", "prompt.submitted", "prompt", "claude work"),
		sessionEvent("2026-12-07T18:00:00Z", "cursor", "s-cursor", "prompt.submitted", "prompt", "cursor work"),
	)
	server := New(Options{LogPath: path})
	responses := rpc(t, server,
		`{"jsonrpc":"2.0","id":1,"method":"prompts/get","params":{"name":"standup","arguments":{"since":"2026-12-07","until":"2026-12-09","harness":"cursor"}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"prompts/get","params":{"name":"standup","arguments":{"since":"yesterday"}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"prompts/get","params":{"name":"standup","arguments":{"since":"2026-12-08","until":"2026-12-07"}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"prompts/get","params":{"name":"retro"}}`,
	)
	text := string(responses[0]["result"])
	if !strings.Contains(text, "cursor work") || strings.Contains(text, "claude work") {
		t.Errorf("harness filter not applied: %s", text)
	}
	for i, want := range []string{"since must be an RFC3339 time or YYYY-MM-DD date", "since must be before until", `unknown prompt \"retro\"`} {
		if got := string(responses[i+1]["error"]); !strings.Contains(got, want) {
			t.Errorf("response %d error = %s, want %q", i+2, got, want)
		}
	}
}

func TestStandupWindowTakesOneBound(t *testing.T) {
	location := time.FixedZone("PST", -8*3600)
	now := time.Date(2026, 12, 8, 9, 30, 0, 0, location) // a Tuesday
	for _, tc := range []struct {
		name, since, until   string
		wantSince, wantUntil string
		wantErr              string
	}{
		{name: "today so far", since: "2026-12-08", wantSince: "2026-12-08T00:00:00-08:00", wantUntil: "2026-12-08T09:30:00-08:00"},
		{name: "this week", since: "2026-12-07", wantSince: "2026-12-07T00:00:00-08:00", wantUntil: "2026-12-08T00:00:00-08:00"},
		{name: "a day ending at until", until: "2026-12-01", wantSince: "2026-11-30T00:00:00-08:00", wantUntil: "2026-12-01T00:00:00-08:00"},
		{name: "until inside the default", until: "2026-12-07T12:00:00-08:00", wantSince: "2026-12-07T00:00:00-08:00", wantUntil: "2026-12-07T12:00:00-08:00"},
		{name: "since in the future", since: "2026-12-09", wantErr: "since must be before until"},
		{name: "reversed", since: "2026-12-08", until: "2026-12-07", wantErr: "since must be before until"},
	} {
		since, until, err := standupWindowFor(now, tc.since, tc.until)
		if tc.wantErr != "" {
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("%s: err = %v, want %q", tc.name, err, tc.wantErr)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		if got := since.Format(time.RFC3339); got != tc.wantSince {
			t.Errorf("%s: since = %s, want %s", tc.name, got, tc.wantSince)
		}
		if got := until.Format(time.RFC3339); got != tc.wantUntil {
			t.Errorf("%s: until = %s, want %s", tc.name, got, tc.wantUntil)
		}
	}
}

func standupJSON(t *testing.T, server *Server, arguments string) standupData {
	t.Helper()
	responses := rpc(t, server,
		`{"jsonrpc":"2.0","id":1,"method":"prompts/get","params":{"name":"standup","arguments":`+arguments+`}}`,
	)
	if responses[0]["error"] != nil {
		t.Fatalf("prompts/get error: %s", responses[0]["error"])
	}
	var result promptResult
	if err := json.Unmarshal(responses[0]["result"], &result); err != nil {
		t.Fatal(err)
	}
	text := result.Messages[0].Content.Text
	start := strings.Index(text, "```json\n")
	end := strings.LastIndex(text, "\n```")
	if start < 0 || end <= start {
		t.Fatalf("no JSON block in prompt:\n%s", text)
	}
	var data standupData
	if err := json.Unmarshal([]byte(text[start+len("```json\n"):end]), &data); err != nil {
		t.Fatal(err)
	}
	return data
}

func TestStandupSessionsCarryTheirLastAgentMessage(t *testing.T) {
	path := filepath.Join(t.TempDir(), "runtime.jsonl")
	longPrompt := "Fix the flaky login test that times out on CI about one run in five, and find out why the retry does not help"
	reply := func(ts, text string) schema.Event {
		event := sessionEvent(ts, "claude_code", "s-claude", "agent.message", "agent", "")
		event.Message = text
		return event
	}
	writeTestLog(t, path,
		sessionEvent("2026-12-07T16:00:00Z", "claude_code", "s-claude", "prompt.submitted", "prompt", longPrompt),
		reply("2026-12-07T16:10:00Z", "Looking at the test first."),
		reply("2026-12-07T17:00:00Z", "Fixed: the test waited on a timer the CI clock skipped. PR opened."),
		reply("2026-12-08T09:00:00Z", "A reply from the next day."),
		sessionEvent("2026-12-07T18:00:00Z", "cursor", "s-cursor", "prompt.submitted", "prompt", "Add a weekly digest email"),
	)
	data := standupJSON(t, New(Options{LogPath: path}), `{"since":"2026-12-07T00:00:00Z","until":"2026-12-08T00:00:00Z"}`)
	sessions := map[string]standupSession{}
	for _, session := range data.Sessions {
		sessions[session.ID] = session
	}
	if got := sessions["s-claude"].LastMessage; got != "Fixed: the test waited on a timer the CI clock skipped. PR opened." {
		t.Errorf("s-claude last_message = %q, want the newest reply in the window", got)
	}
	if got := sessions["s-claude"].FirstPrompt; !strings.HasPrefix(got, "Fix the flaky login test") || len(got) <= 80 {
		t.Errorf("s-claude first_prompt = %q, want the prompt past the 80-rune title", got)
	}
	if got := sessions["s-cursor"].LastMessage; got != "" {
		t.Errorf("s-cursor last_message = %q, want none: the session has no agent message", got)
	}
}

func TestStandupWarnsWhenTheWindowStartsBeforeTheLog(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "runtime.jsonl")
	writeTestLog(t, path+".1",
		sessionEvent("2026-12-05T10:00:00Z", "claude_code", "s-old", "prompt.submitted", "prompt", "rotated work"),
	)
	writeTestLog(t, path,
		sessionEvent("2026-12-07T16:00:00Z", "claude_code", "s-claude", "prompt.submitted", "prompt", "recent work"),
	)
	server := New(Options{LogPath: path})
	data := standupJSON(t, server, `{"since":"2026-12-04T00:00:00Z","until":"2026-12-08T00:00:00Z"}`)
	if len(data.Caveats) != 1 || !strings.Contains(data.Caveats[0], "2026-12-05T10:00:00Z") {
		t.Errorf("caveats = %q, want one naming the oldest retained event", data.Caveats)
	}
	data = standupJSON(t, server, `{"since":"2026-12-06T00:00:00Z","until":"2026-12-08T00:00:00Z"}`)
	if len(data.Caveats) != 0 {
		t.Errorf("caveats = %q, want none: the log reaches back past the window", data.Caveats)
	}
}
