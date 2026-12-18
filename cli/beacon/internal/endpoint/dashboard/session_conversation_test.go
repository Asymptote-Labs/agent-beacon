package dashboard

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
)

// The session page's conversation and meeting views show exactly the conversation the golden cases
// in pkg/asymptoteobserve/testdata/tracemessages pin, so the local dashboard, beacon.sh and the
// enterprise dashboard's port show one session the same way.
func TestSessionConversationMatchesTheGoldenCases(t *testing.T) {
	testenv.SetHome(t, t.TempDir())
	withoutHistory(t)
	paths, err := filepath.Glob(filepath.Join("..", "..", "..", "..", "..", "pkg", "asymptoteobserve", "testdata", "tracemessages", "*.json"))
	if err != nil || len(paths) == 0 {
		t.Fatalf("no golden cases: %v", err)
	}
	for _, path := range paths {
		t.Run(filepath.Base(path), func(t *testing.T) {
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var golden struct {
				Meeting  json.RawMessage   `json:"meeting"`
				Messages json.RawMessage   `json:"messages"`
				Events   []json.RawMessage `json:"events"`
			}
			if err := json.Unmarshal(data, &golden); err != nil {
				t.Fatal(err)
			}
			lines := make([][]byte, 0, len(golden.Events))
			for _, event := range golden.Events {
				lines = append(lines, event)
			}
			var first struct {
				Session struct {
					ID string `json:"id"`
				} `json:"session"`
			}
			if err := json.Unmarshal(golden.Events[0], &first); err != nil || first.Session.ID == "" {
				t.Fatalf("first event names no session: %v", err)
			}
			handler, err := Handler(Options{UserMode: true, LogPath: newTestLog(t, lines)})
			if err != nil {
				t.Fatal(err)
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/session-conversation?session="+first.Session.ID, nil))
			if rec.Code != http.StatusOK {
				t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
			}
			var got struct {
				Trace struct {
					Meeting json.RawMessage `json:"meeting"`
				} `json:"trace"`
				Messages json.RawMessage `json:"messages"`
				Account  string          `json:"account"`
				Machine  string          `json:"machine"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			if !sameJSON(t, got.Messages, golden.Messages) {
				t.Fatalf("messages differ from %s:\n%s", path, got.Messages)
			}
			wantMeeting := golden.Meeting
			if string(wantMeeting) == "null" {
				wantMeeting = nil
			}
			if !sameJSON(t, got.Trace.Meeting, wantMeeting) {
				t.Fatalf("meeting = %s, want %s", got.Trace.Meeting, golden.Meeting)
			}
			if got.Account != "alex (501)" || got.Machine != "example-mac" {
				t.Fatalf("account %q, machine %q", got.Account, got.Machine)
			}
		})
	}
}

func TestSessionConversationNeedsAKnownSession(t *testing.T) {
	testenv.SetHome(t, t.TempDir())
	withoutHistory(t)
	handler, err := Handler(Options{UserMode: true, LogPath: newTestLog(t, nil)})
	if err != nil {
		t.Fatal(err)
	}
	for target, want := range map[string]int{
		"/api/session-conversation":                http.StatusBadRequest,
		"/api/session-conversation?session=absent": http.StatusNotFound,
	} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
		if rec.Code != want {
			t.Errorf("%s: status %d, want %d", target, rec.Code, want)
		}
	}
}

// sameJSON compares two JSON values by meaning; an absent value equals an absent one only.
func sameJSON(t *testing.T, a, b json.RawMessage) bool {
	t.Helper()
	if len(a) == 0 || len(b) == 0 {
		return len(a) == len(b)
	}
	var x, y interface{}
	if err := json.Unmarshal(a, &x); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &y); err != nil {
		t.Fatal(err)
	}
	ax, _ := json.Marshal(x)
	by, _ := json.Marshal(y)
	return bytes.Equal(ax, by)
}

func TestCodingSessionDialogue(t *testing.T) {
	withoutHistory(t)
	const reply = "I checked the test and it passed."
	path := writeCodexRollout(t, "code-review", reply)
	detail, ok, err := ReadSessionDetail(path, "code-review")
	if err != nil || !ok {
		t.Fatalf("read session: ok=%v err=%v", ok, err)
	}
	var messages []string
	for _, row := range detail.Events {
		if row.Dialogue != "" {
			messages = append(messages, row.Kind+" "+row.Dialogue)
		}
	}
	if len(messages) != 2 || messages[0] != "user_message What does the repro check?" || messages[1] != "agent_message "+reply {
		t.Fatalf("unexpected coding conversation: %q", messages)
	}
}

func TestDialogueExcludesLabelsAndReasoning(t *testing.T) {
	testenv.SetHome(t, t.TempDir())
	withoutHistory(t)
	label := assistantEvent("agent.message", codexAnswerLabel, nil)
	reasoning := assistantEvent("agent.reasoning", "reasoning", []any{
		map[string]any{"role": "assistant", "parts": []any{map[string]any{"type": "reasoning", "content": "private"}}},
	})
	answer := assistantEvent("agent.message", codexAnswerLabel, []any{
		map[string]any{"role": "assistant", "parts": []any{
			map[string]any{"type": "reasoning", "content": "private"},
			map[string]any{"type": "text", "content": "public answer"},
		}},
	})
	answer.Event.ID = "evt-answer"
	path := newTestLog(t, marshalEvents(t, label, reasoning, answer))
	detail, ok, err := ReadSessionDetail(path, "s1")
	if err != nil || !ok || len(detail.Events) != 3 {
		t.Fatalf("read session: ok=%v err=%v events=%d", ok, err, len(detail.Events))
	}
	for i, want := range []string{"", "", "public answer"} {
		if got := detail.Events[i].Dialogue; got != want {
			t.Errorf("row %d has dialogue %q, want %q", i, got, want)
		}
	}
}
