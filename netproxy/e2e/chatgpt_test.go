package e2e

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/netproxy/adapter/chatgpt"
	"github.com/asymptote-labs/agent-beacon/netproxy/emit"
	"github.com/asymptote-labs/agent-beacon/netproxy/internal/chatgptfake"
	obs "github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

const chatgptCookie = "__Secure-next-auth.session-token=not-a-real-session"

// A ChatGPT chat in a browser, through the real proxy against a fake chatgpt.com, becomes the Beacon
// events of its turn, while the browser receives the compressed stream unchanged. A turn handed off
// to a resume stream is recorded once.
func TestAChatGPTTurnBecomesBeaconEvents(t *testing.T) {
	const browser = "/Applications/Arc.app/Contents/Frameworks/ArcCore.framework/Helpers/Browser Helper (Aperitif).app/Contents/MacOS/Browser Helper (Aperitif)"
	for _, tc := range []struct {
		name      string
		handoffAt int
		imageOnly bool
	}{
		{name: "one stream"},
		{name: "handed off", handoffAt: 7},
		{name: "image only", imageOnly: true},
		{name: "image only handed off", imageOnly: true, handoffAt: 7},
	} {
		t.Run(tc.name, func(t *testing.T) {
			handoffAt := tc.handoffAt
			turn := chatgptfake.Turn{
				Conversation: "6a0b7c3e-0000-4000-8000-0000000e2e01", UserMessageID: "user-e2e", Prompt: "Find me a good bakery nearby.",
				Model: "fake-thinking", Search: []string{"bakery nearby open now"}, Thoughts: []string{"Looking up bakeries."},
				AnswerID: "answer-e2e", Answer: "There is a well-reviewed bakery two streets away.",
			}
			if tc.imageOnly {
				turn.NewConversation = true
				turn.Image = true
				turn.Prompt = ""
			}
			srv := &chatgptfake.Server{}
			srv.Add(turn, handoffAt)
			var out lockedBuffer
			events := emit.New(emit.Config{Out: &out})
			adapter := chatgpt.New(chatgpt.Config{Sink: events})
			e := newEnvWithTap(t, openTap(adapter.Open), "chatgpt.com")
			e.upstream(srv, "chatgpt.com")
			e.setApp(browser)
			app := e.client(true, e.proxyCA)

			post := func(path string, body []byte) []byte {
				t.Helper()
				req, _ := http.NewRequest(http.MethodPost, "https://chatgpt.com"+path, bytes.NewReader(body))
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Accept", "text/event-stream")
				req.Header.Set("Accept-Encoding", "gzip") // set, so the client leaves the body compressed
				req.Header.Set("Cookie", chatgptCookie)
				req.Header.Set("Authorization", "Bearer not-a-real-token")
				resp, err := app.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				defer resp.Body.Close()
				b, _ := io.ReadAll(resp.Body)
				return b
			}
			got := post("/backend-api/f/conversation", chatgptfake.SendRequest(turn))
			wantSend := chatgptfake.Stream(turn)
			if handoffAt > 0 {
				send, resume := chatgptfake.Handoff(turn, handoffAt)
				wantSend = send
				if gotResume := post("/backend-api/f/conversation/resume", chatgptfake.ResumeRequest(turn, handoffAt)); !bytes.Equal(gotResume, chatgptfake.Gzip(resume)) {
					t.Fatalf("the browser received a different resume stream: %d bytes", len(gotResume))
				}
			}
			if !bytes.Equal(got, chatgptfake.Gzip(wantSend)) {
				t.Fatalf("the browser received a different stream: %d bytes, want %d", len(got), len(chatgptfake.Gzip(wantSend)))
			}

			// The stream decodes on a goroutine of its own; wait for the reply before closing.
			deadline := time.Now().Add(5 * time.Second)
			for {
				out.mu.Lock()
				done := strings.Contains(out.b.String(), "agent.message")
				out.mu.Unlock()
				if done || time.Now().After(deadline) {
					break
				}
				time.Sleep(20 * time.Millisecond)
			}
			events.Close()

			out.mu.Lock()
			log := out.b.String()
			out.mu.Unlock()
			if strings.Contains(log, "not-a-real") || strings.Contains(strings.ToLower(log), "cookie") || strings.Contains(log, "Bearer") {
				t.Fatal("a session token reached the events")
			}
			if strings.Contains(log, "fake-image") || strings.Contains(log, "asset_pointer") {
				t.Fatal("an image reference reached the events")
			}
			var actions []string
			sc := bufio.NewScanner(strings.NewReader(log))
			for sc.Scan() {
				var ev obs.Event
				if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
					t.Fatal(err)
				}
				actions = append(actions, ev.Event.Action)
				if ev.Harness.Name != "chatgpt_web" || ev.Harness.CollectionMethod != "proxy" || ev.Harness.ExecutablePath != browser {
					t.Errorf("%s: harness %+v", ev.Event.Action, ev.Harness)
				}
				if ev.User.UID != "501" || ev.Session == nil || ev.Session.ID != turn.Conversation || ev.Prompt == nil || ev.Prompt.ID != "user-e2e" {
					t.Errorf("%s: user %+v session %+v prompt %+v", ev.Event.Action, ev.User, ev.Session, ev.Prompt)
				}
				switch ev.Event.Action {
				case "prompt.submitted":
					if ev.Prompt.Text != turn.Prompt {
						t.Errorf("prompt text %q", ev.Prompt.Text)
					}
				case "tool.invoked":
					if ev.Tool == nil || ev.Tool.Name != "web_search" || ev.GenAI.Tool.Call.Arguments == nil {
						t.Errorf("tool %+v %+v", ev.Tool, ev.GenAI.Tool)
					}
				case "agent.message":
					b, _ := json.Marshal(ev.GenAI.Output)
					if !strings.Contains(string(b), turn.Answer) {
						t.Errorf("answer %s", b)
					}
				}
			}
			if strings.Join(actions, ",") != "prompt.submitted,agent.reasoning,tool.invoked,agent.message" {
				t.Fatalf("events %v", actions)
			}
		})
	}
}
