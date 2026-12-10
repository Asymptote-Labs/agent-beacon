package e2e

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/asymptote-labs/agent-beacon/netproxy/adapter/claude"
	"github.com/asymptote-labs/agent-beacon/netproxy/emit"
	"github.com/asymptote-labs/agent-beacon/netproxy/internal/claudefake"
	"github.com/asymptote-labs/agent-beacon/netproxy/proxy"
	obs "github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// openTap is a Tap made of an Open function.
type openTap func(*proxy.Exchange) proxy.Flow

func (o openTap) Open(x *proxy.Exchange) proxy.Flow { return o(x) }
func (openTap) Bypassed(proxy.Bypass)               {}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

const secretCookie = "sessionKey=sk-ant-sid01-not-a-real-session"

// A Claude chat through the real proxy, against a fake claude.ai, becomes the Beacon events of its
// turn, attributed to the app that opened the connection, while the app's traffic passes unchanged.
func TestAClaudeTurnBecomesBeaconEvents(t *testing.T) {
	for name, tc := range map[string]struct {
		program, harness string
		events, h2       bool
	}{
		"desktop app": {"/Applications/Claude.app/Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper", "claude_desktop", false, true},
		"browser":     {"/System/Library/Frameworks/WebKit.framework/XPCServices/com.apple.WebKit.Networking", "claude_web", true, false},
	} {
		t.Run(name, func(t *testing.T) {
			turn := claudefake.Turn{
				Conversation: "conv-e2e", PromptID: "prompt-e2e", ReplyID: "reply-e2e",
				Prompt: "Find me a good bakery nearby.", Model: "claude-opus-5-5", ConversationModel: "claude-opus-5-5",
				Reasoning: []string{"Looking up bakeries."},
				Tools:     []claudefake.Tool{{ID: "toolu_e2e", Name: "WebSearch", Title: "Web search", Input: "bakery nearby"}},
				Answer:    []string{"There is a well-reviewed bakery two streets away."},
			}
			srv := &claudefake.Server{Events: tc.events}
			srv.Add(turn)
			var out lockedBuffer
			events := emit.New(emit.Config{Out: &out})
			adapter := claude.New(claude.Config{Sink: events})
			e := newEnvWithTap(t, openTap(adapter.Open), "claude.ai")
			e.upstream(srv, "claude.ai")
			e.setApp(tc.program)
			app := e.client(tc.h2, e.proxyCA)

			post := func(path, contentType string, body []byte) *http.Response {
				t.Helper()
				req, _ := http.NewRequest(http.MethodPost, "https://claude.ai"+path, bytes.NewReader(body))
				req.Header.Set("Content-Type", contentType)
				req.Header.Set("Connect-Protocol-Version", "1")
				req.Header.Set("Cookie", secretCookie)
				req.Header.Set("Anthropic-Client-Version", "5.11492.5")
				resp, err := app.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				return resp
			}
			// The app keeps the conversation's timeline open, then sends.
			timeline := post(claude.StreamTimelinePath, "application/connect+proto", claudefake.StreamRequest(turn.Conversation))
			streamed := make(chan []byte)
			go func() {
				b, _ := io.ReadAll(timeline.Body)
				timeline.Body.Close()
				streamed <- b
			}()
			sent := post(claude.PerformActionPath, "application/proto", claudefake.SendAction(turn))
			io.Copy(io.Discard, sent.Body)
			sent.Body.Close()
			got := <-streamed
			events.Close()

			want := append(claudefake.Frame(claudefake.Heartbeat(), tc.events), claudefake.Stream(claudefake.Timeline(turn), tc.events)...)
			if !bytes.Equal(got, want) {
				t.Fatalf("the app received a different stream: %d bytes, want %d", len(got), len(want))
			}
			if actions := srv.Actions(); len(actions) != 1 || !bytes.Equal(actions[0], claudefake.SendAction(turn)) {
				t.Fatal("claude.ai did not receive the PerformAction request unchanged")
			}

			out.mu.Lock()
			log := out.b.String()
			out.mu.Unlock()
			if strings.Contains(log, "sk-ant-sid01") || strings.Contains(strings.ToLower(log), "cookie") {
				t.Fatal("a session cookie reached the events")
			}
			var actions []string
			sc := bufio.NewScanner(strings.NewReader(log))
			for sc.Scan() {
				var ev obs.Event
				if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
					t.Fatal(err)
				}
				actions = append(actions, ev.Event.Action)
				if ev.Harness.Name != tc.harness || ev.Harness.CollectionMethod != "proxy" || ev.Harness.ExecutablePath != tc.program {
					t.Errorf("%s: harness %+v", ev.Event.Action, ev.Harness)
				}
				if ev.User.UID != "501" || ev.Session == nil || ev.Session.ID != "conv-e2e" || ev.Prompt == nil || ev.Prompt.ID != "prompt-e2e" {
					t.Errorf("%s: user %+v session %+v prompt %+v", ev.Event.Action, ev.User, ev.Session, ev.Prompt)
				}
				switch ev.Event.Action {
				case "prompt.submitted":
					if ev.Prompt.Text != turn.Prompt {
						t.Errorf("prompt text %q", ev.Prompt.Text)
					}
				case "agent.response.completed":
					b, _ := json.Marshal(ev.GenAI.Output)
					if !strings.Contains(string(b), turn.Answer[0]) {
						t.Errorf("answer %s", b)
					}
				}
			}
			if strings.Join(actions, ",") != "prompt.submitted,agent.reasoning,tool.invoked,agent.response.completed" {
				t.Fatalf("events %v", actions)
			}
		})
	}
}
