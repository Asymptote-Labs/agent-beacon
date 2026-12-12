package e2e

import (
	"bufio"
	"bytes"
	"compress/gzip"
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
				case "agent.message":
					b, _ := json.Marshal(ev.GenAI.Output)
					if !strings.Contains(string(b), turn.Answer[0]) {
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

// A completion is a single POST. Neither of the Connect calls runs for this turn.
func TestClaudeCompletionThroughProxy(t *testing.T) {
	gzipBody := func(s string) []byte {
		var buf bytes.Buffer
		z := gzip.NewWriter(&buf)
		if _, err := io.WriteString(z, s); err != nil {
			t.Fatal(err)
		}
		if err := z.Close(); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}
	request := gzipBody(`{"prompt":"hello","model":"requested","attachments":[{"content":"private-file"}]}`)
	response := gzipBody(`event: message_start
data: {"type":"message_start","message":{"uuid":"reply-id","parent_uuid":"prompt-id","model":"actual"}}

event: content_block_start
data: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}

event: content_block_delta
data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Hello there!"}}

event: message_stop
data: {"type":"message_stop"}

`)
	for harness, program := range map[string]string{
		"claude_web":     "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
		"claude_desktop": "/Applications/Claude.app/Contents/MacOS/Claude",
	} {
		t.Run(harness, func(t *testing.T) {
			var out lockedBuffer
			events := emit.New(emit.Config{Out: &out})
			defer events.Close()
			a := claude.New(claude.Config{Sink: events})
			e := newEnvWithTap(t, openTap(a.Open), "claude.ai")
			e.setApp(program)
			e.upstream(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				got, err := io.ReadAll(r.Body)
				if err != nil || !bytes.Equal(got, request) || r.Header.Get("Cookie") != secretCookie {
					t.Error("the upstream did not receive the original request")
				}
				w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
				w.Header().Set("Content-Encoding", "gzip")
				w.Write(response)
			}), "claude.ai")
			const url = "https://claude.ai/api/organizations/private-org/chat_conversations/conv-id/completion"
			req, _ := http.NewRequest(http.MethodPost, url, bytes.NewReader(request))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Content-Encoding", "gzip")
			req.Header.Set("Cookie", secretCookie)
			resp, err := e.client(true, e.proxyCA).Do(req)
			if err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if err != nil || !bytes.Equal(got, response) {
				t.Fatal("the client did not receive the original stream")
			}
			evs := eventsOnce(t, &out, events, "agent.message")
			if len(evs) != 2 || evs[0].Event.Action != "prompt.submitted" || evs[1].Event.Action != "agent.message" {
				t.Fatalf("want a prompt and reply, got %s", out.b.String())
			}
			for _, ev := range evs {
				if ev.Harness.Name != harness || ev.Harness.CollectionMethod != "proxy" || ev.User.UID != "501" ||
					ev.Session == nil || ev.Session.ID != "conv-id" || ev.Prompt == nil || ev.Prompt.ID != "prompt-id" {
					t.Errorf("wrong attribution or turn: %+v", ev)
				}
			}
			answer, _ := json.Marshal(evs[1].GenAI.Output)
			if evs[0].Prompt.Text != "hello" || !bytes.Contains(answer, []byte("Hello there!")) ||
				evs[1].GenAI.Response.ID != "reply-id" || evs[1].GenAI.Response.Model != "actual" {
				t.Errorf("wrong turn: %s", out.b.String())
			}
			if strings.Contains(out.b.String(), "private-") || strings.Contains(out.b.String(), "sk-ant-sid01") {
				t.Error("organization, attachment or cookie leaked into the log")
			}
		})
	}
}
