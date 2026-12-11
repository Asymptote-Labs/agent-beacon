package grok

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/netproxy/adapter"
	"github.com/asymptote-labs/agent-beacon/netproxy/internal/grokfake"
	"github.com/asymptote-labs/agent-beacon/netproxy/proxy"
)

type sink struct {
	prompts     []adapter.Prompt
	replies     []adapter.Reply
	unrecorded  []string
	lastHarness string
}

func (s *sink) Prompt(src adapter.Source, p adapter.Prompt) {
	s.lastHarness = src.Harness
	s.prompts = append(s.prompts, p)
}
func (s *sink) Reply(src adapter.Source, r adapter.Reply) {
	s.lastHarness = src.Harness
	s.replies = append(s.replies, r)
}
func (s *sink) Unrecorded(src adapter.Source, why string) {
	s.lastHarness = src.Harness
	s.unrecorded = append(s.unrecorded, why)
}

func exchange(path string, body []byte, peer proxy.Peer) *proxy.Exchange {
	return &proxy.Exchange{
		ID:   1,
		Host: Host,
		Peer: peer,
		Request: &http.Request{
			Method: http.MethodPost,
			URL:    &url.URL{Path: path},
			Header: http.Header{"Content-Type": {"application/json"}},
			Body:   io.NopCloser(bytes.NewReader(body)),
		},
	}
}

func runTurn(t *testing.T, turn grokfake.Turn, peer proxy.Peer) *sink {
	t.Helper()
	s := &sink{}
	a := New(Config{Sink: s})
	path := grokfake.NewPath
	if turn.FollowUp {
		path = grokfake.FollowUpPath(turn)
	}
	x := exchange(path, grokfake.Request(turn), peer)
	f := a.Open(x)
	if f == nil {
		t.Fatal("Open returned nil")
	}
	gate, ok := f.(proxy.Gate)
	if !ok {
		t.Fatal("flow is not a Gate")
	}
	if resp := gate.Check(grokfake.Request(turn)); resp != nil {
		t.Fatalf("unexpected deny: %v", resp.StatusCode)
	}
	stream := grokfake.Stream(turn)
	f.Response(&http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": {"application/json"}},
		Body:       io.NopCloser(strings.NewReader(stream)),
	})
	f.ResponseBody([]byte(stream))
	f.Close(nil)
	return s
}

func TestANewChatBecomesPromptAndReply(t *testing.T) {
	turn := grokfake.Turn{
		Conversation: "conv-1", AnswerID: "ans-1", PromptID: "prompt-1",
		Question: "What is 2+2?", Mode: "fast", Model: "grok-4",
		Answer: "4", Thinking: "simple arithmetic",
	}
	s := runTurn(t, turn, proxy.Peer{Executable: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"})
	if len(s.unrecorded) != 0 {
		t.Fatalf("unrecorded %v", s.unrecorded)
	}
	if s.lastHarness != "grok_web" {
		t.Fatalf("harness %q", s.lastHarness)
	}
	if len(s.prompts) != 1 || s.prompts[0].Text != turn.Question || s.prompts[0].Conversation != turn.Conversation {
		t.Fatalf("prompts %+v", s.prompts)
	}
	if len(s.replies) != 1 || s.replies[0].Text != turn.Answer || s.replies[0].Model != turn.Model {
		t.Fatalf("replies %+v", s.replies)
	}
	if len(s.replies[0].Reasoning) != 1 || s.replies[0].Reasoning[0] != turn.Thinking {
		t.Fatalf("reasoning %+v", s.replies[0].Reasoning)
	}
	for _, p := range s.prompts {
		b, _ := json.Marshal(p)
		if bytes.Contains(b, []byte(grokfake.Never)) {
			t.Fatalf("prompt carries Never: %s", b)
		}
	}
	for _, r := range s.replies {
		b, _ := json.Marshal(r)
		if bytes.Contains(b, []byte(grokfake.Never)) {
			t.Fatalf("reply carries Never: %s", b)
		}
	}
}

func TestGrokBotIsDesktop(t *testing.T) {
	turn := grokfake.Turn{
		Conversation: "conv-desk", AnswerID: "ans-desk", PromptID: "p-desk",
		Question: "hi", Mode: "auto", Model: "grok-4", Answer: "hello",
	}
	peer := proxy.Peer{
		Executable: "/Applications/Grok Bot.app/Contents/Frameworks/Grok Bot Helper.app/Contents/MacOS/Grok Bot Helper",
	}
	s := runTurn(t, turn, peer)
	if s.lastHarness != "grok_desktop" {
		t.Fatalf("harness %q", s.lastHarness)
	}
	src := Source(Host, peer)
	if src.Harness != "grok_desktop" || src.Provider != "xai" {
		t.Fatalf("%+v", src)
	}
	if Source(Host, proxy.Peer{Executable: "/Applications/Safari.app/Contents/MacOS/Safari"}).Harness != "grok_web" {
		t.Fatal("browser should be grok_web")
	}
}

func TestFollowUpUsesPathConversation(t *testing.T) {
	turn := grokfake.Turn{
		Conversation: "conv-follow", AnswerID: "ans-2", PromptID: "p-2",
		Question: "and 3?", Mode: "fast", Model: "grok-4", Answer: "5", FollowUp: true,
	}
	s := runTurn(t, turn, proxy.Peer{})
	if len(s.prompts) != 1 || s.prompts[0].Conversation != "conv-follow" {
		t.Fatalf("prompts %+v", s.prompts)
	}
}

func TestUnreadableRequestIsReported(t *testing.T) {
	s := &sink{}
	a := New(Config{Sink: s})
	x := exchange(grokfake.NewPath, []byte("not-json"), proxy.Peer{})
	f := a.Open(x).(proxy.Gate)
	f.Check([]byte("not-json"))
	if len(s.unrecorded) != 1 || s.unrecorded[0] != adapter.WhyUnreadable {
		t.Fatalf("%v", s.unrecorded)
	}
}

func TestOpenIgnoresOtherPaths(t *testing.T) {
	a := New(Config{Sink: &sink{}})
	x := exchange("/rest/other", nil, proxy.Peer{})
	if a.Open(x) != nil {
		t.Fatal("expected nil")
	}
}

func TestJSONObjectsConcatenated(t *testing.T) {
	var got []string
	var j jsonObjects
	payload := `{"a":1}{"b":2}` + "\n" + `{"c":3}`
	if err := j.Feed([]byte(payload), func(b []byte) { got = append(got, string(b)) }); err != nil {
		t.Fatal(err)
	}
	j.Flush(func(b []byte) { got = append(got, string(b)) })
	if len(got) != 3 || got[0] != `{"a":1}` || got[1] != `{"b":2}` || got[2] != `{"c":3}` {
		t.Fatalf("%q", got)
	}
}
