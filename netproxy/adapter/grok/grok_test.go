package grok

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/netproxy/adapter"
	"github.com/asymptote-labs/agent-beacon/netproxy/internal/grokfake"
	"github.com/asymptote-labs/agent-beacon/netproxy/policy"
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
	if s.replies[0].Prompt != s.prompts[0].ID {
		t.Fatalf("reply points at prompt %q, prompt was sent as %q", s.replies[0].Prompt, s.prompts[0].ID)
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

func TestMatchHost(t *testing.T) {
	for host, want := range map[string]bool{
		"grok.com": true, "www.grok.com": true, "cdn.grok.com": true,
		"notgrok.com": false, "grok.com.evil": false, "": false,
	} {
		if got := MatchHost(host); got != want {
			t.Errorf("MatchHost(%q) = %v, want %v", host, got, want)
		}
	}
}

func TestMGWTurnBecomesPromptAndReply(t *testing.T) {
	s := &sink{}
	a := New(Config{Sink: s})
	x := &proxy.Exchange{
		ID: 42, Host: Host,
		Peer:    proxy.Peer{Executable: "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser"},
		Request: &http.Request{Method: http.MethodGet, URL: &url.URL{Path: mgwPath}},
	}
	f := a.Open(x)
	if f == nil {
		t.Fatal("Open returned nil for /ws/mgw/")
	}
	mustWS := func(fromClient bool, v any) {
		t.Helper()
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		f.Message(proxy.WSMessage{FromClient: fromClient, Text: true, Data: b})
	}
	mustWS(true, map[string]any{
		"session_id": "conv-ws-1",
		"event": map[string]any{
			"type": "session.create",
			"session": map[string]any{
				"model":  "fast",
				"x_grok": map[string]any{"conversation_id": "conv-ws-1"},
			},
		},
	})
	mustWS(true, map[string]any{
		"session_id": "conv-ws-1",
		"event": map[string]any{
			"type":     "response.create",
			"event_id": "evt_resp_1",
			"item": map[string]any{
				"type": "message",
				"role": "user",
				"x_grok": map[string]any{
					"client_message_id": "client-1",
					"input_chunks": []any{
						map[string]any{"text": map[string]any{"text": "ping from mgw"}},
					},
				},
			},
		},
	})
	mustWS(false, map[string]any{
		"session_id": "conv-ws-1",
		"event": map[string]any{
			"type": "response.created",
			"response": map[string]any{
				"id":     "ans-ws-1",
				"x_grok": map[string]any{"model": "grok-4"},
			},
		},
	})
	mustWS(false, map[string]any{
		"session_id": "conv-ws-1",
		"event": map[string]any{
			"type":        "response.output_text.delta",
			"response_id": "ans-ws-1",
			"delta":       "think-",
			"x_grok":      map[string]any{"is_thinking": true, "message_tag": "thinking"},
		},
	})
	mustWS(false, map[string]any{
		"session_id": "conv-ws-1",
		"event": map[string]any{
			"type":        "response.output_text.delta",
			"response_id": "ans-ws-1",
			"delta":       "pong",
		},
	})
	mustWS(false, map[string]any{
		"session_id": "conv-ws-1",
		"event": map[string]any{
			"type": "response.done",
			"response": map[string]any{
				"id": "ans-ws-1", "status": "completed",
			},
		},
	})
	if s.lastHarness != "grok_web" {
		t.Fatalf("harness %q", s.lastHarness)
	}
	if len(s.prompts) != 1 || s.prompts[0].Text != "ping from mgw" || s.prompts[0].Conversation != "conv-ws-1" {
		t.Fatalf("prompts %+v", s.prompts)
	}
	if len(s.replies) != 1 || s.replies[0].Text != "pong" || s.replies[0].ID != "ans-ws-1" {
		t.Fatalf("replies %+v", s.replies)
	}
	if len(s.replies[0].Reasoning) != 1 || s.replies[0].Reasoning[0] != "think-" {
		t.Fatalf("reasoning %+v", s.replies[0].Reasoning)
	}
}

func TestMGWChunkTurnBecomesPromptAndReply(t *testing.T) {
	// Live grok.com streams response.chunk (protobuf-JSON), not output_text.delta.
	s := &sink{}
	a := New(Config{Sink: s})
	x := &proxy.Exchange{
		ID: 43, Host: Host,
		Peer:    proxy.Peer{Executable: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"},
		Request: &http.Request{Method: http.MethodGet, URL: &url.URL{Path: mgwPath}},
	}
	f := a.Open(x)
	if f == nil {
		t.Fatal("Open returned nil")
	}
	mustWS := func(fromClient bool, v any) {
		t.Helper()
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		f.Message(proxy.WSMessage{FromClient: fromClient, Text: true, Data: b})
	}
	mustWS(true, map[string]any{
		"session_id": "conv-chunk",
		"event": map[string]any{
			"type": "session.created",
			"session": map[string]any{
				"model": "fast", "x_grok": map[string]any{"conversation_id": "conv-chunk"},
			},
		},
	})
	mustWS(true, map[string]any{
		"session_id": "conv-chunk",
		"event": map[string]any{
			"type": "response.create", "event_id": "evt_1",
			"item": map[string]any{
				"type": "message", "role": "user",
				"x_grok": map[string]any{
					"client_message_id": "c1",
					"input_chunks": []any{
						map[string]any{"text": map[string]any{"text": "say hi"}},
					},
				},
			},
		},
	})
	mustWS(false, map[string]any{
		"session_id": "conv-chunk",
		"event": map[string]any{
			"type":     "response.created",
			"response": map[string]any{"id": "ans-chunk"},
		},
	})
	mustWS(false, map[string]any{
		"session_id": "conv-chunk",
		"event": map[string]any{
			"type": "response.chunk", "response_id": "ans-chunk",
			"chunk": map[string]any{
				"text": map[string]any{"text": "think", "channel": "ASSISTANT_THINKING"},
			},
		},
	})
	mustWS(false, map[string]any{
		"session_id": "conv-chunk",
		"event": map[string]any{
			"type": "response.chunk", "response_id": "ans-chunk",
			"chunk": map[string]any{
				"text": map[string]any{"text": "hello"},
			},
		},
	})
	mustWS(false, map[string]any{
		"session_id": "conv-chunk",
		"event": map[string]any{
			"type": "response.output_text.done", "response_id": "ans-chunk",
			"text": "ignored-because-chunks-filled",
		},
	})
	mustWS(false, map[string]any{
		"session_id": "conv-chunk",
		"event": map[string]any{
			"type":     "response.done",
			"response": map[string]any{"id": "ans-chunk", "status": "completed"},
		},
	})
	if len(s.prompts) != 1 || s.prompts[0].Text != "say hi" {
		t.Fatalf("prompts %+v", s.prompts)
	}
	if len(s.replies) != 1 || s.replies[0].Text != "hello" {
		t.Fatalf("replies %+v", s.replies)
	}
	if len(s.replies[0].Reasoning) != 1 || s.replies[0].Reasoning[0] != "think" {
		t.Fatalf("reasoning %+v", s.replies[0].Reasoning)
	}
}

func TestMGWTextDoneFillsEmptyReply(t *testing.T) {
	s := &sink{}
	a := New(Config{Sink: s})
	x := &proxy.Exchange{
		ID: 44, Host: Host,
		Peer:    proxy.Peer{Executable: "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser"},
		Request: &http.Request{Method: http.MethodGet, URL: &url.URL{Path: mgwPath}},
	}
	f := a.Open(x)
	mustWS := func(fromClient bool, v any) {
		t.Helper()
		b, _ := json.Marshal(v)
		f.Message(proxy.WSMessage{FromClient: fromClient, Text: true, Data: b})
	}
	mustWS(true, map[string]any{
		"session_id": "conv-done",
		"event": map[string]any{
			"type": "response.create",
			"item": map[string]any{
				"role": "user",
				"x_grok": map[string]any{
					"client_message_id": "c2",
					"input_chunks": []any{
						map[string]any{"text": map[string]any{"text": "ping"}},
					},
				},
			},
		},
	})
	mustWS(false, map[string]any{
		"session_id": "conv-done",
		"event": map[string]any{
			"type":     "response.created",
			"response": map[string]any{"id": "ans-done"},
		},
	})
	mustWS(false, map[string]any{
		"session_id": "conv-done",
		"event": map[string]any{
			"type": "response.output_text.done", "response_id": "ans-done",
			"text": "pong via done",
		},
	})
	mustWS(false, map[string]any{
		"session_id": "conv-done",
		"event": map[string]any{
			"type":     "response.done",
			"response": map[string]any{"id": "ans-done"},
		},
	})
	if len(s.replies) != 1 || s.replies[0].Text != "pong via done" {
		t.Fatalf("replies %+v", s.replies)
	}
}

func TestMGWEmptyUserCreateIsUnrecorded(t *testing.T) {
	s := &sink{}
	a := New(Config{Sink: s})
	f := a.Open(&proxy.Exchange{
		ID: 50, Host: Host,
		Peer:    proxy.Peer{Executable: "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser"},
		Request: &http.Request{Method: http.MethodGet, URL: &url.URL{Path: mgwPath}},
	})
	mustWS := func(fromClient bool, v any) {
		t.Helper()
		b, _ := json.Marshal(v)
		f.Message(proxy.WSMessage{FromClient: fromClient, Text: true, Data: b})
	}
	mustWS(true, map[string]any{
		"session_id": "conv-empty",
		"event": map[string]any{
			"type": "response.create", "event_id": "evt_empty",
			"item": map[string]any{
				"type": "message", "role": "user",
				"x_grok": map[string]any{"client_message_id": "c-empty", "input_chunks": []any{}},
			},
		},
	})
	if len(s.prompts) != 0 || len(s.replies) != 0 {
		t.Fatalf("expected no turn, got prompts=%+v replies=%+v", s.prompts, s.replies)
	}
	if len(s.unrecorded) != 1 || s.unrecorded[0] != adapter.WhyUnreadable {
		t.Fatalf("unrecorded %+v", s.unrecorded)
	}
}

func TestMGWEmptyCompletedTurnIsUnrecorded(t *testing.T) {
	s := &sink{}
	a := New(Config{Sink: s})
	f := a.Open(&proxy.Exchange{
		ID: 51, Host: Host,
		Peer:    proxy.Peer{Executable: "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser"},
		Request: &http.Request{Method: http.MethodGet, URL: &url.URL{Path: mgwPath}},
	})
	mustWS := func(fromClient bool, v any) {
		t.Helper()
		b, _ := json.Marshal(v)
		f.Message(proxy.WSMessage{FromClient: fromClient, Text: true, Data: b})
	}
	mustWS(true, map[string]any{
		"session_id": "conv-noreply",
		"event": map[string]any{
			"type": "response.create", "event_id": "evt_1",
			"item": map[string]any{
				"type": "message", "role": "user",
				"x_grok": map[string]any{
					"client_message_id": "c1",
					"input_chunks": []any{
						map[string]any{"text": map[string]any{"text": "hello"}},
					},
				},
			},
		},
	})
	mustWS(false, map[string]any{
		"session_id": "conv-noreply",
		"event": map[string]any{
			"type":     "response.created",
			"response": map[string]any{"id": "ans-empty"},
		},
	})
	// Metadata-only chunk: no answer text.
	mustWS(false, map[string]any{
		"session_id": "conv-noreply",
		"event": map[string]any{
			"type": "response.chunk", "response_id": "ans-empty",
			"chunk": map[string]any{"metadata": map[string]any{"phase_index": 0}},
		},
	})
	mustWS(false, map[string]any{
		"session_id": "conv-noreply",
		"event": map[string]any{
			"type":     "response.done",
			"response": map[string]any{"id": "ans-empty", "status": "completed"},
		},
	})
	if len(s.prompts) != 1 {
		t.Fatalf("prompts %+v", s.prompts)
	}
	if len(s.replies) != 0 {
		t.Fatalf("replies %+v", s.replies)
	}
	if len(s.unrecorded) != 1 || s.unrecorded[0] != adapter.WhyUnreadable {
		t.Fatalf("unrecorded %+v", s.unrecorded)
	}
}

func TestMGWNoiseFramesAreNotUnrecorded(t *testing.T) {
	s := &sink{}
	a := New(Config{Sink: s})
	f := a.Open(&proxy.Exchange{
		ID: 52, Host: Host,
		Peer:    proxy.Peer{Executable: "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser"},
		Request: &http.Request{Method: http.MethodGet, URL: &url.URL{Path: mgwPath}},
	})
	mustWS := func(fromClient bool, v any) {
		t.Helper()
		b, _ := json.Marshal(v)
		f.Message(proxy.WSMessage{FromClient: fromClient, Text: true, Data: b})
	}
	mustWS(true, map[string]any{
		"session_id": "conv-noise",
		"event":      map[string]any{"type": "ping"},
	})
	mustWS(true, map[string]any{
		"session_id": "conv-noise",
		"event":      map[string]any{"type": "presence.update", "status": "active"},
	})
	mustWS(false, map[string]any{
		"session_id": "conv-noise",
		"event": map[string]any{
			"type": "response.chunk", "response_id": "unknown",
			"chunk": map[string]any{"metadata": map[string]any{"phase_index": 0}},
		},
	})
	mustWS(false, map[string]any{
		"session_id": "conv-noise",
		"event": map[string]any{
			"type":     "response.done",
			"response": map[string]any{"id": "unknown"},
		},
	})
	if len(s.unrecorded) != 0 || len(s.prompts) != 0 || len(s.replies) != 0 {
		t.Fatalf("noise must not record: unrecorded=%v prompts=%v replies=%v", s.unrecorded, s.prompts, s.replies)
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

// mgwConn is one /ws/mgw/ connection fed frames by the helpers below.
type mgwConn struct {
	t *testing.T
	s *sink
	f proxy.Flow
}

func openMGW(t *testing.T, p policy.Policy) *mgwConn {
	t.Helper()
	s := &sink{}
	f := New(Config{Sink: s, Policy: p}).Open(&proxy.Exchange{
		ID: 50, Host: Host,
		Request: &http.Request{Method: http.MethodGet, URL: &url.URL{Path: mgwPath}},
	})
	if f == nil {
		t.Fatal("Open returned nil for /ws/mgw/")
	}
	return &mgwConn{t: t, s: s, f: f}
}

func (c *mgwConn) send(fromClient bool, event map[string]any) {
	c.t.Helper()
	b, err := json.Marshal(map[string]any{"session_id": "conv-m", "event": event})
	if err != nil {
		c.t.Fatal(err)
	}
	c.f.Message(proxy.WSMessage{FromClient: fromClient, Text: true, Data: b})
}

func (c *mgwConn) create(n string) {
	c.send(true, map[string]any{
		"type": "response.create", "event_id": "evt_" + n,
		"item": map[string]any{
			"type": "message", "role": "user",
			"x_grok": map[string]any{
				"client_message_id": "c" + n,
				"input_chunks":      []any{map[string]any{"text": map[string]any{"text": "q" + n}}},
			},
		},
	})
}

func (c *mgwConn) created(answer string) {
	c.send(false, map[string]any{"type": "response.created", "response": map[string]any{"id": answer}})
}

func (c *mgwConn) chunk(answer, text string, channel any) {
	val := map[string]any{"text": text}
	if channel != nil {
		val["channel"] = channel
	}
	c.send(false, map[string]any{"type": "response.chunk", "response_id": answer, "chunk": map[string]any{"text": val}})
}

func (c *mgwConn) done(answer string) {
	c.send(false, map[string]any{"type": "response.done", "response": map[string]any{"id": answer, "status": "completed"}})
}

func TestMGWUnansweredSendDoesNotShiftLaterReplies(t *testing.T) {
	c := openMGW(t, nil)
	c.create("1")
	c.send(false, map[string]any{"type": "error", "error": map[string]any{"event_id": "evt_1", "message": "rate limited"}})
	c.create("2")
	c.created("a2")
	c.chunk("a2", "answer two", "CHANNEL_ASSISTANT_RESPONSE")
	c.done("a2")
	// A send the server never acknowledged at all is dropped by the next send.
	c.create("3")
	c.create("4")
	c.created("a4")
	c.chunk("a4", "answer four", nil)
	c.done("a4")
	if len(c.s.replies) != 2 {
		t.Fatalf("replies %+v", c.s.replies)
	}
	if r := c.s.replies[0]; r.Prompt != "c2" || r.Text != "answer two" {
		t.Fatalf("first reply %+v", r)
	}
	if r := c.s.replies[1]; r.Prompt != "c4" || r.Text != "answer four" {
		t.Fatalf("second reply %+v", r)
	}
	if len(c.s.prompts) != 4 {
		t.Fatalf("prompts %+v", c.s.prompts)
	}
}

func TestMGWCreatedBindsToTheTurnItEchoes(t *testing.T) {
	c := openMGW(t, nil)
	c.create("1")
	c.send(false, map[string]any{"type": "response.created", "response": map[string]any{
		"id": "a1", "x_grok": map[string]any{"client_message_id": "c1"},
	}})
	c.chunk("a1", "one", nil)
	c.done("a1")
	if len(c.s.replies) != 1 || c.s.replies[0].Prompt != "c1" {
		t.Fatalf("replies %+v", c.s.replies)
	}
}

func TestMGWClosedMidAnswerIsUnrecorded(t *testing.T) {
	c := openMGW(t, nil)
	c.create("1")
	c.created("a1")
	c.chunk("a1", "half an ans", "CHANNEL_ASSISTANT_RESPONSE")
	c.f.Close(io.ErrUnexpectedEOF)
	if len(c.s.replies) != 0 {
		t.Fatalf("a cut-off answer was recorded as a reply: %+v", c.s.replies)
	}
	if len(c.s.unrecorded) != 1 || c.s.unrecorded[0] != adapter.WhyUnreadable {
		t.Fatalf("unrecorded %v", c.s.unrecorded)
	}
}

func TestMGWFinishedTurnsAreNotKeptOrReportedAtClose(t *testing.T) {
	c := openMGW(t, nil)
	for _, n := range []string{"1", "2"} {
		c.create(n)
		c.created("a" + n)
		c.chunk("a"+n, "answer "+n, nil)
		c.done("a" + n)
	}
	if n := len(c.f.(*mgwFlow).byID); n != 0 {
		t.Fatalf("%d reported turns still held", n)
	}
	c.f.Close(nil)
	if len(c.s.replies) != 2 || len(c.s.unrecorded) != 0 {
		t.Fatalf("replies %+v unrecorded %v", c.s.replies, c.s.unrecorded)
	}
}

func TestMGWOnlyTheResponseChannelIsReplyText(t *testing.T) {
	c := openMGW(t, nil)
	c.create("1")
	c.created("a1")
	c.chunk("a1", "numeric ", 3)
	c.chunk("a1", "summary ", "CHANNEL_ASSISTANT_SUMMARY")
	c.chunk("a1", "notes", "CHANNEL_ASSISTANT_NOTETAKER_HEADER")
	c.chunk("a1", "the answer", "CHANNEL_ASSISTANT_RESPONSE")
	c.done("a1")
	if len(c.s.replies) != 1 || c.s.replies[0].Text != "the answer" {
		t.Fatalf("replies %+v", c.s.replies)
	}
	if r := c.s.replies[0].Reasoning; len(r) != 1 || r[0] != "notes" {
		t.Fatalf("reasoning %+v", r)
	}
}

func TestMGWFailedResponseIsNoReply(t *testing.T) {
	c := openMGW(t, nil)
	c.create("1")
	c.created("a1")
	c.chunk("a1", "partial", nil)
	c.send(false, map[string]any{"type": "response.done", "response": map[string]any{"id": "a1", "status": "cancelled"}})
	c.f.Close(nil)
	if len(c.s.replies) != 0 || len(c.s.unrecorded) != 0 {
		t.Fatalf("replies %+v unrecorded %v", c.s.replies, c.s.unrecorded)
	}
}

func TestMGWAnswerOverTheLimitIsUnrecorded(t *testing.T) {
	c := openMGW(t, nil)
	c.create("1")
	c.created("a1")
	big := strings.Repeat("x", 1<<20)
	for i := 0; i <= maxStream>>20; i++ {
		c.chunk("a1", big, nil)
	}
	c.done("a1")
	c.f.Close(nil)
	if len(c.s.replies) != 0 || len(c.s.unrecorded) != 1 {
		t.Fatalf("replies %d unrecorded %v", len(c.s.replies), c.s.unrecorded)
	}
}

type denyGrok struct{}

func (denyGrok) Decide(context.Context, policy.Request) policy.Decision {
	return policy.Decision{Deny: true, Reason: "not here"}
}

func TestMGWRefusedPromptIsRecordedWithoutReply(t *testing.T) {
	c := openMGW(t, denyGrok{})
	c.create("1")
	c.created("a1")
	c.chunk("a1", "answer", nil)
	c.done("a1")
	c.f.Close(nil)
	if len(c.s.prompts) != 1 || c.s.prompts[0].Text != "q1" {
		t.Fatalf("prompts %+v", c.s.prompts)
	}
	if len(c.s.replies) != 0 || len(c.s.unrecorded) != 0 {
		t.Fatalf("replies %+v unrecorded %v", c.s.replies, c.s.unrecorded)
	}
}

func TestRESTTokensOnlyAreAReplyOnlyWhenTheStreamEndsCleanly(t *testing.T) {
	turn := grokfake.Turn{Conversation: "conv-cut", PromptID: "p-cut", Question: "q", Answer: "a"}
	tokens := `{"result":{"conversation":{"conversationId":"conv-cut"}}}` +
		`{"result":{"response":{"token":"half an "}}}` + `{"result":{"response":{"token":"answer"}}}`
	for _, tc := range []struct {
		name    string
		err     error
		replies int
	}{{"clean", nil, 1}, {"cut off", io.ErrUnexpectedEOF, 0}} {
		t.Run(tc.name, func(t *testing.T) {
			s := &sink{}
			f := New(Config{Sink: s}).Open(exchange(grokfake.NewPath, grokfake.Request(turn), proxy.Peer{}))
			if resp := f.(proxy.Gate).Check(grokfake.Request(turn)); resp != nil {
				t.Fatalf("unexpected deny: %v", resp.StatusCode)
			}
			f.Response(&http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}}})
			f.ResponseBody([]byte(tokens))
			f.Close(tc.err)
			if len(s.replies) != tc.replies {
				t.Fatalf("replies %+v", s.replies)
			}
			if len(s.prompts) != 1 {
				t.Fatalf("prompts %+v", s.prompts)
			}
		})
	}
}
