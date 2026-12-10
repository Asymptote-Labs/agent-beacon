package claude

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/netproxy/adapter"
	"github.com/asymptote-labs/agent-beacon/netproxy/internal/claudefake"
	"github.com/asymptote-labs/agent-beacon/netproxy/internal/wiretest"
	"github.com/asymptote-labs/agent-beacon/netproxy/policy"
	"github.com/asymptote-labs/agent-beacon/netproxy/proxy"
)

const desktop = "/Applications/Claude.app/Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper"

var clock = time.Date(2026, 12, 8, 17, 0, 0, 0, time.UTC)

type sink struct {
	mu         sync.Mutex
	prompts    []adapter.Prompt
	replies    []adapter.Reply
	sources    []adapter.Source
	unrecorded []string
}

func (s *sink) Unrecorded(src adapter.Source, why string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.unrecorded = append(s.unrecorded, src.Harness+":"+why)
}

func (s *sink) Prompt(src adapter.Source, p adapter.Prompt) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.prompts = append(s.prompts, p)
	s.sources = append(s.sources, src)
}

func (s *sink) Reply(src adapter.Source, r adapter.Reply) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.replies = append(s.replies, r)
	s.sources = append(s.sources, src)
}

func newAdapter(s *sink, p policy.Policy) *Adapter {
	return New(Config{Sink: s, Policy: p, Now: func() time.Time { return clock }})
}

func exchange(path string, h http.Header, program string) *proxy.Exchange {
	u, _ := url.Parse("https://claude.ai" + path)
	return &proxy.Exchange{
		Host:    "claude.ai",
		Peer:    proxy.Peer{UID: "501", PID: 4242, Executable: program},
		Request: (&http.Request{Method: http.MethodPost, URL: u, Header: h}).WithContext(context.Background()),
	}
}

func protoHeader() http.Header {
	return http.Header{"Content-Type": {"application/proto"}, "Anthropic-Client-Version": {"5.11492.5"}}
}

// send runs a PerformAction body through the adapter and returns its answer.
func send(t *testing.T, a *Adapter, body []byte, program string) *http.Response {
	t.Helper()
	f := a.Open(exchange(PerformActionPath, protoHeader(), program))
	gate, ok := f.(proxy.Gate)
	if !ok {
		t.Fatalf("PerformAction flow is %T, not a proxy.Gate", f)
	}
	return gate.Check(body)
}

// stream runs a StreamTimeline response through the adapter in pieces of n bytes.
func stream(a *Adapter, body []byte, n int, h http.Header) {
	f := a.Open(exchange(StreamTimelinePath, http.Header{"Content-Type": {"application/connect+proto"}}, desktop))
	f.Response(&http.Response{StatusCode: http.StatusOK, Header: h})
	for len(body) > 0 {
		k := min(n, len(body))
		f.ResponseBody(body[:k])
		body = body[k:]
	}
	f.Close(nil)
}

func streamHeader() http.Header {
	return http.Header{"Content-Type": {"text/event-stream"}, "Connect-Content-Encoding": {"gzip"}}
}

var weatherTurn = claudefake.Turn{
	Conversation:      "conv-1",
	PromptID:          "prompt-1",
	ReplyID:           "reply-1",
	Prompt:            "  What is the weather in Lisbon?  ",
	Model:             "claude-opus-5-5",
	ConversationModel: "claude-opus-5-5",
	Reasoning:         []string{"Choosing a tool.", "Comparing the results."},
	Tools: []claudefake.Tool{
		{ID: "toolu_search", Name: "WebSearch", Title: "Web search", Input: "Lisbon weather today"},
		{ID: "toolu_widget", Name: "weather_fetch", Title: "mcp__widgets__weather_fetch", Input: "Lisbon"},
	},
	Answer: []string{"It is sunny in Lisbon, about 18 degrees.", "Tomorrow looks the same."},
}

func TestReadsATurnInAnyFramingAndPieces(t *testing.T) {
	for _, events := range []bool{false, true} {
		for _, n := range []int{1, 7, 4096} {
			s := &sink{}
			a := newAdapter(s, nil)
			if answer := send(t, a, claudefake.SendAction(weatherTurn), desktop); answer != nil {
				t.Fatalf("a send was answered by the adapter: %d", answer.StatusCode)
			}
			stream(a, claudefake.Stream(claudefake.Timeline(weatherTurn), events), n, streamHeader())

			wantPrompt := adapter.Prompt{
				Conversation: "conv-1", ID: "prompt-1", Text: weatherTurn.Prompt, Model: "claude-opus-5-5", Time: clock,
			}
			wantReply := adapter.Reply{
				Conversation: "conv-1", Prompt: "prompt-1", ID: "reply-1",
				Text:      "It is sunny in Lisbon, about 18 degrees.\n\nTomorrow looks the same.",
				Reasoning: []string{"Choosing a tool.", "Comparing the results."},
				Tools: []adapter.ToolCall{
					{ID: "toolu_search", Name: "WebSearch", Input: "Lisbon weather today"},
					{ID: "toolu_widget", Name: "mcp__widgets__weather_fetch", Input: "Lisbon"},
				},
				Model: "claude-opus-5-5", Time: clock,
			}
			if !reflect.DeepEqual(s.prompts, []adapter.Prompt{wantPrompt}) {
				t.Fatalf("events=%v pieces=%d: prompts %+v", events, n, s.prompts)
			}
			if !reflect.DeepEqual(s.replies, []adapter.Reply{wantReply}) {
				t.Fatalf("events=%v pieces=%d: replies %+v\nwant %+v", events, n, s.replies, wantReply)
			}
			wantSrc := adapter.Source{
				Harness: "claude_desktop", Provider: "anthropic", Host: "claude.ai",
				Peer: proxy.Peer{UID: "501", PID: 4242, Executable: desktop}, ClientVersion: "5.11492.5",
			}
			for _, src := range s.sources {
				if src != wantSrc {
					t.Fatalf("source %+v, want %+v", src, wantSrc)
				}
			}
		}
	}
}

func TestTheSiteInABrowserIsClaudeWeb(t *testing.T) {
	s := &sink{}
	a := newAdapter(s, nil)
	send(t, a, claudefake.SendAction(weatherTurn), "/System/Library/Frameworks/WebKit.framework/Versions/A/"+
		"XPCServices/com.apple.WebKit.Networking.xpc/Contents/MacOS/com.apple.WebKit.Networking")
	if len(s.sources) != 1 || s.sources[0].Harness != "claude_web" {
		t.Fatalf("sources %+v, want claude_web", s.sources)
	}
}

// The timeline of a conversation also carries replies to prompts sent from elsewhere, such as the
// person's phone. Only a prompt this machine sent starts a turn.
func TestAReplyToAPromptFromElsewhereIsNotReported(t *testing.T) {
	s := &sink{}
	a := newAdapter(s, nil)
	stream(a, claudefake.Stream(claudefake.Timeline(weatherTurn), false), 4096, streamHeader())
	if len(s.prompts) != 0 || len(s.replies) != 0 {
		t.Fatalf("reported %d prompts and %d replies of a turn this machine did not start", len(s.prompts), len(s.replies))
	}
}

// A prompt that names no model gets the one the app set for the conversation, or the one the
// timeline names.
func TestAPromptWithoutAModelTakesTheConversations(t *testing.T) {
	s := &sink{}
	a := newAdapter(s, nil)
	turn := weatherTurn
	turn.Model = ""
	send(t, a, claudefake.SettingsAction("conv-1", "claude-sonnet-5-5"), desktop)
	send(t, a, claudefake.SendAction(turn), desktop)
	if len(s.prompts) != 1 || s.prompts[0].Model != "claude-sonnet-5-5" {
		t.Fatalf("prompts %+v, want the model the app set", s.prompts)
	}
	stream(a, claudefake.Stream(claudefake.Timeline(turn), false), 4096, streamHeader())
	if len(s.replies) != 1 || s.replies[0].Model != "claude-sonnet-5-5" {
		t.Fatalf("replies %+v", s.replies)
	}
}

type denyAll struct{}

func (denyAll) Decide(context.Context, policy.Request) policy.Decision {
	return policy.Decision{Deny: true, Reason: "not allowed here"}
}

func TestADeniedPromptIsAnsweredWithAConnectError(t *testing.T) {
	s := &sink{}
	a := newAdapter(s, denyAll{})
	answer := send(t, a, claudefake.SendAction(weatherTurn), desktop)
	if answer == nil || answer.StatusCode != http.StatusForbidden || answer.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("answer %+v, want a 403 Connect error", answer)
	}
	body, _ := io.ReadAll(answer.Body)
	var e struct{ Code, Message string }
	if json.Unmarshal(body, &e) != nil || e.Code != "permission_denied" || e.Message != "not allowed here" {
		t.Fatalf("error body %s", body)
	}
	stream(a, claudefake.Stream(claudefake.Timeline(weatherTurn), false), 4096, streamHeader())
	if len(s.prompts) != 1 || len(s.replies) != 0 {
		t.Fatalf("a denied prompt reported %d prompts and %d replies; want the prompt alone", len(s.prompts), len(s.replies))
	}
}

func TestIgnoresWhatItCannotRead(t *testing.T) {
	s := &sink{}
	a := newAdapter(s, nil)
	if a.Open(&proxy.Exchange{Request: &http.Request{Method: http.MethodGet, URL: &url.URL{Path: PerformActionPath}}}) != nil {
		t.Error("a GET was taken for a PerformAction")
	}
	if a.Open(exchange("/claudeai-rpc/anthropic.bard.api.v1alpha.ConversationService/ReadConversation", nil, desktop)) != nil {
		t.Error("another call was opened")
	}
	zstd := exchange(PerformActionPath, http.Header{"Content-Type": {"application/proto"}, "Content-Encoding": {"zstd"}}, desktop)
	a.Open(zstd).(proxy.Gate).Check(claudefake.SendAction(weatherTurn))
	jsonBody := exchange(PerformActionPath, http.Header{"Content-Type": {"application/json"}}, desktop)
	a.Open(jsonBody).(proxy.Gate).Check([]byte(`{"send":{"text":"hi"}}`))
	send(t, a, []byte{0x0a, 0x05, 'a'}, desktop)                                // malformed
	send(t, a, claudefake.SettingsAction("conv-1", "claude-opus-5-5"), desktop) // no message sent
	if len(s.prompts) != 0 {
		t.Fatalf("read %d prompts from requests it cannot read", len(s.prompts))
	}
	send(t, a, claudefake.SendAction(weatherTurn), desktop)
	br := streamHeader()
	br.Set("Content-Encoding", "br")
	stream(a, claudefake.Stream(claudefake.Timeline(weatherTurn), false), 4096, br)
	stream(a, []byte("data: this is not a Connect stream\n\n"), 4096, streamHeader())
	if len(s.replies) != 0 {
		t.Fatalf("read %d replies from streams it cannot read", len(s.replies))
	}
	// Each one is reported, with why; a readable action that sends nothing is not a failure.
	want := []string{
		"claude_desktop:unsupported_encoding", // zstd request
		"claude_desktop:unreadable",           // JSON request
		"claude_desktop:unreadable",           // malformed request
		"claude_desktop:unsupported_encoding", // br stream
		"claude_desktop:unreadable",           // not a Connect stream
	}
	if !reflect.DeepEqual(s.unrecorded, want) {
		t.Fatalf("unrecorded %v, want %v", s.unrecorded, want)
	}
}

// A reply message that continues a reply being tracked (its parent) is a reply to the same prompt.
func TestAContinuingReplyBelongsToTheSamePrompt(t *testing.T) {
	s := &sink{}
	a := newAdapter(s, nil)
	turn := weatherTurn
	turn.Tools, turn.Reasoning, turn.Answer = nil, nil, []string{"First part."}
	send(t, a, claudefake.SendAction(turn), desktop)
	more := wiretest.Msg{}.Msg(1, wiretest.Msg{}.Msg(1, wiretest.Msg{}.
		Msg(3, wiretest.Msg{}.Text(1, "reply-2").Text(2, "conv-1").Varint(3, 2).Text(11, "reply-1").Varint(7, 1)).
		Msg(4, wiretest.Msg{}.Text(1, "dgrp_more").Text(2, "reply-2")).
		Msg(5, wiretest.Msg{}.Text(1, "cblk_more").Text(2, "dgrp_more").Text(9, "Second part.").Msg(10, wiretest.Msg{}.Varint(1, 2)))))
	stream(a, claudefake.Stream(append(claudefake.Timeline(turn), more), false), 4096, streamHeader())
	if len(s.replies) != 2 || s.replies[1].ID != "reply-2" || s.replies[1].Prompt != "prompt-1" || s.replies[1].Text != "Second part." {
		t.Fatalf("replies %+v", s.replies)
	}
}

func TestTurnsAreBounded(t *testing.T) {
	s := &sink{}
	now := clock
	a := New(Config{Sink: s, Now: func() time.Time { return now }})
	for i := 0; i < maxTurns+50; i++ {
		turn := weatherTurn
		turn.PromptID, turn.ReplyID = "p"+itoa(i), "r"+itoa(i)
		send(t, a, claudefake.SendAction(turn), desktop)
	}
	if len(a.order) != maxTurns || len(a.turns) != maxTurns || len(a.byPrompt) != maxTurns {
		t.Fatalf("kept %d turns (%d, %d indexed), want %d", len(a.order), len(a.turns), len(a.byPrompt), maxTurns)
	}
	now = now.Add(turnTTL + time.Minute)
	send(t, a, claudefake.SendAction(weatherTurn), desktop)
	if len(a.order) != 1 {
		t.Fatalf("kept %d turns after they all expired, want only the new one", len(a.order))
	}
}

// Conversations the app only opens or re-syncs are remembered for their model, but not without
// bound, and never at the cost of a prompt still waiting for its reply.
func TestRememberedModelsAreBounded(t *testing.T) {
	s := &sink{}
	a := newAdapter(s, nil)
	waiting := weatherTurn
	waiting.Model = ""
	send(t, a, claudefake.SettingsAction("conv-1", "claude-sonnet-5-5"), desktop)
	send(t, a, claudefake.SendAction(waiting), desktop)
	for i := 0; i < maxModels+50; i++ {
		send(t, a, claudefake.SettingsAction("other-"+itoa(i), "claude-opus-5-5"), desktop)
	}
	if len(a.models) != maxModels || len(a.modelIDs) != maxModels {
		t.Fatalf("remembered %d models (%d ids), want %d", len(a.models), len(a.modelIDs), maxModels)
	}
	if a.models["other-"+itoa(0)] != "" {
		t.Fatal("kept the oldest conversation past the bound")
	}
	if a.models["conv-1"] != "claude-sonnet-5-5" {
		t.Fatal("dropped the model of a conversation whose prompt still waits")
	}
	stream(a, claudefake.Stream(claudefake.Timeline(waiting), false), 4096, streamHeader())
	if len(s.replies) != 1 || s.replies[0].Model == "" {
		t.Fatalf("the waiting prompt's reply lost its model: %+v", s.replies)
	}
}

func itoa(i int) string {
	return string(rune('a'+i%26)) + string(rune('a'+i/26%26)) + string(rune('a'+i/676))
}

func FuzzTimeline(f *testing.F) {
	for _, m := range claudefake.Timeline(weatherTurn) {
		f.Add(m)
	}
	f.Fuzz(func(t *testing.T, msg []byte) {
		a := newAdapter(&sink{}, nil)
		send(t, a, claudefake.SendAction(weatherTurn), desktop)
		a.timeline(msg, false)
	})
}

func FuzzAction(f *testing.F) {
	f.Add(claudefake.SendAction(weatherTurn))
	f.Add(claudefake.SettingsAction("conv-1", "claude-opus-5-5"))
	f.Fuzz(func(t *testing.T, body []byte) {
		send(t, newAdapter(&sink{}, nil), body, desktop)
	})
}
