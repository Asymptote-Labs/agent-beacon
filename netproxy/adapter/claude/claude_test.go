package claude

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/netproxy/adapter"
	"github.com/asymptote-labs/agent-beacon/netproxy/attribution"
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
	desktopOwner := attribution.Scope(proxy.Peer{UID: "501", PID: 4242, Executable: desktop}, "claude_desktop")
	if a.models[turnKey{desktopOwner, "other-" + itoa(0)}] != "" {
		t.Fatal("kept the oldest conversation past the bound")
	}
	if a.models[turnKey{desktopOwner, "conv-1"}] != "claude-sonnet-5-5" {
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
	desktopOwner := attribution.Scope(proxy.Peer{UID: "501", PID: 4242, Executable: desktop}, "claude_desktop")
	f.Fuzz(func(t *testing.T, msg []byte) {
		a := newAdapter(&sink{}, nil)
		send(t, a, claudefake.SendAction(weatherTurn), desktop)
		a.timeline(desktopOwner, msg, false)
	})
}

func exchangePeer(path string, h http.Header, peer proxy.Peer) *proxy.Exchange {
	u, _ := url.Parse("https://claude.ai" + path)
	return &proxy.Exchange{
		Host:    "claude.ai",
		Peer:    peer,
		Request: (&http.Request{Method: http.MethodPost, URL: u, Header: h}).WithContext(context.Background()),
	}
}

func sendPeer(t *testing.T, a *Adapter, body []byte, peer proxy.Peer) *http.Response {
	t.Helper()
	f := a.Open(exchangePeer(PerformActionPath, protoHeader(), peer))
	return f.(proxy.Gate).Check(body)
}

func streamPeer(a *Adapter, body []byte, peer proxy.Peer) {
	f := a.Open(exchangePeer(StreamTimelinePath, http.Header{"Content-Type": {"application/connect+proto"}}, peer))
	f.Response(&http.Response{StatusCode: http.StatusOK, Header: streamHeader()})
	f.ResponseBody(body)
	f.Close(nil)
}

type denyPeer struct{ uid string }

func (d denyPeer) Decide(_ context.Context, req policy.Request) policy.Decision {
	if req.Source.Peer.UID == d.uid {
		return policy.Decision{Deny: true, Reason: "blocked for " + d.uid}
	}
	return policy.Decision{}
}

// Regression test for NP-01: turns, continuations, groups/blocks/deltas, models, and denials are
// strictly partitioned by OS account and application context, and unidentified peers are never merged.
func TestTurnsAreScopedByAccountAndApp(t *testing.T) {
	p501 := proxy.Peer{UID: "501", PID: 1001, Executable: desktop}
	p502 := proxy.Peer{UID: "502", PID: 1002, Executable: desktop}
	p501Web := proxy.Peer{UID: "501", PID: 1003, Executable: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"}

	t.Run("cross-account colliding IDs keep separate attribution", func(t *testing.T) {
		s := &sink{}
		a := newAdapter(s, nil)
		sendPeer(t, a, claudefake.SendAction(weatherTurn), p501)
		sendPeer(t, a, claudefake.SendAction(weatherTurn), p502)
		streamPeer(a, claudefake.Stream(claudefake.Timeline(weatherTurn), false), p501)

		if len(s.replies) != 1 {
			t.Fatalf("got %d replies, want 1", len(s.replies))
		}
		// Sources: prompt(501), prompt(502), reply(501).
		if got := s.sources[2].Peer; got.UID != "501" || got.PID != 1001 {
			t.Fatalf("reply attributed to %+v, want UID 501 PID 1001", got)
		}
		streamPeer(a, claudefake.Stream(claudefake.Timeline(weatherTurn), false), p502)
		if len(s.replies) != 2 {
			t.Fatalf("got %d replies after 502 stream, want 2", len(s.replies))
		}
		if got := s.sources[3].Peer; got.UID != "502" || got.PID != 1002 {
			t.Fatalf("502 reply attributed to %+v, want UID 502 PID 1002", got)
		}
	})

	t.Run("same-account different app contexts do not collide", func(t *testing.T) {
		s := &sink{}
		a := newAdapter(s, nil)
		sendPeer(t, a, claudefake.SendAction(weatherTurn), p501)
		sendPeer(t, a, claudefake.SendAction(weatherTurn), p501Web)
		streamPeer(a, claudefake.Stream(claudefake.Timeline(weatherTurn), false), p501)
		if len(s.replies) != 1 || s.sources[2].Harness != "claude_desktop" || s.sources[2].Peer.PID != 1001 {
			t.Fatalf("desktop reply misattributed: %+v", s.sources)
		}
	})

	t.Run("cross-account continuation and group/block takeover are rejected", func(t *testing.T) {
		s := &sink{}
		a := newAdapter(s, nil)
		sendPeer(t, a, claudefake.SendAction(weatherTurn), p501)
		// Account 502 tries to continue account 501's prompt/reply and inject a block into it.
		cont := wiretest.Msg{}.Msg(1, wiretest.Msg{}.Msg(1, wiretest.Msg{}.
			Msg(3, wiretest.Msg{}.Text(1, "reply-hijack").Text(2, "conv-1").Varint(3, 2).Text(11, "prompt-1").Varint(7, 1)).
			Msg(4, wiretest.Msg{}.Text(1, "dgrp_hijack").Text(2, "reply-hijack")).
			Msg(5, wiretest.Msg{}.Text(1, "cblk_hijack").Text(2, "dgrp_hijack").Text(9, "stolen").Msg(10, wiretest.Msg{}.Varint(1, 2)))))
		streamPeer(a, claudefake.Stream([][]byte{cont}, false), p502)
		streamPeer(a, claudefake.Stream(claudefake.Timeline(weatherTurn), false), p502)
		if len(s.replies) != 0 {
			t.Fatalf("account 502 claimed account 501's turn: %+v", s.replies)
		}
		// Account 501's legitimate timeline still completes cleanly.
		streamPeer(a, claudefake.Stream(claudefake.Timeline(weatherTurn), false), p501)
		if len(s.replies) != 1 || s.sources[1].Peer.UID != "501" {
			t.Fatalf("account 501 lost its turn: replies=%+v sources=%+v", s.replies, s.sources)
		}
	})

	t.Run("cross-account model metadata and denial do not interfere", func(t *testing.T) {
		s := &sink{}
		a := newAdapter(s, denyPeer{uid: "502"})
		turn := weatherTurn
		turn.Model = ""
		sendPeer(t, a, claudefake.SettingsAction("conv-1", "claude-501-model"), p501)
		sendPeer(t, a, claudefake.SettingsAction("conv-1", "claude-502-model"), p502)
		if ans := sendPeer(t, a, claudefake.SendAction(turn), p501); ans != nil {
			t.Fatalf("501 denied unexpectedly: %v", ans)
		}
		if ans := sendPeer(t, a, claudefake.SendAction(turn), p502); ans == nil || ans.StatusCode != http.StatusForbidden {
			t.Fatalf("502 should have been denied: %v", ans)
		}
		streamPeer(a, claudefake.Stream(claudefake.Timeline(turn), false), p501)
		if len(s.replies) != 1 || s.replies[0].Model != "claude-501-model" {
			t.Fatalf("501 reply lost or got wrong model: %+v", s.replies)
		}
	})

	t.Run("unidentified peers are never merged", func(t *testing.T) {
		s := &sink{}
		a := newAdapter(s, nil)
		anon1 := proxy.Peer{PID: 2001, Executable: desktop}
		anon2 := proxy.Peer{PID: 2002, Executable: desktop}
		sendPeer(t, a, claudefake.SendAction(weatherTurn), anon1)
		streamPeer(a, claudefake.Stream(claudefake.Timeline(weatherTurn), false), anon2)
		if len(s.prompts) != 1 || len(s.replies) != 0 {
			t.Fatalf("unidentified peers merged across requests: prompts=%d replies=%d", len(s.prompts), len(s.replies))
		}
		if len(s.unrecorded) == 0 {
			t.Fatal("unidentified peer traffic was silently dropped without proxy.chat_unrecorded")
		}
	})
}

// Regression tests for NP-02: cumulative decoded stream bytes, per-turn text/reasoning/tool/group/block
// state, aggregate adapter byte budget, and prompt-independent turn expiry.
func TestTimelineStateIsBounded(t *testing.T) {
	p501 := proxy.Peer{UID: "501", PID: 1001, Executable: desktop}

	t.Run("per-turn delta flood clears state and emits unrecorded", func(t *testing.T) {
		s := &sink{}
		a := newAdapter(s, nil)
		sendPeer(t, a, claudefake.SendAction(weatherTurn), p501)

		open := wiretest.Msg{}.Msg(1, wiretest.Msg{}.Msg(1, wiretest.Msg{}.
			Msg(3, wiretest.Msg{}.Text(1, weatherTurn.ReplyID).Text(2, weatherTurn.Conversation).Varint(3, 2)).
			Msg(4, wiretest.Msg{}.Text(1, "grp-1").Text(2, weatherTurn.ReplyID)).
			Msg(5, wiretest.Msg{}.Text(1, "blk-1").Text(2, "grp-1").Msg(10, wiretest.Msg{}.Varint(1, 2)))))
		chunk64K := strings.Repeat("x", 64<<10)
		deltaMsg := wiretest.Msg{}.Msg(1, wiretest.Msg{}.Msg(2, wiretest.Msg{}.Text(1, "blk-1").Text(2, chunk64K)))
		frames := make([][]byte, 0, 513)
		frames = append(frames, open)
		for range 512 { // 32 MiB across individually valid 64 KiB frames
			frames = append(frames, deltaMsg)
		}
		streamPeer(a, claudefake.Stream(frames, false), p501)

		a.mu.Lock()
		retained := a.totalBytes
		blocks := len(a.blocks)
		groups := len(a.groups)
		a.mu.Unlock()
		if retained != 0 || blocks != 0 || groups != 0 {
			t.Fatalf("overflowed turn retained state: bytes=%d blocks=%d groups=%d", retained, blocks, groups)
		}
		if len(s.replies) != 0 {
			t.Fatalf("overflowed turn emitted a reply: %+v", s.replies)
		}
		if len(s.unrecorded) != 1 || s.unrecorded[0] != "claude_desktop:unreadable" {
			t.Fatalf("unrecorded = %v, want [claude_desktop:unreadable]", s.unrecorded)
		}
	})

	t.Run("unbounded groups and blocks per turn trigger overflow", func(t *testing.T) {
		s := &sink{}
		a := newAdapter(s, nil)
		sendPeer(t, a, claudefake.SendAction(weatherTurn), p501)

		snap := wiretest.Msg{}.Msg(3, wiretest.Msg{}.Text(1, weatherTurn.ReplyID).Text(2, weatherTurn.Conversation).Varint(3, 2))
		for i := 0; i <= maxTurnGroups+1; i++ {
			snap = snap.Msg(4, wiretest.Msg{}.Text(1, "grp-"+itoa(i)).Text(2, weatherTurn.ReplyID))
		}
		msg := wiretest.Msg{}.Msg(1, wiretest.Msg{}.Msg(1, snap))
		streamPeer(a, claudefake.Stream([][]byte{msg}, false), p501)
		if len(s.unrecorded) != 1 {
			t.Fatalf("group overflow unrecorded = %v, want 1", s.unrecorded)
		}
		a.mu.Lock()
		retained := a.totalBytes
		a.mu.Unlock()
		if retained != 0 {
			t.Fatalf("group overflow retained %d bytes", retained)
		}

		// Now test block count overflow on a fresh turn.
		s2 := &sink{}
		a2 := newAdapter(s2, nil)
		sendPeer(t, a2, claudefake.SendAction(weatherTurn), p501)
		snap2 := wiretest.Msg{}.
			Msg(3, wiretest.Msg{}.Text(1, weatherTurn.ReplyID).Text(2, weatherTurn.Conversation).Varint(3, 2)).
			Msg(4, wiretest.Msg{}.Text(1, "grp-1").Text(2, weatherTurn.ReplyID))
		for i := 0; i <= maxTurnBlocks+1; i++ {
			snap2 = snap2.Msg(5, wiretest.Msg{}.Text(1, "blk-"+itoa(i)).Text(2, "grp-1").Text(9, "a"))
		}
		streamPeer(a2, claudefake.Stream([][]byte{wiretest.Msg{}.Msg(1, wiretest.Msg{}.Msg(1, snap2))}, false), p501)
		if len(s2.unrecorded) != 1 {
			t.Fatalf("block overflow unrecorded = %v, want 1", s2.unrecorded)
		}
	})

	t.Run("per-owner byte budget prevents cross-account eviction", func(t *testing.T) {
		s := &sink{}
		a := newAdapter(s, nil)
		p502 := proxy.Peer{UID: "502", PID: 1002, Executable: desktop}

		// Account 501 starts a pending turn with some retained content.
		sendPeer(t, a, claudefake.SendAction(weatherTurn), p501)
		open501 := wiretest.Msg{}.Msg(1, wiretest.Msg{}.Msg(1, wiretest.Msg{}.
			Msg(3, wiretest.Msg{}.Text(1, weatherTurn.ReplyID).Text(2, weatherTurn.Conversation).Varint(3, 2)).
			Msg(4, wiretest.Msg{}.Text(1, "g-501").Text(2, weatherTurn.ReplyID)).
			Msg(5, wiretest.Msg{}.Text(1, "b-501").Text(2, "g-501").Text(9, "hello ").Msg(10, wiretest.Msg{}.Varint(1, 2)))))
		streamPeer(a, claudefake.Stream([][]byte{open501}, false), p501)

		// Account 502 floods up past maxOwnerBytes (and several accounts flood up past maxTotalBytes).
		payload := strings.Repeat("y", 3<<20) // 3 MiB per turn (< 4 MiB maxTurnBytes)
		for acct := 502; acct <= 506; acct++ {
			peer := proxy.Peer{UID: itoa(acct), PID: acct, Executable: desktop}
			for i := 0; i < 4; i++ {
				turn := weatherTurn
				turn.PromptID = "p-" + itoa(acct) + "-" + itoa(i)
				turn.ReplyID = "r-" + itoa(acct) + "-" + itoa(i)
				sendPeer(t, a, claudefake.SendAction(turn), peer)
				msg := wiretest.Msg{}.Msg(1, wiretest.Msg{}.Msg(1, wiretest.Msg{}.
					Msg(3, wiretest.Msg{}.Text(1, turn.ReplyID).Text(2, turn.Conversation).Varint(3, 2)).
					Msg(4, wiretest.Msg{}.Text(1, "g-"+turn.ReplyID).Text(2, turn.ReplyID)).
					Msg(5, wiretest.Msg{}.Text(1, "b-"+turn.ReplyID).Text(2, "g-"+turn.ReplyID).Text(9, payload).Msg(10, wiretest.Msg{}.Varint(1, 2)))))
				streamPeer(a, claudefake.Stream([][]byte{msg}, false), peer)
				a.mu.Lock()
				gotTotal := a.totalBytes
				gotOwner := a.ownerBytes[ownerOf(&proxy.Exchange{Host: "claude.ai", Peer: peer}, Source("claude.ai", peer))]
				a.mu.Unlock()
				if gotTotal > maxTotalBytes {
					t.Fatalf("totalBytes=%d exceeded maxTotalBytes=%d", gotTotal, maxTotalBytes)
				}
				if gotOwner > maxOwnerBytes {
					t.Fatalf("ownerBytes=%d exceeded maxOwnerBytes=%d", gotOwner, maxOwnerBytes)
				}
			}
		}
		if len(s.unrecorded) == 0 {
			t.Fatal("evicting/overflowing turns under byte budget did not emit proxy.chat_unrecorded")
		}

		// Account 501's pending turn must still be intact and complete cleanly.
		done501 := wiretest.Msg{}.Msg(1, wiretest.Msg{}.Msg(1, wiretest.Msg{}.
			Msg(3, wiretest.Msg{}.Text(1, weatherTurn.ReplyID).Text(2, weatherTurn.Conversation).Varint(3, 2).Varint(7, 1)).
			Msg(5, wiretest.Msg{}.Text(1, "b-501").Text(2, "g-501").Text(9, "hello world").Msg(10, wiretest.Msg{}.Varint(1, 2)))))
		streamPeer(a, claudefake.Stream([][]byte{done501}, false), p501)
		if len(s.replies) != 1 || s.replies[0].Text != "hello world" {
			t.Fatalf("account 501 turn was evicted by other accounts: replies=%+v", s.replies)
		}
		_ = p502
	})

	t.Run("mid-snapshot eviction marks turn done and emits no empty reply", func(t *testing.T) {
		s := &sink{}
		a := newAdapter(s, nil)
		// Fill p501's owner budget with 3 turns × 3 MiB (maxOwnerBytes = 8 MiB): turn 0 (3 MiB),
		// turn 1 (3 MiB), then a single snapshot carrying turn 0 marked complete AND turn 2 (3 MiB)
		// whose block evicts turn 0 mid-snapshot.
		t0, t1, t2 := weatherTurn, weatherTurn, weatherTurn
		t0.PromptID, t0.ReplyID = "p0", "r0"
		t1.PromptID, t1.ReplyID = "p1", "r1"
		t2.PromptID, t2.ReplyID = "p2", "r2"
		sendPeer(t, a, claudefake.SendAction(t0), p501)
		sendPeer(t, a, claudefake.SendAction(t1), p501)
		sendPeer(t, a, claudefake.SendAction(t2), p501)

		payload := strings.Repeat("a", 3<<20)
		fill := func(rID, gID, bID string) []byte {
			return wiretest.Msg{}.Msg(1, wiretest.Msg{}.Msg(1, wiretest.Msg{}.
				Msg(3, wiretest.Msg{}.Text(1, rID).Text(2, weatherTurn.Conversation).Varint(3, 2)).
				Msg(4, wiretest.Msg{}.Text(1, gID).Text(2, rID)).
				Msg(5, wiretest.Msg{}.Text(1, bID).Text(2, gID).Text(9, payload).Msg(10, wiretest.Msg{}.Varint(1, 2)))))
		}
		streamPeer(a, claudefake.Stream([][]byte{fill("r0", "g0", "b0"), fill("r1", "g1", "b1")}, false), p501)

		// Snapshot contains r0 (complete=1) and r2 (new 3 MiB block -> evicts r0 before completion check).
		snap := wiretest.Msg{}.Msg(1, wiretest.Msg{}.Msg(1, wiretest.Msg{}.
			Msg(3, wiretest.Msg{}.Text(1, "r0").Text(2, weatherTurn.Conversation).Varint(3, 2).Varint(7, 1)).
			Msg(3, wiretest.Msg{}.Text(1, "r2").Text(2, weatherTurn.Conversation).Varint(3, 2)).
			Msg(4, wiretest.Msg{}.Text(1, "g2").Text(2, "r2")).
			Msg(5, wiretest.Msg{}.Text(1, "b2").Text(2, "g2").Text(9, payload).Msg(10, wiretest.Msg{}.Varint(1, 2)))))
		streamPeer(a, claudefake.Stream([][]byte{snap}, false), p501)

		if len(s.replies) != 0 {
			t.Fatalf("evicted turn emitted an empty reply mid-snapshot: %+v", s.replies)
		}
		if len(s.unrecorded) == 0 {
			t.Fatal("evicted turn did not emit proxy.chat_unrecorded")
		}
	})

	t.Run("long-lived StreamTimeline records turns past 64 MiB cumulative traffic", func(t *testing.T) {
		s := &sink{}
		a := newAdapter(s, nil)
		x := exchange(StreamTimelinePath, http.Header{"Content-Type": {"application/connect+proto"}}, p501.Executable)
		x.Peer = p501
		f := a.Open(x)
		f.Response(&http.Response{StatusCode: http.StatusOK, Header: http.Header{}})

		// Stream 22 completed turns of 3 MiB each (66 MiB > 64 MiB) over ONE open StreamTimeline.
		body := strings.Repeat("m", 3<<20)
		for i := 0; i < 22; i++ {
			turn := weatherTurn
			turn.PromptID = "lp-" + itoa(i)
			turn.ReplyID = "lr-" + itoa(i)
			sendPeer(t, a, claudefake.SendAction(turn), p501)
			snap := wiretest.Msg{}.Msg(1, wiretest.Msg{}.Msg(1, wiretest.Msg{}.
				Msg(3, wiretest.Msg{}.Text(1, turn.ReplyID).Text(2, turn.Conversation).Varint(3, 2).Varint(7, 1)).
				Msg(4, wiretest.Msg{}.Text(1, "lg-"+itoa(i)).Text(2, turn.ReplyID)).
				Msg(5, wiretest.Msg{}.Text(1, "lb-"+itoa(i)).Text(2, "lg-"+itoa(i)).Text(9, body).Msg(10, wiretest.Msg{}.Varint(1, 2)))))
			f.ResponseBody(wiretest.Envelope(snap, false, false))
		}
		f.Close(nil)
		if len(s.replies) != 22 {
			t.Fatalf("long-lived StreamTimeline recorded %d replies, want 22", len(s.replies))
		}
		if len(s.unrecorded) != 0 {
			t.Fatalf("unexpected unrecorded events on long-lived stream: %v", s.unrecorded)
		}
	})

	t.Run("charge does not panic or deadlock when clock passes ttl mid-message", func(t *testing.T) {
		s := &sink{}
		now := clock
		a := New(Config{Sink: s, Now: func() time.Time { return now }})
		sendPeer(t, a, claudefake.SendAction(weatherTurn), p501)
		// Advance clock past TTL after timeline's initial expire check would have seen it: simulate
		// a turn right at the boundary that gets charged when the budget is full.
		owner := ownerOf(&proxy.Exchange{Host: "claude.ai", Peer: p501}, Source("claude.ai", p501))
		a.mu.Lock()
		tr := a.turns[turnKey{owner, weatherTurn.ReplyID}]
		a.totalBytes = maxTotalBytes
		a.ownerBytes[owner] = maxOwnerBytes
		now = now.Add(2 * turnTTL)
		var unrec []adapter.Source
		ok := a.charge(tr, 1024, &unrec)
		a.mu.Unlock()
		if ok {
			t.Fatal("charge should have overflowed when budget was already full")
		}
		// Ensure adapter mutex is not deadlocked and subsequent sends still work.
		next := weatherTurn
		next.PromptID, next.ReplyID = "p-after", "r-after"
		if ans := sendPeer(t, a, claudefake.SendAction(next), p501); ans != nil {
			t.Fatalf("subsequent send failed: %v", ans)
		}
	})

	t.Run("finished turn releases content bytes immediately", func(t *testing.T) {
		s := &sink{}
		a := newAdapter(s, nil)
		sendPeer(t, a, claudefake.SendAction(weatherTurn), p501)
		streamPeer(a, claudefake.Stream(claudefake.Timeline(weatherTurn), false), p501)
		a.mu.Lock()
		retained := a.totalBytes
		groups, blocks := len(a.groups), len(a.blocks)
		a.mu.Unlock()
		if retained != 0 || groups != 0 || blocks != 0 {
			t.Fatalf("finished turn retained bytes=%d groups=%d blocks=%d", retained, groups, blocks)
		}
	})

	t.Run("pending turn expires automatically without future prompt traffic", func(t *testing.T) {
		s := &sink{}
		a := New(Config{Sink: s})
		a.ttl = 40 * time.Millisecond
		sendPeer(t, a, claudefake.SendAction(weatherTurn), p501)
		open := wiretest.Msg{}.Msg(1, wiretest.Msg{}.Msg(1, wiretest.Msg{}.
			Msg(3, wiretest.Msg{}.Text(1, weatherTurn.ReplyID).Text(2, weatherTurn.Conversation).Varint(3, 2)).
			Msg(4, wiretest.Msg{}.Text(1, "grp-exp").Text(2, weatherTurn.ReplyID)).
			Msg(5, wiretest.Msg{}.Text(1, "blk-exp").Text(2, "grp-exp").Text(9, strings.Repeat("z", 8192)))))
		streamPeer(a, claudefake.Stream([][]byte{open}, false), p501)

		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			a.mu.Lock()
			n, b := len(a.order), a.totalBytes
			a.mu.Unlock()
			if n == 0 && b == 0 {
				return
			}
			time.Sleep(15 * time.Millisecond)
		}
		t.Fatal("incomplete turn was not automatically expired without future prompt traffic")
	})
}

func FuzzAction(f *testing.F) {
	f.Add(claudefake.SendAction(weatherTurn))
	f.Add(claudefake.SettingsAction("conv-1", "claude-opus-5-5"))
	f.Fuzz(func(t *testing.T, body []byte) {
		send(t, newAdapter(&sink{}, nil), body, desktop)
	})
}
