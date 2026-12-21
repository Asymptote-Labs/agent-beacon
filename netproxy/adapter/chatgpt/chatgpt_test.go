package chatgpt

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/netproxy/adapter"
	"github.com/asymptote-labs/agent-beacon/netproxy/internal/chatgptfake"
	"github.com/asymptote-labs/agent-beacon/netproxy/policy"
	"github.com/asymptote-labs/agent-beacon/netproxy/proxy"
)

const safari = "/System/Volumes/Preboot/Cryptexes/App/System/Applications/Safari.app/Contents/MacOS/Safari"

// sink records what the adapter reports.
type sink struct {
	mu         sync.Mutex
	prompts    []adapter.Prompt
	replies    []adapter.Reply
	sources    []adapter.Source
	unrecorded []string
	got        chan struct{}
}

func newSink() *sink { return &sink{got: make(chan struct{}, 64)} }

func (s *sink) Prompt(src adapter.Source, p adapter.Prompt) {
	s.mu.Lock()
	s.prompts = append(s.prompts, p)
	s.sources = append(s.sources, src)
	s.mu.Unlock()
}

func (s *sink) Reply(src adapter.Source, r adapter.Reply) {
	s.mu.Lock()
	s.replies = append(s.replies, r)
	s.mu.Unlock()
	s.got <- struct{}{}
}

func (s *sink) Unrecorded(_ adapter.Source, why string) {
	s.mu.Lock()
	s.unrecorded = append(s.unrecorded, why)
	s.mu.Unlock()
}

func (s *sink) snapshot() ([]adapter.Prompt, []adapter.Reply, []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]adapter.Prompt(nil), s.prompts...), append([]adapter.Reply(nil), s.replies...), append([]string(nil), s.unrecorded...)
}

// waitReply waits for the next reply, which a compressed stream reports from its decoder's
// goroutine.
func (s *sink) waitReply(t *testing.T) {
	t.Helper()
	select {
	case <-s.got:
	case <-time.After(5 * time.Second):
		t.Fatal("no reply reported")
	}
}

// fixture is an Adapter with a manual clock for its holds.
type fixture struct {
	a     *Adapter
	sink  *sink
	holds []func()
	next  uint64
}

func newFixture(pol policy.Policy) *fixture {
	f := &fixture{sink: newSink()}
	f.a = New(Config{Sink: f.sink, Policy: pol, After: func(_ time.Duration, fn func()) { f.holds = append(f.holds, fn) }})
	return f
}

func (f *fixture) exchange(method, path, uid, program string) *proxy.Exchange {
	f.next++
	req := httptest.NewRequest(method, "https://chatgpt.com"+path, nil)
	return &proxy.Exchange{ID: f.next, Host: "chatgpt.com", Peer: proxy.Peer{UID: uid, Executable: program}, Request: req}
}

// stream runs one streamed exchange through its flow: the request body, a 200 event stream with
// the given encoding, its body in small pieces, and its end.
func (f *fixture) stream(t *testing.T, path, uid string, reqBody []byte, encoding string, body []byte, end error) *http.Response {
	t.Helper()
	x := f.exchange(http.MethodPost, path, uid, safari)
	flow := f.a.Open(x)
	gate, ok := flow.(proxy.Gate)
	if !ok {
		t.Fatalf("%s: not a gate", path)
	}
	if answer := gate.Check(reqBody); answer != nil {
		return answer
	}
	h := http.Header{"Content-Type": {"text/event-stream; charset=utf-8"}}
	if encoding != "" {
		h.Set("Content-Encoding", encoding)
	}
	flow.Response(&http.Response{StatusCode: 200, Header: h})
	for len(body) > 0 {
		n := min(17, len(body))
		flow.ResponseBody(body[:n])
		body = body[n:]
	}
	flow.Close(end)
	return nil
}

func (f *fixture) snapshotGet(t *testing.T, uid string, turn chatgptfake.Turn) {
	t.Helper()
	x := f.exchange(http.MethodGet, "/backend-api/conversation/"+turn.Conversation, uid, safari)
	flow := f.a.Open(x)
	if flow == nil {
		t.Fatal("a conversation fetch is not read")
	}
	flow.Response(&http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}})
	flow.ResponseBody(chatgptfake.Snapshot(turn))
	flow.Close(nil)
}

const sendURL = "/backend-api/f/conversation"
const resumeURL = "/backend-api/f/conversation/resume"

var basic = chatgptfake.Turn{
	Conversation: "6a0b7c3e-0000-4000-8000-00000000c0a1", UserMessageID: "user-1", Prompt: "Name three cats.",
	Model: "fake-thinking", AnswerID: "answer-1", Answer: "Miso, Pepper and Biscuit.",
}

func TestATurnIsReportedPromptFirstThenReply(t *testing.T) {
	f := newFixture(nil)
	x := f.exchange(http.MethodPost, sendURL, "501", safari)
	gate := f.a.Open(x).(proxy.Gate)
	if gate.Check(chatgptfake.SendRequest(basic)) != nil {
		t.Fatal("an allowed prompt was answered")
	}
	prompts, replies, _ := f.sink.snapshot()
	if len(prompts) != 1 || len(replies) != 0 {
		t.Fatalf("before the reply: %d prompts, %d replies", len(prompts), len(replies))
	}
	if p := prompts[0]; p.Conversation != basic.Conversation || p.ID != "user-1" || p.Text != basic.Prompt || p.Model != "fake-thinking" {
		t.Fatalf("prompt %+v", p)
	}
	if src := f.sink.sources[0]; src.Harness != "chatgpt_web" || src.Provider != "openai" || src.Peer.UID != "501" {
		t.Fatalf("source %+v", src)
	}
	gate.Response(&http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}}})
	gate.ResponseBody([]byte(chatgptfake.Stream(basic)))
	gate.Close(nil)
	_, replies, unrecorded := f.sink.snapshot()
	if len(replies) != 1 || len(unrecorded) != 0 {
		t.Fatalf("%d replies, unrecorded %v", len(replies), unrecorded)
	}
	r := replies[0]
	if r.Text != basic.Answer || r.ID != "answer-1" || r.Prompt != "user-1" || r.Conversation != basic.Conversation || r.Model != "fake-model" {
		t.Fatalf("reply %+v", r)
	}
	if len(r.Tools) != 0 || len(r.Reasoning) != 0 {
		t.Fatalf("a plain answer reported tools %v or reasoning %v", r.Tools, r.Reasoning)
	}
}

// A web search and the model's thoughts are reported with the answer.
func TestASearchAndThoughtsAreReported(t *testing.T) {
	f := newFixture(nil)
	turn := basic
	turn.Search = []string{"bakery near me open now"}
	turn.Thoughts = []string{"Looking for bakeries", "Checking opening hours"}
	f.stream(t, sendURL, "501", chatgptfake.SendRequest(turn), "", []byte(chatgptfake.Stream(turn)), nil)
	_, replies, _ := f.sink.snapshot()
	if len(replies) != 1 {
		t.Fatalf("%d replies", len(replies))
	}
	r := replies[0]
	if len(r.Tools) != 1 || r.Tools[0].Name != "web_search" || r.Tools[0].ID != "call-answer-1" {
		t.Fatalf("tools %+v", r.Tools)
	}
	var in struct{ Queries []string }
	if err := json.Unmarshal([]byte(r.Tools[0].Input), &in); err != nil || len(in.Queries) != 1 || in.Queries[0] != turn.Search[0] {
		t.Fatalf("search input %q", r.Tools[0].Input)
	}
	if strings.Join(r.Reasoning, "|") != "Looking for bakeries|Checking opening hours" {
		t.Fatalf("reasoning %q", r.Reasoning)
	}
	if r.Text != turn.Answer {
		t.Fatalf("answer %q", r.Text)
	}
}

// A new conversation's request names no conversation: the prompt is reported once the stream does.
func TestANewConversationsPromptWaitsForItsID(t *testing.T) {
	f := newFixture(nil)
	turn := basic
	turn.NewConversation = true
	x := f.exchange(http.MethodPost, sendURL, "501", safari)
	gate := f.a.Open(x).(proxy.Gate)
	gate.Check(chatgptfake.SendRequest(turn))
	if prompts, _, _ := f.sink.snapshot(); len(prompts) != 0 {
		t.Fatalf("reported a prompt with no conversation: %+v", prompts)
	}
	gate.Response(&http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}}})
	gate.ResponseBody([]byte(chatgptfake.Stream(turn)))
	gate.Close(nil)
	prompts, replies, _ := f.sink.snapshot()
	if len(prompts) != 1 || prompts[0].Conversation != turn.Conversation || len(replies) != 1 || replies[0].Conversation != turn.Conversation {
		t.Fatalf("prompts %+v replies %+v", prompts, replies)
	}
}

// chatgpt.com gzips its streams and flushes after every event; the reply decodes as it streams.
func TestAGzipStreamIsRead(t *testing.T) {
	f := newFixture(nil)
	turn := basic
	turn.Search = []string{"weather today"}
	f.stream(t, sendURL, "501", chatgptfake.SendRequest(turn), "gzip", chatgptfake.Gzip(chatgptfake.Stream(turn)), nil)
	f.sink.waitReply(t)
	_, replies, unrecorded := f.sink.snapshot()
	if len(replies) != 1 || replies[0].Text != turn.Answer || len(replies[0].Tools) != 1 || len(unrecorded) != 0 {
		t.Fatalf("replies %+v, unrecorded %v", replies, unrecorded)
	}
}

// A turn handed off to a resume stream is reported once, by the resume stream, whole, whether the
// resume continues from an offset or replays the turn.
func TestAHandedOffTurnIsReportedOnceByItsResume(t *testing.T) {
	for name, offset := range map[string]int{"continued": 6, "replayed": 0} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(nil)
			turn := basic
			send, resume := chatgptfake.Handoff(turn, 6)
			if offset == 0 {
				resume = chatgptfake.Stream(turn)
			}
			f.stream(t, sendURL, "501", chatgptfake.SendRequest(turn), "", []byte(send), nil)
			if _, replies, _ := f.sink.snapshot(); len(replies) != 0 {
				t.Fatalf("the handed-off send stream reported %+v", replies)
			}
			f.stream(t, resumeURL, "501", chatgptfake.ResumeRequest(turn, offset), "", []byte(resume), nil)
			prompts, replies, _ := f.sink.snapshot()
			if len(prompts) != 1 || len(replies) != 1 || replies[0].Text != turn.Answer || replies[0].Prompt != "user-1" {
				t.Fatalf("prompts %+v replies %+v", prompts, replies)
			}
			for _, hold := range f.holds {
				hold()
			}
			if _, replies, _ := f.sink.snapshot(); len(replies) != 1 {
				t.Fatalf("after the hold: %d replies", len(replies))
			}
		})
	}
}

// The browser reads the handoff as soon as it is relayed, while the send stream decodes on a
// goroutine of its own, so the resume can be read before the handoff is, and for a new conversation
// before the send stream has read the conversation's id. It still takes the turn over.
func TestAResumeBeforeItsHandoffIsDecodedTakesTheTurnOver(t *testing.T) {
	for name, tc := range map[string]struct {
		offset  int
		newConv bool
	}{
		"continued":                  {offset: 6},
		"replayed":                   {offset: 0},
		"new conversation continued": {offset: 6, newConv: true},
		"new conversation replayed":  {offset: 0, newConv: true},
	} {
		t.Run(name, func(t *testing.T) {
			offset := tc.offset
			f := newFixture(nil)
			turn := basic
			turn.NewConversation = tc.newConv
			send, resume := chatgptfake.Handoff(turn, 6)
			if offset == 0 {
				resume = chatgptfake.Stream(turn)
			}
			x := f.exchange(http.MethodPost, sendURL, "501", safari)
			gate := f.a.Open(x).(proxy.Gate)
			gate.Check(chatgptfake.SendRequest(turn))
			gate.Response(&http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}}})

			f.stream(t, resumeURL, "501", chatgptfake.ResumeRequest(turn, offset), "", []byte(resume), nil)
			if _, replies, _ := f.sink.snapshot(); len(replies) != 0 {
				t.Fatalf("the resume reported before taking the turn over: %+v", replies)
			}
			gate.ResponseBody([]byte(send))
			gate.Close(nil)
			prompts, replies, _ := f.sink.snapshot()
			if len(prompts) != 1 || len(replies) != 1 || replies[0].Text != turn.Answer || replies[0].Prompt != "user-1" {
				t.Fatalf("prompts %+v replies %+v", prompts, replies)
			}
			for _, hold := range f.holds {
				hold()
			}
			if _, replies, _ := f.sink.snapshot(); len(replies) != 1 {
				t.Fatalf("after the hold: %d replies", len(replies))
			}
		})
	}
}

// A send stream the page cancels (a tab back from the background) is finished by the conversation
// snapshot that follows, or by the one that came just before the cancel.
func TestACutOffTurnIsFinishedBySnapshot(t *testing.T) {
	for name, snapshotFirst := range map[string]bool{"snapshot after the cancel": false, "snapshot before the cancel": true} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(nil)
			turn := basic
			events := chatgptfake.Events(turn)
			partial := strings.Join(events[:5], "")
			x := f.exchange(http.MethodPost, sendURL, "501", safari)
			gate := f.a.Open(x).(proxy.Gate)
			gate.Check(chatgptfake.SendRequest(turn))
			gate.Response(&http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}}})
			gate.ResponseBody([]byte(partial))
			if snapshotFirst {
				f.snapshotGet(t, "501", turn)
				gate.Close(proxy.ErrIncomplete)
			} else {
				gate.Close(proxy.ErrIncomplete)
				if _, replies, _ := f.sink.snapshot(); len(replies) != 0 {
					t.Fatalf("a cut-off stream reported %+v", replies)
				}
				f.snapshotGet(t, "501", turn)
			}
			_, replies, unrecorded := f.sink.snapshot()
			if len(replies) != 1 || replies[0].Text != turn.Answer || len(unrecorded) != 0 {
				t.Fatalf("replies %+v, unrecorded %v", replies, unrecorded)
			}
		})
	}
}

// A cut-off turn nothing finishes keeps its prompt and reports no reply.
func TestAnUnfinishedTurnReportsNoReply(t *testing.T) {
	f := newFixture(nil)
	events := chatgptfake.Events(basic)
	f.stream(t, sendURL, "501", chatgptfake.SendRequest(basic), "", []byte(strings.Join(events[:5], "")), proxy.ErrIncomplete)
	if len(f.holds) != 1 {
		t.Fatalf("%d holds", len(f.holds))
	}
	f.holds[0]()
	f.snapshotGet(t, "501", basic) // too late: the hold is over
	prompts, replies, _ := f.sink.snapshot()
	if len(prompts) != 1 || len(replies) != 0 {
		t.Fatalf("prompts %d, replies %+v", len(prompts), replies)
	}
}

// A resume or snapshot with nothing of this Mac's to take over reports nothing: the prompt was sent
// elsewhere. Another account's held turn is not this one's either.
func TestATurnFromElsewhereIsNotReported(t *testing.T) {
	f := newFixture(nil)
	f.stream(t, resumeURL, "501", chatgptfake.ResumeRequest(basic, 0), "", []byte(chatgptfake.Stream(basic)), nil)
	f.snapshotGet(t, "501", basic)
	if prompts, replies, _ := f.sink.snapshot(); len(prompts)+len(replies) != 0 {
		t.Fatalf("reported %+v %+v", prompts, replies)
	}

	send, resume := chatgptfake.Handoff(basic, 6)
	f.stream(t, sendURL, "501", chatgptfake.SendRequest(basic), "", []byte(send), nil)
	f.stream(t, resumeURL, "502", chatgptfake.ResumeRequest(basic, 6), "", []byte(resume), nil)
	if _, replies, _ := f.sink.snapshot(); len(replies) != 0 {
		t.Fatalf("another account's resume took the turn: %+v", replies)
	}
}

type denyAll struct{}

func (denyAll) Decide(context.Context, policy.Request) policy.Decision {
	return policy.Decision{Deny: true, Reason: "not here"}
}

// A refused prompt is answered instead of forwarded, and is still recorded.
func TestARefusedPromptIsAnsweredAndRecorded(t *testing.T) {
	f := newFixture(denyAll{})
	answer := f.stream(t, sendURL, "501", chatgptfake.SendRequest(basic), "", nil, nil)
	if answer == nil || answer.StatusCode != http.StatusForbidden {
		t.Fatalf("answer %+v", answer)
	}
	body, _ := io.ReadAll(answer.Body)
	if !bytes.Contains(body, []byte("not here")) {
		t.Fatalf("answer body %s", body)
	}
	if prompts, replies, _ := f.sink.snapshot(); len(prompts) != 1 || len(replies) != 0 {
		t.Fatalf("prompts %d replies %d", len(prompts), len(replies))
	}
}

func TestImagePromptsGoThroughPolicyWithOnlyTheirCaption(t *testing.T) {
	for _, caption := range []string{"", "What is in this picture?"} {
		f := newFixture(denyAll{})
		turn := basic
		turn.Image, turn.Prompt = true, caption
		answer := f.stream(t, sendURL, "501", chatgptfake.SendRequest(turn), "", nil, nil)
		if answer == nil || answer.StatusCode != http.StatusForbidden {
			t.Fatalf("caption %q: answer %+v", caption, answer)
		}
		prompts, replies, un := f.sink.snapshot()
		if len(prompts) != 1 || prompts[0].Text != caption || len(replies) != 0 || len(un) != 0 {
			t.Fatalf("caption %q: prompts %+v replies %+v unrecorded %v", caption, prompts, replies, un)
		}
	}
}

func TestNoPromptWithoutUserTextOrImage(t *testing.T) {
	for _, req := range []string{
		`{"messages":[{"role":"user","id":"empty","content":{"parts":[""]}}]}`,
		`{"messages":[{"role":"user","content":{"parts":[{"content_type":"image_asset_pointer"}]}}]}`,
		`{"messages":[{"role":"assistant","content":{"parts":[{"content_type":"image_asset_pointer","asset_pointer":"file-service://fake"}]}}]}`,
	} {
		f := newFixture(nil)
		f.stream(t, sendURL, "501", []byte(req), "", []byte(chatgptfake.Stream(basic)), nil)
		if prompts, replies, _ := f.sink.snapshot(); len(prompts)+len(replies) != 0 {
			t.Fatalf("%s: prompts %+v replies %+v", req, prompts, replies)
		}
	}
}

func TestUnreadableTrafficIsReportedUnrecorded(t *testing.T) {
	f := newFixture(nil)
	f.a.Open(f.exchange(http.MethodPost, sendURL, "501", safari)).(proxy.Gate).Check([]byte("{not json"))
	f.stream(t, sendURL, "501", chatgptfake.SendRequest(basic), "compress", []byte("whatever"), nil)
	f.stream(t, sendURL, "501", chatgptfake.SendRequest(basic), "gzip", []byte("not gzip"), nil)
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, _, un := f.sink.snapshot(); len(un) == 3 || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	_, replies, un := f.sink.snapshot()
	want := []string{adapter.WhyUnreadable, adapter.WhyUnsupportedEncoding, adapter.WhyUnreadable}
	if strings.Join(un, ",") != strings.Join(want, ",") || len(replies) != 0 {
		t.Fatalf("unrecorded %v, want %v; replies %d", un, want, len(replies))
	}
}

func TestOnlyChatCallsAreRead(t *testing.T) {
	f := newFixture(nil)
	for _, c := range []struct{ method, path string }{
		{http.MethodPost, "/backend-api/f/conversation/prepare"},
		{http.MethodPost, "/backend-api/sentinel/chat-requirements/prepare"},
		{http.MethodGet, "/backend-api/f/conversation"},
		{http.MethodGet, "/backend-api/conversation/not-an-id"},
		{http.MethodPost, "/ces/v1/rgstr"},
	} {
		if f.a.Open(f.exchange(c.method, c.path, "501", safari)) != nil {
			t.Errorf("%s %s is read", c.method, c.path)
		}
	}
	for _, c := range []struct{ method, path string }{
		{http.MethodPost, "/backend-api/conversation"},
		{http.MethodPost, "/backend-anon/f/conversation"},
		{http.MethodPost, "/backend-api/conversation/resume"},
		{http.MethodGet, "/backend-api/conversation/6A0B7C3E-0000-4000-8000-00000000C0A1"},
	} {
		if f.a.Open(f.exchange(c.method, c.path, "501", safari)) == nil {
			t.Errorf("%s %s is not read", c.method, c.path)
		}
	}
}

func TestTheDesktopAppIsNamedApart(t *testing.T) {
	// The desktop app's chat is chatgpt.com in a web view, fetched by Chromium's network service, a
	// helper inside the app's framework.
	for program, want := range map[string]string{
		"/Applications/ChatGPT.app/Contents/Frameworks/Codex Framework.framework/Versions/152.0.7977.83/Helpers/Codex (Service).app/Contents/MacOS/Codex (Service)": "chatgpt_desktop",
		"/Applications/ChatGPT.app/Contents/MacOS/ChatGPT": "chatgpt_desktop",
		safari: "chatgpt_web",
		// ChatGPT Atlas is a browser: chatgpt.com in it is the site.
		"/Applications/ChatGPT Atlas.app/Contents/MacOS/ChatGPT Atlas": "chatgpt_web",
	} {
		if s := Source("chatgpt.com", proxy.Peer{Executable: program}); s.Harness != want {
			t.Errorf("%s: harness %s, want %s", program, s.Harness, want)
		}
	}
}

// A stream that is not an event stream, or an error answer, records the prompt and no reply.
func TestAnErrorAnswerReportsNoReply(t *testing.T) {
	f := newFixture(nil)
	x := f.exchange(http.MethodPost, sendURL, "501", safari)
	gate := f.a.Open(x).(proxy.Gate)
	gate.Check(chatgptfake.SendRequest(basic))
	gate.Response(&http.Response{StatusCode: http.StatusTooManyRequests, Header: http.Header{"Content-Type": {"application/json"}}})
	gate.ResponseBody([]byte(`{"detail":"slow down"}`))
	gate.Close(nil)
	for _, h := range f.holds {
		h()
	}
	if prompts, replies, _ := f.sink.snapshot(); len(prompts) != 1 || len(replies) != 0 {
		t.Fatalf("prompts %d replies %+v", len(prompts), replies)
	}
	if errors.Is(nil, io.EOF) {
		t.Fatal("unreachable")
	}
}

// A send request too large for the gate is read from its pieces when the reply starts.
func TestARequestTooLargeForTheGateIsReadFromItsPieces(t *testing.T) {
	f := newFixture(nil)
	flow := f.a.Open(f.exchange(http.MethodPost, sendURL, "501", safari))
	req := chatgptfake.SendRequest(basic)
	for len(req) > 0 {
		n := min(100, len(req))
		flow.RequestBody(req[:n])
		req = req[n:]
	}
	flow.Response(&http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}}})
	flow.ResponseBody([]byte(chatgptfake.Stream(basic)))
	flow.Close(nil)
	prompts, replies, _ := f.sink.snapshot()
	if len(prompts) != 1 || len(replies) != 1 || replies[0].Text != basic.Answer {
		t.Fatalf("prompts %+v replies %+v", prompts, replies)
	}
}

func TestUnidentifiedPeersDoNotShareHandoffOrSnapshot(t *testing.T) {
	f := newFixture(nil)
	sendBody, resumeBody := chatgptfake.Handoff(basic, 3)
	// Unidentified send hands off; another unidentified resume or snapshot must not adopt it, and
	// both the unparked handoff and unidentified resume report proxy.chat_unrecorded.
	f.stream(t, sendURL, "", chatgptfake.SendRequest(basic), "gzip", chatgptfake.Gzip(sendBody), nil)
	f.stream(t, resumeURL, "", chatgptfake.ResumeRequest(basic, 3), "gzip", chatgptfake.Gzip(resumeBody), nil)
	f.snapshotGet(t, "", basic)
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, _, un := f.sink.snapshot(); len(un) >= 2 || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	prompts, replies, un := f.sink.snapshot()
	if len(prompts) != 1 || len(replies) != 0 {
		t.Fatalf("unidentified peers shared handoff/snapshot state: prompts=%d replies=%d", len(prompts), len(replies))
	}
	if len(un) < 2 {
		t.Fatalf("unidentified handoff/resume should emit proxy.chat_unrecorded, got %v", un)
	}
}
