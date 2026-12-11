package granola

import (
	"bytes"
	"compress/gzip"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/netproxy/adapter"
	"github.com/asymptote-labs/agent-beacon/netproxy/internal/granolafake"
	"github.com/asymptote-labs/agent-beacon/netproxy/policy"
	"github.com/asymptote-labs/agent-beacon/netproxy/proxy"
)

type sink struct {
	mu         sync.Mutex
	prompts    []adapter.Prompt
	replies    []adapter.Reply
	unrecorded []string
	got        chan struct{}
}

func newSink() *sink { return &sink{got: make(chan struct{}, 16)} }

func (s *sink) Prompt(_ adapter.Source, p adapter.Prompt) {
	s.mu.Lock()
	s.prompts = append(s.prompts, p)
	s.mu.Unlock()
}
func (s *sink) Reply(_ adapter.Source, r adapter.Reply) {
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

var meetingTurn = granolafake.Turn{
	Thread: "thread-1", AnswerID: "answer-1", Earlier: []string{"What was decided?"},
	Question: "Who owns the follow-up?", Model: "fake-model",
	DocumentID: "283bd143-0000-4000-8000-00000000d0c1", Title: "Weekly planning",
	Date: "Tuesday, December 8, 2026", Time: "3:05 PM (America/New_York)",
	Participants: "Pat Lee <pat@example.com>, \"Sam, Jr.\" <sam@example.com>",
	Reasoning:    "Looking through the action items.", Answer: "Sam owns the follow-up, due Friday.", AnswerModel: "fake-model-2",
}

func run(t *testing.T, a *Adapter, req []byte, encoding string, body []byte) *http.Response {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "https://"+Host+ChatPath, nil)
	x := &proxy.Exchange{ID: 1, Host: Host, Peer: proxy.Peer{UID: "501", Executable: "/Applications/Granola.app/Contents/Frameworks/Granola Helper.app/Contents/MacOS/Granola Helper"}, Request: r}
	flow := a.Open(x)
	gate, ok := flow.(proxy.Gate)
	if !ok {
		t.Fatal("the chat call is not a gate")
	}
	if answer := gate.Check(req); answer != nil {
		return answer
	}
	h := http.Header{"Content-Type": {"application/octet-stream"}}
	if encoding != "" {
		h.Set("Content-Encoding", encoding)
	}
	flow.Response(&http.Response{StatusCode: 200, Header: h})
	for len(body) > 0 {
		n := min(13, len(body))
		flow.ResponseBody(body[:n])
		body = body[n:]
	}
	flow.Close(nil)
	return nil
}

// A question about a meeting is recorded with the meeting's identity, and its answer once the
// stream completes; nothing else the request carries reaches either.
func TestAQuestionAboutAMeetingIsRecorded(t *testing.T) {
	s := newSink()
	a := New(Config{Sink: s})
	run(t, a, granolafake.Request(meetingTurn), "", []byte(granolafake.Stream(meetingTurn)))
	if len(s.prompts) != 1 || len(s.replies) != 1 || len(s.unrecorded) != 0 {
		t.Fatalf("prompts %d replies %d unrecorded %v", len(s.prompts), len(s.replies), s.unrecorded)
	}
	p, r := s.prompts[0], s.replies[0]
	if p.Text != meetingTurn.Question || p.Conversation != "thread-1" || p.ID != "answer-1" || p.Model != "fake-model" {
		t.Fatalf("prompt %+v", p)
	}
	m := p.Meeting
	if m == nil || m.ID != meetingTurn.DocumentID || m.Title != "Weekly planning" || m.Start != "Tuesday, December 8, 2026 3:05 PM (America/New_York)" {
		t.Fatalf("meeting %+v", m)
	}
	if strings.Join(m.Participants, "|") != "Pat Lee <pat@example.com>|Sam, Jr. <sam@example.com>" {
		t.Fatalf("participants %q", m.Participants)
	}
	if r.Text != meetingTurn.Answer || r.Model != "fake-model-2" || r.Prompt != "answer-1" || r.Meeting != m || strings.Join(r.Reasoning, "") != meetingTurn.Reasoning {
		t.Fatalf("reply %+v", r)
	}
	for _, v := range []any{p, r} {
		if strings.Contains(strings.ToLower(spew(v)), strings.ToLower(granolafake.Never)) {
			t.Fatalf("a field that must never be recorded reached %T: %s", v, spew(v))
		}
	}
}

func spew(v any) string {
	var b strings.Builder
	switch x := v.(type) {
	case adapter.Prompt:
		b.WriteString(x.Text + x.Model + x.Conversation + x.ID)
		if x.Meeting != nil {
			b.WriteString(x.Meeting.ID + x.Meeting.Title + x.Meeting.Start + strings.Join(x.Meeting.Participants, ""))
		}
	case adapter.Reply:
		b.WriteString(x.Text + x.Model + strings.Join(x.Reasoning, ""))
	}
	return b.String()
}

// The answer is reported only when the stream completes, and a gzip stream reads the same.
func TestTheAnswerWaitsForTheStreamToComplete(t *testing.T) {
	s := newSink()
	a := New(Config{Sink: s})
	stream := granolafake.Stream(meetingTurn)
	cut := stream[:strings.Index(stream, `"type":"stream_completed"`)]
	run(t, a, granolafake.Request(meetingTurn), "", []byte(cut))
	if len(s.prompts) != 1 || len(s.replies) != 0 {
		t.Fatalf("an unfinished answer was reported: %+v", s.replies)
	}
}

type denyAll struct{}

func (denyAll) Decide(context.Context, policy.Request) policy.Decision {
	return policy.Decision{Deny: true, Reason: "no"}
}

func TestARefusedQuestionIsAnsweredAndRecorded(t *testing.T) {
	s := newSink()
	a := New(Config{Sink: s, Policy: denyAll{}})
	answer := run(t, a, granolafake.Request(meetingTurn), "", nil)
	if answer == nil || answer.StatusCode != http.StatusForbidden || len(s.prompts) != 1 {
		t.Fatalf("answer %+v prompts %d", answer, len(s.prompts))
	}
}

func TestUnreadableTrafficIsReported(t *testing.T) {
	s := newSink()
	a := New(Config{Sink: s})
	run(t, a, []byte("{nope"), "", nil)
	run(t, a, granolafake.Request(meetingTurn), "compress", []byte("x"))
	run(t, a, granolafake.Request(meetingTurn), "", []byte("not json-----CHUNK_BOUNDARY-----"))
	if strings.Join(s.unrecorded, ",") != "unreadable,unsupported_encoding,unreadable" || len(s.replies) != 0 {
		t.Fatalf("unrecorded %v replies %d", s.unrecorded, len(s.replies))
	}
}

func TestOnlyTheChatCallIsRead(t *testing.T) {
	a := New(Config{Sink: newSink()})
	for _, c := range []struct{ method, path string }{
		{http.MethodPost, "/v1/sync-pull"}, {http.MethodGet, ChatPath}, {http.MethodPost, "/v1/get-document-transcript"},
	} {
		x := &proxy.Exchange{Host: Host, Request: httptest.NewRequest(c.method, "https://"+Host+c.path, nil)}
		if a.Open(x) != nil {
			t.Errorf("%s %s is read", c.method, c.path)
		}
	}
}

func TestParticipants(t *testing.T) {
	if got := participants("Pat <pat@example.com>"); len(got) != 1 || got[0] != "Pat <pat@example.com>" {
		t.Fatalf("%q", got)
	}
	if got := participants("Pat, Sam"); strings.Join(got, "|") != "Pat|Sam" {
		t.Fatalf("names only: %q", got)
	}
	many := strings.Repeat("a@example.com, ", maxParticipants+10)
	if got := participants(many); len(got) != maxParticipants {
		t.Fatalf("%d participants kept", len(got))
	}
	if participants("  ") != nil {
		t.Fatal("blank participants")
	}
}

func TestAGzipAnswerIsRead(t *testing.T) {
	s := newSink()
	a := New(Config{Sink: s})
	run(t, a, granolafake.Request(meetingTurn), "gzip", gz(granolafake.Stream(meetingTurn)))
	select {
	case <-s.got:
	case <-time.After(5 * time.Second):
		t.Fatal("no reply")
	}
	if s.replies[0].Text != meetingTurn.Answer {
		t.Fatalf("reply %+v", s.replies[0])
	}
}

func gz(s string) []byte {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	zw.Write([]byte(s))
	zw.Close()
	return buf.Bytes()
}

// A request too large for the gate (a long meeting's transcript) is forwarded without Check; the
// question is read from its pieces when the answer starts. One past maxRequest is reported unrecorded.
func TestAQuestionTooLargeForTheGateIsReadFromItsPieces(t *testing.T) {
	s := newSink()
	a := New(Config{Sink: s})
	x := &proxy.Exchange{ID: 2, Host: Host, Peer: proxy.Peer{UID: "501"}, Request: httptest.NewRequest(http.MethodPost, "https://"+Host+ChatPath, nil)}
	flow := a.Open(x)
	req := granolafake.Request(meetingTurn)
	for len(req) > 0 {
		n := min(1000, len(req))
		flow.RequestBody(req[:n])
		req = req[n:]
	}
	flow.Response(&http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/octet-stream"}}})
	flow.ResponseBody([]byte(granolafake.Stream(meetingTurn)))
	flow.Close(nil)
	if len(s.prompts) != 1 || len(s.replies) != 1 || s.prompts[0].Meeting == nil || s.replies[0].Text != meetingTurn.Answer {
		t.Fatalf("prompts %+v replies %+v", s.prompts, s.replies)
	}

	big := New(Config{Sink: s})
	x2 := &proxy.Exchange{ID: 3, Host: Host, Request: httptest.NewRequest(http.MethodPost, "https://"+Host+ChatPath, nil)}
	flow = big.Open(x2)
	chunk := make([]byte, 1<<20)
	for i := 0; i <= maxRequest>>20; i++ {
		flow.RequestBody(chunk)
	}
	flow.Response(&http.Response{StatusCode: 200, Header: http.Header{}})
	flow.Close(nil)
	if len(s.unrecorded) != 1 || s.unrecorded[0] != adapter.WhyUnreadable {
		t.Fatalf("unrecorded %v", s.unrecorded)
	}
}
