package perplexity

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/andybalholm/brotli"

	"github.com/asymptote-labs/agent-beacon/netproxy/adapter"
	"github.com/asymptote-labs/agent-beacon/netproxy/internal/perplexityfake"
	"github.com/asymptote-labs/agent-beacon/netproxy/policy"
	"github.com/asymptote-labs/agent-beacon/netproxy/proxy"
)

type sink struct {
	mu         sync.Mutex
	prompts    []adapter.Prompt
	replies    []adapter.Reply
	unrecorded []string
	order      []string
	got        chan struct{}
}

func newSink() *sink { return &sink{got: make(chan struct{}, 16)} }

func (s *sink) Prompt(_ adapter.Source, p adapter.Prompt) {
	s.mu.Lock()
	s.prompts = append(s.prompts, p)
	s.order = append(s.order, "prompt")
	s.mu.Unlock()
}
func (s *sink) Reply(_ adapter.Source, r adapter.Reply) {
	s.mu.Lock()
	s.replies = append(s.replies, r)
	s.order = append(s.order, "reply")
	s.mu.Unlock()
	s.got <- struct{}{}
}
func (s *sink) Unrecorded(_ adapter.Source, why string) {
	s.mu.Lock()
	s.unrecorded = append(s.unrecorded, why)
	s.mu.Unlock()
}

var tidesTurn = perplexityfake.Turn{
	Thread: "thread-1", AnswerID: "answer-1", FrontendID: "front-1",
	Question: "What makes the tides?", Model: "turbo", Answered: "fake-model",
	Queries: []string{"what causes tides", "moon gravity tides"},
	Answer:  "Mostly the Moon's gravity, with help from the Sun.",
}

func run(t *testing.T, a *Adapter, req []byte, contentType, encoding string, body []byte) *http.Response {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "https://"+Host+AskPath+"?version=2.18", nil)
	x := &proxy.Exchange{ID: 7, Host: Host, Peer: proxy.Peer{UID: "501", Executable: "/Applications/Safari.app/Contents/MacOS/Safari"}, Request: r}
	flow := a.Open(x)
	gate, ok := flow.(proxy.Gate)
	if !ok {
		t.Fatal("the ask call is not a gate")
	}
	if answer := gate.Check(req); answer != nil {
		return answer
	}
	h := http.Header{"Content-Type": {contentType}}
	if encoding != "" {
		h.Set("Content-Encoding", encoding)
	}
	flow.Response(&http.Response{StatusCode: 200, Header: h})
	for len(body) > 0 {
		n := min(17, len(body))
		flow.ResponseBody(body[:n])
		body = body[n:]
	}
	flow.Close(nil)
	return nil
}

func waitReply(t *testing.T, s *sink) {
	t.Helper()
	select {
	case <-s.got:
	case <-time.After(5 * time.Second):
		t.Fatal("no reply")
	}
}

// A question is recorded with its thread, then its answer and the queries Perplexity searched; none
// of the thread's capability token, ids, location, history or attachments reach either.
func TestAQuestionAndItsAnswerAreRecorded(t *testing.T) {
	s := newSink()
	a := New(Config{Sink: s})
	run(t, a, perplexityfake.Request(tidesTurn), "text/event-stream; charset=utf-8", "", []byte(perplexityfake.Stream(tidesTurn)))
	if len(s.prompts) != 1 || len(s.replies) != 1 || len(s.unrecorded) != 0 || strings.Join(s.order, ",") != "prompt,reply" {
		t.Fatalf("prompts %d replies %d unrecorded %v order %v", len(s.prompts), len(s.replies), s.unrecorded, s.order)
	}
	p, r := s.prompts[0], s.replies[0]
	if p.Text != tidesTurn.Question || p.Conversation != "thread-1" || p.ID != "answer-1" || p.Model != "turbo" {
		t.Fatalf("prompt %+v", p)
	}
	if r.Text != tidesTurn.Answer || r.Conversation != "thread-1" || r.Prompt != "answer-1" || r.ID != "answer-1" || r.Model != "fake-model" {
		t.Fatalf("reply %+v", r)
	}
	if len(r.Tools) != 1 || r.Tools[0].Name != "web_search" || r.Tools[0].ID != "answer-1:search" ||
		r.Tools[0].Input != `{"queries":["what causes tides","moon gravity tides"]}` {
		t.Fatalf("tools %+v", r.Tools)
	}
	if b, _ := json.Marshal([]any{p, r}); bytes.Contains(b, []byte(perplexityfake.Never)) {
		t.Fatalf("something that must never be recorded was read: %s", b)
	}
}

// A brotli answer, as a browser may be sent, reads the same.
func TestABrotliAnswerIsRead(t *testing.T) {
	s := newSink()
	a := New(Config{Sink: s})
	var buf bytes.Buffer
	bw := brotli.NewWriter(&buf)
	bw.Write([]byte(perplexityfake.Stream(tidesTurn)))
	bw.Close()
	run(t, a, perplexityfake.Request(tidesTurn), "text/event-stream", "br", buf.Bytes())
	waitReply(t, s)
	if s.replies[0].Text != tidesTurn.Answer {
		t.Fatalf("reply %+v", s.replies[0])
	}
}

// An answer is reported only when the stream says it is finished; a stream cut short leaves the
// question recorded and no answer.
func TestAnUnfinishedAnswerIsNotReported(t *testing.T) {
	s := newSink()
	a := New(Config{Sink: s})
	stream := perplexityfake.Stream(tidesTurn)
	cut := stream[:strings.Index(stream, `"final_sse_message":true`)-200]
	cut = cut[:strings.LastIndex(cut, "\r\n\r\n")+4]
	run(t, a, perplexityfake.Request(tidesTurn), "text/event-stream", "", []byte(cut))
	if len(s.prompts) != 1 || len(s.replies) != 0 || s.prompts[0].Conversation != "thread-1" {
		t.Fatalf("prompts %+v replies %+v", s.prompts, s.replies)
	}
}

// A stream that ends before naming its thread still records the question, under a thread that says
// it is unknown, never under the answer's id.
func TestAQuestionWhoseThreadIsNeverNamed(t *testing.T) {
	s := newSink()
	a := New(Config{Sink: s})
	run(t, a, perplexityfake.Request(tidesTurn), "text/event-stream", "", nil)
	if len(s.prompts) != 1 || s.prompts[0].Conversation != "perplexity-unknown-7" || s.prompts[0].ID != "front-1" {
		t.Fatalf("prompts %+v", s.prompts)
	}
}

type denyAll struct{}

func (denyAll) Decide(context.Context, policy.Request) policy.Decision {
	return policy.Decision{Deny: true, Reason: "no"}
}

func TestARefusedQuestionIsAnsweredAndRecorded(t *testing.T) {
	s := newSink()
	a := New(Config{Sink: s, Policy: denyAll{}})
	answer := run(t, a, perplexityfake.Request(tidesTurn), "text/event-stream", "", nil)
	if answer == nil || answer.StatusCode != http.StatusForbidden || len(s.prompts) != 1 || len(s.replies) != 0 {
		t.Fatalf("answer %+v prompts %+v", answer, s.prompts)
	}
}

func TestUnreadableTrafficIsReported(t *testing.T) {
	s := newSink()
	a := New(Config{Sink: s})
	run(t, a, []byte("{nope"), "text/event-stream", "", nil)
	run(t, a, perplexityfake.Request(tidesTurn), "text/event-stream", "compress", []byte("x"))
	run(t, a, perplexityfake.Request(tidesTurn), "text/event-stream", "br", []byte("not brotli at all, not at all"))
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		s.mu.Lock()
		n := len(s.unrecorded)
		s.mu.Unlock()
		if n >= 3 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if strings.Join(s.unrecorded, ",") != "unreadable,unsupported_encoding,unreadable" || len(s.replies) != 0 {
		t.Fatalf("unrecorded %v replies %d", s.unrecorded, len(s.replies))
	}
}

func TestOnlyTheAskCallIsRead(t *testing.T) {
	a := New(Config{Sink: newSink()})
	for _, c := range []struct{ method, path string }{
		{http.MethodGet, AskPath}, {http.MethodPost, AskPath + "/reconnect/abc"},
		{http.MethodGet, "/rest/sse/recent_thread_updates"}, {http.MethodPost, "/rest/thread/abc"},
	} {
		x := &proxy.Exchange{Host: Host, Request: httptest.NewRequest(c.method, "https://"+Host+c.path, nil)}
		if a.Open(x) != nil {
			t.Errorf("%s %s is read", c.method, c.path)
		}
	}
}

func TestApplyPatch(t *testing.T) {
	var doc any = map[string]any{"a": []any{1.0, 3.0}, "b/c": map[string]any{}}
	for _, p := range []patch{
		{op: "add", path: "/a/1", value: 2.0},
		{op: "add", path: "/a/-", value: 4.0},
		{op: "remove", path: "/a/0"},
		{op: "add", path: "/b~1c/~0d", value: 2.0},
		{op: "replace", path: "/missing/x", value: 1.0},
		{op: "add", path: "/a/9", value: 1.0},
		{op: "move", path: "/a/0"},
	} {
		doc = applyPatch(doc, p)
	}
	want := map[string]any{"a": []any{2.0, 3.0, 4.0}, "b/c": map[string]any{"~d": 2.0}}
	if !reflect.DeepEqual(doc, want) {
		t.Fatalf("%v", doc)
	}
	if got := applyPatch(map[string]any{"a": 1.0}, patch{op: "replace", path: "", value: map[string]any{"b": 2.0}}); !reflect.DeepEqual(got, map[string]any{"b": 2.0}) {
		t.Fatalf("whole replace %v", got)
	}
	var arr any = []any{1.0}
	if got := applyPatch(arr, patch{op: "add", path: "/0", value: 0.0}); !reflect.DeepEqual(got, []any{0.0, 1.0}) {
		t.Fatalf("root array %v", got)
	}
}

// The browser extension's Perplexity fixtures, recorded from the live site and sanitized, read here
// as the extension reads them: the same question, thread, answer and search queries.
func TestTheExtensionsFixturesReadTheSame(t *testing.T) {
	dir := filepath.Join("..", "..", "..", "browser-extension", "fixtures", "perplexity")
	if _, err := os.Stat(dir); err != nil {
		t.Skip("the browser extension's fixtures are not here")
	}
	cases := []struct {
		name, question, thread, answerStart string
		answerUnits                         int
		queries                             []string
	}{
		{"auto", "What causes ocean tides?", "00000000-0000-4000-8000-000000000002", "Ocean tides are caused mainly by the Moon's gravity, with a ", 1804, []string{"What causes ocean tides?"}},
		{"followup-2", "How strong are tides during a full moon?", "", "Tides around a full moon are stronger than average, but only", 1182, []string{"spring tides full moon how much higher tidal range percent"}},
	}
	thread1 := ""
	for _, c := range []string{"followup-1"} {
		s := newSink()
		req, _ := os.ReadFile(filepath.Join(dir, c+".request.json"))
		body, _ := os.ReadFile(filepath.Join(dir, c+".sse"))
		run(t, New(Config{Sink: s}), req, "text/event-stream", "", body)
		if len(s.replies) != 1 {
			t.Fatalf("%s: replies %d", c, len(s.replies))
		}
		thread1 = s.replies[0].Conversation
	}
	cases[1].thread = thread1
	for _, c := range cases {
		s := newSink()
		req, _ := os.ReadFile(filepath.Join(dir, c.name+".request.json"))
		body, _ := os.ReadFile(filepath.Join(dir, c.name+".sse"))
		run(t, New(Config{Sink: s}), req, "text/event-stream", "", body)
		if len(s.prompts) != 1 || len(s.replies) != 1 || len(s.unrecorded) != 0 {
			t.Fatalf("%s: prompts %d replies %d unrecorded %v", c.name, len(s.prompts), len(s.replies), s.unrecorded)
		}
		p, r := s.prompts[0], s.replies[0]
		if p.Text != c.question || p.Model != "turbo" || p.Conversation != c.thread || r.Conversation != c.thread || r.Model != "turbo" {
			t.Errorf("%s: prompt %+v reply conversation %q model %q", c.name, p, r.Conversation, r.Model)
		}
		if n := len(utf16.Encode([]rune(r.Text))); n != c.answerUnits || !strings.HasPrefix(r.Text, c.answerStart) {
			t.Errorf("%s: answer of %d units: %.80q", c.name, n, r.Text)
		}
		want, _ := json.Marshal(map[string]any{"queries": c.queries})
		if len(r.Tools) != 1 || r.Tools[0].Input != string(want) {
			t.Errorf("%s: tools %+v", c.name, r.Tools)
		}
		if b, _ := json.Marshal([]any{p, r}); bytes.Contains(b, []byte("FIXTURE-READ-WRITE-TOKEN")) {
			t.Errorf("%s: the thread's token was read", c.name)
		}
	}
}

// Messages over the documents bound are not kept, and a stream over the limit is unrecorded.
func TestAnswersAreBounded(t *testing.T) {
	s := newSink()
	a := New(Config{Sink: s})
	var b strings.Builder
	for i := 0; i < maxDocuments+10; i++ {
		fmt.Fprintf(&b, "event: message\ndata: {\"context_uuid\":\"t\",\"blocks\":[{\"intended_usage\":\"u%d\",\"x_block\":{}}]}\n\n", i)
	}
	big := strings.Repeat("x", 1<<20)
	for i := 0; i <= maxStream>>20; i++ {
		b.WriteString(": " + big + "\n")
	}
	run(t, a, perplexityfake.Request(tidesTurn), "text/event-stream", "", []byte(b.String()))
	if len(s.unrecorded) != 1 || len(s.replies) != 0 {
		t.Fatalf("unrecorded %v replies %d", s.unrecorded, len(s.replies))
	}
}
