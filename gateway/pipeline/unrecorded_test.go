package pipeline

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/gateway"
	"github.com/asymptote-labs/agent-beacon/gateway/llm"
)

// gapReporter records each unrecorded call it is told of, as the events analyzer would.
type gapReporter struct{ blocker }

func (g *gapReporter) ReportUnrecorded(u *UnrecordedCall) []Record {
	return []Record{{Kind: "gap", Value: *u}}
}

func gaps(s *memSink) []UnrecordedCall {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []UnrecordedCall
	for _, r := range s.got {
		if r.Kind == "gap" {
			out = append(out, r.Value.(UnrecordedCall))
		}
	}
	return out
}

// A call refused for want of an analysis slot goes through, and is recorded as having gone through
// unrecorded, in the session its header names, without its content.
func TestUnrecordedWhenRefused(t *testing.T) {
	g := &gapReporter{blocker{entered: make(chan struct{}), release: make(chan struct{})}}
	s := &memSink{}
	p := New(Config{Analyzers: []Analyzer{g}, Routes: []Route{{Name: "s", Sink: s}}, MaxInFlight: 1, QueueWait: 10 * time.Millisecond})
	req := &llm.Request{Messages: []llm.Message{text(llm.RoleUser, "secret prompt")}}
	go p.Handle(context.Background(), call("busy", req))
	<-g.entered
	refused := call("refused", req)
	refused.Client.Identity = gateway.Identity{User: "mallory"}
	if v := p.Handle(context.Background(), refused); v.Action != gateway.Allow {
		t.Fatalf("refused call answered %v, want allow", v.Action)
	}
	g.release <- struct{}{}
	p.Close()
	got := gaps(s)
	if len(got) != 1 {
		t.Fatalf("%d unrecorded calls reported, want 1", len(got))
	}
	u := got[0]
	if u.Why != gateway.Overloaded || u.SessionID != "s1" || u.Call.ID != "refused" || u.Call.Client.Identity.User != "mallory" {
		t.Errorf("reported %+v (call %+v), want overloaded in session s1, call refused, user mallory", u, u.Call)
	}
	if u.Call.Request != nil || u.Call.Body != nil || u.Call.Client.Headers != nil {
		t.Errorf("reported call keeps content or headers: %+v", u.Call)
	}
	if st := p.Stats(); st.Unrecorded[string(gateway.Overloaded)] != 1 || st.UnrecordedUnwritten != 0 {
		t.Errorf("stats %+v, want one overloaded, none unwritten", st)
	}
}

// A body that does not decode is analyzed by nobody, and recorded as unreadable, in the session the
// call would have had; the analyzers do not run.
func TestUnrecordedWhenUndecodable(t *testing.T) {
	r, s := &recorder{}, &memSink{}
	p := New(Config{Analyzers: []Analyzer{r, &gapReporter{}}, Routes: []Route{{Name: "s", Sink: s}}})
	c := &gateway.Call{Gateway: "test", ID: "c1", Phase: gateway.PhaseResponse, Protocol: llm.OpenAIChat, Body: []byte("\x78\x9c not json"),
		Client: gateway.Client{Headers: map[string]string{"x-claude-code-session-id": "s1"}}}
	p.Handle(context.Background(), c)
	p.Close()
	got := gaps(s)
	if len(got) != 1 || got[0].Why != gateway.Unreadable || got[0].SessionID != "s1" || got[0].Detail == "" {
		t.Fatalf("reported %+v, want one unreadable call in s1 with the decoding error", got)
	}
	if len(r.turns) != 0 {
		t.Errorf("analyzers ran on an undecodable call: %d turns", len(r.turns))
	}
	if st := p.Stats(); st.Unrecorded[string(gateway.Unreadable)] != 1 || st.Failed != 1 {
		t.Errorf("stats %+v, want one unreadable, one failed", st)
	}
}

// A stream with an event that does not decode is analyzed from the events that did, and the one
// that did not is recorded as unreadable.
func TestPartlyUnreadableStream(t *testing.T) {
	// The reply is analyzed, so the reporter's analysis must not block.
	release := make(chan struct{})
	close(release)
	r, s := &recorder{}, &memSink{}
	p := New(Config{Analyzers: []Analyzer{r, &gapReporter{blocker{entered: make(chan struct{}, 1), release: release}}}, Routes: []Route{{Name: "s", Sink: s}}})
	body := "data: {\"id\":\"c\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"t\",\"function\":{\"name\":\"Bash\",\"arguments\":\"{}\"}}]}}]}\n\n" +
		"data: {\"id\":\n\ndata: [DONE]\n\n"
	p.Handle(context.Background(), &gateway.Call{Gateway: "test", ID: "c1", Phase: gateway.PhaseResponse, Protocol: llm.OpenAIChat, Body: []byte(body)})
	p.Close()
	if len(r.turns) != 1 || len(llm.ToolCalls(r.turns[0].New.Output.Parts)) != 1 {
		t.Fatalf("analyzed %d turns, want the reply with its tool call", len(r.turns))
	}
	if got := gaps(s); len(got) != 1 || got[0].Why != gateway.Unreadable || !strings.Contains(got[0].Detail, "1 stream events") {
		t.Errorf("reported %+v, want the unread event", got)
	}
	if st := p.Stats(); st.Failed != 0 {
		t.Errorf("stats %+v, want no failed call", st)
	}
}

// A stream of calls going unrecorded writes a bounded number of records; the rest are counted.
func TestUnrecordedRateLimited(t *testing.T) {
	s := &memSink{}
	p := New(Config{Analyzers: []Analyzer{&gapReporter{}}, Routes: []Route{{Name: "s", Sink: s}}})
	const n = unrecordedBurst + 500
	for range n {
		p.Unrecorded(&gateway.Call{Gateway: "test"}, gateway.Overloaded, "body budget")
	}
	p.Close()
	written := len(gaps(s))
	st := p.Stats()
	if written > unrecordedBurst+unrecordedRate || written < unrecordedBurst {
		t.Errorf("%d of %d written, want about the burst of %d", written, n, unrecordedBurst)
	}
	if st.Unrecorded[string(gateway.Overloaded)] != n || st.UnrecordedUnwritten != uint64(n-written) {
		t.Errorf("stats %+v, want %d overloaded and %d unwritten", st, n, n-written)
	}
	// A call refused before its id was read is its own session, not one shared with every other.
	g := gaps(s)
	if g[0].SessionID == g[1].SessionID || g[0].SessionID == "test:" {
		t.Errorf("calls without an id share session %q", g[0].SessionID)
	}
}

func TestTokenBucket(t *testing.T) {
	var b tokenBucket
	now := time.Unix(0, 0)
	n := 0
	for b.allow(now) {
		n++
	}
	if n != unrecordedBurst {
		t.Errorf("burst %d, want %d", n, unrecordedBurst)
	}
	now = now.Add(100 * time.Millisecond)
	n = 0
	for b.allow(now) {
		n++
	}
	if n != unrecordedRate/10 {
		t.Errorf("refilled %d in 100ms, want %d", n, unrecordedRate/10)
	}
}
