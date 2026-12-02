package pipeline

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/gateway"
	"github.com/asymptote-labs/agent-beacon/gateway/llm"
	"github.com/asymptote-labs/agent-beacon/gateway/store"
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

// A request whose resent history holds a message that does not decode is analyzed with
// everything else it adds, and the message is recorded as unreadable, once: the next request
// resending it reports nothing again and records no history again. A report the sink drops
// releases its own marks alone, so the next request resending the message reports it, and
// records nothing the first call's written records hold.
func TestPartlyUnreadableHistory(t *testing.T) {
	release := make(chan struct{})
	close(release)
	shared := store.NewMemory(1 << 16)
	run := func(routes []Route, ids ...string) []Turn {
		r := &recorder{}
		p := New(Config{Analyzers: []Analyzer{r, &gapReporter{blocker{entered: make(chan struct{}, len(ids)), release: release}}},
			Routes: routes, Store: shared, Log: slog.New(slog.DiscardHandler)})
		for _, id := range ids {
			c := call(id, undecodable(t, withCatalog(honest(3, false))))
			c.Protocol = llm.AnthropicMessages
			p.Handle(context.Background(), c)
		}
		p.Close()
		return r.turns
	}
	turns := run([]Route{{Name: "gaps", Sink: failingSink{}, Kinds: []string{"gap"}}, {Name: "rest", Sink: &memSink{}, Kinds: []string{"test.event"}}}, "c1")
	if len(turns) != 1 || len(turns[0].New.System) != 1 || len(turns[0].New.Tools) != 1 || len(turns[0].New.History) == 0 {
		t.Fatalf("analyzed %d turns, want the first with its system prompt, tool and decoded history", len(turns))
	}
	s := &memSink{}
	turns = run([]Route{{Name: "s", Sink: s}}, "c2", "c3")
	for i, tn := range turns {
		if len(tn.New.System) != 0 || len(tn.New.Tools) != 0 || len(tn.New.History) != 0 {
			t.Errorf("call %d: system %d, tools %d, history %q; want nothing recorded again", i+2, len(tn.New.System), len(tn.New.Tools), texts(tn.New.History))
		}
	}
	if got := gaps(s); len(got) != 1 || got[0].Call.ID != "c2" || got[0].Why != gateway.Unreadable || !strings.Contains(got[0].Detail, "1 messages of the history") {
		t.Errorf("reported %+v, want the undecoded history message as unreadable, once", got)
	}
}

// A caller past its allowance for unrecorded calls' records has the report of an undecodable
// history message go unwritten, and nothing else of its calls: its later calls resending the
// message try to report it again, and record nothing else again, until the allowance lets the
// report be written, once.
func TestUnreadableHistoryPastAllowance(t *testing.T) {
	release := make(chan struct{})
	close(release)
	var now atomic.Int64
	r, s := &recorder{}, &memSink{}
	p := New(Config{Analyzers: []Analyzer{r, &gapReporter{blocker{entered: make(chan struct{}, 8), release: release}}},
		Routes: []Route{{Name: "s", Sink: s}}, Log: slog.New(slog.DiscardHandler), Clock: func() time.Duration { return time.Duration(now.Load()) }})
	caller := gateway.Identity{User: "u"}
	for n := 0; p.Stats().UnrecordedUnwritten == 0; n++ {
		if n == 1<<20 {
			t.Fatal("the caller's unrecorded calls are all written")
		}
		p.Unrecorded(&gateway.Call{Gateway: "test", Client: gateway.Client{Identity: caller}}, gateway.Overloaded, "")
	}
	handle := func(id string) {
		c := call(id, undecodable(t, withCatalog(honest(3, false))))
		c.Protocol, c.Client.Identity = llm.AnthropicMessages, caller
		p.Handle(context.Background(), c)
	}
	for _, id := range []string{"c1", "c2", "c3"} {
		handle(id)
	}
	now.Store(int64(time.Hour))
	handle("c4")
	p.Close()
	if len(r.turns) != 4 || len(r.turns[0].New.System) != 1 || len(r.turns[0].New.Tools) != 1 || len(r.turns[0].New.History) == 0 {
		t.Fatalf("analyzed %d turns, want four, the first with its system prompt, tool and decoded history", len(r.turns))
	}
	for i, tn := range r.turns[1:] {
		if len(tn.New.System) != 0 || len(tn.New.Tools) != 0 || len(tn.New.History) != 0 {
			t.Errorf("call %d: system %d, tools %d, history %q; want nothing recorded again", i+2, len(tn.New.System), len(tn.New.Tools), texts(tn.New.History))
		}
	}
	var reported []string
	for _, g := range gaps(s) {
		if g.Why == gateway.Unreadable {
			reported = append(reported, g.Call.ID)
		}
	}
	if !slices.Equal(reported, []string{"c4"}) {
		t.Errorf("unreadable reports written for %q, want the one call the allowance let through", reported)
	}
	if got := p.Stats().Unrecorded[string(gateway.Unreadable)]; got != 4 {
		t.Errorf("%d unreadable calls counted, want every call that reported the message", got)
	}
}

// A reply an adapter cut at its size limit is analyzed from the events before the cut, and the
// rest is recorded as too large, in the reply's session, saying how much was recorded.
func TestTruncatedStream(t *testing.T) {
	release := make(chan struct{})
	close(release)
	r, s := &recorder{}, &memSink{}
	p := New(Config{Analyzers: []Analyzer{r, &gapReporter{blocker{entered: make(chan struct{}, 1), release: release}}}, Routes: []Route{{Name: "s", Sink: s}}})
	body := "data: {\"id\":\"c\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"t\",\"function\":{\"name\":\"Bash\",\"arguments\":\"{}\"}}]}}]}\n\n"
	c := &gateway.Call{Gateway: "test", ID: "c1", Phase: gateway.PhaseResponse, Protocol: llm.OpenAIChat, Body: []byte(body), Truncated: true}
	c.Client.Session = "s9"
	p.Handle(context.Background(), c)
	p.Close()
	if len(r.turns) != 1 || len(llm.ToolCalls(r.turns[0].New.Output.Parts)) != 1 {
		t.Fatalf("analyzed %d turns, want the reply with its tool call", len(r.turns))
	}
	want := fmt.Sprintf("first %d bytes are recorded", len(body))
	if got := gaps(s); len(got) != 1 || got[0].Why != gateway.TooLarge || got[0].SessionID != r.turns[0].SessionID || !strings.Contains(got[0].Detail, want) {
		t.Errorf("reported %+v, want too_large in the reply's session %q saying %q", got, r.turns[0].SessionID, want)
	}
}

// A stream of calls going unrecorded writes a bounded number of records; the rest are counted.
// Calls naming no caller have their floor and share the ceiling less what it keeps for named
// callers.
func TestUnrecordedRateLimited(t *testing.T) {
	s := &memSink{}
	p := New(Config{Analyzers: []Analyzer{&gapReporter{}}, Routes: []Route{{Name: "s", Sink: s}}, Clock: stopped})
	const pool = unrecordedBurst + unrecordedCeilingBurst - unnamedReserve
	const n = pool + 500
	for range n {
		p.Unrecorded(&gateway.Call{Gateway: "test"}, gateway.Overloaded, "body budget")
	}
	p.Close()
	written := len(gaps(s))
	st := p.Stats()
	if written != pool {
		t.Errorf("%d of %d written, want the pool of %d", written, n, pool)
	}
	if st.Unrecorded[string(gateway.Overloaded)] != n || st.UnrecordedUnwritten != uint64(n-written) || st.UnrecordedCeiling != uint64(n-written) {
		t.Errorf("stats %+v, want %d overloaded and %d unwritten past the ceiling", st, n, n-written)
	}
	// A call refused before its id was read is its own session, not one shared with every other.
	g := gaps(s)
	if g[0].SessionID == g[1].SessionID || g[0].SessionID == "test:" {
		t.Errorf("calls without an id share session %q", g[0].SessionID)
	}
}

// stopped is a clock that does not move: the limits refill nothing while a test runs.
func stopped() time.Duration { return 0 }

// One caller's stream of unrecorded calls uses up its own allowance, not another caller's.
func TestUnrecordedPerCaller(t *testing.T) {
	s := &memSink{}
	p := New(Config{Analyzers: []Analyzer{&gapReporter{}}, Routes: []Route{{Name: "s", Sink: s}}, Clock: stopped})
	const n = unrecordedBurst + 500
	for range n {
		p.Unrecorded(&gateway.Call{Gateway: "test", Client: gateway.Client{Identity: gateway.Identity{User: "mallory"}}}, gateway.Overloaded, "body budget")
	}
	p.Unrecorded(&gateway.Call{Gateway: "test", ID: "alice", Client: gateway.Client{Identity: gateway.Identity{User: "alice"}}}, gateway.Overloaded, "body budget")
	p.Unrecorded(&gateway.Call{Gateway: "test", ID: "addr", Client: gateway.Client{Address: "10.0.0.2"}}, gateway.TooLarge, "max_body")
	p.Close()
	var mallory int
	others := map[string]bool{}
	for _, g := range gaps(s) {
		if g.Call.Client.Identity.User == "mallory" {
			mallory++
		} else {
			others[g.Call.ID] = true
		}
	}
	if !others["alice"] || !others["addr"] {
		t.Errorf("other callers' unrecorded calls written: %v, want alice and addr", others)
	}
	if mallory != unrecordedBurst {
		t.Errorf("%d of mallory's %d written, want the burst of %d", mallory, n, unrecordedBurst)
	}
	if st := p.Stats(); st.UnrecordedUnwritten != uint64(n-mallory) || st.UnrecordedCeiling != 0 {
		t.Errorf("stats %+v, want %d unwritten, none past the ceiling", st, n-mallory)
	}
}

// The caller is callScope's: the identity, else the address; a client naming neither is no caller.
func TestUnrecordedCaller(t *testing.T) {
	s := newUnrecordedState(nil)
	key := func(c gateway.Client) uint64 { return s.caller(&c) }
	if key(gateway.Client{Identity: gateway.Identity{User: "u"}, Address: "a"}) != key(gateway.Client{Identity: gateway.Identity{User: "u"}, Address: "b"}) {
		t.Error("one identity at two addresses is two callers")
	}
	if key(gateway.Client{Address: "a"}) == key(gateway.Client{Address: "b"}) {
		t.Error("two addresses are one caller")
	}
	if key(gateway.Client{Identity: gateway.Identity{User: "ab"}}) == key(gateway.Client{Identity: gateway.Identity{User: "a", Email: "b"}}) {
		t.Error("identity fields run together")
	}
	if key(gateway.Client{Identity: gateway.Identity{User: "a"}}) == key(gateway.Client{Address: "a"}) {
		t.Error("an identity is the caller of the same address")
	}
	if !unnamed(&gateway.Client{UserAgent: "x", Session: "s"}) || unnamed(&gateway.Client{Address: "a"}) || unnamed(&gateway.Client{Identity: gateway.Identity{Key: "k"}}) {
		t.Error("a client is unnamed other than when it names neither identity nor address")
	}
}

// Calls naming no caller may be any caller's, so they are not held to one caller's allowance: a
// stream of them past one caller's burst still has others written. They have a floor of their own
// and share the ceiling less a named caller's burst that it keeps: a named caller still has its
// own allowance, and no more.
func TestUnrecordedUnnamed(t *testing.T) {
	s := newUnrecordedState(nil)
	anyone := &gateway.Client{UserAgent: "litellm"}
	n := 0
	for s.admit(anyone, 0) == unrecordedWritten {
		n++
	}
	if most := unrecordedBurst + unrecordedCeilingBurst - unnamedReserve; n <= unrecordedBurst || n > most {
		t.Fatalf("%d unnamed calls written, want more than one caller's burst of %d and at most their floor and the ceiling's rest, %d", n, unrecordedBurst, most)
	}
	if got := s.admit(anyone, 0); got != pastCeiling {
		t.Errorf("unnamed call past the pool: %d, want past the ceiling", got)
	}
	alice := &gateway.Client{Identity: gateway.Identity{User: "alice"}}
	for i := range unrecordedBurst {
		if got := s.admit(alice, 0); got != unrecordedWritten {
			t.Fatalf("named call %d after the unnamed stream: %d, want written", i, got)
		}
	}
	if got := s.admit(alice, 0); got != pastCaller {
		t.Errorf("named call past its burst: %d, want past its own allowance", got)
	}
	// What refills of the ceiling below the reserve is the named callers' first; what refills of
	// the floor is the unnamed calls'.
	const later = 10 * time.Millisecond // a token of the floor, ten of the ceiling
	if s.admit(anyone, later) != unrecordedWritten || s.admit(anyone, later) != pastCeiling {
		t.Error("an unnamed call was not written from its refilled floor alone")
	}
	if s.admit(&gateway.Client{Address: "10.0.0.2"}, later) != unrecordedWritten {
		t.Error("a refilled token of the ceiling went to an unnamed call ahead of a named caller")
	}
}

// A flood of named callers, each within its own allowance and together past the ceiling, does not
// silence the calls naming no caller: they keep being written at their floor's rate however long
// the flood lasts, and the named callers keep the ceiling's.
func TestUnrecordedUnnamedFloor(t *testing.T) {
	s := newUnrecordedState(nil)
	const (
		named  = 2 * unrecordedCeilingRate / unrecordedRate // callers enough for twice the ceiling
		length = 30 * time.Second
		window = 10 * time.Second // the flood's last seconds, long past every burst
	)
	anyone := &gateway.Client{UserAgent: "litellm"}
	callers := make([]*gateway.Client, named)
	for i := range callers {
		callers[i] = &gateway.Client{Address: fmt.Sprintf("10.0.0.%d", i+1)}
	}
	var unnamedWritten, namedWritten int
	// Every millisecond, a tenth of the named callers calls (each at its full rate), and every
	// five milliseconds a call naming none (twice the floor's rate).
	for now := time.Duration(0); now < length; now += time.Millisecond {
		ms := int(now / time.Millisecond)
		for i := ms % 10; i < named; i += 10 {
			if s.admit(callers[i], now) == unrecordedWritten && now >= length-window {
				namedWritten++
			}
		}
		if ms%5 == 0 && s.admit(anyone, now) == unrecordedWritten && now >= length-window {
			unnamedWritten++
		}
	}
	seconds := int(window / time.Second)
	if want := unrecordedRate * seconds; unnamedWritten < want-1 || unnamedWritten > want+1 {
		t.Errorf("%d calls naming no caller written in the flood's last %ds, want their floor's %d", unnamedWritten, seconds, want)
	}
	if want := unrecordedCeilingRate * seconds; namedWritten < want-1 || namedWritten > want+1 {
		t.Errorf("%d named calls written in the flood's last %ds, want the ceiling's %d", namedWritten, seconds, want)
	}
}

// All callers together are held to the ceiling, and a record the ceiling stops costs its caller
// nothing.
func TestUnrecordedCeiling(t *testing.T) {
	s := newUnrecordedState(nil)
	const callers = 5
	var written, ceiling int
	for c := range uint64(callers) {
		for range unrecordedBurst {
			switch s.allow(c+1, 0) {
			case unrecordedWritten:
				written++
			case pastCeiling:
				ceiling++
			default:
				t.Fatalf("caller %d stopped at its own allowance within its burst", c+1)
			}
		}
	}
	if written != unrecordedCeilingBurst || ceiling != callers*unrecordedBurst-unrecordedCeilingBurst {
		t.Errorf("%d written, %d past the ceiling, want %d and %d", written, ceiling, unrecordedCeilingBurst, callers*unrecordedBurst-unrecordedCeilingBurst)
	}
	last := s.callers[callers%unrecordedShards].m[callers]
	if want := float64(unrecordedCeilingBurst - (callers-1)*unrecordedBurst); last.spent != want {
		t.Errorf("the last caller spent %v, want the %v the ceiling let through", last.spent, want)
	}
	// A tenth of a second refills a tenth of the ceiling's rate.
	n := 0
	for c := uint64(100); s.allow(c, 100*time.Millisecond) == unrecordedWritten; c++ {
		n++
	}
	if n != unrecordedCeilingRate/10 {
		t.Errorf("%d written after 100ms, want %d", n, unrecordedCeilingRate/10)
	}
}

// A shard holds at most unrecordedPerShard callers. A caller leaves it only once its allowance
// has refilled: crowding it with other callers does not give a drained caller a new one.
func TestUnrecordedTable(t *testing.T) {
	s := newUnrecordedState(nil)
	inShard := func(i int) uint64 { return uint64(i) * unrecordedShards } // all in shard 0
	attacker := inShard(0)
	for range unrecordedBurst {
		s.allow(attacker, 0)
	}
	for i := 1; i < unrecordedPerShard+100; i++ {
		if got := s.allow(inShard(i), 0); got != unrecordedWritten {
			t.Fatalf("new caller %d: %d, want written", i, got)
		}
	}
	sh := &s.callers[0]
	if len(sh.m) != unrecordedPerShard {
		t.Fatalf("shard holds %d callers, want %d", len(sh.m), unrecordedPerShard)
	}
	if s.allow(attacker, 0) != pastCaller {
		t.Error("a drained caller crowded by others is allowed again")
	}
	// The 100 callers past a full shard share its overflow allowance.
	if sh.overflow.spent != 100 {
		t.Errorf("overflow spent %v, want 100", sh.overflow.spent)
	}
	// Once the one-call callers have refilled, a new caller sweeps them out and has its own.
	now := 25 * time.Millisecond
	if s.allow(inShard(unrecordedPerShard+100), now) != unrecordedWritten {
		t.Fatal("new caller refused after the shard's callers refilled")
	}
	if len(sh.m) != 2 {
		t.Errorf("shard holds %d callers after the sweep, want the attacker and the new one", len(sh.m))
	}
	if s.allow(attacker, now) != unrecordedWritten || s.allow(attacker, now) != unrecordedWritten || s.allow(attacker, now) != pastCaller {
		t.Error("the drained caller has other than the 2.5 tokens 25ms refilled")
	}

	// However many callers appear, the table stays bounded.
	for i := range uint64(200_000) {
		s.allow(i*0x9e3779b97f4a7c15, time.Second+time.Duration(i)*time.Millisecond)
	}
	total := 0
	for i := range s.callers {
		if n := len(s.callers[i].m); n > unrecordedPerShard {
			t.Errorf("shard %d holds %d callers", i, n)
		}
		total += len(s.callers[i].m)
	}
	if total > unrecordedShards*unrecordedPerShard {
		t.Errorf("table holds %d callers", total)
	}
}

func TestBucket(t *testing.T) {
	var b bucket
	n := 0
	for b.take(unrecordedRate, unrecordedBurst, 0) {
		n++
	}
	if n != unrecordedBurst {
		t.Errorf("burst %d, want %d", n, unrecordedBurst)
	}
	n = 0
	for b.take(unrecordedRate, unrecordedBurst, 100*time.Millisecond) {
		n++
	}
	if n != unrecordedRate/10 {
		t.Errorf("refilled %d in 100ms, want %d", n, unrecordedRate/10)
	}
}
