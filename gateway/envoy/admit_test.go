package envoy

import (
	"bytes"
	"compress/gzip"
	"context"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"

	"github.com/asymptote-labs/agent-beacon/gateway"
	"github.com/asymptote-labs/agent-beacon/gateway/pipeline"
)

// budget is a Handler that accounts for admission: what each Admit reserved, what is still held,
// and whether to refuse.
type budget struct {
	recorder
	mu          sync.Mutex
	refuse      *gateway.Verdict
	admits      []int64
	outstanding int64
}

func (b *budget) Admit(_ context.Context, held, size int64) (func(), gateway.Verdict, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.refuse != nil {
		return nil, *b.refuse, false
	}
	n := size - held
	b.admits = append(b.admits, n)
	b.outstanding += n
	return func() {
		b.mu.Lock()
		b.outstanding -= n
		b.mu.Unlock()
	}, gateway.Verdict{}, true
}

func (b *budget) state() ([]int64, int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return slices.Clone(b.admits), b.outstanding
}

// reqBodyChunk is a chunk of a streamed request body that is not its last.
func reqBodyChunk(b string) *extprocv3.ProcessingRequest {
	return &extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_RequestBody{
		RequestBody: &extprocv3.HttpBody{Body: []byte(b), EndOfStream: false},
	}}
}

// Memory is reserved as bodies arrive, never for a length only declared: a request that arrives
// whole reserves its size, a streamed reply grows its reservation as its chunks arrive, and
// everything is released by the end of the exchange.
func TestAdmissionOnArrival(t *testing.T) {
	h := &budget{}
	req := `{"model":"m","messages":[]}`
	chunk := `{"x":"` + strings.Repeat("a", 3000) + `"}`
	exchangeWith(t, Config{}, h, []*extprocv3.ProcessingRequest{
		reqHeaders(":method", "POST", ":path", "/v1/messages", "content-length", "1234567"),
		reqBody(req),
		respHeaders(":status", "200"),
		respBody(chunk[:2000], false),
		respBody(chunk[2000:], true),
	})
	admits, outstanding := h.state()
	var reserved int64
	for _, n := range admits {
		reserved += n
	}
	if len(admits) < 2 || admits[0] != int64(len(req)) || reserved > int64(len(req)+2*len(chunk)) {
		t.Errorf("admitted %v, want the request's %d bytes, then the reply's growth up to twice its %d", admits, len(req), len(chunk))
	}
	if outstanding != 0 {
		t.Errorf("%d bytes still reserved after the exchange", outstanding)
	}
	if len(h.calls) != 2 {
		t.Errorf("analyzed %d phases, want 2", len(h.calls))
	}
}

// A body declaring 32 MiB that sends one small chunk at a time holds what it sent and the first
// chunk's room, not its declared length.
func TestDeclaredLengthIsNotReserved(t *testing.T) {
	h := &budget{}
	exchangeWith(t, Config{}, h, []*extprocv3.ProcessingRequest{
		reqHeaders(":method", "POST", ":path", "/v1/messages", "content-length", "33554432"),
		reqBodyChunk(`{"model":`),
	})
	if admits, _ := h.state(); !slices.Equal(admits, []int64{firstChunk}) {
		t.Errorf("admitted %v for a body declaring 32 MiB that sent 9 bytes, want [%d]", admits, firstChunk)
	}
}

// A body refused as it arrives is not analyzed: a refusal that allows lets the call pass, one that
// blocks is answered at once, in place of the body's answer.
func TestRefusedOnArrival(t *testing.T) {
	headers := reqHeaders(":method", "POST", ":path", "/v1/messages", "content-length", "27")
	open := &budget{refuse: &gateway.Verdict{Action: gateway.Allow}}
	got := kinds(exchangeWith(t, Config{}, open, []*extprocv3.ProcessingRequest{headers, reqBody(`{"model":"m","messages":[]}`)}))
	if !slices.Equal(got, []string{"continue", "continue"}) || len(open.calls) != 0 {
		t.Errorf("allowing refusal: answers %v, %d analyzed; want continue, continue and none", got, len(open.calls))
	}
	closed := &budget{refuse: &gateway.Verdict{Action: gateway.Block, Reason: "overloaded"}}
	got = kinds(exchangeWith(t, Config{}, closed, []*extprocv3.ProcessingRequest{headers, reqBody(`{}`)}))
	if !slices.Equal(got, []string{"continue", "immediate"}) || len(closed.calls) != 0 {
		t.Errorf("blocking refusal: answers %v, %d analyzed; want the headers passed and the body blocked", got, len(closed.calls))
	}
}

// An exchange that ends before its body arrives reserved nothing.
func TestNothingReservedForHeaders(t *testing.T) {
	h := &budget{}
	exchangeWith(t, Config{}, h, []*extprocv3.ProcessingRequest{reqHeaders(":method", "POST", ":path", "/v1/messages", "content-length", "4096")})
	if admits, outstanding := h.state(); len(admits) != 0 || outstanding != 0 {
		t.Errorf("admitted %v with %d bytes still held, want nothing", admits, outstanding)
	}
}

// metered is a pipeline's body budget under a recorder, noting the most it held after any
// admission.
type metered struct {
	recorder
	p    *pipeline.Pipeline
	mu   sync.Mutex
	peak int64
}

func (m *metered) Admit(ctx context.Context, held, size int64) (func(), gateway.Verdict, bool) {
	release, refused, ok := m.p.Admit(ctx, held, size)
	m.mu.Lock()
	m.peak = max(m.peak, m.p.Stats().BodyBytes)
	m.mu.Unlock()
	return release, refused, ok
}

// However an exchange's bodies arrive (whole, streamed with or without a declared length,
// compressed, or a request and then its reply), the pipeline's budget counts the exchange for
// what it keeps up to the whole budget and never more: every body up to max_body is analyzed on
// an idle gateway whatever the budget, the request it keeps included, and all of it is released
// when the exchange ends.
func TestExchangeHoldsItsShareOfTheBudget(t *testing.T) {
	const limit = 6 << 20
	chunks := func(body []byte, last func([]byte) *extprocv3.ProcessingRequest, more func([]byte) *extprocv3.ProcessingRequest) []*extprocv3.ProcessingRequest {
		var out []*extprocv3.ProcessingRequest
		for len(body) > 512<<10 {
			out = append(out, more(body[:512<<10]))
			body = body[512<<10:]
		}
		return append(out, last(body))
	}
	reqLast := func(b []byte) *extprocv3.ProcessingRequest { return reqBody(string(b)) }
	reqMore := func(b []byte) *extprocv3.ProcessingRequest { return reqBodyChunk(string(b)) }
	respLast := func(b []byte) *extprocv3.ProcessingRequest { return respBody(string(b), true) }
	respMore := func(b []byte) *extprocv3.ProcessingRequest { return respBody(string(b), false) }
	post := []string{":method", "POST", ":path", "/v1/messages"}
	type exchangeCase struct {
		name   string
		msgs   []*extprocv3.ProcessingRequest
		phases int
		keeps  int // the bytes the exchange keeps at once
	}

	for _, budget := range []int64{3 << 20, 64 << 20} {
		p := pipeline.New(pipeline.Config{MaxBodyBytes: budget, QueueWait: 100 * time.Millisecond})
		for _, n := range []int{1, firstChunk, firstChunk + 1, 5<<20 + 3, limit} {
			body := bytes.Repeat([]byte("a"), n)
			var zipped bytes.Buffer
			zw := gzip.NewWriter(&zipped)
			zw.Write(body)
			zw.Close()
			cases := []exchangeCase{
				{"streamed, declared", append([]*extprocv3.ProcessingRequest{reqHeaders(append(post, "content-length", strconv.Itoa(n))...)}, chunks(body, reqLast, reqMore)...), 1, n},
				{"streamed", append([]*extprocv3.ProcessingRequest{reqHeaders(post...)}, chunks(body, reqLast, reqMore)...), 1, n},
				{"gzip", []*extprocv3.ProcessingRequest{reqHeaders(append(post, "content-encoding", "gzip")...), reqBody(zipped.String())}, 1, n + zipped.Len()},
				{"request and reply", append(append(append([]*extprocv3.ProcessingRequest{reqHeaders(post...)}, chunks(body, reqLast, reqMore)...),
					respHeaders(":status", "200")), chunks(body, respLast, respMore)...), 2, 2 * n},
			}
			if n <= 3<<20 { // gRPC's default message limit is 4 MiB
				cases = append(cases, exchangeCase{"whole", []*extprocv3.ProcessingRequest{reqHeaders(post...), reqBody(string(body))}, 1, n})
			}
			for _, tc := range cases {
				m := &metered{p: p}
				exchangeWith(t, Config{MaxBody: limit}, m, tc.msgs)
				if len(m.calls) != tc.phases || len(m.unrecorded) != 0 || m.peak > budget || m.peak < min(int64(tc.keeps), budget) {
					t.Errorf("budget %d, %d bytes %s: %d of %d phases analyzed, %d unrecorded, budget held at most %d; want at least %d and at most the budget",
						budget, n, tc.name, len(m.calls), tc.phases, len(m.unrecorded), m.peak, min(int64(tc.keeps), budget))
				}
				if held := p.Stats().BodyBytes; held != 0 {
					t.Errorf("budget %d, %d bytes %s: %d held after the exchange", budget, n, tc.name, held)
				}
			}
		}
		p.Close()
	}
}

// ledger is a pipeline's body budget under a recorder, keeping what the adapter holds of it and
// what it held when it reported a call unrecorded.
type ledger struct {
	recorder
	p                  *pipeline.Pipeline
	held, atUnrecorded int64
}

func (l *ledger) Admit(ctx context.Context, held, size int64) (func(), gateway.Verdict, bool) {
	release, refused, ok := l.p.Admit(ctx, held, size)
	if !ok {
		return release, refused, ok
	}
	n := size - held
	l.mu.Lock()
	l.held += n
	l.mu.Unlock()
	return func() {
		l.mu.Lock()
		l.held -= n
		l.mu.Unlock()
		release()
	}, refused, ok
}

func (l *ledger) Unrecorded(c *gateway.Call, why gateway.Unrecorded, detail string) {
	l.mu.Lock()
	l.atUnrecorded = l.held
	l.mu.Unlock()
	l.recorder.Unrecorded(c, why, detail)
}

// A reply whose room cannot be granted while its request is held, the budget being full, is
// refused at once rather than left waiting for the other calls, and the exchange releases the
// request with it: the request was kept only for the reply. The queue wait is an hour, so a reply
// that waited hangs the test.
func TestRefusedReplyReleasesItsCall(t *testing.T) {
	ctx := context.Background()
	p := pipeline.New(pipeline.Config{MaxBodyBytes: 100, QueueWait: time.Hour})
	defer p.Close()
	l := &ledger{p: p}
	req := `{"model":"m","messages":[],"pad":"` + strings.Repeat("a", 30) + `"}`
	other, _, ok := p.Admit(ctx, 0, 100-int64(len(req)))
	if !ok {
		t.Fatal("the other call was refused on an idle gateway")
	}
	defer other()
	exchangeWith(t, Config{}, l, []*extprocv3.ProcessingRequest{
		reqHeaders(":method", "POST", ":path", "/v1/messages"),
		reqBody(req),
		respHeaders(":status", "200"),
		respBody(`{"id":"r"}`, true),
	})
	if len(l.calls) != 1 || len(l.unrecorded) != 1 || l.unrecorded[0].why != gateway.Overloaded || l.unrecorded[0].call.Phase != gateway.PhaseResponse {
		t.Fatalf("%d phases analyzed, unrecorded %+v; want the request analyzed and the reply reported overloaded", len(l.calls), l.unrecorded)
	}
	if l.atUnrecorded != 0 {
		t.Errorf("the exchange held %d bytes when its reply was refused, want its request released", l.atUnrecorded)
	}
}

// capped is a body budget that grants a call up to most bytes in all and refuses beyond.
type capped struct {
	recorder
	most int64
}

func (c *capped) Admit(_ context.Context, _, size int64) (func(), gateway.Verdict, bool) {
	if size > c.most {
		return nil, gateway.Verdict{Action: gateway.Allow}, false
	}
	return func() {}, gateway.Verdict{}, true
}

// A compressed body is inflated into memory its reservation already holds: a body of a few
// kilobytes that inflates to max_body is refused when the budget cannot hold it, before it has
// allocated anything like max_body. Inflating first and reserving after let concurrent requests of
// a few kilobytes each allocate max_body several times over and drive the gateway out of memory,
// while the shipped fail-open Envoy configuration let calls through unanalyzed.
func TestInflateIsReservedBeforeItIsAllocated(t *testing.T) {
	const limit = 32 << 20
	var zipped bytes.Buffer
	zw := gzip.NewWriter(&zipped)
	zw.Write(make([]byte, limit))
	zw.Close()

	h := &capped{most: 1 << 20}
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	exchangeWith(t, Config{MaxBody: limit}, h, []*extprocv3.ProcessingRequest{
		reqHeaders(":method", "POST", ":path", "/v1/messages", "content-encoding", "gzip"),
		reqBody(zipped.String()),
	})
	runtime.ReadMemStats(&after)

	if len(h.calls) != 0 || len(h.unrecorded) != 1 || h.unrecorded[0].why != gateway.Overloaded {
		t.Fatalf("%d calls analyzed, unrecorded %+v; want the request refused for want of memory", len(h.calls), h.unrecorded)
	}
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 8<<20 {
		t.Errorf("refused inflate allocated %d bytes; want no more than the budget's room and the exchange's own", allocated)
	}
}
