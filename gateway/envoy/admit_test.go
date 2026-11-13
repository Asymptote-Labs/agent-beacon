package envoy

import (
	"context"
	"slices"
	"strings"
	"sync"
	"testing"

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"

	"github.com/asymptote-labs/agent-beacon/gateway"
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

func (b *budget) Admit(_ context.Context, n int64) (func(), gateway.Verdict, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.refuse != nil {
		return nil, *b.refuse, false
	}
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
