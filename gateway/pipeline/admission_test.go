package pipeline

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/gateway"
)

// metered is the pipeline as an adapter sees it, noting the most its body budget held after any
// admission.
type metered struct {
	*Pipeline
	peak int64
}

func (m *metered) Admit(ctx context.Context, held, size int64) (func(), gateway.Verdict, bool) {
	release, refused, ok := m.Pipeline.Admit(ctx, held, size)
	m.peak = max(m.peak, m.bodies.inUse())
	return release, refused, ok
}

// However a callout body grows, the budget counts it for no more than the buffer it keeps and no
// more than the whole budget: a body of exactly the limit, declared or chunked, is read on an idle
// gateway whatever the budget, and the buffers it outgrew are not counted beside the one it keeps.
func TestReadBodyHoldsItsShareOfTheBudget(t *testing.T) {
	const limit = 6 << 20
	for _, budget := range []int64{3 << 20, limit, 64 << 20} {
		p := New(Config{MaxBodyBytes: budget, QueueWait: 50 * time.Millisecond})
		for _, n := range []int{0, 1, 1<<20 - 1, 1 << 20, 1<<20 + 1, 5<<20 + 3, limit} {
			for _, chunked := range []bool{false, true} {
				m := &metered{Pipeline: p}
				r := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(make([]byte, n)))
				if chunked {
					r.ContentLength = -1
				}
				var res gateway.Reservation
				body, free, err := gateway.ReadBody(r, limit, m, &res)
				if err != nil {
					t.Errorf("budget %d, %d bytes (chunked %t): %v", budget, n, chunked, err)
					res.Release()
					continue
				}
				kept := min(int64(cap(body)), budget)
				if held := p.bodies.inUse(); len(body) != n || held != kept || m.peak > kept {
					t.Errorf("budget %d, %d bytes (chunked %t): read %d into %d, budget holding %d (at most %d); want %d",
						budget, n, chunked, len(body), cap(body), held, m.peak, kept)
				}
				free()
				res.Release()
				if held := p.bodies.inUse(); held != 0 {
					t.Errorf("budget %d, %d bytes (chunked %t): %d held after Release", budget, n, chunked, held)
				}
			}
		}
		p.Close()
	}
}

// A call that holds part of the budget never waits to grow. Two bodies holding a quarter each,
// both growing to the whole budget, waited for each other while each held what the other needed,
// and every call queued behind them waited out the queue wait and went through unrecorded. The
// first growth that cannot be granted is refused at once and releases what its body held, the
// other is granted it, and a call queued behind is admitted when that body is done. The queue
// wait is an hour: a growth that waited, or a queued call left waiting, hangs the test.
func TestGrowthNeverWaits(t *testing.T) {
	ctx := context.Background()
	p := New(Config{MaxBodyBytes: 64, QueueWait: time.Hour})
	defer p.Close()
	var a, b gateway.Reservation
	defer a.Release()
	defer b.Release()
	if !a.Grow(ctx, p, 16) || !b.Grow(ctx, p, 16) {
		t.Fatal("bodies that fit were refused")
	}
	if a.Grow(ctx, p, 64) {
		t.Fatal("a body grew past what the budget had left")
	}
	if a.Held() != 0 || p.bodies.inUse() != 16 {
		t.Fatalf("refused body holding %d, budget holding %d; want its share released", a.Held(), p.bodies.inUse())
	}
	if !b.Grow(ctx, p, 64) || p.bodies.inUse() != 64 {
		t.Fatalf("the other body was not granted what the refused one released: %d held", p.bodies.inUse())
	}

	small := make(chan bool)
	go func() {
		release, _, ok := p.Admit(ctx, 0, 8)
		if ok {
			defer release()
		}
		small <- ok
	}()
	waitFor(t, p, 1)
	if !b.Grow(ctx, p, 1<<40) || p.bodies.inUse() != 64 {
		t.Errorf("a body holding the whole budget grew further: %d held", p.bodies.inUse())
	}
	b.Release()
	if !<-small {
		t.Error("the call queued behind the growing bodies was refused")
	}
}

// A growth that fits is still refused while a call waits for its first reservation: granting it
// out of turn keeps from the call at the head of the queue what it waits for. The refusal releases
// what the growing body held, and the call at the head is admitted with it.
func TestGrowthDoesNotJumpTheQueue(t *testing.T) {
	ctx := context.Background()
	p := New(Config{MaxBodyBytes: 64, QueueWait: time.Hour})
	defer p.Close()
	var held gateway.Reservation
	defer held.Release()
	if !held.Grow(ctx, p, 16) {
		t.Fatal("a body that fits was refused")
	}
	whole := make(chan bool)
	go func() {
		release, _, ok := p.Admit(ctx, 0, 64)
		if ok {
			defer release()
		}
		whole <- ok
	}()
	waitFor(t, p, 1)
	if held.Grow(ctx, p, 32) {
		t.Fatal("a growth was granted ahead of the call waiting at the head of the queue")
	}
	if !<-whole {
		t.Error("the call at the head of the queue was refused")
	}
}

// waitFor waits until n calls wait for the budget.
func waitFor(t *testing.T, p *Pipeline, n int) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); p.bodies.waiting() != n; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%d waiting, want %d", p.bodies.waiting(), n)
		}
	}
}
