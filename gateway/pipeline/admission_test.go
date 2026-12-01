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

// A body growing past the whole budget waits only for what the other bodies hold, and is admitted
// as soon as they release it; a call queued behind it waits its turn, first come, first served,
// and is admitted once the body ahead of it is done, not held for the whole queue wait by a growth
// no release could grant.
func TestGrowingBodyKeepsTheQueueMoving(t *testing.T) {
	ctx := context.Background()
	const wait = 10 * time.Second
	p := New(Config{MaxBodyBytes: 100, QueueWait: wait})
	defer p.Close()
	waiters := func(n int) {
		t.Helper()
		for deadline := time.Now().Add(time.Second); p.bodies.waiting() != n; time.Sleep(time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("%d waiting, want %d", p.bodies.waiting(), n)
			}
		}
	}

	other, _, _ := p.Admit(ctx, 0, 30)
	var large gateway.Reservation
	defer large.Release()
	if !large.Grow(ctx, p, 50) {
		t.Fatal("a body that fits was refused")
	}
	grown := make(chan bool)
	go func() { grown <- large.Grow(ctx, p, 1000) }()
	waiters(1)
	small := make(chan bool)
	go func() {
		release, _, ok := p.Admit(ctx, 0, 10)
		if ok {
			defer release()
		}
		small <- ok
	}()
	waiters(2)

	other()
	select {
	case ok := <-grown:
		if !ok {
			t.Fatal("a body growing past the budget was refused when the other bodies released")
		}
	case <-time.After(wait / 2):
		t.Fatal("a body growing past the budget was not admitted when the other bodies released")
	}
	if p.bodies.waiting() != 1 {
		t.Error("a call queued behind a growing body was admitted while it holds the whole budget")
	}
	if !large.Grow(ctx, p, 1<<40) || p.bodies.inUse() != 100 {
		t.Errorf("a body holding the whole budget grew further: %d held", p.bodies.inUse())
	}
	large.Release()
	select {
	case ok := <-small:
		if !ok {
			t.Error("the call queued behind a growing body was refused")
		}
	case <-time.After(wait / 2):
		t.Error("the call queued behind a growing body waited past its release")
	}
}
