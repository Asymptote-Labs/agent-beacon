package pipeline

import (
	"container/list"
	"context"
	"sync"
	"time"

	"github.com/asymptote-labs/agent-beacon/gateway"
)

// Admission rations two resources separately (see gateway.Handler). Admit reserves memory for a
// body before the adapter reads it, against a budget of body bytes; Handle takes one of a few
// analysis slots per processor once the body is in. A single limit on calls in flight, taken
// before reading, held a slot through every upload: under load the slots were spent waiting on
// the network while the processors idled, and refusals rose with throughput half what the
// processors could do.

// budget is a weighted semaphore over bytes, granted first come, first served, so a body's first
// reservation is not starved by a stream of small ones. Growth is not queued: a call growing what
// it holds never waits (take), but is granted free bytes at once, ahead of the queue, or refused.
// Bytes a growth takes are only those the head of the queue cannot use yet (a release grants the
// head first, whenever it fits), and they come back when the call ends, so finishing calls already
// under way delays the head but never strands it.
type budget struct {
	mu      sync.Mutex
	size    int64
	used    int64
	waiters list.List // of *budgetWaiter
}

type budgetWaiter struct {
	n     int64
	ready chan struct{}
}

// take reserves n bytes if they are free now, whether or not calls are queued: it grows a call
// already under way. A queued call only waits while the free bytes are fewer than it needs (grant
// admits it as soon as they are not), so take hands out bytes the head of the queue could not use
// yet. Refusing a growth that fits because a call was queued refused Envoy replies, which carry the
// model's text and tool calls, whenever any new call was waiting for its first reservation.
func (b *budget) take(n int64) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.used+n > b.size {
		return false
	}
	b.used += n
	return true
}

// acquire reserves n bytes (at most the whole budget), waiting up to wait.
func (b *budget) acquire(ctx context.Context, n int64, wait time.Duration) bool {
	b.mu.Lock()
	if b.used+n <= b.size && b.waiters.Len() == 0 {
		b.used += n
		b.mu.Unlock()
		return true
	}
	w := &budgetWaiter{n: n, ready: make(chan struct{})}
	e := b.waiters.PushBack(w)
	b.mu.Unlock()

	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case <-w.ready:
		return true
	case <-t.C:
	case <-ctx.Done():
	}
	b.mu.Lock()
	select {
	case <-w.ready: // granted while timing out: keep it
		b.mu.Unlock()
		return true
	default:
	}
	b.waiters.Remove(e)
	b.grant() // the head may have changed
	b.mu.Unlock()
	return false
}

func (b *budget) release(n int64) {
	b.mu.Lock()
	b.used -= n
	b.grant()
	b.mu.Unlock()
}

// share is what the budget counts for a body of n bytes: all of them, up to the whole budget, so
// that one body larger than the budget can still run, alone. Every count of a body goes through it.
func (b *budget) share(n int64) int64 { return min(max(n, 0), b.size) }

// hold counts n more bytes as in use without waiting, a body's share like a reservation: for a
// body an analysis keeps reading after its adapter released the reservation it was read under. It
// returns what to release.
func (b *budget) hold(n int64) int64 {
	n = b.share(n)
	b.mu.Lock()
	b.used += n
	b.mu.Unlock()
	return n
}

// grant admits waiters in order while the next fits. b.mu is held.
func (b *budget) grant() {
	for e := b.waiters.Front(); e != nil; e = b.waiters.Front() {
		w := e.Value.(*budgetWaiter)
		if b.used+w.n > b.size {
			return
		}
		b.used += w.n
		b.waiters.Remove(e)
		close(w.ready)
	}
}

func (b *budget) inUse() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.used
}

func (b *budget) waiting() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.waiters.Len()
}

// Admit implements gateway.Handler: it grows a call's reservation from held bytes to size,
// counting the call for at most the whole budget in all, so that one call larger than the budget
// can still run, alone. The clamp is on the call's total, not on each growth: a body grows in
// steps, and clamping each step let the steps add up to more than the budget, which no wait
// could grant. A growth past the budget therefore reserves nothing more.
//
// Only a call that holds nothing waits, for its first reservation; a call that holds part of the
// budget is granted a growth at once, if the bytes are free, or refused. A holder that waited kept
// what it held from the calls queued ahead of it, which could be waiting for exactly that: two
// bodies each holding a part and each growing past what the other left waited for each other, and
// every call queued behind them waited out QueueWait and went through unrecorded. A waiter now
// holds nothing, and every holder either grows or is refused and releases (gateway.Reservation),
// so the head of the queue is granted as soon as the holders' bytes come back.
func (p *Pipeline) Admit(ctx context.Context, held, size int64) (func(), gateway.Verdict, bool) {
	n := p.bodies.share(size) - p.bodies.share(held)
	if n <= 0 {
		return func() {}, gateway.Verdict{}, true
	}
	var granted bool
	if held > 0 {
		granted = p.bodies.take(n)
	} else {
		granted = p.bodies.acquire(ctx, n, p.cfg.QueueWait)
	}
	if !granted {
		return nil, p.overloaded("body budget"), false
	}
	return func() { p.bodies.release(n) }, gateway.Verdict{}, true
}

// analyze takes an analysis slot, waiting up to QueueWait; release gives it back.
func (p *Pipeline) analyze(ctx context.Context) bool {
	select {
	case p.slots <- struct{}{}:
		return true
	default:
	}
	t := time.NewTimer(p.cfg.QueueWait)
	defer t.Stop()
	select {
	case p.slots <- struct{}{}:
		return true
	case <-t.C:
	case <-ctx.Done():
	}
	return false
}

func (p *Pipeline) release() { <-p.slots }

// overloaded counts a refusal and returns the policy's verdict for it.
func (p *Pipeline) overloaded(what string) gateway.Verdict {
	if n := p.stats.refused.Add(1); n&(n-1) == 0 {
		p.log.Warn("overloaded: calls refused", "refused", n, "limit", what, "max_in_flight", p.cfg.MaxInFlight, "max_body_bytes", p.cfg.MaxBodyBytes)
	}
	return p.cfg.Policy.Overloaded()
}
