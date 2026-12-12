package proxy

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// What one local account can make the proxy hold. The proxy runs as root (SYSTEM on Windows) and
// any account on the machine can connect to it, so nothing an account sends may grow the daemon's
// memory without bound: a request a Gate holds is read whole before it is forwarded, and HTTP/2
// lets one connection carry hundreds of them at once.
const (
	// DefaultHeldBodyBudgetPerAccount bounds the request bytes held for one account's connections:
	// room for four bodies of the largest size a Gate checks held at once (maxHold), so four large
	// uploads from one app go through together.
	DefaultHeldBodyBudgetPerAccount = 4 * maxHold
	// DefaultHeldBodyBudget bounds the request bytes held for every Gate at once: four accounts'.
	DefaultHeldBodyBudget = 4 * DefaultHeldBodyBudgetPerAccount
	// DefaultHoldIdleTimeout is how long the proxy waits for the next piece of a request body it is
	// holding. An app sends a request to a proxy on its own machine at once; one that stalls is
	// answered with an error.
	DefaultHoldIdleTimeout = 30 * time.Second
	// DefaultMaxConnsPerAccount bounds the connections one account has open through the proxy.
	DefaultMaxConnsPerAccount = 128

	// holdChunk is how much of a held body is read at a time, and how much more a body that runs
	// past what it reserved takes at a time.
	holdChunk = 32 << 10
	// maxHold is the most a hold reads, and so reserves: MaxHeldBody, and one byte that shows the
	// body goes on past it.
	maxHold = MaxHeldBody + 1
	// limitWarnEvery spaces the warnings a limit logs, so an account hitting one cannot flood the log.
	limitWarnEvery = time.Minute
)

// heldBudget counts the request bytes held for Gates, in total and per account. An account is the
// Peer's UID; connections the proxy could not attribute share the empty UID.
type heldBudget struct {
	total, perAccount int64

	mu      sync.Mutex
	used    int64
	account map[string]int64
	freed   chan struct{} // closed, and replaced, whenever bytes are given back
}

func newHeldBudget(total, perAccount int64) *heldBudget {
	return &heldBudget{total: total, perAccount: perAccount, account: map[string]int64{}, freed: make(chan struct{})}
}

// take reserves n bytes for account, waiting up to wait for them to be given back when there are
// not enough, and reports whether it got them. It gives up early when ctx ends. Only a positive
// amount can be reserved: a negative one would make room for others that is not there.
func (b *heldBudget) take(ctx context.Context, account string, n int64, wait time.Duration) bool {
	if n <= 0 {
		return false
	}
	var timeout <-chan time.Time
	for {
		b.mu.Lock()
		if b.used+n <= b.total && b.account[account]+n <= b.perAccount {
			b.used += n
			b.account[account] += n
			b.mu.Unlock()
			return true
		}
		freed := b.freed
		b.mu.Unlock()
		if timeout == nil {
			if wait <= 0 {
				return false
			}
			timer := time.NewTimer(wait)
			defer timer.Stop()
			timeout = timer.C
		}
		select {
		case <-freed:
		case <-timeout:
			return false
		case <-ctx.Done():
			return false
		}
	}
}

// limit is the most one account can ever hold at once: a reservation larger than that would wait
// for room that never comes.
func (b *heldBudget) limit() int64 { return min(b.total, b.perAccount) }

// give returns n bytes account reserved.
func (b *heldBudget) give(account string, n int64) {
	if n <= 0 {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.used -= n
	if left := b.account[account] - n; left > 0 {
		b.account[account] = left
	} else {
		delete(b.account, account)
	}
	close(b.freed)
	b.freed = make(chan struct{})
}

// accountConns counts each account's open connections.
type accountConns struct {
	max int

	mu sync.Mutex
	n  map[string]int
}

func newAccountConns(max int) *accountConns {
	return &accountConns{max: max, n: map[string]int{}}
}

// open counts one more connection for account and returns the function that ends it, or false
// when the account already has max open.
func (a *accountConns) open(account string) (func(), bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.n[account] >= a.max {
		return nil, false
	}
	a.n[account]++
	var once sync.Once
	return func() {
		once.Do(func() {
			a.mu.Lock()
			defer a.mu.Unlock()
			if a.n[account]--; a.n[account] <= 0 {
				delete(a.n, account)
			}
		})
	}, true
}

// countedConn ends its account's count of it when it is closed.
type countedConn struct {
	net.Conn
	done func()
}

func (c *countedConn) Close() error {
	c.done()
	return c.Conn.Close()
}

func (c *countedConn) CloseWrite() error {
	closeWrite(c.Conn)
	return nil
}

// throttle allows an event at most once per interval.
type throttle struct {
	last atomic.Int64 // UnixNano of the last allowed event
}

func (t *throttle) allow(now time.Time, every time.Duration) bool {
	last := t.last.Load()
	if last != 0 && now.Sub(time.Unix(0, last)) < every {
		return false
	}
	return t.last.CompareAndSwap(last, now.UnixNano())
}
