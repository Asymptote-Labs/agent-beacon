package pipeline

import (
	"crypto/rand"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/asymptote-labs/agent-beacon/gateway"
	"github.com/asymptote-labs/agent-beacon/gateway/harness"
)

// A call the shipped configurations let through without analysis leaves no event of its own: an
// overloaded pipeline, a body over the adapter's limit, one that does not decode. Each was a way
// to keep a call out of the record on purpose (hold the body budget with idle uploads, send a body
// that is slow to decode, pick a content encoding the gateway does not read), and left only a
// counter behind. Such a call is now recorded as having gone through unrecorded: who made it, in
// which session, and why, but none of its content.

// UnrecordedCall is a call that went through without its content being analyzed or recorded, as
// an UnrecordedReporter receives it.
type UnrecordedCall struct {
	// Call is what was known of the call: never its Body, Request or Response.
	Call      *gateway.Call
	SessionID string
	Harness   harness.Harness
	Why       gateway.Unrecorded
	// Detail says more about Why: the limit that refused it, the decoding error.
	Detail string
}

// UnrecordedReporter is implemented by an analyzer that writes a record for each call that went
// through unrecorded. The events analyzer writes a gateway.call_unrecorded event.
type UnrecordedReporter interface {
	ReportUnrecorded(u *UnrecordedCall) []Record
}

// unrecordedRate and unrecordedBurst bound how many calls a second are recorded as unrecorded.
// Each is one small record, but a stream of junk calls that are cheap to send (refused, or
// undecodable) would otherwise fill the output queues with them and push other calls' records
// out. Past the bound, the calls are counted (Stats.UnrecordedUnwritten) and not written: the
// first of them were, which is what shows the stream.
const (
	unrecordedRate  = 100
	unrecordedBurst = 1000
)

// unrecordedDetailMax bounds an unrecorded call's detail: an error's message, which may quote what
// it failed on.
const unrecordedDetailMax = 256

// unrecordedReasons are the reasons counted in Stats, in order.
var unrecordedReasons = [...]gateway.Unrecorded{gateway.Overloaded, gateway.TooLarge, gateway.Unreadable}

type unrecordedState struct {
	counts    [len(unrecordedReasons)]atomic.Uint64
	unwritten atomic.Uint64
	limit     tokenBucket
}

func (s *unrecordedState) count(why gateway.Unrecorded) {
	for i, r := range unrecordedReasons {
		if r == why {
			s.counts[i].Add(1)
			return
		}
	}
	s.counts[len(unrecordedReasons)-1].Add(1) // an adapter's own reason counts as unreadable
}

func (s *unrecordedState) stats() map[string]uint64 {
	m := make(map[string]uint64, len(unrecordedReasons))
	for i, r := range unrecordedReasons {
		m[string(r)] = s.counts[i].Load()
	}
	return m
}

// Unrecorded implements gateway.Handler: it records that the call went through unrecorded.
func (p *Pipeline) Unrecorded(c *gateway.Call, why gateway.Unrecorded, detail string) {
	p.unrecorded(c, p.namedSession(c), why, detail)
}

// unrecorded records that c went through unrecorded, in session. Nothing of c's content is read or
// kept: the record is built from a copy of what names the call.
func (p *Pipeline) unrecorded(c *gateway.Call, session string, why gateway.Unrecorded, detail string) {
	p.unrec.count(why)
	if !p.unrec.limit.allow(time.Now()) {
		if n := p.unrec.unwritten.Add(1); n&(n-1) == 0 {
			p.log.Warn("calls going unrecorded faster than they are written; counting the rest", "unwritten", n, "per_second", unrecordedRate)
		}
		return
	}
	call := &gateway.Call{
		Gateway: c.Gateway, ID: c.ID, Phase: c.Phase, Enforce: c.Enforce, Time: c.Time, Model: c.Model, Protocol: c.Protocol,
		Client: gateway.Client{UserAgent: c.Client.UserAgent, Session: c.Client.Session, Identity: c.Client.Identity, Address: c.Client.Address},
	}
	if call.Time.IsZero() {
		call.Time = time.Now()
	}
	if call.ID == "" {
		// A call refused before its id was read is a call of its own, not one of a shared
		// "<gateway>:" session.
		call.ID = rand.Text()
	}
	if session == "" {
		session = boundSession(call.Gateway + ":" + call.ID)
	}
	u := &UnrecordedCall{Call: call, SessionID: session, Harness: harness.Identify(c.Client.UserAgent), Why: why, Detail: truncate(detail, unrecordedDetailMax)}
	var recs []Record
	for _, a := range p.cfg.Analyzers {
		if r, ok := a.(UnrecordedReporter); ok {
			recs = append(recs, r.ReportUnrecorded(u)...)
		}
	}
	p.out.emit(recs...)
}

// namedSession is the session a header or the gateway names, read without the call's body: an
// unrecorded call's body is not read, as reading it is what may have been refused. Empty when
// nothing names one.
func (p *Pipeline) namedSession(c *gateway.Call) string {
	for _, h := range p.cfg.SessionHeaders {
		if v := c.Client.Headers[h]; v != "" {
			return boundSession(v)
		}
	}
	return boundSession(c.Client.Session)
}

// truncate cuts s to at most n bytes on a rune boundary.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// tokenBucket allows unrecordedRate events a second, in bursts of up to unrecordedBurst.
type tokenBucket struct {
	mu     sync.Mutex
	tokens float64
	last   time.Time
}

func (b *tokenBucket) allow(now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.last.IsZero() {
		b.tokens = unrecordedBurst
	} else if dt := now.Sub(b.last); dt > 0 {
		b.tokens = min(unrecordedBurst, b.tokens+dt.Seconds()*unrecordedRate)
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}
