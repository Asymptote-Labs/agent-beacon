package pipeline

import (
	"crypto/rand"
	"hash/maphash"
	"math"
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

// An unrecorded call's record is one small event, but a stream of junk calls that are cheap to
// send (refused, or undecodable) would otherwise fill the output queues with them and push other
// calls' records out. Each caller a call names (callScope: its identity, else its address) has
// its records written at unrecordedRate a second, in bursts of unrecordedBurst; past that its
// calls are counted (Stats.UnrecordedUnwritten) and not written: the first of them were, which is
// what shows the stream. One allowance shared by every caller, as it once was, let one caller's
// stream use it up, and every other caller's calls then went through without a record either.
//
// Callers still share the output queues, and one client can be many callers (addresses, or
// identities it holds), so all callers together have theirs written at unrecordedCeilingRate a
// second, in bursts of unrecordedCeilingBurst (Stats.UnrecordedCeiling counts the calls past
// it), beside the floor of the calls that name no caller (below). The burst is a quarter of a
// route's queue: a sink stalled through a whole burst keeps three quarters of its queue for other
// calls' records. The rate is ten callers at their full allowance, about a megabyte of events a
// second.
//
// A call that names neither identity nor address may be any caller's: a LiteLLM or Portkey
// callout refused, or too large, before its payload was read, as the peer is the gateway in front
// and who the call is from is in the payload. Such calls have no allowance of one caller's to
// share, which made every caller of a callout gateway one caller, whose stream silenced all the
// others'. They have a floor of their own, one caller's allowance (unrecordedRate a second, in
// bursts of unrecordedBurst) that no named caller takes from, and past it share the ceiling less
// unnamedReserve, which the ceiling keeps for the callers that are told apart. Held to the
// ceiling alone, they were written only while named callers left it more than the reserve: a
// flood of named callers, each within its own allowance, kept it full and no call naming none was
// written at all. So named callers keep one caller's burst of the ceiling however many calls
// naming none arrive, and those calls keep unrecordedRate a second however many named callers
// stream: at most unrecordedCeilingRate+unrecordedRate records a second are written in all (1,100),
// in bursts of at most unrecordedCeilingBurst+unrecordedBurst (5,096, under a third of a route's
// queue).
const (
	unrecordedRate         = 100
	unrecordedBurst        = 1000
	unrecordedCeilingRate  = 1000
	unrecordedCeilingBurst = routeQueue / 4
	// unnamedReserve is one caller's burst: named callers keep at least that much of the ceiling
	// while calls naming no caller stream in, and what refills below it is theirs first.
	unnamedReserve = unrecordedBurst
)

// The allowances are held in a table of unrecordedShards shards of at most unrecordedPerShard
// callers (32,768 in all, about a megabyte) however many callers appear: their addresses and
// identities may be theirs to choose. A caller leaves the table only once its allowance has
// refilled, when it holds what a caller new to the table would, so no caller can have what it
// spent forgotten, by crowding itself out with other callers or otherwise. A new caller that finds
// its shard full of callers still refilling shares the shard's overflow allowance until one of
// them has refilled. A full shard is swept for refilled callers only for a new caller's call, and
// only once one of its callers may have refilled: a sweep reads at most unrecordedPerShard entries.
const (
	unrecordedShards   = 64
	unrecordedPerShard = 512
)

// unrecordedDetailMax bounds an unrecorded call's detail: an error's message, which may quote what
// it failed on.
const unrecordedDetailMax = 256

// unrecordedReasons are the reasons counted in Stats, in order.
var unrecordedReasons = [...]gateway.Unrecorded{gateway.Overloaded, gateway.TooLarge, gateway.Unreadable}

type unrecordedState struct {
	counts    [len(unrecordedReasons)]atomic.Uint64
	unwritten atomic.Uint64
	// pastCeiling counts those of unwritten past the ceiling rather than their caller's allowance.
	pastCeiling atomic.Uint64
	// clock is the buckets' clock (Config.Clock): a duration since a fixed start, a third of the
	// size of a time.Time.
	clock   func() time.Duration
	seed    maphash.Seed
	callers [unrecordedShards]callerShard
	ceiling struct {
		mu sync.Mutex
		b  bucket
		// unnamed is the floor of the calls naming no caller, under the ceiling's lock so that
		// such a call takes one lock for both.
		unnamed bucket
	}
}

type callerShard struct {
	mu sync.Mutex
	m  map[uint64]bucket
	// overflow is the allowance of new callers while the shard is full.
	overflow bucket
	// sweepAt is the earliest any caller in the full shard may have refilled.
	sweepAt time.Duration
}

// An unrecorded call's record is written, or not for one of two limits.
const (
	unrecordedWritten = iota
	pastCaller
	pastCeiling
)

// newUnrecordedState is the limits' state on clock, nil for the system's monotonic clock.
func newUnrecordedState(clock func() time.Duration) *unrecordedState {
	if clock == nil {
		epoch := time.Now()
		clock = func() time.Duration { return time.Since(epoch) }
	}
	return &unrecordedState{clock: clock, seed: maphash.MakeSeed()}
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

// unnamed reports whether c names neither an identity nor an address: nothing tells such callers
// apart (callScope's noScope).
func unnamed(c *gateway.Client) bool {
	return c.Identity == (gateway.Identity{}) && c.Address == ""
}

// caller is the caller callScope names for a client that is not unnamed, as a seeded hash: no
// digest or string is made for it, and a caller cannot choose its key to share another's without
// knowing the seed.
func (s *unrecordedState) caller(c *gateway.Client) uint64 {
	var h maphash.Hash
	h.SetSeed(s.seed)
	if id := &c.Identity; *id != (gateway.Identity{}) {
		h.WriteByte('i')
		for _, f := range [...]string{id.User, id.Email, id.Team, id.Org, id.Key} {
			maphash.WriteComparable(&h, len(f))
			h.WriteString(f)
		}
	} else {
		h.WriteByte('a')
		h.WriteString(c.Address)
	}
	return h.Sum64()
}

// admit takes a token for a record of c's at now, on the state's clock, and says which limit
// stopped it if one did: the caller's allowance and the ceiling for a named caller; for a call
// naming none, its floor, else the ceiling less unnamedReserve.
func (s *unrecordedState) admit(c *gateway.Client, now time.Duration) int {
	if !unnamed(c) {
		return s.allow(s.caller(c), now)
	}
	s.ceiling.mu.Lock()
	defer s.ceiling.mu.Unlock()
	if !s.ceiling.unnamed.take(unrecordedRate, unrecordedBurst, now) &&
		!s.ceiling.b.take(unrecordedCeilingRate, unrecordedCeilingBurst-unnamedReserve, now) {
		return pastCeiling
	}
	return unrecordedWritten
}

// allow takes a token for a record of caller's at now, on the state's clock, from the caller's
// allowance and the ceiling, and says which stopped it if one did. The shard's lock is held
// across the ceiling's, so a call the ceiling stops costs its caller nothing.
func (s *unrecordedState) allow(caller uint64, now time.Duration) int {
	sh := &s.callers[caller%unrecordedShards]
	sh.mu.Lock()
	defer sh.mu.Unlock()
	b, known := sh.m[caller]
	overflow := !known && !sh.room(now)
	if overflow {
		b = sh.overflow
	}
	b.refill(unrecordedRate, now)
	if b.spent+1 > unrecordedBurst {
		return pastCaller
	}
	if !s.takeCeiling(now) {
		return pastCeiling
	}
	b.spent++
	switch {
	case overflow:
		sh.overflow = b
	case known:
		sh.m[caller] = b
	default:
		if sh.m == nil {
			sh.m = map[uint64]bucket{}
		}
		sh.m[caller] = b
		// A new caller refills sooner than any the last sweep kept.
		sh.sweepAt = min(sh.sweepAt, now+time.Second/unrecordedRate)
	}
	return unrecordedWritten
}

// takeCeiling takes a token from the ceiling at now.
func (s *unrecordedState) takeCeiling(now time.Duration) bool {
	s.ceiling.mu.Lock()
	defer s.ceiling.mu.Unlock()
	return s.ceiling.b.take(unrecordedCeilingRate, unrecordedCeilingBurst, now)
}

// room reports whether the shard has room for a new caller at now, sweeping out the callers whose
// allowance has refilled if it is full and one may have.
func (sh *callerShard) room(now time.Duration) bool {
	if len(sh.m) < unrecordedPerShard {
		return true
	}
	if now < sh.sweepAt {
		return false
	}
	next := time.Duration(math.MaxInt64)
	for k, b := range sh.m {
		b.refill(unrecordedRate, now)
		if b.spent == 0 {
			delete(sh.m, k)
			continue
		}
		next = min(next, b.at+time.Duration(math.Ceil(b.spent/unrecordedRate*float64(time.Second))))
	}
	sh.sweepAt = next
	return len(sh.m) < unrecordedPerShard
}

// Unrecorded implements gateway.Handler: it records that the call went through unrecorded.
func (p *Pipeline) Unrecorded(c *gateway.Call, why gateway.Unrecorded, detail string) {
	p.unrecorded(c, p.namedSession(c), why, detail)
}

// unrecorded records that c went through unrecorded, in session. Nothing of c's content is read or
// kept: the record is built from a copy of what names the call.
func (p *Pipeline) unrecorded(c *gateway.Call, session string, why gateway.Unrecorded, detail string) {
	recs, _ := p.unrecordedRecords(c, session, why, detail)
	p.out.emit(recs...)
}

// unrecordedRecords returns the records saying c went through unrecorded, in session, for the
// caller to emit, and whether its caller's allowance let them be written.
func (p *Pipeline) unrecordedRecords(c *gateway.Call, session string, why gateway.Unrecorded, detail string) ([]Record, bool) {
	p.unrec.count(why)
	if limit := p.unrec.admit(&c.Client, p.unrec.clock()); limit != unrecordedWritten {
		past := "caller"
		if limit == pastCeiling {
			p.unrec.pastCeiling.Add(1)
			past = "ceiling"
		}
		if n := p.unrec.unwritten.Add(1); n&(n-1) == 0 {
			p.log.Warn("calls going unrecorded faster than they are written; counting the rest", "unwritten", n, "past", past)
		}
		return nil, false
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
	return recs, true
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

// bucket is a token bucket's state. It holds the tokens spent rather than those left, so its zero
// value is full.
type bucket struct {
	spent float64
	// at is when spent was brought up to date, on the state's clock.
	at time.Duration
}

// refill returns rate tokens a second spent since the bucket was brought up to date.
func (b *bucket) refill(rate float64, now time.Duration) {
	if dt := now - b.at; dt > 0 {
		b.spent = max(0, b.spent-dt.Seconds()*rate)
		b.at = now
	}
}

// take takes a token at now if the bucket, refilled at rate up to burst, holds one.
func (b *bucket) take(rate, burst float64, now time.Duration) bool {
	b.refill(rate, now)
	if b.spent+1 > burst {
		return false
	}
	b.spent++
	return true
}
