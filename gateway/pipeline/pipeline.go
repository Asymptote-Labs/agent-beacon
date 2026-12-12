// Package pipeline is the shared machinery behind every gateway adapter: it decodes a call,
// resolves its session, works out what is new, runs the analyzers, applies policy, and hands
// records to sinks off the call path. It implements gateway.Handler.
//
//	adapter → Call → decode → session → delta → analyzers → policy → Verdict → adapter
//	                                                  ↘ records → routes → sinks (async)
//
// The call path holds no per-session memory: everything that outlives a call is in the Store, so
// replicas are interchangeable and the store can be shared.
//
// When nothing analysis finds can change a verdict (the default policy, and no Inline analyzer),
// the pipeline answers each call as soon as it is admitted and analyzes it afterwards, holding the
// call's analysis slot and body bytes until it is done.
package pipeline

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/asymptote-labs/agent-beacon/gateway"
	"github.com/asymptote-labs/agent-beacon/gateway/harness"
	"github.com/asymptote-labs/agent-beacon/gateway/llm/codec"
	"github.com/asymptote-labs/agent-beacon/gateway/store"
	obs "github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// Config assembles a pipeline.
type Config struct {
	// Analyzers run in order on every call; the events analyzer goes first.
	Analyzers []Analyzer
	// Policy decides verdicts; nil means AllowAll, and lets the pipeline answer calls before
	// analyzing them when no analyzer is Inline.
	Policy Policy
	// Observers see every analyzed call after its verdict.
	Observers []Observer
	Routes    []Route
	// Store holds cross-call state; nil means an in-memory store of a million keys.
	Store store.Store
	// SeenTTL is how long a session remembers having reported a system prompt or tool
	// definition (default 6h); past it, the content is reported once more.
	SeenTTL time.Duration
	// SessionHeaders are request headers naming the conversation, in order of preference.
	SessionHeaders []string
	// MaxBodyBytes bounds the bytes of call bodies being read and analyzed at once (default
	// 1 GiB); MaxInFlight bounds the calls being analyzed at once (default 2 per CPU). A call
	// waits up to QueueWait (default 250ms) for either, and is then refused with the policy's
	// Overloaded verdict, so overload costs a gateway a fast answer rather than a timeout. Only a
	// call's first body reservation waits: one that holds some of the budget and needs more is
	// refused at once when it cannot be granted (Admit).
	MaxBodyBytes int64
	MaxInFlight  int
	QueueWait    time.Duration
	Log          *slog.Logger
	// Clock is the time the limits on writing unrecorded calls' records read, as a duration
	// since any fixed start; nil is the system's monotonic clock. A test sets it to hold the
	// limits still, so that what it sends is written up to them however slowly it sends.
	Clock func() time.Duration
}

// DefaultSessionHeaders are the session headers harnesses are known to send.
var DefaultSessionHeaders = []string{"x-claude-code-session-id", "session_id", "x-session-id", "conversation_id"}

// Pipeline implements gateway.Handler.
type Pipeline struct {
	cfg    Config
	bodies *budget
	slots  chan struct{}
	out    *output
	seen   *seenMemo
	chains *chainMemo
	log    *slog.Logger
	// answerFirst is set when no verdict depends on analysis: Handle answers at admission.
	answerFirst bool
	// resent is set when an analyzer reads resent content.
	resent bool
	// sessionKey keys every id the pipeline derives and writes (SessionKeyer): root: session ids,
	// and the call ids findings carry and a call's own session is named by (callID). Nil leaves
	// root: ids SHA-256 and call ids as the gateway sent them.
	sessionKey []byte
	// pending counts analyses still running after their call was answered.
	pending   sync.WaitGroup
	closeOnce sync.Once
	stats     struct{ calls, blocked, failed, refused atomic.Uint64 }
	history   struct{ checked, memo, store, unmatched, unverified atomic.Uint64 }
	unrec     *unrecordedState
}

// New builds a pipeline, starts its output routes and its background analyzers.
func New(cfg Config) *Pipeline {
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	answerFirst := cfg.Policy == nil
	if cfg.Policy == nil {
		cfg.Policy = AllowAll{}
	}
	if cfg.Store == nil {
		cfg.Store = store.NewMemory(1_000_000)
	}
	if cfg.SeenTTL <= 0 {
		cfg.SeenTTL = 6 * time.Hour
	}
	if cfg.SessionHeaders == nil {
		cfg.SessionHeaders = DefaultSessionHeaders
	}
	if cfg.MaxBodyBytes <= 0 {
		cfg.MaxBodyBytes = 1 << 30
	}
	if cfg.MaxInFlight <= 0 {
		cfg.MaxInFlight = 2 * runtime.GOMAXPROCS(0)
	}
	if cfg.QueueWait <= 0 {
		cfg.QueueWait = 250 * time.Millisecond
	}
	p := &Pipeline{
		cfg:    cfg,
		bodies: &budget{size: cfg.MaxBodyBytes},
		slots:  make(chan struct{}, cfg.MaxInFlight),
		out:    newOutput(cfg.Routes, cfg.Log),
		seen:   newSeenMemo(),
		chains: newChainMemo(),
		unrec:  newUnrecordedState(cfg.Clock),
		log:    cfg.Log,
	}
	for _, a := range cfg.Analyzers {
		if in, ok := a.(Inline); ok && in.Inline() {
			answerFirst = false
		}
		if r, ok := a.(ResentReader); ok && r.ReadsResent() {
			p.resent = true
		}
		if b, ok := a.(Background); ok {
			b.Start(Env{Emit: p.out.emit, Store: cfg.Store, Log: cfg.Log})
		}
		if k, ok := a.(SessionKeyer); ok && k.SessionKey() != nil {
			p.sessionKey = k.SessionKey()
		}
	}
	p.answerFirst = answerFirst
	return p
}

// Close waits for analyses still running, stops the background analyzers, then flushes and
// closes the sinks. Call it after every adapter has stopped; calls after the first do nothing.
func (p *Pipeline) Close() {
	p.closeOnce.Do(func() {
		p.pending.Wait()
		for _, a := range p.cfg.Analyzers {
			if b, ok := a.(Background); ok {
				b.Stop()
			}
		}
		p.out.close()
	})
}

// AnswersFirst reports whether Handle answers calls before analyzing them.
func (p *Pipeline) AnswersFirst() bool { return p.answerFirst }

// Stats is a snapshot of the pipeline's counters.
type Stats struct {
	Calls   uint64            `json:"calls"`
	Blocked uint64            `json:"blocked"`
	Failed  uint64            `json:"failed"`
	Dropped map[string]uint64 `json:"dropped"`
	// Refused counts calls refused because the pipeline was saturated.
	Refused  uint64 `json:"refused"`
	InFlight int    `json:"in_flight"`
	// BodyBytes is the bytes of call bodies admitted and not yet released.
	BodyBytes int64 `json:"body_bytes"`
	// Unrecorded counts calls that went through without their content being analyzed or
	// recorded, by reason (gateway.Unrecorded); UnrecordedUnwritten, those of them not recorded
	// as such either, past the rate at which their caller's are written or all callers' are;
	// UnrecordedCeiling, those of UnrecordedUnwritten past the rate of all callers', or of the
	// calls naming no caller.
	Unrecorded          map[string]uint64 `json:"unrecorded"`
	UnrecordedUnwritten uint64            `json:"unrecorded_unwritten"`
	UnrecordedCeiling   uint64            `json:"unrecorded_ceiling"`
	// Analyzers holds the counters of analyzers that report their own (StatsReporter).
	Analyzers map[string]map[string]uint64 `json:"analyzers,omitempty"`
	// History counts how requests' history was checked (requestDelta).
	History HistoryStats `json:"history"`
}

// HistoryStats counts the requests whose history was checked against what their caller recorded:
// how many matched a prefix this process held in memory, one the store held (another replica's,
// or this process's before a restart), or none, and how many carried history no call had
// recorded. In a steady conversation nearly every request matches in memory; one that matches
// nothing hashes its whole history.
type HistoryStats struct {
	Checked    uint64 `json:"checked"`
	Memo       uint64 `json:"matched_memo"`
	Store      uint64 `json:"matched_store"`
	Unmatched  uint64 `json:"unmatched"`
	Unverified uint64 `json:"unverified"`
}

// StatsReporter is implemented by analyzers with counters worth exposing, such as work dropped
// off the call path under load.
type StatsReporter interface {
	Stats() map[string]uint64
}

// Stats returns the pipeline's counters.
func (p *Pipeline) Stats() Stats {
	s := Stats{
		Calls:               p.stats.calls.Load(),
		Blocked:             p.stats.blocked.Load(),
		Failed:              p.stats.failed.Load(),
		Dropped:             p.out.stats(),
		Refused:             p.stats.refused.Load(),
		InFlight:            len(p.slots),
		BodyBytes:           p.bodies.inUse(),
		Unrecorded:          p.unrec.stats(),
		UnrecordedUnwritten: p.unrec.unwritten.Load(),
		UnrecordedCeiling:   p.unrec.pastCeiling.Load(),
		History: HistoryStats{
			Checked:    p.history.checked.Load(),
			Memo:       p.history.memo.Load(),
			Store:      p.history.store.Load(),
			Unmatched:  p.history.unmatched.Load(),
			Unverified: p.history.unverified.Load(),
		},
	}
	for _, a := range p.cfg.Analyzers {
		if r, ok := a.(StatsReporter); ok {
			if s.Analyzers == nil {
				s.Analyzers = map[string]map[string]uint64{}
			}
			s.Analyzers[a.Name()] = r.Stats()
		}
	}
	return s
}

// countHistory counts how a request's history was checked (Stats.History).
func (p *Pipeline) countHistory(d *Delta) {
	if !d.checked {
		return
	}
	p.history.checked.Add(1)
	switch {
	case d.viaMemo:
		p.history.memo.Add(1)
	case d.HistoryMatched:
		p.history.store.Add(1)
	default:
		p.history.unmatched.Add(1)
	}
	if len(d.History) > 0 {
		p.history.unverified.Add(1)
	}
}

// Handle implements gateway.Handler.
func (p *Pipeline) Handle(ctx context.Context, c *gateway.Call) gateway.Verdict {
	if !p.analyze(ctx) {
		v := p.overloaded("analysis slots")
		p.Unrecorded(c, gateway.Overloaded, "analysis slots")
		released(c)
		return v
	}
	return p.handle(ctx, c)
}

// Report implements gateway.Reporter: it handles c as Handle does when an analysis slot frees in
// time, and otherwise counts the refusal without recording c as gone through unrecorded.
func (p *Pipeline) Report(ctx context.Context, c *gateway.Call) bool {
	if !p.analyze(ctx) {
		p.overloaded("analysis slots")
		released(c)
		return false
	}
	p.handle(ctx, c)
	return true
}

// handle runs c in the analysis slot its caller took.
func (p *Pipeline) handle(ctx context.Context, c *gateway.Call) gateway.Verdict {
	if c.Time.IsZero() {
		c.Time = time.Now()
	}
	if !p.answerFirst {
		defer p.release()
		defer released(c)
		return p.run(ctx, c)
	}
	// The adapter releases its reservation for the body when Handle returns; the analysis
	// still reading it holds the bytes again until it ends, with the request body a reply
	// carries. The two overlap, so the budget is briefly counted twice rather than ever not at
	// all. What is held is what the bodies keep in memory, as the adapter states it: a pooled
	// buffer may hold both bodies, and more than either.
	n := c.BodyBytes
	if n <= 0 {
		n = int64(len(c.Body) + len(c.RequestBody))
	}
	held := p.bodies.hold(n)
	p.pending.Add(1)
	go func() {
		defer p.pending.Done()
		defer p.release()
		defer p.bodies.release(held)
		defer released(c)
		// A goroutine starts ahead of every goroutine already waiting to run on its processor,
		// and the analysis would take it from goroutines answering other calls. gRPC's writer,
		// which sends each Envoy reply, yields after a small write and waits for the global run
		// queue, which a processor reads only when it has nothing else or seldom: under load,
		// analyses kept every processor busy, Envoy exchanges took eight times as long and calls
		// stalled behind them. Yielding first puts the analysis behind them instead.
		runtime.Gosched()
		p.run(context.WithoutCancel(ctx), c)
	}()
	return allow
}

// released tells the adapter that nothing reads the call's bodies any more (Call.Release).
func released(c *gateway.Call) {
	if c.Release != nil {
		c.Release()
	}
}

// run analyzes one call and returns its verdict.
func (p *Pipeline) run(ctx context.Context, c *gateway.Call) gateway.Verdict {
	start := time.Now()
	p.stats.calls.Add(1)

	var errs []error
	decodeErr := decode(c)
	if decodeErr != nil {
		errs = append(errs, decodeErr)
	}
	session, named, previous := p.sessionID(c)
	t := &Turn{Call: c, SessionID: session, PreviousResponse: previous, Harness: harness.Identify(c.Client.UserAgent), Store: p.cfg.Store, wantsResent: p.resent}
	if decodeErr != nil {
		p.unrecorded(c, session, gateway.Unreadable, decodeErr.Error())
	} else if r := c.Response; c.Phase == gateway.PhaseResponse && r.Unread > 0 {
		// The reply is analyzed and recorded from the events that decoded; the ones that did
		// not are recorded as having gone through unread.
		p.unrecorded(c, session, gateway.Unreadable, fmt.Sprintf("%d stream events did not decode, the rest is recorded; first: %s", r.Unread, r.UnreadReason))
	}
	if c.Truncated {
		// The reply is analyzed and recorded up to where the adapter cut it; what followed went
		// through unread.
		p.unrecorded(c, session, gateway.TooLarge, fmt.Sprintf("streamed reply cut at the adapter's limit: its first %d bytes are recorded, the rest is not", len(c.Body)))
	}

	var findings, standing []Finding
	var recs, report []Record
	// callID is derived once, for the first finding: few calls have any.
	var callID string
	if len(errs) == 0 {
		switch c.Phase {
		case gateway.PhaseRequest:
			// A resent tail is taken for a retry only in a session the client or the gateway
			// named, and never for a stateful request, whose tail is only its new turn: a root
			// shared by two conversations, or a repeated "yes", must never lose a prompt.
			retries := named && !c.Request.Stateful()
			in := deltaInput{
				store: p.cfg.Store, seen: p.seen, chains: p.chains, scope: callScope(&c.Client), session: t.SessionID,
				ttl: p.cfg.SeenTTL, retries: retries, protocol: c.Protocol, callEnd: callEndKey(c),
			}
			var err error
			if t.New, t.claims, err = requestDelta(ctx, &in, c.Request); err != nil {
				errs = append(errs, err)
			}
			if d := &t.New; d.undecoded > 0 {
				// The request is analyzed and recorded from the history that decoded; the
				// messages that did not went through unread. They are now marked reported, so
				// the report carries those marks (and the chain heads stored past them) apart
				// from the call's other records: dropped, or past its caller's allowance, it
				// releases them, and the next request resending the messages reports them,
				// while what the call's other records hold stays recorded.
				var written bool
				report, written = p.unrecordedRecords(c, session, gateway.Unreadable, fmt.Sprintf("%d messages of the history it resends did not decode, the rest is recorded; first: %v", d.undecoded, d.undecodedErr))
				if !written {
					d.undecodedClaims.release()
				}
			}
			p.countHistory(&t.New)
		case gateway.PhaseResponse:
			t.New = Delta{Output: c.Response}
			var err error
			if t.claims, err = p.markReply(ctx, c); err != nil {
				errs = append(errs, err)
			}
		}
		for _, a := range p.cfg.Analyzers {
			rep, err := a.Analyze(ctx, t)
			if err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", a.Name(), err))
			}
			for _, fs := range [][]Finding{rep.Findings, rep.Standing} {
				for i := range fs {
					if callID == "" {
						callID = p.callID(c)
					}
					f := &fs[i]
					f.Analyzer, f.Session, f.Gateway, f.CallID, f.Phase = a.Name(), t.SessionID, c.Gateway, callID, c.Phase.String()
				}
			}
			findings = append(findings, rep.Findings...)
			standing = append(standing, rep.Standing...)
			recs = append(recs, rep.Records...)
		}
	}

	v := p.cfg.Policy.Decide(t, append(findings[:len(findings):len(findings)], standing...))
	if len(errs) > 0 {
		p.stats.failed.Add(1)
		p.log.Error("analysis incomplete", append(p.callAttrs(c, callID), "phase", c.Phase, "err", errors.Join(errs...))...)
		v = p.cfg.Policy.Incomplete(t, v, errs)
	}
	if v.Action == gateway.Block && c.Enforce {
		p.stats.blocked.Add(1)
		p.log.Warn("blocked", append(p.callAttrs(c, callID), "phase", c.Phase, "session", t.SessionID, "rules", v.Rules)...)
	}
	for _, f := range findings {
		recs = append(recs, Record{Kind: KindFinding, Value: f})
	}
	if len(p.cfg.Observers) > 0 {
		o := &Observation{Turn: t, Findings: findings, Standing: standing, Verdict: v, Errors: errs, Elapsed: time.Since(start)}
		for _, obs := range p.cfg.Observers {
			recs = append(recs, obs.Observe(o)...)
		}
	}
	if t.claims != nil {
		for i := range recs {
			recs[i].claims = t.claims
		}
	}
	for i := range report {
		report[i].claims = t.New.undecodedClaims
	}
	p.out.emit(append(recs, report...)...)
	return v
}

// markReply marks, in the caller's scope, what the call's reply said (appendTurnKeys), so a later
// request resending the reply as a model turn is taken as the model's, and one resending what no
// reply said is recorded as a turn the client wrote; and marks the end of the request it answers
// as replied (repliedEntry), so the model turn that starts there is checked at all. The reply's
// marks are claimed with its records: a reply whose records are dropped is recorded, as
// client-sent, when a request resends it. A reply whose request body the call does not carry
// marks no request as replied, and the turn resending it is not checked.
func (p *Pipeline) markReply(ctx context.Context, c *gateway.Call) (*claims, error) {
	r := c.Response
	if r == nil {
		return nil, nil
	}
	scope := callScope(&c.Client)
	var entries []store.Entry
	for _, k := range appendTurnKeys(nil, scope, r.Parts) {
		entries = append(entries, store.Entry{Key: k, Value: seenValue, TTL: p.cfg.SeenTTL})
	}
	marks := len(entries)
	// The replied mark goes last: a store that applies the batch in order never says a reply
	// was recorded before its marks are there. It says the whole reply was, so it is written only
	// for a call that carries one: not a reply cut at the adapter's limit or with stream events
	// that did not decode, whose marks would miss the turn the client resends whole, and not a
	// call with no reply parts at all (a usage report), which records no reply.
	if !c.Truncated && r.Unread == 0 && len(r.Parts) > 0 {
		head, ok, err := p.replyHead(ctx, c, scope)
		if err != nil {
			return nil, err
		}
		if ok {
			entries = append(entries, repliedEntry(head, p.cfg.SeenTTL))
		}
	}
	if len(entries) == 0 {
		return nil, nil
	}
	added, err := p.cfg.Store.Add(ctx, entries...)
	if err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	cl := &claims{store: p.cfg.Store, seen: p.seen, chains: p.chains}
	for i, ok := range added[:marks] {
		if ok {
			cl.keys = append(cl.keys, entries[i].Key)
		}
	}
	return cl, nil
}

// replyHead is the head the request phase stored where the reply's request ends (requestEnd),
// read from the request body the reply call carries, or, for a call that carries none (LiteLLM
// names a session by its trace id and then hands a reply over without its request), from what
// the request phase kept under the call's id (callEndKey).
func (p *Pipeline) replyHead(ctx context.Context, c *gateway.Call, scope string) (stableChain, bool, error) {
	if len(c.RequestBody) == 0 {
		key := callEndKey(c)
		if key == "" {
			return stableChain{}, false, nil
		}
		vals, err := p.cfg.Store.Get(ctx, key)
		if err != nil {
			return stableChain{}, false, fmt.Errorf("store: %w", err)
		}
		var head stableChain
		if len(vals) != 1 || len(vals[0]) != len(head) {
			return stableChain{}, false, nil
		}
		copy(head[:], vals[0])
		return head, true, nil
	}
	r, err := codec.SkimSplitRequest(c.Protocol, c.RequestBody, nil)
	if err != nil {
		return stableChain{}, false, nil
	}
	head, ok := requestEnd(p.chains, scope, r, time.Now())
	return head, ok, nil
}

// callEndKey is the store key under which a request keeps its end head for its reply: the
// gateway's id of the call, in the caller's scope, so a reply finds its own request's end and no
// other caller's. "" for a call with no id.
func callEndKey(c *gateway.Call) string {
	if c.ID == "" {
		return ""
	}
	d := digest{h: sha256.New()}
	d.field(c.Gateway)
	d.field(c.ID)
	return storeKey("callend/", callScope(&c.Client), "", d.h.Sum(d.buf[:0]))
}

// decode fills the call's Request or Response from its Body when the adapter left decoding to
// the pipeline. A request is skimmed: analysis reads what is new, and the history a client
// resends with every call is measured, not decoded.
func decode(c *gateway.Call) error {
	switch c.Phase {
	case gateway.PhaseRequest:
		if c.Request != nil {
			return nil
		}
		if c.Body == nil {
			return errors.New("request call carries no content")
		}
		r, err := codec.SkimSplitRequest(c.Protocol, c.Body, c.BodyMessages)
		if err != nil {
			return fmt.Errorf("decode request: %w", err)
		}
		c.Request = r
		if c.Stream {
			r.Stream = true
		}
		if c.Model == "" {
			c.Model = r.Model
		}
	case gateway.PhaseResponse:
		if c.Response != nil {
			return nil
		}
		if c.Body == nil {
			return errors.New("response call carries no content")
		}
		r, err := codec.DecodeResponseWithRequest(c.Protocol, c.Body, c.RequestBody)
		if err != nil {
			return fmt.Errorf("decode response: %w", err)
		}
		c.Response = r
		if c.Model == "" {
			c.Model = r.Model
		}
	default:
		return fmt.Errorf("unknown phase %d", c.Phase)
	}
	return nil
}

// sessionID names the call's conversation, and reads the provider response its request continues
// (Turn.PreviousResponse). It reads no store: everything it uses is on the call, so both phases of
// a call reach the same name by the same function, in any order and on any replica.
//
// The session is a session header the client sent, or the gateway's own conversation id; failing
// both, what the request's body says (callRoot; a reply reads the body of the request it answers,
// Call.RequestBody): the provider's conversation id, or the conversation's root (rootSession);
// failing those, the call itself (callSession). named reports that the client, the gateway or the
// provider named it (a header, the gateway's conversation id, the provider's conversation id), not
// the pipeline: only there is a resent tail taken for a retry. A request that continues
// previous_response_id, with nothing else naming its conversation, is its own session: the response
// it continues is on its events, and on its reply's, for whoever stitches the turns of such a chain
// together.
func (p *Pipeline) sessionID(c *gateway.Call) (session string, named bool, previous string) {
	for _, h := range p.cfg.SessionHeaders {
		if v := c.Client.Headers[h]; v != "" {
			return boundSession(v), true, decodedPrevious(c)
		}
	}
	if c.Client.Session != "" {
		return boundSession(c.Client.Session), true, decodedPrevious(c)
	}
	root, ok := callRoot(c)
	switch {
	case !ok:
	case root.Conversation != "":
		return boundSession(root.Conversation), true, root.PreviousResponse
	case root.PreviousResponse != "":
		return p.callSession(c), false, root.PreviousResponse
	default:
		if s, ok := rootSession(c, &root, p.sessionKey); ok {
			return s, false, ""
		}
	}
	return p.callSession(c), false, ""
}

// callID is the id the pipeline writes for a call: on its findings, and in its own session's name
// (callSession). Without a session key it is the gateway's id as the gateway sent it. With one it
// is MetadataHashPrefix and an HMAC-SHA-256 under the key of the gateway and the id: an adapter may
// have nothing but the call's content to correlate its two phases by (Portkey's id is checksums
// and the length of the request body), and a plain digest of a request, beside an app whose
// system text is known, confirms a guessed message. Keyed, both phases of a call and every replica
// sharing the key still write the same id. The gateway's own log lines keep the id as sent, which
// is how an operator finds a call in the gateway's logs.
func (p *Pipeline) callID(c *gateway.Call) string {
	if p.sessionKey == nil {
		return c.ID
	}
	d := newDigest(p.sessionKey)
	d.field("call")
	d.field(c.Gateway)
	d.field(c.ID)
	return obs.MetadataHashPrefix + d.hex()
}

// callAttrs are the log attributes naming a call: the gateway, and the call's id as the gateway sent
// it, which finds the call in the gateway's own logs. With a session key they add the keyed id its
// findings and its own session carry (callID; written, when the run derived it already), which
// joins those records to the line. The plain id stays in the operator's logs.
func (p *Pipeline) callAttrs(c *gateway.Call, written string) []any {
	attrs := []any{"gateway", c.Gateway, "call_id", c.ID}
	if p.sessionKey == nil {
		return attrs
	}
	if written == "" {
		written = p.callID(c)
	}
	return append(attrs, "keyed_call_id", written)
}

// callSession is the session of a call nothing else names: the call's own, "<gateway>:<call id>",
// by the id the pipeline writes for it (callID).
func (p *Pipeline) callSession(c *gateway.Call) string {
	return boundSession(c.Gateway + ":" + p.callID(c))
}

// maxSessionID is the longest session id kept as the client or gateway sent it. Harnesses send
// UUIDs and the like; a longer one is a client's choice, and was copied into every store key and
// memo entry of its session (one call with a 60 KiB id and 20,000 tools allocated 1.2 GiB) and
// into every event.
const maxSessionID = 256

// boundSession is s, or, when longer than maxSessionID, "sha256:" and the hex SHA-256 of s:
// fixed-size, and the same for every call that sends s, so a session stays one session.
func boundSession(s string) string {
	if len(s) <= maxSessionID {
		return s
	}
	sum := sha256.Sum256([]byte(s))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// decodedPrevious is the response a decoded request continues. A reply whose session a header
// names does not read it: that would mean scanning the request's body, and its session already
// holds the chain.
func decodedPrevious(c *gateway.Call) string {
	if c.Phase == gateway.PhaseRequest && c.Request != nil {
		return c.Request.PreviousResponse
	}
	return ""
}

// callRoot reads what the body of a call's request says about its conversation: a request's
// Body, a reply's RequestBody. A call without one has no root.
func callRoot(c *gateway.Call) (codec.Root, bool) {
	body := c.Body
	if c.Phase == gateway.PhaseResponse {
		body = c.RequestBody
	}
	if body == nil {
		return codec.Root{}, false
	}
	r, err := codec.ReadRoot(c.Protocol, body)
	return r, err == nil
}

// rootSession names a conversation no header names by its root, which a client resends unchanged
// with every call: a digest of the gateway, the client's harness, the caller's identity (every
// field the gateway resolved), the system text sent ahead of the conversation, as written, and
// its first non-system message, as "root:<hex>". A call with no identity at all gets no root: the
// root would then merge different people's conversations that open alike. With key, the digest is
// an HMAC-SHA-256 under it: the id is written on every event, and a plain one, for an app whose
// system text and callers are known, confirms a guessed first message.
//
// It is a heuristic. Two conversations of one caller in one harness with the same system text
// that open with the same message are one session; they share a session.id, and lose nothing, as
// a root session never takes a tail for a retry. A client that changes its system text part-way
// through a conversation splits it into two sessions there. System text sent after the messages
// (an Anthropic body may send it last) is not read, as that would mean reading past the whole
// history. A stateful request has no root (sessionID).
func rootSession(c *gateway.Call, root *codec.Root, key []byte) (string, bool) {
	id := c.Client.Identity
	if id == (gateway.Identity{}) || root.First == nil {
		return "", false
	}
	d := newDigest(key)
	d.field(c.Gateway)
	d.field(harness.Identify(c.Client.UserAgent).Name)
	for _, f := range [...]string{id.User, id.Email, id.Team, id.Org, id.Key} {
		d.field(f)
	}
	d.int(len(root.System))
	for _, s := range root.System {
		d.bytes(s)
	}
	d.message(root.First)
	return "root:" + d.hex(), true
}
