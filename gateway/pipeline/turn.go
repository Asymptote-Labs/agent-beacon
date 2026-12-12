package pipeline

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"slices"
	"time"
	"unsafe"

	"github.com/asymptote-labs/agent-beacon/gateway"
	"github.com/asymptote-labs/agent-beacon/gateway/harness"
	"github.com/asymptote-labs/agent-beacon/gateway/llm"
	"github.com/asymptote-labs/agent-beacon/gateway/llm/codec"
	"github.com/asymptote-labs/agent-beacon/gateway/store"
)

// Turn is one call as analyzers see it.
//
// A turn carries no per-session memory. Clients resend the whole conversation on every call, so
// the request itself says what is new (the tail after the model's last turn) and which tool call
// each result answers. What a session has reported before, and anything else that must outlive
// the call, lives in Store, so any replica can serve any call.
type Turn struct {
	Call      *gateway.Call
	SessionID string
	// PreviousResponse is the provider response the call's request continues (OpenAI Responses'
	// previous_response_id): on a request that names one, and on its reply when the reply's
	// session was named from the request's body. Such a call is its own session unless something
	// else names its conversation, so this, with each reply's response id, is what links its turns.
	PreviousResponse string
	Harness          harness.Harness
	// New is what this call adds to what the session has reported. Verdicts should still weigh
	// the whole request: every call puts all of it in front of the model.
	New Delta
	// Store is the shared state store. Analyzers namespace their keys ("<analyzer>/...").
	Store store.Store
	// Events are the Beacon events the events analyzer built for this call, in order. Analyzers
	// after it read them here.
	Events []*Event
	// Resent lists the content of this request the session already reported (system messages,
	// MCP tool definitions), when an analyzer is a ResentReader; nil otherwise.
	Resent []*Resent

	wantsResent bool
	calls       map[string]llm.ToolCall
	// claims are the marks this call added, released if its records are dropped.
	claims *claims
}

// WantsResent reports whether an analyzer reads Resent, so whoever builds the turn's events
// lists it.
func (t *Turn) WantsResent() bool { return t.wantsResent }

// Delta is the part of a turn that is new.
type Delta struct {
	// System holds system messages whose text the session has not reported before.
	System []llm.Message
	// Tools holds tool definitions the session has not reported before.
	Tools []llm.Tool
	// Tail is the conversation after the model's last turn, system messages excluded: the user
	// turns and tool results this request adds. It needs no memory to compute.
	Tail []llm.Message
	// TailReported reports that the session already reported this tail: the request is a
	// client's retry of one it sent before. Its tail is still analyzed, but not recorded again.
	TailReported bool
	// History holds the messages before the tail that the call's scope never recorded, in order:
	// the user turns and tool results no earlier call of the scope carried, as a resumed or
	// compacted conversation sends, and as a client writing earlier turns itself does, and the
	// model turns the client sent among them. A user turn or tool result is recorded as the tail
	// is; a model turn is recorded as input the client sent, never as the model's output. In a
	// stateful request (llm.Request.Stateful) it is every message before the tail: the provider
	// holds the earlier turns, so all of them are input the client sent now.
	History []llm.Message
	// HistoryAssistant counts the model turns in History: turns the client sent as the model's,
	// after user turns or results the scope never recorded, or anywhere in a history that matched
	// nothing it recorded.
	HistoryAssistant int
	// HistoryMatched reports that the request resent a prefix an earlier call of its scope
	// carried, and HistoryFrom is where it ends: the history after it was checked message by
	// message. Unset, HistoryFrom is 0 and all the history was checked.
	HistoryMatched bool
	HistoryFrom    int
	// checked and viaMemo say the history was checked, and matched in this process's memo
	// (Stats.History).
	checked, viaMemo bool
	// undecoded counts the history messages that did not decode (codec.Expand) and that the
	// scope never reported: their content went unrecorded, and undecodedErr says why the first
	// did not. One the scope reported before is not counted again (undecodedEntries).
	// undecodedClaims are the marks saying they were reported, with the chain heads stored past
	// them, to be released if the report is not written; the call's other marks stay with its
	// other records.
	undecoded       int
	undecodedErr    error
	undecodedClaims *claims
	// Output is the model's reply, on the response phase.
	Output *llm.Response
}

// ToolCall returns the call a tool result answers. The conversation is resent with every request,
// so the call is in the same request as its result; a request that does not carry its history
// (a Responses call continuing previous_response_id) has no calls to find.
func (t *Turn) ToolCall(id string) (llm.ToolCall, bool) {
	if t.calls == nil {
		t.calls = map[string]llm.ToolCall{}
		if r := t.Call.Request; r != nil {
			for _, m := range r.Messages {
				for _, c := range llm.ToolCalls(m.Parts) {
					t.calls[c.ID] = c
				}
			}
		}
	}
	c, ok := t.calls[id]
	return c, ok
}

// deltaInput is what requestDelta reads besides the request.
type deltaInput struct {
	store    store.Store
	seen     *seenMemo
	chains   *chainMemo
	scope    string
	session  string
	ttl      time.Duration
	retries  bool
	protocol llm.Protocol // the request's, to decode more of it (codec.Expand)
	// callEnd, when set, is the store key under which the request's end head is kept for its
	// reply (callEndKey): a reply call that does not carry its request finds it there.
	callEnd string
}

// modelRun is a run of model messages in a request's history, [start, end), whose marks are n
// entries from entry (appendTurnEntries).
type modelRun struct{ start, end, entry, n int }

// requestDelta computes what a request adds, and the marks it added that say so (claims, nil when
// it added none). The tail is stateless; system text and tool definitions are resent on every
// call, so whether the session reported them before is asked of the store, unless the memo says
// this process already confirmed the same set; and so is whether it reported this very tail,
// which a client's retry sends again, when retries is set (a session the client or the gateway
// named, a request that resends its history). The history before the tail is checked against what
// the scope recorded (checkHistory), and what it never recorded is added. Everything is asked in
// one batch.
//
// An error never cuts the delta short: whatever the store or the codec could not answer counts as
// new, and the errors are returned with the delta. A record reported twice is better than one
// never reported. A lookup that failed checks the whole history; a history message that did not
// decode is marked as reported, and counted (Delta.undecoded) when the scope never reported it,
// with what follows it then taken as new; an Add that failed makes everything new. Returning
// early instead, as the lookup and the decode once did, dropped the call's new system prompt, tool
// definitions and unrecorded history with nothing but a log line.
func requestDelta(ctx context.Context, in *deltaInput, r *llm.Request) (Delta, *claims, error) {
	var d Delta
	var cl *claims
	claim := func() *claims {
		if cl == nil {
			cl = &claims{store: in.store, seen: in.seen, chains: in.chains}
		}
		return cl
	}
	reportClaim := func() *claims {
		if d.undecodedClaims == nil {
			d.undecodedClaims = &claims{store: in.store, chains: in.chains}
		}
		return d.undecodedClaims
	}
	now := time.Now()
	start := llm.TailStart(r.Messages)
	for _, m := range r.Messages[start:] {
		if m.Role != llm.RoleSystem {
			d.Tail = append(d.Tail, m)
		}
	}
	mk := seenKey{in.scope, in.session}
	fp := in.seen.fingerprint(r)
	known := in.seen.known(mk, fp, now)
	var systems []llm.Message
	n := len(d.Tail) + 4
	if !known {
		n += len(r.Tools) + 2
	}
	entries := make([]store.Entry, 0, n)
	if !known {
		for _, m := range r.Messages {
			if m.Role == llm.RoleSystem {
				systems = append(systems, m)
				entries = append(entries, seenEntry(in.scope, in.session, in.ttl, "system", m.Text()))
			}
		}
		for _, t := range r.Tools {
			entries = append(entries, seenEntry(in.scope, in.session, in.ttl, "tool", t.Name, t.Description, unsafe.String(unsafe.SliceData(t.Parameters), len(t.Parameters))))
		}
	}
	tail := -1
	if len(d.Tail) > 0 && in.retries {
		tail = len(entries)
		entries = append(entries, tailEntry(in.scope, in.session, in.ttl, r.Messages, start, d.Tail))
	}
	var hc historyCheck
	var errs []error
	region, headsAt := -1, -1
	// reports are the indexes in entries of the marks saying an element that did not decode was
	// reported, in order.
	var reports []int
	var runs []modelRun
	if !r.Stateful() && chainable(r) {
		d.checked = true
		var err error
		if hc, err = checkHistory(ctx, in.store, in.chains, in.scope, r, now); err != nil {
			errs = append(errs, fmt.Errorf("store: %w", err))
		}
		if hc.from < start {
			for i := hc.from; i < start; i++ {
				if r.Messages[i].Elided {
					if err := codec.Expand(in.protocol, r, hc.from); err != nil {
						d.undecodedErr = err
						errs = append(errs, fmt.Errorf("history: %w", err))
					}
					break
				}
			}
			// A message still elided did not decode: it has no content to mark as recorded, so
			// its element's bytes are marked as judged and as reported instead, once for all the
			// messages the element holds.
			region = len(entries)
			for i := hc.from; i < start; i++ {
				switch m := &r.Messages[i]; {
				case m.Role == llm.RoleSystem:
				case m.Elided:
					if !sameElided(r.Messages, hc.from, i) {
						judged, reported := undecodedEntries(in.scope, in.ttl, m)
						reports = append(reports, len(entries)+1)
						entries = append(entries, judged, reported)
					}
				case m.Role == llm.RoleAssistant:
					run := modelRun{start: i, end: modelRunEnd(r.Messages, i, start), entry: len(entries)}
					entries = appendTurnEntries(entries, in.scope, in.ttl, r.Messages[run.start:run.end])
					run.n = len(entries) - run.entry
					runs = append(runs, run)
					i = run.end - 1
				default:
					entries = append(entries, msgEntry(in.scope, in.ttl, m))
				}
			}
		}
		for i := range d.Tail {
			entries = append(entries, msgEntry(in.scope, in.ttl, &d.Tail[i]))
		}
		// A head says everything before it was recorded, or reported as unreadable: it is
		// stored past a message that did not decode too, as the message is marked reported with
		// it, so the next request resending the message matches the head and reports nothing
		// again. Stored only while no message was unreadable, as it once was, every later
		// request of the conversation reported the message again, and the model turns after it
		// with it. It is claimed with the report as well as with the call's records: a report
		// not written releases it, so the next request reaches the message and reports it.
		headsAt = len(entries)
		for _, h := range hc.heads[:hc.n] {
			entries = append(entries, store.Entry{Key: chainKey(h.stable), Value: seenValue, TTL: in.ttl})
		}
		if in.callEnd != "" {
			for _, h := range hc.heads[:hc.n] {
				if h.at == len(r.Messages) {
					entries = append(entries, store.Entry{Key: in.callEnd, Value: slices.Clone(h.stable[:]), TTL: in.ttl})
				}
			}
		}
	}
	if r.Stateful() {
		statefulHistory(in.protocol, r, start, &d, &errs)
	}
	if len(entries) == 0 && region < 0 {
		return d, cl, errors.Join(errs...)
	}
	added, err := in.store.Add(ctx, entries...)
	if err != nil {
		errs = append(errs, fmt.Errorf("store: %w", err))
	}
	if err == nil {
		for i := range entries {
			if len(reports) > 0 && reports[0] == i {
				reports = reports[1:]
				if added[i] {
					c := reportClaim()
					c.keys = append(c.keys, entries[i].Key)
				}
				continue
			}
			if !added[i] {
				continue
			}
			if headsAt >= 0 && i >= headsAt && d.undecodedClaims != nil {
				c := reportClaim()
				c.keys = append(c.keys, entries[i].Key)
			}
			c := claim()
			c.keys = append(c.keys, entries[i].Key)
		}
	}
	isNew := func(i int) bool { return err != nil || added[i] }
	if !known {
		for i, m := range systems {
			if isNew(i) {
				d.System = append(d.System, m)
			}
		}
		for i, t := range r.Tools {
			if isNew(len(systems) + i) {
				d.Tools = append(d.Tools, t)
			}
		}
		if err == nil {
			in.seen.confirm(mk, fp, now.Add(in.ttl))
			c := claim()
			c.memo, c.memoed = mk, true
		}
	}
	if tail >= 0 && err == nil && !added[tail] {
		d.TailReported = true
	}
	d.HistoryMatched, d.HistoryFrom = hc.found, hc.from
	d.viaMemo = hc.viaMemo
	if region >= 0 {
		// A model turn after history the scope never recorded, or in a history that matched
		// nothing it recorded, is one the client sent as the model's. The model reads it as its
		// own, so an instruction placed there, or in a reply the client prefilled, is recorded
		// with the rest. A message that did not decode holds what no one can tell was recorded:
		// what follows it the first time the scope judges it is taken as following unrecorded
		// history, and after that as following any history the scope recorded, so the model
		// turns after it are judged once, whether or not its report was written.
		//
		// A model turn after history the scope recorded is the model's when a reply the scope
		// recorded said what it holds (appendTurnKeys). One no reply said is a turn the client
		// wrote, after a "please continue" it sent before as surely as after a turn it never
		// sent, with one exception: where a request the scope recorded ended (its chain head is
		// stored) and its reply was not recorded (no repliedEntry: a Portkey stream, no reply
		// phase, refused under load, still being analyzed), the turn cannot be checked and is
		// taken as that reply. Taken on trust everywhere, as it once was, a client that had once
		// sent any user turn could follow it with any model text or call it liked, and nothing
		// was recorded. The exception needs the request's own chain head, not only its user
		// turn: a client that re-encodes the history so no head matches has no reply to claim.
		after, k, next := !hc.found, region, 0
		judged, reported := false, false
		type pick struct {
			i int
			// check indexes the run whose marks the pick waits on (checks), or is -1.
			check int
		}
		var picks []pick
		var checks []string
		for i := hc.from; i < start; i++ {
			m := &r.Messages[i]
			switch {
			case m.Role == llm.RoleSystem:
			case m.Elided:
				if !sameElided(r.Messages, hc.from, i) {
					judged, reported = isNew(k), isNew(k+1)
					k += 2
				}
				if reported {
					d.undecoded++
				}
				after = judged
			case m.Role == llm.RoleAssistant:
				run := runs[next]
				next++
				unmarked := false
				for j := k; j < k+run.n; j++ {
					unmarked = unmarked || isNew(j)
				}
				k += run.n
				i = run.end - 1
				check := -1
				if !after {
					if !unmarked {
						continue
					}
					// A start checkHistory did not fold ends no request it can name: the run
					// is the client's.
					if head, ok := hc.stableAt(run.start); ok {
						check = len(checks) / 2
						checks = append(checks, chainKey(head), repliedEntry(head, in.ttl).Key)
					}
				}
				for j := run.start; j < run.end; j++ {
					picks = append(picks, pick{i: j, check: check})
				}
			default:
				after = isNew(k)
				if after {
					picks = append(picks, pick{i: i, check: -1})
				}
				k++
			}
		}
		// unchecked[c]: run c starts where a recorded request ended whose reply was not recorded.
		unchecked := make([]bool, len(checks)/2)
		if len(checks) > 0 {
			vals, gerr := in.store.Get(ctx, checks...)
			for c := range unchecked {
				// A failed lookup cannot say the reply was recorded: the run is not checked,
				// as a failed lookup records no more than a working one.
				unchecked[c] = gerr != nil || (vals[2*c] != nil && vals[2*c+1] == nil)
			}
			if gerr != nil {
				errs = append(errs, fmt.Errorf("store: %w", gerr))
			}
		}
		for _, p := range picks {
			if p.check >= 0 && unchecked[p.check] {
				continue
			}
			m := &r.Messages[p.i]
			if m.Role == llm.RoleAssistant {
				d.HistoryAssistant++
			}
			d.History = append(d.History, *m)
		}
	}
	if err == nil {
		for _, h := range hc.heads[:hc.n] {
			if h.cached {
				continue
			}
			in.chains.put(h.local, h.stable, now.Add(in.ttl))
			c := claim()
			c.heads = append(c.heads, h.local)
			if d.undecodedClaims != nil {
				d.undecodedClaims.heads = append(d.undecodedClaims.heads, h.local)
			}
		}
	}
	return d, cl, errors.Join(errs...)
}

// tailEntry is the store entry marking a request's tail as reported in a session: a digest of
// where the tail starts, the model turn it answers and its content, so a retry of the request
// finds it and a later turn with the same words (another "continue") does not.
func tailEntry(scope, session string, ttl time.Duration, msgs []llm.Message, start int, tail []llm.Message) store.Entry {
	d := digest{h: sha256.New()}
	d.int(start)
	if start > 0 {
		d.message(&msgs[start-1])
	}
	for i := range tail {
		d.message(&tail[i])
	}
	return store.Entry{Key: storeKey("tail/", scope, session, d.h.Sum(d.buf[:0])), Value: seenValue, TTL: ttl}
}

// digest hashes content stably across processes and replicas (SHA-256, truncated to 128 bits when
// rendered), each field length-prefixed so no two sequences of fields hash alike.
type digest struct {
	h   hash.Hash
	buf [sha256.Size]byte
}

// newDigest is a digest under key (HMAC-SHA-256 rather than SHA-256), or unkeyed without one.
func newDigest(key []byte) *digest {
	if key != nil {
		return &digest{h: hmac.New(sha256.New, key)}
	}
	return &digest{h: sha256.New()}
}

func (d *digest) int(n int) {
	binary.BigEndian.PutUint64(d.buf[:8], uint64(n))
	d.h.Write(d.buf[:8])
}

// field writes s after its length, hashed in place.
func (d *digest) field(s string) {
	d.bytes(unsafe.Slice(unsafe.StringData(s), len(s))) // Write neither keeps nor modifies it
}

// bytes writes b after its length.
func (d *digest) bytes(b []byte) {
	d.int(len(b))
	d.h.Write(b)
}

// message writes a message's role and parts, after their count, so no two sequences of messages
// hash alike.
func (d *digest) message(m *llm.Message) {
	d.field(string(m.Role))
	d.int(len(m.Parts))
	for i := range m.Parts {
		d.part(&m.Parts[i])
	}
}

func (d *digest) part(p *llm.Part) {
	d.int(int(p.Kind))
	switch {
	case p.Call != nil:
		d.field(p.Call.ID)
		d.field(p.Call.Name)
		d.field(p.Call.Arguments)
	case p.Result != nil:
		d.field(p.Result.CallID)
		isError := 0
		if p.Result.IsError {
			isError = 1
		}
		d.int(isError)
		for i := range p.Result.Parts {
			d.part(&p.Result.Parts[i])
		}
	case p.Media != nil:
		d.field(p.Media.Type)
		d.field(p.Media.MIME)
		d.field(p.Media.URL)
		d.field(p.Media.Data)
	default:
		d.field(p.Text)
	}
}

// hex renders the digest's first 128 bits in hex.
func (d *digest) hex() string {
	var hexed [32]byte
	hex.Encode(hexed[:], d.h.Sum(d.buf[:0])[:16])
	return string(hexed[:])
}

// seenEntry is the store entry marking content as reported in a session of a scope: a digest of
// its fields, each length-prefixed and hashed in place (copying a 12 KB system prompt or a tool
// schema to hash it was a sixth of the call path's allocation). Joined with a NUL and no lengths,
// as they once were, a tool named "get\x00X" described "Y" and one named "get" described "X\x00Y"
// were one key, and the second was never recorded.
func seenEntry(scope, session string, ttl time.Duration, fields ...string) store.Entry {
	d := digest{h: sha256.New()}
	for _, f := range fields {
		d.field(f)
	}
	return store.Entry{Key: storeKey("seen/", scope, session, d.h.Sum(d.buf[:0])), Value: seenValue, TTL: ttl}
}

// seenValue is the value of every seen entry; stores copy what they keep.
var seenValue = []byte{1}

// noScope is the scope of a call that names neither an identity nor an address: every such
// caller shares it, since nothing tells them apart.
const noScope = "-"

// callScope names whose state a call's keys belong to: the caller's identity as the adapter
// resolved it, else its address, else noScope. Keyed by session alone, as it once was, the
// state was anyone's who knew the session id: content one caller sent first was marked reported
// for another, whose identical call then wrote nothing.
func callScope(c *gateway.Client) string {
	id := &c.Identity
	if *id == (gateway.Identity{}) && c.Address == "" {
		return noScope
	}
	d := digest{h: sha256.New()}
	if *id != (gateway.Identity{}) {
		d.field("identity")
		for _, f := range [...]string{id.User, id.Email, id.Team, id.Org, id.Key} {
			d.field(f)
		}
	} else {
		d.field("address")
		d.field(c.Address)
	}
	return d.hex()
}

// statefulHistory adds to d the messages of a stateful request (Request.Stateful) before its
// tail. The provider holds the conversation's earlier turns, so every item the request carries
// is input the client sent now, wherever it put its last model turn: a user turn or tool result
// before that turn is recorded as the tail is, and the model turn itself, which the provider
// never wrote, as input the client sent (Delta.HistoryAssistant). Recording only the tail, as it
// once was, let a client place an instruction before a model turn it wrote and leave no trace.
// Nothing is marked in the store: such a request is never a retry, and nothing of it is resent.
func statefulHistory(p llm.Protocol, r *llm.Request, start int, d *Delta, errs *[]error) {
	for i := range start {
		if r.Messages[i].Elided {
			if err := codec.Expand(p, r, 0); err != nil {
				d.undecodedErr = err
				*errs = append(*errs, fmt.Errorf("stateful input: %w", err))
			}
			break
		}
	}
	for i := range start {
		switch m := &r.Messages[i]; {
		case m.Role == llm.RoleSystem:
		case m.Elided:
			if !sameElided(r.Messages, 0, i) {
				d.undecoded++
			}
		case m.Role == llm.RoleAssistant:
			d.HistoryAssistant++
			d.History = append(d.History, *m)
		default:
			d.History = append(d.History, *m)
		}
	}
}
