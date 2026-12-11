package pipeline

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"hash/maphash"
	"math/bits"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/asymptote-labs/agent-beacon/gateway/llm"
	"github.com/asymptote-labs/agent-beacon/gateway/llm/codec"
	"github.com/asymptote-labs/agent-beacon/gateway/store"
)

// The history a request resends is checked against what its scope recorded.
//
// A request resends its conversation, and the tail (what follows the model's last turn) is all
// that is new in a conversation the gateway saw from the start. Taken on trust, as it once was,
// the rest let a client put anything in front of the model unrecorded: a user turn or a tool
// result before a model turn it wrote itself, or before a reply it prefilled.
//
// So each call stores the head of a chain over the raw elements of its message array, at its end
// and where its tail starts, under its scope (callScope). A later request whose elements up to one
// of its last model turns (where an earlier request of the conversation ended) chain to a stored
// head resent only what an earlier call carried; everything after that prefix is checked message
// by message against the messages the scope recorded, and what it never recorded is recorded now.
//
// The store's chain is SHA-256, so any replica finds what another stored. Each process also keeps
// a memo from its own chain of the elements' maphashes (which the skim computes for every element
// anyway) to the stable chain at the same place, so that a request resending a prefix this
// process saw hashes only what follows it. A memo miss (another replica, a restart, an edited
// history) hashes the history once.

// chainRuns is how many of a request's last model turns are looked back over for the prefix an
// earlier request ended with.
const chainRuns = 8

const (
	chainShards   = 64
	chainPerShard = 8192 // a full shard is cleared: a miss costs one pass over the history
)

// chainMemo maps the per-process chain of a conversation prefix to its stable chain, for prefixes
// whose heads this process stored or found stored.
type chainMemo struct {
	seed   maphash.Seed
	mix    [2]uint64 // the step's secret: an offset and an odd multiplier
	shards [chainShards]chainShard
}

type chainShard struct {
	mu sync.Mutex
	m  map[uint64]chainMark
}

type chainMark struct {
	stable stableChain
	until  time.Time
}

// stableChain is the store's chain value: the first 128 bits of a SHA-256.
type stableChain [16]byte

func newChainMemo() *chainMemo {
	c := &chainMemo{seed: maphash.MakeSeed()}
	var k [16]byte
	_, _ = rand.Read(k[:])
	c.mix = [2]uint64{binary.LittleEndian.Uint64(k[:8]), binary.LittleEndian.Uint64(k[8:]) | 1}
	for i := range c.shards {
		c.shards[i].m = map[uint64]chainMark{}
	}
	return c
}

func (c *chainMemo) shard(k uint64) *chainShard { return &c.shards[k%chainShards] }

func (c *chainMemo) get(k uint64, now time.Time) (stableChain, bool) {
	sh := c.shard(k)
	sh.mu.Lock()
	mark, ok := sh.m[k]
	sh.mu.Unlock()
	return mark.stable, ok && now.Before(mark.until)
}

func (c *chainMemo) put(k uint64, v stableChain, until time.Time) {
	sh := c.shard(k)
	sh.mu.Lock()
	if len(sh.m) >= chainPerShard {
		clear(sh.m)
	}
	sh.m[k] = chainMark{stable: v, until: until}
	sh.mu.Unlock()
}

func (c *chainMemo) forget(k uint64) {
	sh := c.shard(k)
	sh.mu.Lock()
	delete(sh.m, k)
	sh.mu.Unlock()
}

// start and step fold the per-process chain: seeded by the scope, then one element hash at a time.
// A step is one multiply: the element hashes are keyed by the skim's secret seed and the mix by
// this memo's, so nothing outside the process can steer two prefixes to one value.
func (c *chainMemo) start(scope string) uint64 { return maphash.String(c.seed, scope) }

func (c *chainMemo) step(h, elem uint64) uint64 {
	hi, lo := bits.Mul64(h^elem^c.mix[0], c.mix[1])
	return hi ^ lo
}

// stableStart and stableStep fold the stable chain: seeded by the scope, then each element's
// SHA-256.
func stableStart(scope string) stableChain {
	d := digest{h: sha256.New()}
	d.field("chain")
	d.field(scope)
	var out stableChain
	copy(out[:], d.h.Sum(d.buf[:0]))
	return out
}

func stableStep(prev stableChain, raw []byte) stableChain {
	var buf [len(stableChain{}) + sha256.Size]byte
	copy(buf[:], prev[:])
	elem := sha256.Sum256(raw)
	copy(buf[len(prev):], elem[:])
	sum := sha256.Sum256(buf[:])
	var out stableChain
	copy(out[:], sum[:])
	return out
}

func chainKey(v stableChain) string { return storeKey("chain/", "", "", v[:]) }

// storeKey renders a store key, prefix then each of scope and session that is set followed by a
// slash, then sum's first 128 bits in hex, in one allocation.
func storeKey(prefix, scope, session string, sum []byte) string {
	var hexed [32]byte
	hex.Encode(hexed[:], sum[:16])
	var b strings.Builder
	b.Grow(len(prefix) + len(scope) + len(session) + 2 + len(hexed))
	b.WriteString(prefix)
	for _, s := range [...]string{scope, session} {
		if s != "" {
			b.WriteString(s)
			b.WriteByte('/')
		}
	}
	b.Write(hexed[:])
	return b.String()
}

// startsElement reports that position i of msgs (0..len) is where an element starts, or the end:
// a prefix can end there.
func startsElement(msgs []llm.Message, i int) bool {
	return i == 0 || i == len(msgs) || msgs[i].Raw == nil || !llm.SameElement(msgs[i-1].Raw, msgs[i].Raw)
}

// chainable reports that every message of r but system instructions sent apart came from an
// element of its message array, which only a skim records.
func chainable(r *llm.Request) bool {
	elements := false
	for i := range r.Messages {
		m := &r.Messages[i]
		switch {
		case m.Raw != nil:
			elements = true
		case m.Role != llm.RoleSystem:
			return false
		}
	}
	return elements
}

// chainPos is a position of a request's message array a prefix ends at, and the prefix's chains.
type chainPos struct {
	at     int
	local  uint64
	stable stableChain
	known  bool // stable is set
	cached bool // the memo holds it already
}

// historyCheck is what a request's history adds to what its scope recorded.
type historyCheck struct {
	// from is where the history its scope recorded ends: the messages before it chained to a
	// stored head (or none did, and it is 0).
	from int
	// found reports that a stored head matched, and fromStable is its stable chain.
	found      bool
	fromStable stableChain
	// viaMemo reports that the match came from this process's memo, not the store.
	viaMemo bool
	// heads are the chain heads to store, n of them: where this request ends and where its tail
	// starts.
	heads [2]chainPos
	n     int
}

// checkHistory finds how much of r's history its scope recorded. It looks for the longest prefix
// ending at the start or end of one of r's last chainRuns model turns whose chain head is in the
// memo, else in the store, and returns the heads to store for r. The memo and store hold heads
// only of requests whose records were kept (claims).
//
// When the store cannot be asked, nothing says how much of the history was recorded, so none of
// it is taken as recorded: every message is checked against those the scope recorded, and the
// error is returned with the check. Taken as recorded instead, as it once was, a failed lookup
// left the request's earlier user turns and tool results unchecked.
func checkHistory(ctx context.Context, s store.Store, memo *chainMemo, scope string, r *llm.Request, now time.Time) (historyCheck, error) {
	msgs := r.Messages
	end, tail := len(msgs), llm.TailStart(msgs)
	var buf [2*chainRuns + 2]chainPos
	pos := buf[:0]
	addPos := func(at int) {
		// The empty prefix is every conversation's: a head there would match anything.
		if at == 0 || !startsElement(msgs, at) {
			return
		}
		for _, p := range pos {
			if p.at == at {
				return
			}
		}
		pos = append(pos, chainPos{at: at})
	}
	addPos(end)
	addPos(tail)
	for i, runs := end, 0; i > 0 && runs < chainRuns; runs++ {
		for i > 0 && msgs[i-1].Role != llm.RoleAssistant {
			i--
		}
		runEnd := i
		for i > 0 && msgs[i-1].Role == llm.RoleAssistant {
			i--
		}
		if i == runEnd {
			break
		}
		addPos(runEnd)
		addPos(i)
	}
	slices.SortFunc(pos, func(a, b chainPos) int { return a.at - b.at })
	// One pass folds the per-process chain at every position.
	h := memo.start(scope)
	for i, k := 0, 0; ; i++ {
		for k < len(pos) && pos[k].at == i {
			pos[k].local = h
			k++
		}
		if k == len(pos) || i == end {
			break
		}
		if msgs[i].Raw != nil && startsElement(msgs, i) {
			h = memo.step(h, msgs[i].ChainHash)
		}
	}
	// The longest prefix the memo knows: the request itself when it is a retry.
	var hc historyCheck
	for k := len(pos) - 1; k >= 0; k-- {
		if v, ok := memo.get(pos[k].local, now); ok {
			hc.from, hc.found, hc.viaMemo, pos[k].cached = pos[k].at, true, true, true
			hc.fromStable = v
			foldStable(msgs, hc.from, v, pos)
			break
		}
	}
	var err error
	if !hc.found {
		// A miss: the stable chain at every position, in one pass, then which the store holds.
		foldStable(msgs, 0, stableStart(scope), pos)
		keys := make([]string, 0, len(pos))
		for _, p := range pos {
			keys = append(keys, chainKey(p.stable))
		}
		var vals [][]byte
		if vals, err = s.Get(ctx, keys...); err != nil {
			vals = nil
		}
		for k, val := range vals {
			if val != nil {
				hc.from, hc.found, hc.fromStable = pos[k].at, true, pos[k].stable
			}
		}
	}
	for _, p := range pos {
		if p.known && p.at >= hc.from && (p.at == end || p.at == tail) && hc.n < len(hc.heads) {
			hc.heads[hc.n] = p
			hc.n++
		}
	}
	return hc, err
}

// foldStable folds the stable chain of msgs on from position from, where it is v, setting the
// stable chain of every position of pos (sorted) at or after from.
func foldStable(msgs []llm.Message, from int, v stableChain, pos []chainPos) {
	k := 0
	for k < len(pos) && pos[k].at < from {
		k++
	}
	for i := from; ; i++ {
		for k < len(pos) && pos[k].at == i {
			pos[k].stable, pos[k].known = v, true
			k++
		}
		if k == len(pos) || i == len(msgs) {
			return
		}
		if msgs[i].Raw != nil && startsElement(msgs, i) {
			v = stableStep(v, chainBytes(&msgs[i]))
		}
	}
}

// chainBytes is what the chain hashes of m's element: its bytes without prompt-cache markers,
// which clients move from turn to turn (llm.Message.ChainHash).
func chainBytes(m *llm.Message) []byte {
	if m.ChainHash == m.RawHash {
		return m.Raw
	}
	return codec.WithoutCacheMarkers(m.Raw)
}

// msgEntry is the store entry marking one message as recorded in a scope: a digest of its role
// and parts, as decoded, so a client re-encoding it (a cache_control marker moved on, members in
// another order) resends the same message.
func msgEntry(scope string, ttl time.Duration, m *llm.Message) store.Entry {
	d := digest{h: sha256.New()}
	d.message(m)
	return store.Entry{Key: storeKey("msg/", scope, "", d.h.Sum(d.buf[:0])), Value: seenValue, TTL: ttl}
}

// undecodedEntries are the store entries marking, in a scope, the element holding a message that
// did not decode: a digest of the bytes the chain hashes (chainBytes), as its content cannot be
// read to digest. judged says the model turns after it were judged, and is claimed with the call's
// records; reported says it was reported unreadable, and is claimed with that report alone
// (Delta.undecodedClaims). A request resending the element reports it again only once reported
// is released or expires, and records the model turns after it again only once judged is, as a
// decoded message's mark.
func undecodedEntries(scope string, ttl time.Duration, m *llm.Message) (judged, reported store.Entry) {
	sum := sha256.Sum256(chainBytes(m))
	return store.Entry{Key: storeKey("undecoded/", scope, "", sum[:]), Value: seenValue, TTL: ttl},
		store.Entry{Key: storeKey("unreadable/", scope, "", sum[:]), Value: seenValue, TTL: ttl}
}

// sameElided reports that message i of msgs is elided and comes from the element of the elided
// message before it, within the history checked from from: the element was marked with it.
func sameElided(msgs []llm.Message, from, i int) bool {
	return i > from && msgs[i].Elided && msgs[i-1].Elided && llm.SameElement(msgs[i-1].Raw, msgs[i].Raw)
}

// claims are the marks a call added that say content was recorded, released when the call's
// records are dropped instead (Record.claims) so that the content is recorded when it is sent
// again. Before, content was marked reported before its record was queued, so a record a full
// queue dropped was never recorded: a poisoned tool definition sent once among many went
// unrecorded for seen_ttl.
type claims struct {
	once   sync.Once
	store  store.Store
	keys   []string
	seen   *seenMemo
	memo   seenKey // the seenMemo entry the call confirmed, when confirmed
	memoed bool
	chains *chainMemo
	heads  []uint64
}

// release deletes the call's marks, once.
func (c *claims) release() {
	if c == nil {
		return
	}
	c.once.Do(func() {
		if len(c.keys) > 0 {
			_ = c.store.Delete(context.Background(), c.keys...)
		}
		if c.memoed {
			c.seen.forget(c.memo)
		}
		for _, h := range c.heads {
			c.chains.forget(h)
		}
	})
}

// A model turn a request resends is checked against the replies its scope recorded. Each reply
// marks, in its caller's scope, every text and tool call it holds (markReply), and a model turn in
// a later request's history is the model's only when each of its texts and calls carries a mark
// (requestDelta). A part is marked by what a client keeps of it when it resends the turn: a text
// with its surrounding whitespace trimmed, and a call by its name and its arguments as canonical
// JSON (a client decodes them and encodes them again, with its own spacing and member order), not
// by its id, which some protocols do not carry and gateways rewrite. Reasoning is not marked: its
// providers sign or encrypt what a client resends of it, and refuse what they did not write.

// replyPartKey is the store key marking part as said by a reply in scope; false for a part no
// mark checks (reasoning, media, an empty text).
func replyPartKey(scope string, p *llm.Part) (string, bool) {
	d := digest{h: sha256.New()}
	switch {
	case p.Kind == llm.PartText:
		t := strings.TrimSpace(p.Text)
		if t == "" {
			return "", false
		}
		d.field("text")
		d.field(t)
	case p.Kind == llm.PartToolCall && p.Call != nil:
		d.field("call")
		d.field(p.Call.Name)
		d.field(canonicalArguments(p.Call.Arguments))
	default:
		return "", false
	}
	return storeKey("reply/", scope, "", d.h.Sum(d.buf[:0])), true
}

// replyParts counts the parts of a model turn a mark checks: the entries appendReplyEntries adds.
func replyParts(parts []llm.Part) int {
	n := 0
	for i := range parts {
		if _, ok := replyPartKey("", &parts[i]); ok {
			n++
		}
	}
	return n
}

// appendReplyEntries appends the entries marking parts as said by a reply in scope.
func appendReplyEntries(entries []store.Entry, scope string, ttl time.Duration, parts []llm.Part) []store.Entry {
	for i := range parts {
		if k, ok := replyPartKey(scope, &parts[i]); ok {
			entries = append(entries, store.Entry{Key: k, Value: seenValue, TTL: ttl})
		}
	}
	return entries
}

// canonicalArguments is a call's arguments as compact JSON with members in sorted order, numbers
// as written; text that is not JSON (a custom tool's input) is kept trimmed, and none is "{}".
func canonicalArguments(args string) string {
	t := strings.TrimSpace(args)
	if t == "" {
		return "{}"
	}
	dec := json.NewDecoder(strings.NewReader(t))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil || dec.More() {
		return t
	}
	b, err := json.Marshal(v)
	if err != nil {
		return t
	}
	return string(b)
}

// unseenEntry is the store entry saying that the request whose message array chains to head
// (its end) had a reply the gateway was never handed (gateway.Call.ReplyUnseen): the model turns
// that follow it in a later request cannot be checked against a recorded reply.
func unseenEntry(head stableChain, ttl time.Duration) store.Entry {
	return store.Entry{Key: storeKey("unseen/", "", "", head[:]), Value: seenValue, TTL: ttl}
}
