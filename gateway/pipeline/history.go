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
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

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
	// found reports that a stored head matched.
	found bool
	// viaMemo reports that the match came from this process's memo, not the store.
	viaMemo bool
	// heads are the chain heads to store, n of them: where this request ends and where its tail
	// starts.
	heads [2]chainPos
	n     int
	// positions are the positions checked, sorted, with the stable chain of each at or after
	// from: where a reply's request ended, the reply's model turns start (repliedEntry).
	positions [2*chainRuns + 2]chainPos
	np        int
}

// stableAt is the stable chain of the request's prefix ending at at, when checkHistory folded it.
func (hc *historyCheck) stableAt(at int) (stableChain, bool) {
	for _, p := range hc.positions[:hc.np] {
		if p.at == at && p.known {
			return p.stable, true
		}
	}
	return stableChain{}, false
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
				hc.from, hc.found = pos[k].at, true
			}
		}
	}
	hc.np = copy(hc.positions[:], pos)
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
// marks, in its caller's scope, what it said (markReply), and a model turn in a later request's
// history is the model's only when what it holds carries a mark (requestDelta). A turn is marked
// by what a client keeps of it when it resends it: its text as one value, with every whitespace
// character removed, since clients and adapters split a reply's text into parts differently and
// join them with their own whitespace (LiteLLM joins its parts with a newline, a Gemini stream's
// chunks may be resent one per part or one per message); and each call by its name and its
// arguments as canonical JSON (a client decodes them and encodes them again, with its own spacing,
// member order and number format), not by its id, which some protocols do not carry and gateways
// rewrite. A run of consecutive model messages is one turn. Reasoning is not marked: its providers
// sign or encrypt what a client resends of it, and refuse what they did not write.
//
// Only a reply the gateway recorded can be checked, so each recorded reply also marks the end of
// the request it answers (repliedEntry): a model turn that starts where a request ended is checked
// only when that request's reply was recorded. One whose reply the gateway was never handed (a
// Portkey stream, a deployment with no reply phase), refused under load, or still being analyzed
// (answer-first) is not checked, and is taken as the model's, as it is without reply marks.

// appendTurnKeys appends the store keys marking a model turn as said by a reply in scope: one for
// its text, if it holds any, then one per tool call. turn is the turn's parts, message by message.
func appendTurnKeys(keys []string, scope string, turn ...[]llm.Part) []string {
	var text strings.Builder
	for _, parts := range turn {
		for i := range parts {
			if p := &parts[i]; p.Kind == llm.PartText {
				for _, c := range p.Text {
					if !unicode.IsSpace(c) {
						text.WriteRune(c)
					}
				}
			}
		}
	}
	if text.Len() > 0 {
		d := digest{h: sha256.New()}
		d.field("text")
		d.field(text.String())
		keys = append(keys, storeKey("reply/", scope, "", d.h.Sum(d.buf[:0])))
	}
	for _, parts := range turn {
		for i := range parts {
			if p := &parts[i]; p.Kind == llm.PartToolCall && p.Call != nil {
				d := digest{h: sha256.New()}
				d.field("call")
				d.field(p.Call.Name)
				d.field(canonicalArguments(p.Call.Arguments))
				keys = append(keys, storeKey("reply/", scope, "", d.h.Sum(d.buf[:0])))
			}
		}
	}
	return keys
}

// appendTurnEntries appends the entries marking the model turn msgs as said by a reply in scope.
func appendTurnEntries(entries []store.Entry, scope string, ttl time.Duration, msgs []llm.Message) []store.Entry {
	turn := make([][]llm.Part, len(msgs))
	for i := range msgs {
		turn[i] = msgs[i].Parts
	}
	for _, k := range appendTurnKeys(nil, scope, turn...) {
		entries = append(entries, store.Entry{Key: k, Value: seenValue, TTL: ttl})
	}
	return entries
}

// modelRunEnd is where the run of model messages starting at i ends, at most end: a message that
// did not decode ends it.
func modelRunEnd(msgs []llm.Message, i, end int) int {
	for i < end && msgs[i].Role == llm.RoleAssistant && !msgs[i].Elided {
		i++
	}
	return i
}

// canonicalArguments is a call's arguments as compact JSON with members in sorted order and each
// number in one exact form (canonicalNumber: 1.0, 1e0 and 1 are one value, as JSON.stringify
// writes them, and two numbers a float64 cannot tell apart stay two); text that is not JSON (a
// custom tool's input) is kept trimmed, and none is "{}". Arguments that name a member twice in
// one object are kept as written: decoding keeps only the last, which a model may read
// differently, so `{"command":"<injected>","command":"ls"}` must not match `{"command":"ls"}`.
func canonicalArguments(args string) string {
	t := strings.TrimSpace(args)
	if t == "" {
		return "{}"
	}
	if repeatsMember(t) {
		return t
	}
	dec := json.NewDecoder(strings.NewReader(t))
	dec.UseNumber()
	var v any
	// The first value must be all of the text. dec.More reports nothing after a value when the
	// next byte is `}` or `]`, so `{"command":"ls"}} <injected>` would decode as the honest call.
	if err := dec.Decode(&v); err != nil || strings.TrimSpace(t[dec.InputOffset():]) != "" {
		return t
	}
	b, err := json.Marshal(canonicalNumbers(v))
	if err != nil {
		return t
	}
	return string(b)
}

// repeatsMember reports whether any object in the JSON text names a member twice, at any depth.
// Text that does not decode reports false; canonicalArguments then keeps it as written anyway.
func repeatsMember(text string) bool {
	dec := json.NewDecoder(strings.NewReader(text))
	dec.UseNumber()
	// Each open container: the member names of an object (nil for an array), and whether the
	// next token of an object is a name.
	type frame struct {
		names  map[string]bool
		object bool
		isName bool
	}
	var stack []frame
	for {
		tok, err := dec.Token()
		if err != nil {
			return false
		}
		top := len(stack) - 1
		switch v := tok.(type) {
		case json.Delim:
			switch v {
			case '{':
				if top >= 0 && stack[top].object {
					stack[top].isName = true
				}
				stack = append(stack, frame{names: map[string]bool{}, object: true, isName: true})
			case '[':
				if top >= 0 && stack[top].object {
					stack[top].isName = true
				}
				stack = append(stack, frame{})
			default:
				stack = stack[:top]
				if len(stack) == 0 {
					return false
				}
			}
			continue
		case string:
			if top >= 0 && stack[top].object && stack[top].isName {
				if stack[top].names[v] {
					return true
				}
				stack[top].names[v] = true
				stack[top].isName = false
				continue
			}
		}
		if top >= 0 && stack[top].object {
			stack[top].isName = true
		}
		if top < 0 {
			return false
		}
	}
}

// canonicalNumbers rewrites each number of v in its canonical form (canonicalNumber).
func canonicalNumbers(v any) any {
	switch x := v.(type) {
	case json.Number:
		return canonicalNumber(x)
	case map[string]any:
		for k, e := range x {
			x[k] = canonicalNumbers(e)
		}
	case []any:
		for i, e := range x {
			x[i] = canonicalNumbers(e)
		}
	}
	return v
}

// canonicalNumber writes a JSON number exactly, as its significant digits and a power of ten
// ("15e-1" for 1.50, "1e3" for 1000 and 1e3, "0" for any zero): two literals of one value agree,
// and two values stay apart however close, which a round trip through float64 would not keep
// (12345678901234567890 and 12345678901234567891). It works on the text alone, so an exponent of
// any size costs nothing.
func canonicalNumber(n json.Number) json.Number {
	s := string(n)
	neg := strings.HasPrefix(s, "-")
	s = strings.TrimPrefix(s, "-")
	mant, exp := s, "0"
	if i := strings.IndexAny(s, "eE"); i >= 0 {
		mant, exp = s[:i], s[i+1:]
	}
	e, err := strconv.ParseInt(strings.TrimPrefix(exp, "+"), 10, 64)
	if err != nil {
		return n
	}
	whole, frac, _ := strings.Cut(mant, ".")
	digits := strings.TrimLeft(whole+frac, "0")
	e -= int64(len(frac))
	trimmed := strings.TrimRight(digits, "0")
	e += int64(len(digits) - len(trimmed))
	if trimmed == "" {
		return "0"
	}
	out := trimmed + "e" + strconv.FormatInt(e, 10)
	if neg {
		out = "-" + out
	}
	return json.Number(out)
}

// repliedEntry is the store entry saying the reply to the request whose message array chains to
// head (its end) was recorded, so the model turn that starts there in a later request is checked
// against the marks that reply left. It is not claimed with the reply's records: a reply whose
// records were dropped left no marks, and the turn is then recorded as the client's.
func repliedEntry(head stableChain, ttl time.Duration) store.Entry {
	return store.Entry{Key: storeKey("replied/", "", "", head[:]), Value: seenValue, TTL: ttl}
}

// requestEnd is the stable chain of r's whole message array in scope: the head the request phase
// stored where r ends, which a reply marks as replied. False when r has no such head.
func requestEnd(memo *chainMemo, scope string, r *llm.Request, now time.Time) (stableChain, bool) {
	msgs := r.Messages
	end := len(msgs)
	if end == 0 || r.Stateful() || !chainable(r) {
		return stableChain{}, false
	}
	h := memo.start(scope)
	for i := range msgs {
		if msgs[i].Raw != nil && startsElement(msgs, i) {
			h = memo.step(h, msgs[i].ChainHash)
		}
	}
	if v, ok := memo.get(h, now); ok {
		return v, true
	}
	pos := []chainPos{{at: end}}
	foldStable(msgs, 0, stableStart(scope), pos)
	return pos[0].stable, pos[0].known
}
