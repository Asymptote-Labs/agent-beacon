// Package claude reads Claude chats from claude.ai traffic, as the Claude desktop app and the site
// in a browser both send it.
//
// A completion POST carries a JSON prompt and streams the reply back as server-sent events
// (completion.go). Other clients use the Connect protocol, with protobuf messages whose
// schema is not published, so fields are named by number below, as found in recorded traffic.
// Two Connect calls carry a turn:
//
//   - PerformAction (unary) carries each action the person takes. Sending a message is one: it
//     holds the prompt, the conversation, the ids the app gives the prompt and its reply, and
//     sometimes the model.
//   - StreamTimeline (a server stream the app keeps open for the conversation) carries every
//     change to it: messages, their content groups and blocks, and text appended to a block as the
//     reply streams. A reply is finished when its message is marked complete.
//
// A prompt is read from PerformAction before the request is forwarded (its flow is a proxy.Gate),
// so its turn exists before any of the reply can arrive, and the policy can refuse it. A reply is
// reported only for a prompt read here: a reply the app merely watches arrive, to a prompt sent
// from another device, is not this machine's activity.
package claude

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/asymptote-labs/agent-beacon/netproxy/adapter"
	"github.com/asymptote-labs/agent-beacon/netproxy/attribution"
	"github.com/asymptote-labs/agent-beacon/netproxy/policy"
	"github.com/asymptote-labs/agent-beacon/netproxy/proxy"
	"github.com/asymptote-labs/agent-beacon/netproxy/wire"
	obs "github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

const (
	service = "/claudeai-rpc/anthropic.bard.api.v1alpha.ConversationService/"
	// PerformActionPath and StreamTimelinePath are the two calls a turn travels on.
	PerformActionPath  = service + "PerformAction"
	StreamTimelinePath = service + "StreamTimeline"

	// maxTurns bounds the turns kept: prompts waiting for their reply, and finished ones, kept so
	// that a snapshot the stream sends again does not report a reply twice.
	maxTurns = 512
	// turnTTL is how long a prompt waits for its reply before it is dropped.
	turnTTL = time.Hour
	// maxModels bounds the conversations whose model is remembered. The app opens and re-syncs
	// many more conversations than it sends prompts in.
	maxModels = 1024

	// Bounds on provider-controlled state retained while a StreamTimeline turn is in flight.
	maxTurnBytes      = 4 << 20
	maxUIDBytes       = 8 << 20
	maxTotalBytes     = 32 << 20
	maxTurnGroups     = 256
	maxTurnBlocks     = 512
	maxBlockReasoning = 256
)

// Field numbers, as recorded. Each path is relative to the message named beside it.
const (
	// PerformAction request.
	actionContext       = 1 // .2 conversation id
	contextConversation = 2
	actionSend          = 2 // a send-message action
	sendPromptID        = 1
	sendReplyID         = 2
	sendText            = 3
	sendModel           = 7  // .2 model name
	actionSettings      = 15 // .1.7.2 model, on a new conversation

	// StreamTimeline message.
	streamEvent      = 1
	eventSnapshot    = 1 // the entities that changed
	eventDelta       = 2 // text appended to one block
	snapConversation = 2
	snapMessage      = 3
	snapGroup        = 4 // repeated
	snapBlock        = 5 // repeated

	convID    = 1
	convModel = 6 // .2 model name

	msgID           = 1
	msgSender       = 3
	msgComplete     = 7
	msgParent       = 11
	senderAssistant = 2

	groupID      = 1
	groupMessage = 2

	blockID        = 1
	blockGroup     = 2
	blockText      = 9
	blockKind      = 10 // .1: 1 thinking, 2 text
	blockReasoning = 12 // repeated, .1 summary text
	blockToolTitle = 15 // a tool's display name; an MCP tool's full name
	blockToolInput = 16 // a tool's input as the app shows it
	blockToolName  = 40
	blockToolCall  = 41

	kindThinking = 1

	deltaBlock     = 1
	deltaText      = 2
	deltaReasoning = 6 // .1 summary text
)

// Config configures an Adapter.
type Config struct {
	// Sink receives prompts and replies.
	Sink adapter.Sink
	// Policy decides whether each prompt may be sent. Nil allows every prompt.
	Policy policy.Policy
	// Logger receives diagnostics, never content. Nil discards them.
	Logger *slog.Logger
	// Now is the clock; nil is time.Now.
	Now func() time.Time
}

// turnKey scopes a vendor-supplied identifier (message, prompt, content group, content block, or
// conversation) to the authenticated local owner and application context that originated it.
type turnKey struct {
	owner string
	id    string
}

// Adapter reads Claude turns from the exchanges it is given through Open.
type Adapter struct {
	sink   adapter.Sink
	policy policy.Policy
	log    *slog.Logger
	now    func() time.Time
	ttl    time.Duration

	mu          sync.Mutex
	turns       map[turnKey]*turn  // by owner + reply message id
	byPrompt    map[turnKey]*turn  // by owner + prompt message id
	groups      map[turnKey]*turn  // by owner + content group id
	blocks      map[turnKey]*turn  // by owner + content block id
	models      map[turnKey]string // by owner + conversation id
	modelIDs    []turnKey          // models' keys, oldest first
	order       []*turn            // oldest first
	uidBytes    map[string]int     // retained bytes per OS account UID
	totalBytes  int                // aggregate retained bytes across all tracked turns
	expiryTimer *time.Timer        // fires when the oldest tracked turn reaches ttl
}

type turn struct {
	owner   string
	src     adapter.Source
	prompt  adapter.Prompt
	replyID string
	started time.Time
	groups  []string
	blocks  []*block
	byID    map[string]*block
	bytes   int
	done    bool
}

type block struct {
	kind           uint64
	text           strings.Builder
	reasoning      []string
	reasoningBytes int
	tool           *adapter.ToolCall
	toolBytes      int
}

// New returns an Adapter.
func New(cfg Config) *Adapter {
	a := &Adapter{
		sink:     cfg.Sink,
		policy:   cfg.Policy,
		log:      cfg.Logger,
		now:      cfg.Now,
		ttl:      turnTTL,
		turns:    map[turnKey]*turn{},
		byPrompt: map[turnKey]*turn{},
		groups:   map[turnKey]*turn{},
		blocks:   map[turnKey]*turn{},
		models:   map[turnKey]string{},
		uidBytes: map[string]int{},
	}
	if a.policy == nil {
		a.policy = policy.AllowAll{}
	}
	if a.log == nil {
		a.log = slog.New(slog.DiscardHandler)
	}
	if a.now == nil {
		a.now = time.Now
	}
	return a
}

// Open returns the flow for an exchange this adapter reads, or nil.
func (a *Adapter) Open(x *proxy.Exchange) proxy.Flow {
	if x.Request.Method != http.MethodPost {
		return nil
	}
	switch x.Request.URL.Path {
	case PerformActionPath:
		return &actionFlow{a: a, x: x}
	case StreamTimelinePath:
		return &timelineFlow{a: a, x: x}
	}
	if conv := completionPath(x.Request.URL.Path); conv != "" {
		return &completionFlow{a: a, x: x, src: source(x), prompt: adapter.Prompt{Conversation: conv}}
	}
	return nil
}

func source(x *proxy.Exchange) adapter.Source {
	src := Source(x.Host, x.Peer)
	src.ClientVersion = x.Request.Header.Get("Anthropic-Client-Version")
	return src
}

func ownerOf(x *proxy.Exchange, src adapter.Source) string {
	return attribution.Scope(x.Peer, src.Harness)
}

// Source names the app behind a connection to claude.ai: the Claude desktop app when the program
// is inside it, otherwise claude.ai in a browser (or anything else that loads the site).
func Source(host string, peer proxy.Peer) adapter.Source {
	harness := obs.HarnessClaudeWeb
	if attribution.App(peer) == "Claude" {
		harness = obs.HarnessClaudeDesktop
	}
	return adapter.Source{Harness: harness, Provider: "anthropic", Host: host, Peer: peer}
}

// actionFlow reads one PerformAction request before it is forwarded.
type actionFlow struct {
	nopFlow
	a *Adapter
	x *proxy.Exchange
}

func (f *actionFlow) Check(body []byte) *http.Response {
	msg, err := unary(f.x.Request.Header, body)
	if err != nil {
		f.a.log.Debug("claude: PerformAction not read", "exchange", f.x.ID, "err", err)
		f.a.sink.Unrecorded(source(f.x), why(err))
		return nil
	}
	return f.a.action(f.x, msg)
}

// why classifies an error reading a call for adapter.Sink.Unrecorded.
func why(err error) string {
	var e errEncoding
	if errors.As(err, &e) || errors.Is(err, wire.ErrUnsupported) {
		return adapter.WhyUnsupportedEncoding
	}
	return adapter.WhyUnreadable
}

// unary decodes a unary Connect request body: a protobuf message, compressed only by the HTTP
// Content-Encoding.
func unary(h http.Header, body []byte) (wire.Message, error) {
	if ct, _, _ := mime.ParseMediaType(h.Get("Content-Type")); ct != "application/proto" {
		return nil, errNotRead("content type " + ct)
	}
	body, err := requestBody(h, body)
	if err != nil {
		return nil, err
	}
	msg := wire.Message(body)
	if !msg.Valid() {
		return nil, wire.ErrMalformed
	}
	return msg, nil
}

// requestBody decodes both Connect and JSON requests, with the same expansion limit.
func requestBody(h http.Header, body []byte) ([]byte, error) {
	switch enc := strings.ToLower(strings.TrimSpace(h.Get("Content-Encoding"))); enc {
	case "", "identity":
		return body, nil
	case "gzip", "x-gzip":
		return wire.Gunzip(body)
	default:
		return nil, errEncoding(enc)
	}
}

type errNotRead string

func (e errNotRead) Error() string { return "claude: " + string(e) }

// errEncoding is a body compressed with an encoding the adapter does not decode.
type errEncoding string

func (e errEncoding) Error() string { return "claude: content encoding " + string(e) }

// action reads a PerformAction request and, for a message being sent, asks the policy about it
// and starts its turn if allowed.
func (a *Adapter) action(x *proxy.Exchange, msg wire.Message) *http.Response {
	conv := msg.Get(actionContext).Text(contextConversation)
	if conv == "" {
		return nil
	}
	src := source(x)
	owner := ownerOf(x, src)
	if model := msg.Path(actionSettings, 1, 7).Text(2); model != "" && owner != "" {
		a.mu.Lock()
		a.setModel(owner, conv, model)
		a.mu.Unlock()
	}
	send := msg.Get(actionSend)
	text := send.Text(sendText)
	if send == nil || text == "" {
		return nil
	}
	p := adapter.Prompt{
		Conversation: conv,
		ID:           send.Text(sendPromptID),
		Text:         text,
		Model:        send.Get(sendModel).Text(2),
		Time:         a.now(),
	}
	if p.Model == "" && owner != "" {
		a.mu.Lock()
		p.Model = a.models[turnKey{owner, conv}]
		a.mu.Unlock()
	}
	a.sink.Prompt(src, p)

	d := a.policy.Decide(x.Request.Context(), policy.Request{Source: src, Prompt: p})
	if d.Deny {
		// Decide runs before the request is forwarded upstream, so never tracking a denied prompt
		// keeps it from overwriting or cancelling any in-flight turn that reuses the same IDs.
		return denied(d.Reason)
	}
	if owner == "" {
		a.sink.Unrecorded(src, adapter.WhyUnreadable)
		return nil
	}
	a.mu.Lock()
	a.track(owner, src, p, send.Text(sendReplyID))
	a.mu.Unlock()
	return nil
}

// denied is a Connect error answer, which the app shows as a failed send.
func denied(reason string) *http.Response {
	body, _ := json.Marshal(map[string]string{"code": "permission_denied", "message": reason})
	return &http.Response{
		StatusCode:    http.StatusForbidden,
		Header:        http.Header{"Content-Type": {"application/json"}},
		Body:          io.NopCloser(bytes.NewReader(body)),
		ContentLength: int64(len(body)),
	}
}

// track starts a turn for a prompt whose reply will be replyID, scoped to owner. Called with a.mu held.
func (a *Adapter) track(owner string, src adapter.Source, p adapter.Prompt, replyID string) *turn {
	p.Text = "" // already reported to the sink; no need to retain prompt text in pending state
	now := a.now()
	a.expireLocked(now)
	t := &turn{owner: owner, src: src, prompt: p, replyID: replyID, started: now, byID: map[string]*block{}}
	if replyID != "" {
		a.turns[turnKey{owner, replyID}] = t
	}
	if p.ID != "" {
		a.byPrompt[turnKey{owner, p.ID}] = t
	}
	a.order = append(a.order, t)
	for len(a.order) > maxTurns {
		// Prefer evicting the charging owner's own older turns, then finished tombstones, before
		// falling back to the oldest tracked turn.
		if !a.evictOldest(func(cand *turn) bool { return cand != t && cand.owner == owner }) &&
			!a.evictOldest(func(cand *turn) bool { return cand != t && cand.done }) &&
			!a.evictOldest(func(cand *turn) bool { return cand != t }) {
			break
		}
	}
	a.scheduleExpiryLocked(now)
	return t
}

func (a *Adapter) evictOldest(match func(*turn) bool) bool {
	for i, cand := range a.order {
		if match(cand) {
			a.forget(cand)
			a.order = append(a.order[:i], a.order[i+1:]...)
			return true
		}
	}
	return false
}

// expireLocked drops tracked turns older than a.ttl. Called with a.mu held.
func (a *Adapter) expireLocked(now time.Time) {
	dropped := false
	for len(a.order) > 0 && now.Sub(a.order[0].started) > a.ttl {
		a.forget(a.order[0])
		a.order = a.order[1:]
		dropped = true
	}
	if dropped {
		a.scheduleExpiryLocked(now)
	}
}

// scheduleExpiryLocked ensures a single timer will expire pending turns even if no future prompts
// or timeline messages arrive. Called with a.mu held.
func (a *Adapter) scheduleExpiryLocked(now time.Time) {
	if len(a.order) == 0 {
		if a.expiryTimer != nil {
			a.expiryTimer.Stop()
			a.expiryTimer = nil
		}
		return
	}
	wait := a.order[0].started.Add(a.ttl).Sub(now)
	if wait <= 0 {
		wait = time.Millisecond
	}
	if a.expiryTimer != nil {
		a.expiryTimer.Stop()
	}
	a.expiryTimer = time.AfterFunc(wait, a.onExpiryTimer)
}

func (a *Adapter) onExpiryTimer() {
	a.mu.Lock()
	now := a.now()
	a.expireLocked(now)
	if len(a.order) > 0 {
		a.scheduleExpiryLocked(now)
	} else {
		a.expiryTimer = nil
	}
	a.mu.Unlock()
}

// clearContent releases accumulated groups, blocks, and text of a turn and returns its bytes to
// the adapter's aggregate budget. The turn itself stays indexed as a lightweight tombstone so
// repeated snapshots and continuations still work. Called with a.mu held.
func (a *Adapter) clearContent(t *turn) {
	for _, g := range t.groups {
		if a.groups[turnKey{t.owner, g}] == t {
			delete(a.groups, turnKey{t.owner, g})
		}
	}
	for id := range t.byID {
		if a.blocks[turnKey{t.owner, id}] == t {
			delete(a.blocks, turnKey{t.owner, id})
		}
	}
	t.groups = nil
	t.blocks = nil
	t.byID = nil
	if t.bytes > 0 {
		a.totalBytes -= t.bytes
		if a.totalBytes < 0 {
			a.totalBytes = 0
		}
		uid := t.src.Peer.UID
		if ub := a.uidBytes[uid] - t.bytes; ub > 0 {
			a.uidBytes[uid] = ub
		} else {
			delete(a.uidBytes, uid)
		}
		t.bytes = 0
	}
}

// charge adjusts t's retained byte count by delta, enforcing per-turn, per-UID, and aggregate
// adapter byte budgets. It never drops t during eviction and never evicts another OS account's
// turns: when a budget is tight, it evicts only older turns belonging to the same OS account
// (preferring the same app owner first), and if the budget is still exceeded it overflows t
// itself, clears t's state, records t in unrecorded, and returns false. Called with a.mu held.
func (a *Adapter) charge(t *turn, delta int, unrecorded *[]adapter.Source) bool {
	if t.done || t.byID == nil {
		return false
	}
	uid := t.src.Peer.UID
	if delta <= 0 {
		if delta == 0 {
			return true
		}
		sub := -delta
		if sub > t.bytes {
			sub = t.bytes
		}
		t.bytes -= sub
		a.totalBytes -= sub
		if a.totalBytes < 0 {
			a.totalBytes = 0
		}
		if ub := a.uidBytes[uid] - sub; ub > 0 {
			a.uidBytes[uid] = ub
		} else {
			delete(a.uidBytes, uid)
		}
		return true
	}
	if t.bytes+delta > maxTurnBytes {
		a.overflowTurn(t, unrecorded)
		return false
	}
	for a.uidBytes[uid]+delta > maxUIDBytes || a.totalBytes+delta > maxTotalBytes {
		idx := -1
		for i, cand := range a.order {
			if cand != t && cand.owner == t.owner && cand.bytes > 0 {
				idx = i
				break
			}
		}
		if idx < 0 {
			for i, cand := range a.order {
				if cand != t && cand.src.Peer.UID == uid && cand.bytes > 0 {
					idx = i
					break
				}
			}
		}
		if idx < 0 {
			break
		}
		evict := a.order[idx]
		if !evict.done {
			*unrecorded = append(*unrecorded, evict.src)
		}
		a.forget(evict)
		a.order = append(a.order[:idx], a.order[idx+1:]...)
		a.scheduleExpiryLocked(a.now())
	}
	if a.uidBytes[uid]+delta > maxUIDBytes || a.totalBytes+delta > maxTotalBytes {
		a.overflowTurn(t, unrecorded)
		return false
	}
	t.bytes += delta
	a.uidBytes[uid] += delta
	a.totalBytes += delta
	return true
}

// overflowTurn drops a turn's accumulated state, prevents further accumulation on it, and queues a
// proxy.chat_unrecorded signal. Called with a.mu held.
func (a *Adapter) overflowTurn(t *turn, unrecorded *[]adapter.Source) {
	a.clearContent(t)
	if !t.done {
		t.done = true
		*unrecorded = append(*unrecorded, t.src)
	}
}

// setModel remembers a conversation's model for owner, for at most maxModels conversations: past
// that the one first remembered goes, unless a prompt in it still waits for its reply, which reads
// the model. Called with a.mu held.
func (a *Adapter) setModel(owner, conv, model string) {
	key := turnKey{owner, conv}
	if _, ok := a.models[key]; !ok {
		a.modelIDs = append(a.modelIDs, key)
	}
	a.models[key] = model
	for i := 0; len(a.models) > maxModels && i < len(a.modelIDs); {
		id := a.modelIDs[i]
		if a.waiting(id) {
			i++
			continue
		}
		delete(a.models, id)
		a.modelIDs = append(a.modelIDs[:i], a.modelIDs[i+1:]...)
	}
}

// waiting reports whether a prompt in key's owner and conversation still waits for its reply.
// Called with a.mu held.
func (a *Adapter) waiting(key turnKey) bool {
	for _, t := range a.order {
		if !t.done && t.owner == key.owner && t.prompt.Conversation == key.id {
			return true
		}
	}
	return false
}

// forget drops what a turn left in the indexes, marks it done so no in-flight snapshot can emit
// an empty reply for it, and releases its retained bytes. Called with a.mu held.
func (a *Adapter) forget(t *turn) {
	t.done = true
	a.clearContent(t)
	if a.turns[turnKey{t.owner, t.replyID}] == t {
		delete(a.turns, turnKey{t.owner, t.replyID})
	}
	if a.byPrompt[turnKey{t.owner, t.prompt.ID}] == t {
		delete(a.byPrompt, turnKey{t.owner, t.prompt.ID})
	}
}

// timelineFlow reads one StreamTimeline response as it streams.
type timelineFlow struct {
	nopFlow
	a      *Adapter
	x      *proxy.Exchange
	stream *wire.StreamReader
}

func (f *timelineFlow) Response(resp *http.Response) {
	if resp.StatusCode != http.StatusOK {
		return
	}
	src := source(f.x)
	if ownerOf(f.x, src) == "" {
		f.a.sink.Unrecorded(src, adapter.WhyUnreadable)
		return
	}
	if enc := resp.Header.Get("Content-Encoding"); enc != "" && enc != "identity" {
		f.a.log.Debug("claude: StreamTimeline not read", "exchange", f.x.ID, "content_encoding", enc)
		f.a.sink.Unrecorded(src, adapter.WhyUnsupportedEncoding)
		return
	}
	// StreamTimeline stays open for the lifetime of a conversation; each message is already capped
	// by wire.MaxMessage and all retained turn state is bounded by maxTurnBytes/maxOwnerBytes/
	// maxTotalBytes, so we do not cap cumulative bytes over the stream's life.
	f.stream = &wire.StreamReader{Gzip: resp.Header.Get("Connect-Content-Encoding") == "gzip"}
}

func (f *timelineFlow) ResponseBody(p []byte) {
	if f.stream == nil {
		return
	}
	owner := ownerOf(f.x, source(f.x))
	if err := f.stream.Feed(p, func(msg []byte, end bool) {
		f.a.timeline(owner, msg, end)
	}); err != nil {
		f.a.log.Debug("claude: StreamTimeline no longer read", "exchange", f.x.ID, "err", err)
		f.a.sink.Unrecorded(source(f.x), why(err))
		f.stream = nil
	}
}

// timeline applies one StreamTimeline message for owner and reports the replies it finishes.
func (a *Adapter) timeline(owner string, msg []byte, end bool) {
	if end || owner == "" {
		return
	}
	ev := wire.Message(msg).Get(streamEvent)
	if ev == nil {
		return
	}
	type finishedReply struct {
		src adapter.Source
		r   adapter.Reply
	}
	var replies []finishedReply
	var unrecorded []adapter.Source
	func() {
		a.mu.Lock()
		defer a.mu.Unlock()
		a.expireLocked(a.now())
		var finished []*turn
		if snap := ev.Get(eventSnapshot); snap != nil {
			if c := snap.Get(snapConversation); c != nil {
				if id, model := c.Text(convID), c.Get(convModel).Text(2); id != "" && model != "" {
					a.setModel(owner, id, model)
				}
			}
			// A message first, so a reply first seen here can own the groups that come with it, and
			// its completion last, since a snapshot that marks it complete carries its final blocks.
			msgs := snap.All(snapMessage)
			turns := make([]*turn, len(msgs))
			for i, m := range msgs {
				turns[i] = a.message(owner, m)
			}
			for _, g := range snap.All(snapGroup) {
				a.group(owner, g, &unrecorded)
			}
			for _, b := range snap.All(snapBlock) {
				a.block(owner, b, &unrecorded)
			}
			for i, m := range msgs {
				if t := turns[i]; t != nil && !t.done && m.Uint(msgComplete) == 1 {
					t.done = true
					finished = append(finished, t)
				}
			}
		}
		if d := ev.Get(eventDelta); d != nil {
			a.delta(owner, d, &unrecorded)
		}
		for _, t := range finished {
			replies = append(replies, finishedReply{t.src, a.reply(t)})
			a.clearContent(t)
		}
	}()
	for _, src := range unrecorded {
		a.sink.Unrecorded(src, adapter.WhyUnreadable)
	}
	for _, r := range replies {
		a.sink.Reply(r.src, r.r)
	}
}

// message returns the turn an assistant message is the reply of within owner, or nil for any
// other message. Called with a.mu held.
func (a *Adapter) message(owner string, m wire.Message) *turn {
	if m.Uint(msgSender) != senderAssistant {
		return nil
	}
	id := m.Text(msgID)
	t := a.turns[turnKey{owner, id}]
	if t == nil {
		// A reply the prompt did not name: one that continues a reply being tracked for the same
		// owner, or one the app did not give an id ahead.
		parentID := m.Text(msgParent)
		parent := a.turns[turnKey{owner, parentID}]
		if parent == nil {
			parent = a.byPrompt[turnKey{owner, parentID}]
		}
		if parent == nil || id == "" {
			return nil
		}
		t = a.track(owner, parent.src, parent.prompt, id)
	}
	return t
}

// group records which turn a content group belongs to within owner. Called with a.mu held.
func (a *Adapter) group(owner string, g wire.Message, unrecorded *[]adapter.Source) {
	t := a.turns[turnKey{owner, g.Text(groupMessage)}]
	id := g.Text(groupID)
	if t == nil || t.done || id == "" || a.groups[turnKey{owner, id}] == t {
		return
	}
	if len(t.groups) >= maxTurnGroups {
		a.overflowTurn(t, unrecorded)
		return
	}
	if !a.charge(t, len(id), unrecorded) {
		return
	}
	a.groups[turnKey{owner, id}] = t
	t.groups = append(t.groups, id)
}

// block applies a content block of a tracked turn within owner. Called with a.mu held.
func (a *Adapter) block(owner string, b wire.Message, unrecorded *[]adapter.Source) {
	t := a.groups[turnKey{owner, b.Text(blockGroup)}]
	id := b.Text(blockID)
	if t == nil || t.done || id == "" {
		return
	}
	blk := t.byID[id]
	if blk == nil {
		if len(t.blocks) >= maxTurnBlocks {
			a.overflowTurn(t, unrecorded)
			return
		}
		if !a.charge(t, len(id), unrecorded) {
			return
		}
		blk = &block{}
		t.byID[id] = blk
		t.blocks = append(t.blocks, blk)
		a.blocks[turnKey{owner, id}] = t
	}
	if kind := b.Get(blockKind).Uint(1); kind != 0 {
		blk.kind = kind
	}
	if b.Has(blockText) {
		txt := b.Text(blockText)
		if !a.charge(t, len(txt)-blk.text.Len(), unrecorded) {
			return
		}
		blk.text.Reset()
		blk.text.WriteString(txt)
	}
	if sums := b.All(blockReasoning); len(sums) > 0 {
		var next []string
		nextBytes := 0
		for _, s := range sums {
			if text := s.Text(1); text != "" {
				if len(next) >= maxBlockReasoning {
					a.overflowTurn(t, unrecorded)
					return
				}
				next = append(next, text)
				nextBytes += len(text)
			}
		}
		if !a.charge(t, nextBytes-blk.reasoningBytes, unrecorded) {
			return
		}
		blk.reasoning = next
		blk.reasoningBytes = nextBytes
	}
	if name := b.Text(blockToolName); name != "" {
		call := adapter.ToolCall{ID: b.Text(blockToolCall), Name: name, Input: b.Text(blockToolInput)}
		if full := b.Text(blockToolTitle); strings.HasPrefix(full, "mcp__") {
			call.Name = full
		}
		nextBytes := len(call.ID) + len(call.Name) + len(call.Input)
		if !a.charge(t, nextBytes-blk.toolBytes, unrecorded) {
			return
		}
		blk.tool = &call
		blk.toolBytes = nextBytes
	}
}

// delta appends streamed text to a block within owner. Called with a.mu held.
func (a *Adapter) delta(owner string, d wire.Message, unrecorded *[]adapter.Source) {
	id := d.Text(deltaBlock)
	t := a.blocks[turnKey{owner, id}]
	if t == nil || t.done {
		return
	}
	blk := t.byID[id]
	if txt := d.Text(deltaText); txt != "" {
		if !a.charge(t, len(txt), unrecorded) {
			return
		}
		blk.text.WriteString(txt)
	}
	if s := d.Get(deltaReasoning).Text(1); s != "" {
		if len(blk.reasoning) >= maxBlockReasoning {
			a.overflowTurn(t, unrecorded)
			return
		}
		if !a.charge(t, len(s), unrecorded) {
			return
		}
		blk.reasoning = append(blk.reasoning, s)
		blk.reasoningBytes += len(s)
	}
}

// reply assembles a finished turn's reply. Called with a.mu held.
func (a *Adapter) reply(t *turn) adapter.Reply {
	r := adapter.Reply{
		Conversation: t.prompt.Conversation,
		Prompt:       t.prompt.ID,
		ID:           t.replyID,
		Model:        t.prompt.Model,
		Time:         a.now(),
	}
	if r.Model == "" {
		r.Model = a.models[turnKey{t.owner, r.Conversation}]
	}
	var text []string
	for _, b := range t.blocks {
		switch {
		case b.tool != nil:
			r.Tools = append(r.Tools, *b.tool)
		case b.kind == kindThinking:
			r.Reasoning = append(r.Reasoning, b.reasoning...)
		case b.text.Len() > 0:
			text = append(text, b.text.String())
		}
	}
	r.Text = strings.Join(text, "\n\n")
	return r
}

// nopFlow is the part of proxy.Flow these flows do not use.
type nopFlow struct{}

func (nopFlow) RequestBody([]byte)      {}
func (nopFlow) Response(*http.Response) {}
func (nopFlow) ResponseBody([]byte)     {}
func (nopFlow) Message(proxy.WSMessage) {}
func (nopFlow) Close(error)             {}
