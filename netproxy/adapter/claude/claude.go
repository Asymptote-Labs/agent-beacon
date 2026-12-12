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

// Adapter reads Claude turns from the exchanges it is given through Open.
type Adapter struct {
	sink   adapter.Sink
	policy policy.Policy
	log    *slog.Logger
	now    func() time.Time

	mu       sync.Mutex
	turns    map[string]*turn  // by reply message id
	byPrompt map[string]*turn  // by prompt message id
	groups   map[string]*turn  // by content group id
	blocks   map[string]*turn  // by content block id
	models   map[string]string // by conversation id
	modelIDs []string          // models' keys, oldest first
	order    []*turn           // oldest first
}

type turn struct {
	src     adapter.Source
	prompt  adapter.Prompt
	replyID string
	started time.Time
	groups  []string
	blocks  []*block
	byID    map[string]*block
	done    bool
}

type block struct {
	kind      uint64
	text      string
	reasoning []string
	tool      *adapter.ToolCall
}

// New returns an Adapter.
func New(cfg Config) *Adapter {
	a := &Adapter{
		sink:     cfg.Sink,
		policy:   cfg.Policy,
		log:      cfg.Logger,
		now:      cfg.Now,
		turns:    map[string]*turn{},
		byPrompt: map[string]*turn{},
		groups:   map[string]*turn{},
		blocks:   map[string]*turn{},
		models:   map[string]string{},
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
	if conv, retry := completionPath(x.Request.URL.Path); conv != "" {
		return &completionFlow{a: a, x: x, src: source(x), retry: retry, prompt: adapter.Prompt{Conversation: conv}}
	}
	return nil
}

func source(x *proxy.Exchange) adapter.Source {
	src := Source(x.Host, x.Peer)
	src.ClientVersion = x.Request.Header.Get("Anthropic-Client-Version")
	return src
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

// action reads a PerformAction request and, for a message being sent, starts its turn and asks the
// policy about it.
func (a *Adapter) action(x *proxy.Exchange, msg wire.Message) *http.Response {
	conv := msg.Get(actionContext).Text(contextConversation)
	if conv == "" {
		return nil
	}
	if model := msg.Path(actionSettings, 1, 7).Text(2); model != "" {
		a.mu.Lock()
		a.setModel(conv, model)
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
	src := source(x)
	a.mu.Lock()
	if p.Model == "" {
		p.Model = a.models[conv]
	}
	a.track(src, p, send.Text(sendReplyID))
	a.mu.Unlock()
	a.sink.Prompt(src, p)

	d := a.policy.Decide(x.Request.Context(), policy.Request{Source: src, Prompt: p})
	if !d.Deny {
		return nil
	}
	a.mu.Lock()
	if t := a.byPrompt[p.ID]; t != nil {
		t.done = true // its reply will never come
	}
	a.mu.Unlock()
	return denied(d.Reason)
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

// track starts a turn for a prompt whose reply will be replyID. Called with a.mu held.
func (a *Adapter) track(src adapter.Source, p adapter.Prompt, replyID string) *turn {
	t := &turn{src: src, prompt: p, replyID: replyID, started: a.now(), byID: map[string]*block{}}
	if replyID != "" {
		a.turns[replyID] = t
	}
	if p.ID != "" {
		a.byPrompt[p.ID] = t
	}
	a.order = append(a.order, t)
	for len(a.order) > maxTurns || (len(a.order) > 0 && a.now().Sub(a.order[0].started) > turnTTL) {
		a.forget(a.order[0])
		a.order = a.order[1:]
	}
	return t
}

// setModel remembers a conversation's model, for at most maxModels conversations: past that the one
// first remembered goes, unless a prompt in it still waits for its reply, which reads the model.
// Called with a.mu held.
func (a *Adapter) setModel(conv, model string) {
	if _, ok := a.models[conv]; !ok {
		a.modelIDs = append(a.modelIDs, conv)
	}
	a.models[conv] = model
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

// waiting reports whether a prompt in conv still waits for its reply. Called with a.mu held.
func (a *Adapter) waiting(conv string) bool {
	for _, t := range a.order {
		if !t.done && t.prompt.Conversation == conv {
			return true
		}
	}
	return false
}

// forget drops what a turn left in the indexes. Called with a.mu held.
func (a *Adapter) forget(t *turn) {
	if a.turns[t.replyID] == t {
		delete(a.turns, t.replyID)
	}
	if a.byPrompt[t.prompt.ID] == t {
		delete(a.byPrompt, t.prompt.ID)
	}
	for _, g := range t.groups {
		if a.groups[g] == t {
			delete(a.groups, g)
		}
	}
	for id := range t.byID {
		if a.blocks[id] == t {
			delete(a.blocks, id)
		}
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
	if enc := resp.Header.Get("Content-Encoding"); enc != "" && enc != "identity" {
		f.a.log.Debug("claude: StreamTimeline not read", "exchange", f.x.ID, "content_encoding", enc)
		f.a.sink.Unrecorded(source(f.x), adapter.WhyUnsupportedEncoding)
		return
	}
	f.stream = &wire.StreamReader{Gzip: resp.Header.Get("Connect-Content-Encoding") == "gzip"}
}

func (f *timelineFlow) ResponseBody(p []byte) {
	if f.stream == nil {
		return
	}
	if err := f.stream.Feed(p, f.a.timeline); err != nil {
		f.a.log.Debug("claude: StreamTimeline no longer read", "exchange", f.x.ID, "err", err)
		f.a.sink.Unrecorded(source(f.x), why(err))
		f.stream = nil
	}
}

// timeline applies one StreamTimeline message and reports the replies it finishes.
func (a *Adapter) timeline(msg []byte, end bool) {
	if end {
		return
	}
	ev := wire.Message(msg).Get(streamEvent)
	if ev == nil {
		return
	}
	var finished []*turn
	a.mu.Lock()
	if snap := ev.Get(eventSnapshot); snap != nil {
		if c := snap.Get(snapConversation); c != nil {
			if id, model := c.Text(convID), c.Get(convModel).Text(2); id != "" && model != "" {
				a.setModel(id, model)
			}
		}
		// A message first, so a reply first seen here can own the groups that come with it, and
		// its completion last, since a snapshot that marks it complete carries its final blocks.
		msgs := snap.All(snapMessage)
		turns := make([]*turn, len(msgs))
		for i, m := range msgs {
			turns[i] = a.message(m)
		}
		for _, g := range snap.All(snapGroup) {
			a.group(g)
		}
		for _, b := range snap.All(snapBlock) {
			a.block(b)
		}
		for i, m := range msgs {
			if t := turns[i]; t != nil && !t.done && m.Uint(msgComplete) == 1 {
				t.done = true
				finished = append(finished, t)
			}
		}
	}
	if d := ev.Get(eventDelta); d != nil {
		a.delta(d)
	}
	var replies []struct {
		src adapter.Source
		r   adapter.Reply
	}
	for _, t := range finished {
		replies = append(replies, struct {
			src adapter.Source
			r   adapter.Reply
		}{t.src, a.reply(t)})
	}
	a.mu.Unlock()
	for _, r := range replies {
		a.sink.Reply(r.src, r.r)
	}
}

// message returns the turn an assistant message is the reply of, or nil for any other message.
// Called with a.mu held.
func (a *Adapter) message(m wire.Message) *turn {
	if m.Uint(msgSender) != senderAssistant {
		return nil
	}
	id := m.Text(msgID)
	t := a.turns[id]
	if t == nil {
		// A reply the prompt did not name: one that continues a reply being tracked, or one the
		// app did not give an id ahead.
		parent := a.turns[m.Text(msgParent)]
		if parent == nil {
			parent = a.byPrompt[m.Text(msgParent)]
		}
		if parent == nil || id == "" {
			return nil
		}
		t = a.track(parent.src, parent.prompt, id)
	}
	return t
}

// group records which turn a content group belongs to. Called with a.mu held.
func (a *Adapter) group(g wire.Message) {
	t := a.turns[g.Text(groupMessage)]
	id := g.Text(groupID)
	if t == nil || t.done || id == "" || a.groups[id] == t {
		return
	}
	a.groups[id] = t
	t.groups = append(t.groups, id)
}

// block applies a content block of a tracked turn. Called with a.mu held.
func (a *Adapter) block(b wire.Message) {
	t := a.groups[b.Text(blockGroup)]
	id := b.Text(blockID)
	if t == nil || t.done || id == "" {
		return
	}
	blk := t.byID[id]
	if blk == nil {
		blk = &block{}
		t.byID[id] = blk
		t.blocks = append(t.blocks, blk)
		a.blocks[id] = t
	}
	if kind := b.Get(blockKind).Uint(1); kind != 0 {
		blk.kind = kind
	}
	if b.Has(blockText) {
		blk.text = b.Text(blockText)
	}
	if sums := b.All(blockReasoning); len(sums) > 0 {
		blk.reasoning = blk.reasoning[:0]
		for _, s := range sums {
			if text := s.Text(1); text != "" {
				blk.reasoning = append(blk.reasoning, text)
			}
		}
	}
	if name := b.Text(blockToolName); name != "" {
		call := adapter.ToolCall{ID: b.Text(blockToolCall), Name: name, Input: b.Text(blockToolInput)}
		if full := b.Text(blockToolTitle); strings.HasPrefix(full, "mcp__") {
			call.Name = full
		}
		blk.tool = &call
	}
}

// delta appends streamed text to a block. Called with a.mu held.
func (a *Adapter) delta(d wire.Message) {
	id := d.Text(deltaBlock)
	t := a.blocks[id]
	if t == nil || t.done {
		return
	}
	blk := t.byID[id]
	blk.text += d.Text(deltaText)
	if s := d.Get(deltaReasoning).Text(1); s != "" {
		blk.reasoning = append(blk.reasoning, s)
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
		r.Model = a.models[r.Conversation]
	}
	var text []string
	for _, b := range t.blocks {
		switch {
		case b.tool != nil:
			r.Tools = append(r.Tools, *b.tool)
		case b.kind == kindThinking:
			r.Reasoning = append(r.Reasoning, b.reasoning...)
		case b.text != "":
			text = append(text, b.text)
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
