// Package chatgpt reads ChatGPT chats from chatgpt.com traffic, as the site sends it to a browser.
//
// A message is sent with POST /backend-api/f/conversation: a JSON request naming the conversation
// (absent for a new one), the model and the person's message, answered by a server-sent event
// stream in OpenAI's delta encoding (v1), usually gzip-compressed. The stream adds the turn's
// messages one by one (context, calls to tools and their results, thoughts, the answer) and appends
// to them as they are written, and ends with message_stream_complete and [DONE].
//
// A turn can move off its first stream, and the browser extension's adapter, whose logic this
// follows, handles the same cases:
//
//   - Handoff: the send stream carries stream_handoff and stops; the turn goes on in a POST to
//     .../conversation/resume naming the conversation and an offset into the turn's stream.
//   - Cut-off: the page cancels a send stream mid-reply (a tab returning from the background) and
//     fetches the conversation as JSON, whose newest message is the finished answer; or resumes it.
//
// A send stream that closes unfinished is held for holdFor, for a resume or a snapshot to take its
// turn over. A turn is reported once: its prompt as soon as its conversation is known, its reply
// only when a stream or snapshot finishes it. A resume or snapshot with nothing of this Mac's to
// take over reports nothing, since the prompt was not sent from this Mac (or not while beacon-netd
// was running).
package chatgpt

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/asymptote-labs/agent-beacon/netproxy/adapter"
	"github.com/asymptote-labs/agent-beacon/netproxy/adapter/stream"
	"github.com/asymptote-labs/agent-beacon/netproxy/attribution"
	"github.com/asymptote-labs/agent-beacon/netproxy/policy"
	"github.com/asymptote-labs/agent-beacon/netproxy/proxy"
	"github.com/asymptote-labs/agent-beacon/netproxy/wire"
)

const (
	// holdFor is how long a send stream that closed unfinished waits for a resume or a snapshot to
	// take its turn over. Live, both follow within seconds.
	holdFor = 10 * time.Second
	// parkedTTL bounds how long a handed-off or cut-off stream can still be taken over.
	parkedTTL = 10 * time.Minute
	// maxParked bounds the streams waiting to be taken over, and maxRecorded the finished turns
	// remembered so a snapshot does not report a turn a stream already did.
	maxParked   = 64
	maxRecorded = 256
	// maxStream bounds what one stream may decode to before it is no longer read.
	maxStream = 16 << 20
	// maxSnapshot bounds a conversation fetched as JSON.
	maxSnapshot = 16 << 20
	// maxRequest bounds a send request read after it was sent: one over proxy.MaxHeldBody is
	// forwarded without Check and read from its pieces instead, without a policy decision.
	maxRequest = 32 << 20
)

var (
	sendPath     = regexp.MustCompile(`^/backend-(?:api|anon)/(?:f/)?conversation$`)
	resumePath   = regexp.MustCompile(`^/backend-(?:api|anon)/(?:f/)?conversation/resume$`)
	snapshotPath = regexp.MustCompile(`^/backend-(?:api|anon)/conversations?/([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})$`)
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
	// After calls f after d, on a goroutine of its own; nil is time.AfterFunc.
	After func(d time.Duration, f func())
}

// Adapter reads ChatGPT turns from the exchanges it is given through Open.
type Adapter struct {
	sink   adapter.Sink
	policy policy.Policy
	log    *slog.Logger
	now    func() time.Time
	after  func(time.Duration, func())

	mu       sync.Mutex
	owners   map[string]map[*turn]bool // streams delivering a conversation's current turn
	handoffs map[string]parked
	cutoffs  map[string]parked
	waiting  map[string]*turn        // resumes that came before their send stream parked
	recorded map[string]recordedTurn // by turn key
}

type parked struct {
	t  *turn
	at time.Time
}

type recordedTurn struct {
	by *turn
	at time.Time
}

// New returns an Adapter.
func New(cfg Config) *Adapter {
	a := &Adapter{
		sink: cfg.Sink, policy: cfg.Policy, log: cfg.Logger, now: cfg.Now, after: cfg.After,
		owners:   map[string]map[*turn]bool{},
		handoffs: map[string]parked{},
		cutoffs:  map[string]parked{},
		waiting:  map[string]*turn{},
		recorded: map[string]recordedTurn{},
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
	if a.after == nil {
		a.after = func(d time.Duration, f func()) { time.AfterFunc(d, f) }
	}
	return a
}

// Source names the app behind a connection to chatgpt.com: ChatGPT in a browser, or the ChatGPT
// desktop app when the program is inside it.
func Source(host string, peer proxy.Peer) adapter.Source {
	harness := "chatgpt_web"
	if attribution.App(peer) == "ChatGPT" {
		harness = "chatgpt_desktop"
	}
	return adapter.Source{Harness: harness, Provider: "openai", Host: host, Peer: peer}
}

func source(x *proxy.Exchange) adapter.Source {
	src := Source(x.Host, x.Peer)
	src.ClientVersion = x.Request.Header.Get("Oai-Client-Version")
	return src
}

// Open returns the flow for an exchange this adapter reads, or nil.
func (a *Adapter) Open(x *proxy.Exchange) proxy.Flow {
	path := x.Request.URL.Path
	switch x.Request.Method {
	case http.MethodPost:
		if sendPath.MatchString(path) {
			return &streamFlow{a: a, x: x}
		}
		if resumePath.MatchString(path) {
			return &streamFlow{a: a, x: x, resume: true}
		}
	case http.MethodGet:
		if m := snapshotPath.FindStringSubmatch(path); m != nil {
			return &snapshotFlow{a: a, x: x, conv: strings.ToLower(m[1])}
		}
	}
	return nil
}

// turn is one stream's view of a turn: a send stream, or a resume stream (which may take a send
// stream's turn over). Every field is read and written with a.mu held.
type turn struct {
	src     adapter.Source
	account string // the peer's account: conversations are kept apart per account
	exch    uint64
	conv    string

	promptID   string
	promptText string
	hasPrompt  bool // an image can be sent without any text
	model      string
	promptSent bool
	started    time.Time

	doc       *doc
	snapshot  []map[string]any // a snapshot's answer messages, when one finished the turn
	completed bool

	resume  bool
	adopted bool
	// awaits are the send streams that were still being read when this resume arrived, before
	// any had parked: the browser reads the handoff as soon as it is relayed, while the stream
	// decodes on a goroutine of its own. One of them may yet park, and this resume take it over.
	awaits    map[*turn]bool
	offset    float64
	early     []stream.Event // the events read while awaiting, applied once it adopts
	ended     bool
	handedOff bool
	owning    bool
	held      bool
	claimed   bool
	reported  bool
	decoded   int
}

func (t *turn) key() string { return t.account + "\x00" + t.conv }

// pending are the sink calls a change under a.mu produced, made once the lock is released.
type pending []func()

// locked runs fn with a.mu held and releases it however fn ends, so a panic a decoder or the relay
// recovers ends one stream's observation and never leaves every other stream waiting on the lock.
func (a *Adapter) locked(fn func() pending) pending {
	a.mu.Lock()
	defer a.mu.Unlock()
	return fn()
}

func (p pending) run() {
	for _, f := range p {
		f()
	}
}

// streamFlow reads a send or resume request and the event stream that answers it.
type streamFlow struct {
	nopFlow
	a      *Adapter
	x      *proxy.Exchange
	resume bool
	t      *turn
	dec    *stream.Decoder
	sse    stream.SSE
	// lost says the stream stopped being read before its end, and was reported unrecorded.
	lost bool
	// checked says Check saw the request. Otherwise its pieces are kept here, up to maxRequest.
	checked bool
	req     []byte
	reqOver bool
}

func (f *streamFlow) Check(body []byte) *http.Response {
	f.checked = true
	if !f.read(body) {
		return nil
	}
	a, t := f.a, f.t
	p := adapter.Prompt{Conversation: t.conv, ID: t.promptID, Text: t.promptText, Model: t.model, Time: t.started}
	d := a.policy.Decide(f.x.Request.Context(), policy.Request{Source: t.src, Prompt: p})
	if !d.Deny {
		return nil
	}
	a.locked(func() pending {
		out := a.sendPrompt(t) // a refused prompt is still one the person sent
		t.reported = true      // its reply will never come
		a.disown(t)
		return out
	}).run()
	return denied(d.Reason)
}

// RequestBody keeps the pieces of a request too large for Check, to read when the reply starts.
func (f *streamFlow) RequestBody(p []byte) {
	if f.checked || f.reqOver {
		return
	}
	if len(f.req)+len(p) > maxRequest {
		f.req, f.reqOver = nil, true
		return
	}
	f.req = append(f.req, p...)
}

// read reads a send or resume request and starts its turn. It reports whether the turn is a prompt
// a policy may decide on.
func (f *streamFlow) read(body []byte) bool {
	req, err := jsonBody(f.x.Request.Header, body)
	if err != nil {
		f.a.log.Debug("chatgpt: request not read", "exchange", f.x.ID, "err", err)
		f.a.sink.Unrecorded(source(f.x), why(err))
		return false
	}
	a := f.a
	t := &turn{src: source(f.x), account: attribution.Scope(f.x.Peer, Source(f.x.Host, f.x.Peer).Harness), exch: f.x.ID, started: a.now(), doc: newDoc(), resume: f.resume}
	f.t = t
	conv := strings.ToLower(str(req["conversation_id"]))
	if f.resume {
		if t.account == "" {
			a.sink.Unrecorded(t.src, adapter.WhyUnreadable)
			return false
		}
		offset, _ := req["offset"].(float64)
		a.locked(func() pending {
			t.conv = conv
			if t.conv != "" {
				if from := a.take(a.handoffs, t.key(), nil); from != nil {
					t.adopt(from, offset > 0)
				} else if from := a.take(a.cutoffs, t.key(), nil); from != nil {
					t.adopt(from, offset > 0)
				}
			}
			if t.adopted {
				a.own(t)
			} else if t.conv != "" {
				a.await(t, offset)
			}
			return nil
		})
		return false
	}
	a.locked(func() pending {
		t.conv = conv
		t.model = str(req["model"])
		t.promptText, t.promptID, t.hasPrompt = promptOf(req)
		a.own(t) // a new conversation's stream owns no conversation yet, but a resume may await it
		if t.conv != "" {
			return a.sendPrompt(t)
		}
		return nil
	}).run()
	return t.hasPrompt
}

// adopt takes over a held send stream's prompt, and its messages when resuming mid-turn. The held
// stream then reports nothing more. Called with a.mu held.
func (t *turn) adopt(from *turn, continueMessages bool) {
	from.claimed = true
	t.adopted = true
	t.promptText, t.promptID, t.model = from.promptText, from.promptID, from.model
	t.hasPrompt, t.promptSent = from.hasPrompt, from.promptSent
	t.started = from.started
	if t.doc.userMessage == "" {
		t.doc.userMessage = from.doc.userMessage
	}
	if continueMessages {
		t.doc = from.doc
	}
}

func (f *streamFlow) Response(resp *http.Response) {
	if !f.checked {
		f.checked = true
		if f.reqOver {
			f.a.log.Debug("chatgpt: request too large to read", "exchange", f.x.ID, "limit", maxRequest)
			f.a.sink.Unrecorded(source(f.x), adapter.WhyUnreadable)
			return
		}
		f.read(f.req)
		f.req = nil
	}
	if f.t == nil || resp.StatusCode != http.StatusOK {
		return
	}
	if ct, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type")); ct != "text/event-stream" {
		return
	}
	dec, err := stream.NewDecoder(resp.Header.Get("Content-Encoding"), f.decoded, f.ended)
	if err != nil {
		f.a.log.Debug("chatgpt: stream not read", "exchange", f.x.ID, "err", err)
		f.a.sink.Unrecorded(f.t.src, adapter.WhyUnsupportedEncoding)
		return
	}
	f.dec = dec
}

func (f *streamFlow) ResponseBody(p []byte) {
	if f.dec != nil {
		f.dec.Write(p)
	}
}

func (f *streamFlow) Close(err error) {
	if f.dec != nil {
		f.dec.Close(err)
		return
	}
	if f.t != nil {
		f.ended(err)
	}
}

// decoded reads a piece of the decoded stream. It runs on the decoder's goroutine.
func (f *streamFlow) decoded(p []byte) {
	if f.lost {
		return
	}
	var over bool
	f.a.locked(func() pending {
		f.t.decoded += len(p)
		over = f.t.decoded > maxStream
		return nil
	})
	err := f.sse.Feed(p, f.event)
	if over || err != nil {
		f.a.log.Debug("chatgpt: stream no longer read", "exchange", f.x.ID, "over", over, "err", err)
		f.lost = true
		f.a.sink.Unrecorded(f.t.src, adapter.WhyUnreadable)
	}
}

func (f *streamFlow) event(e stream.Event) {
	f.a.locked(func() pending { return f.a.handle(f.t, e) }).run()
}

// ended finishes the stream. It runs on the decoder's goroutine, or the relay's for a stream that
// was never decoded.
func (f *streamFlow) ended(err error) {
	if !f.lost {
		f.sse.Flush(f.event)
	}
	var de *stream.DecodeError
	if !f.lost && (errors.As(err, &de) || errors.Is(err, stream.ErrOverflow)) {
		f.a.log.Debug("chatgpt: stream not decoded", "exchange", f.x.ID, "err", err)
		f.a.sink.Unrecorded(f.t.src, adapter.WhyUnreadable)
	}
	f.a.locked(func() pending { return f.a.finish(f.t) }).run()
}

// handle applies one event of a stream. Called with a.mu held.
func (a *Adapter) handle(t *turn, e stream.Event) pending {
	data := bytes.TrimSpace(e.Data)
	if len(data) == 0 || t.reported || t.claimed {
		return nil
	}
	if t.awaits != nil {
		t.early = append(t.early, stream.Event{Name: e.Name, Data: append([]byte(nil), e.Data...)})
		return nil
	}
	if string(data) == "[DONE]" {
		if !t.handedOff {
			t.completed = true
		}
		return nil
	}
	if e.Name == "delta_encoding" {
		return nil
	}
	var obj map[string]any
	if json.Unmarshal(data, &obj) != nil || obj == nil {
		return nil
	}
	_, hasV := obj["v"]
	_, hasO := obj["o"]
	_, hasP := obj["p"]
	if typ, ok := obj["type"].(string); ok && !(hasV && (hasO || hasP)) {
		return a.typed(t, typ, obj)
	}
	t.doc.frame(obj)
	return nil
}

// typed handles a typed control event. Called with a.mu held.
func (a *Adapter) typed(t *turn, typ string, obj map[string]any) pending {
	switch typ {
	case "stream_handoff":
		a.disown(t)
		if t.conv == "" {
			t.conv = strings.ToLower(str(obj["conversation_id"]))
		}
		if t.conv != "" {
			t.handedOff = true
			if t.account == "" {
				src := t.src
				return pending{func() { a.sink.Unrecorded(src, adapter.WhyUnreadable) }}
			}
			a.park(a.handoffs, t)
			return a.wake(a.handoffs, t)
		}
	case "resume_conversation_token", "input_message", "conversation_detail_metadata":
		if t.conv == "" {
			if c := strings.ToLower(str(obj["conversation_id"])); c != "" {
				a.disown(t)
				t.conv = c
				a.own(t)
				return a.sendPrompt(t)
			}
		}
	case "message_stream_complete":
		if !t.handedOff {
			t.completed = true
		}
	}
	return nil
}

// sendPrompt reports a turn's prompt once its conversation is known. Called with a.mu held.
func (a *Adapter) sendPrompt(t *turn) pending {
	if t.promptSent || !t.hasPrompt || t.resume && !t.adopted {
		return nil
	}
	t.promptSent = true
	src := t.src
	p := adapter.Prompt{Conversation: t.conv, ID: t.promptID, Text: t.promptText, Model: t.model, Time: t.started}
	if p.Conversation == "" {
		p.Conversation = "chatgpt-unknown-" + strconv.FormatUint(t.exch, 10)
	}
	return pending{func() { a.sink.Prompt(src, p) }}
}

// finish handles the end of a stream. Called with a.mu held.
func (a *Adapter) finish(t *turn) pending {
	a.disown(t)
	if t.claimed || t.reported {
		return nil
	}
	if t.awaits != nil {
		t.ended = true // finished once it adopts, or not at all
		return nil
	}
	out := a.sendPrompt(t)
	switch {
	case t.completed:
		return append(out, a.report(t)...)
	case t.handedOff:
		t.held = true // parked already, for its resume
	case !t.resume && t.conv != "" && t.account != "":
		// Cut off (most often a background tab returning): a resume or a snapshot may finish it.
		t.held = true
		a.park(a.cutoffs, t)
		out = append(out, a.wake(a.cutoffs, t)...)
	default:
		return out
	}
	a.after(holdFor, func() { a.release(t) })
	return out
}

// await keeps a resume that found nothing parked, when a send stream of its conversation, or one of
// a new conversation whose id it has not read yet, is still being read and may yet park, for
// holdFor. Called with a.mu held.
func (a *Adapter) await(t *turn, offset float64) {
	var sends map[*turn]bool
	for _, key := range []string{t.key(), t.account + "\x00"} {
		for o := range a.owners[key] {
			if !o.resume {
				if sends == nil {
					sends = map[*turn]bool{}
				}
				sends[o] = true
			}
		}
	}
	if sends == nil {
		return
	}
	if w := a.waiting[t.key()]; w != nil {
		w.awaits, w.early = nil, nil
	}
	t.awaits, t.offset = sends, offset
	a.waiting[t.key()] = t
	a.after(holdFor, func() {
		a.mu.Lock()
		defer a.mu.Unlock()
		if a.waiting[t.key()] == t {
			delete(a.waiting, t.key())
		}
		t.awaits, t.early = nil, nil
	})
}

// wake lets a resume awaiting the send stream just parked in m take it over, applying the events it
// read meanwhile and finishing it when it has ended. Called with a.mu held.
func (a *Adapter) wake(m map[string]parked, from *turn) pending {
	w := a.waiting[from.key()]
	if w == nil || !w.awaits[from] || a.take(m, from.key(), nil) != from {
		return nil
	}
	delete(a.waiting, w.key())
	early := w.early
	w.awaits, w.early = nil, nil
	w.adopt(from, w.offset > 0)
	var out pending
	if !w.ended {
		a.own(w)
	}
	for _, e := range early {
		out = append(out, a.handle(w, e)...)
	}
	if w.ended {
		out = append(out, a.finish(w)...)
	}
	return out
}

// release ends a held stream's wait. A turn nothing took over is left as it was: its prompt is
// reported and its reply, unfinished, is not.
func (a *Adapter) release(t *turn) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, m := range []map[string]parked{a.handoffs, a.cutoffs} {
		for k, p := range m {
			if p.t == t {
				delete(m, k)
			}
		}
	}
	t.held = false
}

// report reports a finished turn's reply, once. Called with a.mu held.
func (a *Adapter) report(t *turn) pending {
	if t.reported || !t.hasPrompt {
		return nil
	}
	msgs := t.doc.list()
	answer := t.snapshot
	if answer == nil {
		answer = answerMessages(msgs)
	}
	var text strings.Builder
	for _, m := range answer {
		text.WriteString(textOf(m))
	}
	var last map[string]any
	if len(answer) > 0 {
		last = answer[len(answer)-1]
	}
	replyID := str(last["id"])
	if t.account != "" {
		turnKey := t.key() + "\x00" + replyID
		if replyID == "" {
			turnKey = t.key() + "\x00e" + strconv.FormatUint(t.exch, 10)
		}
		if r, ok := a.recorded[turnKey]; ok && r.by != t && a.now().Sub(r.at) <= parkedTTL {
			return nil
		}
		a.markRecorded(turnKey, t)
	}
	t.reported = true
	model := str(dig(last, "metadata", "model_slug"))
	if model == "" {
		model = t.model
	}
	promptID := t.promptID
	if promptID == "" {
		promptID = t.doc.userMessage
	}
	conv := t.conv
	if conv == "" {
		conv = "chatgpt-unknown-" + strconv.FormatUint(t.exch, 10)
	}
	r := adapter.Reply{
		Conversation: conv, Prompt: promptID, ID: replyID, Text: text.String(),
		Reasoning: reasoning(msgs), Model: model, Time: a.now(),
	}
	for _, c := range tools(msgs, last, replyID) {
		r.Tools = append(r.Tools, adapter.ToolCall{ID: c.id, Name: c.name, Input: c.input})
	}
	src := t.src
	return pending{func() { a.sink.Reply(src, r) }}
}

// own marks t as a stream delivering its conversation's current turn. A send stream of a new
// conversation is kept under its account's empty conversation until its id is read. Called with
// a.mu held.
func (a *Adapter) own(t *turn) {
	if t.owning || t.account == "" || (t.resume && !t.adopted) {
		return
	}
	t.owning = true
	set := a.owners[t.key()]
	if set == nil {
		set = map[*turn]bool{}
		a.owners[t.key()] = set
	}
	set[t] = true
}

func (a *Adapter) disown(t *turn) {
	if !t.owning {
		return
	}
	t.owning = false
	if set := a.owners[t.key()]; set != nil {
		delete(set, t)
		if len(set) == 0 {
			delete(a.owners, t.key())
		}
	}
}

// park keeps a stream for a resume or snapshot to take over, bounded in time and number. Called
// with a.mu held.
func (a *Adapter) park(m map[string]parked, t *turn) {
	now := a.now()
	for k, p := range m {
		if now.Sub(p.at) > parkedTTL {
			delete(m, k)
		}
	}
	for len(m) >= maxParked {
		var oldest string
		for k, p := range m {
			if oldest == "" || p.at.Before(m[oldest].at) {
				oldest = k
			}
		}
		delete(m, oldest)
	}
	m[t.key()] = parked{t: t, at: now}
}

// take removes and returns the stream parked under key, when it is fresh and accept agrees.
// Called with a.mu held.
func (a *Adapter) take(m map[string]parked, key string, accept func(*turn) bool) *turn {
	p, ok := m[key]
	if !ok || a.now().Sub(p.at) > parkedTTL || (accept != nil && !accept(p.t)) {
		return nil
	}
	delete(m, key)
	return p.t
}

func (a *Adapter) markRecorded(key string, t *turn) {
	now := a.now()
	for k, r := range a.recorded {
		if now.Sub(r.at) > parkedTTL {
			delete(a.recorded, k)
		}
	}
	for len(a.recorded) >= maxRecorded {
		var oldest string
		for k, r := range a.recorded {
			if oldest == "" || r.at.Before(a.recorded[oldest].at) {
				oldest = k
			}
		}
		delete(a.recorded, oldest)
	}
	a.recorded[key] = recordedTurn{by: t, at: now}
}

// snapshotFlow reads a conversation fetched as JSON, which may finish a turn whose stream was cut
// off.
type snapshotFlow struct {
	nopFlow
	a    *Adapter
	x    *proxy.Exchange
	conv string
	dec  *stream.Decoder
	body []byte
	over bool
}

func (f *snapshotFlow) Response(resp *http.Response) {
	if resp.StatusCode != http.StatusOK {
		return
	}
	if ct, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type")); ct != "application/json" {
		return
	}
	dec, err := stream.NewDecoder(resp.Header.Get("Content-Encoding"), f.collect, f.ended)
	if err != nil {
		return
	}
	f.dec = dec
}

func (f *snapshotFlow) ResponseBody(p []byte) {
	if f.dec != nil {
		f.dec.Write(p)
	}
}

func (f *snapshotFlow) Close(err error) {
	if f.dec != nil {
		f.dec.Close(err)
	}
}

func (f *snapshotFlow) collect(p []byte) {
	if f.over || len(f.body)+len(p) > maxSnapshot {
		f.over, f.body = true, nil
		return
	}
	f.body = append(f.body, p...)
}

func (f *snapshotFlow) ended(err error) {
	if err != nil || f.over {
		return
	}
	var conv map[string]any
	if json.Unmarshal(f.body, &conv) != nil {
		return
	}
	answers, newest, userID, ok := finishedAnswer(conv)
	if !ok {
		return
	}
	a := f.a
	owner := attribution.Scope(f.x.Peer, Source(f.x.Host, f.x.Peer).Harness)
	if owner == "" {
		return
	}
	key := owner + "\x00" + f.conv
	created := a.now()
	if ct, ok := newest["create_time"].(float64); ok {
		created = time.Unix(0, int64(ct*float64(time.Second)))
	}
	// The answer must reply to the turn's user message; only when the stream had not echoed it yet
	// does the answer's creation time decide.
	ownsThisTurn := func(t *turn) bool {
		if t.completed && !t.handedOff {
			return false
		}
		if t.doc.userMessage != "" && userID != "" {
			return t.doc.userMessage == userID
		}
		return !created.Before(t.started.Add(-2 * time.Minute))
	}
	a.locked(func() pending {
		for t := range a.owners[key] {
			if ownsThisTurn(t) {
				t.snapshot = answers
				t.completed = true
				return nil // its stream reports it when it ends
			}
		}
		if t := a.take(a.cutoffs, key, ownsThisTurn); t != nil {
			t.snapshot, t.completed, t.held = answers, true, false
			return a.report(t)
		}
		if t := a.take(a.handoffs, key, ownsThisTurn); t != nil {
			t.snapshot, t.completed, t.held, t.handedOff = answers, true, false, false
			return a.report(t)
		}
		return nil
	}).run()
}

// jsonBody decodes a JSON request body, compressed only by its Content-Encoding.
func jsonBody(h http.Header, body []byte) (map[string]any, error) {
	switch enc := strings.ToLower(h.Get("Content-Encoding")); enc {
	case "", "identity":
	case "gzip":
		var err error
		if body, err = wire.Gunzip(body); err != nil {
			return nil, err
		}
	default:
		return nil, errEncoding(enc)
	}
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		return nil, err
	}
	if m == nil {
		return nil, errors.New("chatgpt: request is not a JSON object")
	}
	return m, nil
}

// errEncoding is a body compressed with an encoding the adapter does not decode.
type errEncoding string

func (e errEncoding) Error() string { return "chatgpt: content encoding " + string(e) }

func why(err error) string {
	var e errEncoding
	if errors.As(err, &e) {
		return adapter.WhyUnsupportedEncoding
	}
	return adapter.WhyUnreadable
}

// denied is the answer to a prompt the policy refused, which the site shows as a failed send.
func denied(reason string) *http.Response {
	body, _ := json.Marshal(map[string]string{"detail": reason})
	return &http.Response{
		StatusCode:    http.StatusForbidden,
		Header:        http.Header{"Content-Type": {"application/json"}},
		Body:          io.NopCloser(bytes.NewReader(body)),
		ContentLength: int64(len(body)),
	}
}

// nopFlow is the part of proxy.Flow these flows do not use.
type nopFlow struct{}

func (nopFlow) RequestBody([]byte)      {}
func (nopFlow) Response(*http.Response) {}
func (nopFlow) ResponseBody([]byte)     {}
func (nopFlow) Message(proxy.WSMessage) {}
func (nopFlow) Close(error)             {}
