// Package gemini reads the prompts people send Gemini on gemini.google.com, and its answers, from
// the site's traffic. Gemini's web protocol is private and undocumented; two transports are read.
//
// processSession, a WebChannel to geminiweb-pa.clients6.google.com/v1/processSession, is what the
// site uses today, signed in or not. Each turn opens a channel: a downlink GET that streams the
// answer as length-prefixed frames of [[id, ["<base64 protobuf>"]], ...], and uplink POSTs whose
// reqN___data__ form fields are base64 protobuf messages: one configures the turn (naming the
// conversation it continues), the next carries the prompt. The protobuf messages are the binary
// form of the JSPB arrays the browser extension reads, so field N here is index N-1 there. An
// answer's generation root sits at message 2 > 7 > 1 > 4 > 4: field 2 holds the conversation and
// response ids, field 5 the candidates (id, text, and status 2 once the text is final), field 43
// the name the server gives the model. The downlink and the uplinks are separate requests, paired
// by the channel's gsessionid and the account that opened them.
//
// StreamGenerate, a POST to /_/BardChatUi/data/assistant.lamda.BardFrontendService/StreamGenerate
// on gemini.google.com, carries the prompt in the f.req form field and streams the answer as
// length-prefixed ["wrb.fr", null, "<JSPB>"] rows. It is read as the browser extension reads it.
//
// Only the prompt, the answer, the conversation, response and candidate ids, and the model name
// are read. Never the request's anti-abuse token, the 16-hex model header (the model is never
// guessed from it), the location the answer carries, cookies or account details.
package gemini

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"sort"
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
	// Host serves the Gemini app and its StreamGenerate call.
	Host = "gemini.google.com"
	// ChannelHost serves the processSession WebChannel.
	ChannelHost = "geminiweb-pa.clients6.google.com"
	// ChannelPath is the WebChannel's path.
	ChannelPath = "/v1/processSession"
	// GeneratePath is the StreamGenerate call's path, under /u/<n> for an account other than the
	// first.
	GeneratePath = "/_/BardChatUi/data/assistant.lamda.BardFrontendService/StreamGenerate"

	// maxStream bounds one answer's decoded stream; a downlink, which may carry several, gets
	// maxDownlink.
	maxStream   = 16 << 20
	maxDownlink = 64 << 20
	// maxRequest bounds a request read after it was sent, when it was too large for Check.
	maxRequest = 4 << 20
	// maxChannels bounds the channels kept, maxPrompts the prompts waiting on one, and maxReplies
	// the replies one remembers. channelIdle is how long a channel with no downlink open is kept.
	maxChannels = 64
	maxPrompts  = 16
	maxReplies  = 64
	channelIdle = 10 * time.Minute
	// resendWindow is how long a prompt message read is remembered, to know a resend of it.
	resendWindow = 5 * time.Minute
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

// Adapter reads Gemini prompts and answers from the exchanges it is given through Open.
type Adapter struct {
	sink   adapter.Sink
	policy policy.Policy
	log    *slog.Logger
	now    func() time.Time

	mu       sync.Mutex
	channels map[string]*channel // by account and channel session
}

// New returns an Adapter.
func New(cfg Config) *Adapter {
	a := &Adapter{sink: cfg.Sink, policy: cfg.Policy, log: cfg.Logger, now: cfg.Now, channels: map[string]*channel{}}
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

// Source names the app behind a connection to Gemini's servers: the site, in a browser.
func Source(host string, peer proxy.Peer) adapter.Source {
	return adapter.Source{Harness: "gemini_web", Provider: "gcp.gemini", Host: host, Peer: peer}
}

// Open returns the flow for an exchange this adapter reads, or nil.
func (a *Adapter) Open(x *proxy.Exchange) proxy.Flow {
	path := x.Request.URL.Path
	switch {
	case x.Host == Host && x.Request.Method == http.MethodPost && strings.HasSuffix(path, GeneratePath):
		return &generateFlow{a: a, x: x, src: Source(x.Host, x.Peer)}
	case x.Host == ChannelHost && path == ChannelPath:
		key := channelKey(x)
		if key == "" {
			return nil // the handshake that creates a channel carries nothing to read
		}
		switch x.Request.Method {
		case http.MethodPost:
			return &uplinkFlow{a: a, x: x, src: Source(x.Host, x.Peer), key: key}
		case http.MethodGet:
			return &downlinkFlow{a: a, x: x, src: Source(x.Host, x.Peer), key: key}
		}
	}
	return nil
}

// channelKey keeps one account's and application's channels apart from another's: an uplink is
// paired only with a downlink of the same authenticated owner and app context. Unidentified peers
// return "" so they are never merged into one shared channel.
func channelKey(x *proxy.Exchange) string {
	owner := attribution.Scope(x.Peer, Source(x.Host, x.Peer).Harness)
	if owner == "" {
		return ""
	}
	q := x.Request.URL.Query()
	id := q.Get("gsessionid")
	if id == "" {
		id = q.Get("SID")
	}
	if id == "" {
		return ""
	}
	return owner + "\x00" + id
}

// nopFlow ignores what a flow does not need.
type nopFlow struct{}

func (nopFlow) RequestBody([]byte)      {}
func (nopFlow) Response(*http.Response) {}
func (nopFlow) ResponseBody([]byte)     {}
func (nopFlow) Message(proxy.WSMessage) {}
func (nopFlow) Close(error)             {}

// candidate is one candidate answer of a generation root.
type candidate struct {
	id, text string
	final    bool
}

// generation is what a generation root says of the answer it carries.
type generation struct {
	conv, response string
	candidates     []candidate
	model          string
	committed      bool // the JSPB form's root[25] "response_committed"
}

// best is the candidate with the longest text so far: frames carry the whole text to date, and it
// can change while it streams.
func (g generation) best() (candidate, bool) {
	var out candidate
	found := false
	for _, c := range g.candidates {
		if !found || len(c.text) >= len(out.text) {
			out, found = c, true
		}
	}
	return out, found
}

func (g generation) final() bool {
	if g.committed {
		return true
	}
	for _, c := range g.candidates {
		if c.final {
			return true
		}
	}
	return false
}

// protoGeneration reads a generation root from its protobuf form.
func protoGeneration(root wire.Message) generation {
	ids := root.Get(2)
	g := generation{conv: ids.Text(1), response: ids.Text(2), model: root.Text(43)}
	for _, c := range root.All(5) {
		g.candidates = append(g.candidates, candidate{id: c.Text(1), text: c.Get(2).Text(1), final: c.Get(9).Uint(1) == 2})
	}
	return g
}

// jspbGeneration reads a generation root from its JSPB form.
func jspbGeneration(root []any) generation {
	g := generation{conv: str(at(root, 1, 0)), response: str(at(root, 1, 1)), model: str(at(root, 42))}
	g.committed = str(at(root, 25)) == "response_committed"
	cands, _ := at(root, 4).([]any)
	for _, c := range cands {
		if _, ok := c.([]any); !ok {
			continue
		}
		status, _ := at(c, 8, 0).(float64)
		g.candidates = append(g.candidates, candidate{id: str(at(c, 0)), text: str(at(c, 1, 0)), final: status == 2})
	}
	return g
}

// pending are the sink calls a change under a.mu produced, made once the lock is released.
type pending []func()

func (p pending) run() {
	for _, f := range p {
		f()
	}
}

// locked runs fn with a.mu held and releases it however fn ends.
func (a *Adapter) locked(fn func() pending) pending {
	a.mu.Lock()
	defer a.mu.Unlock()
	return fn()
}

// ---- processSession ----

// channel is one WebChannel session: the prompts its uplinks carried and the replies its downlinks
// streamed. Every field is read and written with a.mu held.
type channel struct {
	key       string
	conv      string // the conversation the channel's turn continues, from its configuration
	prompts   []*turnPrompt
	replies   map[string]*reply // by response id
	order     []string          // response ids, oldest first
	downlinks int
	seen      time.Time
	// read holds the prompt messages read lately, by the WebChannel they were sent on (its SID),
	// their id there (ofs + N) and their content, with when. A client resends a failed uplink's
	// messages on the same WebChannel at the same ofs (under a new RID), so one seen again within
	// resendWindow is not recorded twice. A new WebChannel has a new SID, so the same words sent
	// again there are a new message. The handshake that opens a WebChannel has no SID yet; its
	// messages are never taken for a resend. When unsure this records a prompt twice rather than
	// lose one.
	read map[string]time.Time
}

// resent reports whether msg, a prompt message's id and content, was read within resendWindow, and
// otherwise remembers it. Called with a.mu held.
func (ch *channel) resent(msg string, now time.Time) bool {
	for k, at := range ch.read {
		if now.Sub(at) > resendWindow {
			delete(ch.read, k)
		}
	}
	if at, ok := ch.read[msg]; ok && now.Sub(at) <= resendWindow {
		return true
	}
	if ch.read == nil {
		ch.read = map[string]time.Time{}
	}
	for len(ch.read) >= maxPrompts {
		oldest := ""
		for k, at := range ch.read {
			if oldest == "" || at.Before(ch.read[oldest]) {
				oldest = k
			}
		}
		delete(ch.read, oldest)
	}
	ch.read[msg] = now
	return false
}

// turnPrompt is a prompt an uplink carried, waiting for the reply that names its turn.
type turnPrompt struct {
	src  adapter.Source
	p    adapter.Prompt
	sent bool
}

// reply is one response a downlink is streaming.
type reply struct {
	conv, candidate, text, model string
	prompt                       *turnPrompt
	done                         bool
}

// channel returns the channel for key, creating it, and lets go of channels long idle.
func (a *Adapter) channel(key string) (*channel, pending) {
	now := a.now()
	if ch, ok := a.channels[key]; ok {
		ch.seen = now
		return ch, nil
	}
	var out pending
	for k, ch := range a.channels {
		if ch.downlinks == 0 && now.Sub(ch.seen) > channelIdle {
			out = append(out, a.drop(k, ch)...)
		}
	}
	for len(a.channels) >= maxChannels {
		oldest := ""
		for k, ch := range a.channels {
			if oldest == "" || ch.seen.Before(a.channels[oldest].seen) {
				oldest = k
			}
		}
		out = append(out, a.drop(oldest, a.channels[oldest])...)
	}
	ch := &channel{key: key, replies: map[string]*reply{}, seen: now}
	a.channels[key] = ch
	return ch, out
}

// drop forgets a channel, reporting the prompts no reply ever named: the person sent them all the
// same.
func (a *Adapter) drop(key string, ch *channel) pending {
	delete(a.channels, key)
	var out pending
	for _, tp := range ch.prompts {
		out = append(out, a.sendPrompt(tp, ch.conv, "")...)
	}
	ch.prompts = nil
	return out
}

// sendPrompt reports a prompt once, with the conversation and turn its reply named, or names that
// the conversation is unknown. Called with a.mu held.
func (a *Adapter) sendPrompt(tp *turnPrompt, conv, turn string) pending {
	if tp.sent {
		return nil
	}
	tp.sent = true
	// The conversation is settled here, on the turn, so its reply is recorded under the same one.
	if conv != "" {
		tp.p.Conversation = conv
	}
	if tp.p.Conversation == "" {
		tp.p.Conversation = "gemini-unknown-" + strconv.FormatUint(uint64(tp.p.Time.UnixNano()), 36)
	}
	p := tp.p
	p.ID = turn
	src := tp.src
	return pending{func() { a.sink.Prompt(src, p) }}
}

// uplinkFlow reads the messages one uplink POST sends on a channel.
type uplinkFlow struct {
	nopFlow
	a   *Adapter
	x   *proxy.Exchange
	src adapter.Source
	key string

	checked bool
	req     []byte
	reqOver bool
}

func (f *uplinkFlow) Check(body []byte) *http.Response {
	f.checked = true
	return f.read(body, true)
}

func (f *uplinkFlow) RequestBody(p []byte) {
	if f.checked || f.reqOver {
		return
	}
	if len(f.req)+len(p) > maxRequest {
		f.req, f.reqOver = nil, true
		return
	}
	f.req = append(f.req, p...)
}

func (f *uplinkFlow) Response(*http.Response) {
	if f.checked {
		return
	}
	f.checked = true
	if f.reqOver {
		f.a.sink.Unrecorded(f.src, adapter.WhyUnreadable)
		return
	}
	f.read(f.req, false)
	f.req = nil
}

var dataField = regexp.MustCompile(`^req(\d+)___data__$`)

// read reads an uplink's messages: a turn's configuration, or its prompt, which a policy may refuse.
func (f *uplinkFlow) read(body []byte, decide bool) *http.Response {
	form, err := formBody(f.x.Request.Header, body)
	if err != nil {
		f.a.log.Debug("gemini: uplink not read", "exchange", f.x.ID, "err", err)
		f.a.sink.Unrecorded(f.src, why(err))
		return nil
	}
	type field struct {
		n     int
		value string
	}
	var fields []field
	for k, v := range form {
		if m := dataField.FindStringSubmatch(k); m != nil && len(v) > 0 {
			n, _ := strconv.Atoi(m[1])
			fields = append(fields, field{n, v[0]})
		}
	}
	sort.Slice(fields, func(i, j int) bool { return fields[i].n < fields[j].n })
	ofs := form.Get("ofs")
	webChannel := f.x.Request.URL.Query().Get("SID")
	if webChannel == "" {
		webChannel = "handshake " + strconv.FormatUint(f.x.ID, 10)
	}
	unreadable := false
	for _, fd := range fields {
		conv, text, ok := uplinkMessage(fd.value)
		if !ok {
			unreadable = true
			continue
		}
		if conv != "" {
			f.a.locked(func() pending {
				ch, out := f.a.channel(f.key)
				ch.conv = conv
				return out
			}).run()
		}
		if text == "" {
			continue
		}
		tp := &turnPrompt{src: f.src, p: adapter.Prompt{Text: text, Time: f.a.now()}}
		if decide {
			if answer := f.decide(tp); answer != nil {
				return answer
			}
		}
		sum := sha256.Sum256([]byte(fd.value))
		msg := webChannel + "\x00" + ofs + "+" + strconv.Itoa(fd.n) + "\x00" + string(sum[:])
		f.a.locked(func() pending {
			ch, out := f.a.channel(f.key)
			if ch.resent(msg, tp.p.Time) {
				return out // a resend of a prompt already read; the policy still saw it
			}
			tp.p.Conversation = ch.conv
			ch.prompts = append(ch.prompts, tp)
			for len(ch.prompts) > maxPrompts {
				out = append(out, f.a.sendPrompt(ch.prompts[0], ch.conv, "")...)
				ch.prompts = ch.prompts[1:]
			}
			return out
		}).run()
	}
	if unreadable {
		f.a.log.Debug("gemini: an uplink message was not read", "exchange", f.x.ID)
		f.a.sink.Unrecorded(f.src, adapter.WhyUnreadable)
	}
	return nil
}

// decide asks the policy about a prompt; a refused prompt is recorded and answered here.
func (f *uplinkFlow) decide(tp *turnPrompt) *http.Response {
	var conv string
	f.a.locked(func() pending {
		if ch, ok := f.a.channels[f.key]; ok {
			conv = ch.conv
		}
		return nil
	})
	p := tp.p
	p.Conversation = conv
	d := f.a.policy.Decide(f.x.Request.Context(), policy.Request{Source: f.src, Prompt: p})
	if !d.Deny {
		return nil
	}
	f.a.locked(func() pending { return f.a.sendPrompt(tp, conv, "") }).run()
	return denied(d.Reason)
}

// uplinkMessage reads one uplink message: the conversation a turn's configuration names, or the
// prompt. ok is false for a message that is neither base64 protobuf nor JSPB.
func uplinkMessage(value string) (conv, prompt string, ok bool) {
	value = strings.TrimSpace(value)
	if strings.HasPrefix(value, "[") {
		var v any
		if json.Unmarshal([]byte(value), &v) != nil {
			return "", "", false
		}
		return "", strings.TrimSpace(jspbPrompt(v, 0)), true
	}
	b, err := decodeBase64(value)
	if err != nil {
		return "", "", false
	}
	m := wire.Message(b)
	if !m.Valid() {
		return "", "", false
	}
	if cfg := m.Get(1); cfg != nil {
		conv = cfg.Path(8, 5, 1, 72).Text(1)
	}
	if msg := m.Get(2); msg != nil && msg.Uint(1) == 1 {
		prompt = strings.TrimSpace(msg.Get(9).Text(1))
	}
	return conv, prompt, true
}

// jspbPrompt is the prompt in a JSPB uplink message: [null, [1, null×7, [prompt]]].
func jspbPrompt(v any, depth int) string {
	list, ok := v.([]any)
	if depth > 4 || !ok {
		return ""
	}
	msg := list
	if len(list) > 1 && list[0] == nil {
		if inner, ok := list[1].([]any); ok {
			msg = inner
		}
	}
	if len(msg) > 8 {
		if n, _ := msg[0].(float64); n == 1 {
			if s := str(at(msg, 8, 0)); s != "" {
				return s
			}
		}
	}
	for _, item := range list {
		if s := jspbPrompt(item, depth+1); s != "" {
			return s
		}
	}
	return ""
}

func decodeBase64(s string) ([]byte, error) {
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(s); err == nil {
			return b, nil
		}
	}
	return nil, errors.New("gemini: not base64")
}

// downlinkFlow reads the answers a downlink GET streams.
type downlinkFlow struct {
	nopFlow
	a      *Adapter
	x      *proxy.Exchange
	src    adapter.Source
	key    string
	dec    *stream.Decoder
	frames frames
	open   bool

	// Read on the decoder's goroutine.
	decoded int
	lost    bool
}

func (f *downlinkFlow) Response(resp *http.Response) {
	if resp.StatusCode != http.StatusOK {
		return
	}
	// The channel counts the downlink before its decoder starts, so ended always finds it.
	f.frames.count = countPayload
	f.open = true
	f.a.locked(func() pending {
		ch, out := f.a.channel(f.key)
		ch.downlinks++
		return out
	}).run()
	dec, err := stream.NewDecoder(resp.Header.Get("Content-Encoding"), f.decoded1, f.ended)
	if err != nil {
		f.a.log.Debug("gemini: downlink not read", "exchange", f.x.ID, "err", err)
		f.a.sink.Unrecorded(f.src, adapter.WhyUnsupportedEncoding)
		f.ended(nil)
		return
	}
	f.dec = dec
}

func (f *downlinkFlow) ResponseBody(p []byte) {
	if f.dec != nil {
		f.dec.Write(p)
	}
}

func (f *downlinkFlow) Close(err error) {
	if f.dec != nil {
		f.dec.Close(err)
	}
}

func (f *downlinkFlow) decoded1(p []byte) {
	if f.lost {
		return
	}
	if f.decoded += len(p); f.decoded > maxDownlink {
		f.lose("downlink over the limit")
		return
	}
	if skipped := f.frames.feed(p, f.frame); skipped > 0 {
		f.lose("a frame did not read")
	}
}

// ended lets the channel go once its last downlink closes, reporting the prompts no reply named.
func (f *downlinkFlow) ended(err error) {
	var de *stream.DecodeError
	if !f.lost && (errors.As(err, &de) || errors.Is(err, stream.ErrOverflow)) {
		f.lose("downlink not decoded")
	}
	if !f.open {
		return
	}
	f.a.locked(func() pending {
		ch, ok := f.a.channels[f.key]
		if !ok {
			return nil
		}
		if ch.downlinks--; ch.downlinks > 0 {
			return nil
		}
		var out pending
		for _, tp := range ch.prompts {
			out = append(out, f.a.sendPrompt(tp, ch.conv, "")...)
		}
		ch.prompts = nil
		ch.seen = f.a.now()
		return out
	}).run()
}

func (f *downlinkFlow) lose(why string) {
	if f.lost {
		return
	}
	f.lost = true
	f.a.log.Debug("gemini: downlink no longer read", "exchange", f.x.ID, "why", why)
	f.a.sink.Unrecorded(f.src, adapter.WhyUnreadable)
}

// frame reads one downlink frame: [[id, [value]], ...], each value a base64 protobuf message (or,
// in the JSPB form, the message itself), "noop", or another of the channel's own values.
func (f *downlinkFlow) frame(payload []byte) {
	var items []any
	if json.Unmarshal(payload, &items) != nil {
		f.lose("a frame is not JSON")
		return
	}
	for _, it := range items {
		values, _ := at(it, 1).([]any)
		if len(values) == 0 {
			continue
		}
		switch v := values[0].(type) {
		case string:
			if v == "noop" {
				continue
			}
			b, err := decodeBase64(v)
			if err != nil || !wire.Message(b).Valid() {
				continue // one of the channel's own values, not a message
			}
			for _, item := range wire.Message(b).Get(2).All(7) {
				if root := item.Get(1).Path(4, 4); root != nil {
					f.generation(protoGeneration(root), false)
				}
			}
		case []any:
			// The JSPB form's end of stream is [null, null, null, []].
			if len(v) == 4 && v[1] == nil {
				if _, ok := v[3].([]any); ok {
					f.generation(generation{}, true)
					continue
				}
			}
			roots, _ := at(v, 1, 6).([]any)
			for _, entry := range roots {
				if root, ok := at(entry, 3, 3).([]any); ok {
					f.generation(jspbGeneration(root), false)
				}
			}
		}
	}
}

// generation applies one generation root to its channel: the first root that names a response
// takes the oldest prompt waiting, and the root that makes the text final reports the reply. An
// end of stream finishes every reply under way.
func (f *downlinkFlow) generation(g generation, end bool) {
	f.a.locked(func() pending {
		a := f.a
		ch, out := a.channel(f.key)
		if end {
			for _, id := range ch.order {
				out = append(out, a.finish(ch.replies[id], id)...)
			}
			return out
		}
		if g.response == "" {
			return out
		}
		r := ch.replies[g.response]
		if r == nil {
			r = &reply{}
			ch.replies[g.response] = r
			ch.order = append(ch.order, g.response)
			for len(ch.order) > maxReplies {
				delete(ch.replies, ch.order[0])
				ch.order = ch.order[1:]
			}
		}
		if r.done {
			return out
		}
		if g.conv != "" {
			r.conv = g.conv
		}
		if g.model != "" {
			r.model = g.model
		}
		if c, ok := g.best(); ok && len(c.text) >= len(r.text) {
			r.text = c.text
			if c.id != "" {
				r.candidate = c.id
			}
		}
		if r.prompt == nil && len(ch.prompts) > 0 {
			r.prompt = ch.prompts[0]
			ch.prompts = ch.prompts[1:]
			if r.conv == "" {
				r.conv = ch.conv
			}
			out = append(out, a.sendPrompt(r.prompt, r.conv, g.response)...)
		}
		if len(r.text) > maxStream {
			r.done = true
			out = append(out, func() { a.sink.Unrecorded(f.src, adapter.WhyUnreadable) })
			return out
		}
		if g.final() {
			out = append(out, a.finish(r, g.response)...)
		}
		return out
	}).run()
}

// finish reports a reply once, and only when this Mac sent its prompt. Called with a.mu held.
func (a *Adapter) finish(r *reply, response string) pending {
	if r == nil || r.done {
		return nil
	}
	r.done = true
	tp := r.prompt
	if tp == nil || r.text == "" {
		return nil
	}
	src := tp.src
	rep := adapter.Reply{
		Conversation: r.conv, Prompt: response, ID: r.candidate, Text: strings.TrimSpace(r.text),
		Model: r.model, Time: a.now(),
	}
	if rep.Conversation == "" {
		rep.Conversation = tp.p.Conversation
	}
	if rep.ID == "" {
		rep.ID = response
	}
	return pending{func() { a.sink.Reply(src, rep) }}
}

// ---- StreamGenerate ----

// generateFlow reads one StreamGenerate request and the answer it streams back.
type generateFlow struct {
	nopFlow
	a      *Adapter
	x      *proxy.Exchange
	src    adapter.Source
	dec    *stream.Decoder
	frames frames

	checked bool
	req     []byte
	reqOver bool

	prompt     *adapter.Prompt
	promptSent bool

	// Read on the decoder's goroutine.
	conv, response, candidate, text, model string
	final, lost, reported                  bool
	decoded                                int
}

func (f *generateFlow) Check(body []byte) *http.Response {
	f.checked = true
	p := f.read(body)
	if p == nil {
		return nil
	}
	d := f.a.policy.Decide(f.x.Request.Context(), policy.Request{Source: f.src, Prompt: *p})
	if !d.Deny {
		return nil
	}
	f.sendPrompt()
	f.reported = true
	return denied(d.Reason)
}

func (f *generateFlow) read(body []byte) *adapter.Prompt {
	form, err := formBody(f.x.Request.Header, body)
	if err != nil {
		f.a.log.Debug("gemini: StreamGenerate request not read", "exchange", f.x.ID, "err", err)
		f.a.sink.Unrecorded(f.src, why(err))
		return nil
	}
	var outer []any
	if json.Unmarshal([]byte(form.Get("f.req")), &outer) != nil {
		f.a.sink.Unrecorded(f.src, adapter.WhyUnreadable)
		return nil
	}
	var inner []any
	if json.Unmarshal([]byte(str(at(outer, 1))), &inner) != nil {
		f.a.sink.Unrecorded(f.src, adapter.WhyUnreadable)
		return nil
	}
	text := strings.TrimSpace(str(at(inner, 0, 0)))
	if text == "" {
		return nil
	}
	f.conv = str(at(inner, 2, 0))
	f.prompt = &adapter.Prompt{Conversation: f.conv, Text: text, Time: f.a.now()}
	return f.prompt
}

func (f *generateFlow) sendPrompt() {
	if f.prompt == nil || f.promptSent {
		return
	}
	f.promptSent = true
	p := *f.prompt
	p.Conversation, p.ID = f.conv, f.response
	if p.Conversation == "" {
		p.Conversation = "gemini-unknown-" + strconv.FormatUint(f.x.ID, 10)
	}
	f.a.sink.Prompt(f.src, p)
}

func (f *generateFlow) RequestBody(p []byte) {
	if f.checked || f.reqOver {
		return
	}
	if len(f.req)+len(p) > maxRequest {
		f.req, f.reqOver = nil, true
		return
	}
	f.req = append(f.req, p...)
}

func (f *generateFlow) Response(resp *http.Response) {
	if !f.checked {
		f.checked = true
		if f.reqOver {
			f.a.sink.Unrecorded(f.src, adapter.WhyUnreadable)
			return
		}
		f.read(f.req)
		f.req = nil
	}
	if f.prompt == nil || f.reported || resp.StatusCode != http.StatusOK {
		return
	}
	f.frames.count = countNewline
	dec, err := stream.NewDecoder(resp.Header.Get("Content-Encoding"), f.decoded1, f.ended)
	if err != nil {
		f.a.log.Debug("gemini: StreamGenerate answer not read", "exchange", f.x.ID, "err", err)
		f.a.sink.Unrecorded(f.src, adapter.WhyUnsupportedEncoding)
		return
	}
	f.dec = dec
}

func (f *generateFlow) ResponseBody(p []byte) {
	if f.dec != nil {
		f.dec.Write(p)
	}
}

func (f *generateFlow) Close(err error) {
	if f.dec != nil {
		f.dec.Close(err)
		return
	}
	f.sendPrompt()
}

func (f *generateFlow) decoded1(p []byte) {
	if f.lost || f.reported {
		return
	}
	if f.decoded += len(p); f.decoded > maxStream {
		f.lose("answer over the limit")
		return
	}
	if skipped := f.frames.feed(p, f.frame); skipped > 0 {
		f.lose("a frame did not read")
	}
}

func (f *generateFlow) frame(payload []byte) {
	var frame []any
	if json.Unmarshal(payload, &frame) != nil {
		f.lose("a frame is not JSON")
		return
	}
	rows := []any{frame}
	if str(at(frame, 0)) != "wrb.fr" {
		rows = frame
	}
	for _, row := range rows {
		if str(at(row, 0)) != "wrb.fr" {
			continue
		}
		var root []any
		if json.Unmarshal([]byte(str(at(row, 2))), &root) != nil {
			continue // an error row, or one without a body
		}
		g := jspbGeneration(root)
		if g.conv != "" {
			f.conv = g.conv
		}
		if g.response != "" {
			f.response = g.response
		}
		if g.model != "" {
			f.model = g.model
		}
		if c, ok := g.best(); ok && len(c.text) >= len(f.text) {
			f.text = c.text
			if c.id != "" {
				f.candidate = c.id
			}
		}
		if g.final() {
			f.final = true
		}
		if f.response != "" {
			f.sendPrompt()
		}
	}
}

// ended reports the prompt whatever happened, and the answer when the stream finished it: a
// candidate marked final, or a stream read to its end.
func (f *generateFlow) ended(err error) {
	var de *stream.DecodeError
	if !f.lost && (errors.As(err, &de) || errors.Is(err, stream.ErrOverflow)) {
		f.lose("answer not decoded")
	}
	f.sendPrompt()
	if f.reported || f.lost || f.text == "" || !(f.final || err == nil) {
		return
	}
	f.reported = true
	r := adapter.Reply{
		Conversation: f.conv, Prompt: f.response, ID: f.candidate, Text: strings.TrimSpace(f.text),
		Model: f.model, Time: f.a.now(),
	}
	if r.Conversation == "" {
		r.Conversation = "gemini-unknown-" + strconv.FormatUint(f.x.ID, 10)
	}
	if r.ID == "" {
		r.ID = f.response
	}
	f.a.sink.Reply(f.src, r)
}

func (f *generateFlow) lose(why string) {
	if f.lost {
		return
	}
	f.lost = true
	f.a.log.Debug("gemini: answer no longer read", "exchange", f.x.ID, "why", why)
	f.a.sink.Unrecorded(f.src, adapter.WhyUnreadable)
}

// ---- helpers ----

// at follows a path of indexes into nested JSON arrays.
func at(v any, path ...int) any {
	for _, i := range path {
		list, ok := v.([]any)
		if !ok || i < 0 || i >= len(list) {
			return nil
		}
		v = list[i]
	}
	return v
}

func str(v any) string {
	s, _ := v.(string)
	return s
}

// formBody decodes a form request body, compressed only by its Content-Encoding.
func formBody(h http.Header, body []byte) (url.Values, error) {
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
	return url.ParseQuery(string(body))
}

type errEncoding string

func (e errEncoding) Error() string { return "gemini: content encoding " + string(e) }

func why(err error) string {
	var e errEncoding
	if errors.As(err, &e) {
		return adapter.WhyUnsupportedEncoding
	}
	return adapter.WhyUnreadable
}

// denied is the answer to a prompt the policy refused.
func denied(reason string) *http.Response {
	body, _ := json.Marshal(map[string]string{"error": reason})
	return &http.Response{
		StatusCode:    http.StatusForbidden,
		Header:        http.Header{"Content-Type": {"application/json"}},
		Body:          io.NopCloser(bytes.NewReader(body)),
		ContentLength: int64(len(body)),
	}
}
