// Package grok reads Grok chats from grok.com traffic, as the site sends them to a browser (and
// as the Grok Bot desktop app would if it used the same endpoints).
//
// Live chats use the WebSocket at /ws/mgw/: the client sends response.create with the prompt in
// x_grok.input_chunks, and the server streams response.chunk (protobuf-JSON text) then
// response.done. response.output_text.delta still works when present; response.output_text.done
// fills the reply when no chunks arrived. An older HTTP path still works for fixtures:
// POST /rest/app-chat/conversations/new and .../{id}/responses with a JSON "message" and a
// concatenated-JSON answer stream.
//
// Grok Bot.app's cloud-agent traffic talks to Cursor hosts (api2.cursor.sh and friends), not these
// paths; that surface stays on the existing grok_bot harness via Cursor's OTLP export.
package grok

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
	"time"

	"github.com/asymptote-labs/agent-beacon/netproxy/adapter"
	"github.com/asymptote-labs/agent-beacon/netproxy/adapter/stream"
	"github.com/asymptote-labs/agent-beacon/netproxy/attribution"
	"github.com/asymptote-labs/agent-beacon/netproxy/policy"
	"github.com/asymptote-labs/agent-beacon/netproxy/proxy"
	"github.com/asymptote-labs/agent-beacon/netproxy/wire"
	obs "github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

const (
	// Host is the apex host grok.com chat is served from. Subhosts under it (www.grok.com, …)
	// are matched with MatchHost so a PAC entry of ".grok.com" still reaches this adapter.
	Host = "grok.com"
	// maxStream bounds a decoded answer stream.
	maxStream = 16 << 20
	// maxRequest bounds a prompt's request read after it was sent.
	maxRequest = 8 << 20
)

// MatchHost reports whether host is grok.com or a host under it.
func MatchHost(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	return h == Host || strings.HasSuffix(h, "."+Host)
}

var (
	newPath      = regexp.MustCompile(`^/rest/app-chat/conversations/new$`)
	followUpPath = regexp.MustCompile(`^/rest/app-chat/conversations/([^/]+)/responses$`)
)

// Config configures an Adapter.
type Config struct {
	Sink   adapter.Sink
	Policy policy.Policy
	Logger *slog.Logger
	Now    func() time.Time
}

// Adapter reads Grok turns from the exchanges it is given through Open.
type Adapter struct {
	sink   adapter.Sink
	policy policy.Policy
	log    *slog.Logger
	now    func() time.Time
}

// New returns an Adapter.
func New(cfg Config) *Adapter {
	a := &Adapter{sink: cfg.Sink, policy: cfg.Policy, log: cfg.Logger, now: cfg.Now}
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

// Source names the app behind a connection to grok.com: Grok Bot when the program is inside it,
// otherwise grok.com in a browser (or anything else that loads the site).
func Source(host string, peer proxy.Peer) adapter.Source {
	harness := obs.HarnessGrokWeb
	if attribution.App(peer) == "Grok Bot" {
		harness = obs.HarnessGrokDesktop
	}
	return adapter.Source{Harness: harness, Provider: "xai", Host: host, Peer: peer}
}

// Open returns the flow for an exchange this adapter reads, or nil.
func (a *Adapter) Open(x *proxy.Exchange) proxy.Flow {
	path := x.Request.URL.Path
	if x.Request.Method == http.MethodGet && (path == mgwPath || path == "/ws/mgw" || strings.HasPrefix(path, "/ws/mgw")) {
		return a.openMGW(x)
	}
	if x.Request.Method != http.MethodPost {
		return nil
	}
	switch {
	case newPath.MatchString(path):
		return &chatFlow{a: a, x: x, src: Source(x.Host, x.Peer)}
	case followUpPath.MatchString(path):
		m := followUpPath.FindStringSubmatch(path)
		return &chatFlow{a: a, x: x, src: Source(x.Host, x.Peer), conv: m[1]}
	}
	return nil
}

// chatFlow reads one prompt and the streamed answer.
type chatFlow struct {
	a   *Adapter
	x   *proxy.Exchange
	src adapter.Source
	dec *stream.Decoder

	checked bool
	req     []byte
	reqOver bool

	prompt     *adapter.Prompt
	promptSent bool
	// promptID is the id the prompt was sent with; the reply points at it even when
	// the response id arrives after the prompt has gone out.
	promptID string

	conv, answerID, model string
	text, thinking        strings.Builder
	objs                  jsonObjects
	decoded               int
	completed, reported   bool
	lost                  bool
}

func (f *chatFlow) Check(body []byte) *http.Response {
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

func (f *chatFlow) read(body []byte) *adapter.Prompt {
	req, err := jsonBody(f.x.Request.Header, body)
	if err != nil {
		f.a.log.Debug("grok: prompt not read", "exchange", f.x.ID, "err", err)
		f.a.sink.Unrecorded(f.src, why(err))
		return nil
	}
	text := strings.TrimSpace(str(req["message"]))
	if text == "" {
		return nil
	}
	model := str(req["modeId"])
	if model == "" {
		model = str(req["modelName"])
	}
	f.prompt = &adapter.Prompt{Text: text, Model: model, Time: f.a.now()}
	if f.conv == "" {
		// follow-ups already have it from the path; a parent response id is not the conversation.
	}
	return f.prompt
}

func (f *chatFlow) sendPrompt() {
	if f.prompt == nil || f.promptSent {
		return
	}
	f.promptSent = true
	p := *f.prompt
	f.promptID = f.turnID()
	p.Conversation, p.ID = f.conv, f.promptID
	if p.Conversation == "" {
		p.Conversation = "grok-unknown-" + strconv.FormatUint(f.x.ID, 10)
	}
	f.a.sink.Prompt(f.src, p)
}

func (f *chatFlow) turnID() string {
	if f.answerID != "" {
		return f.answerID
	}
	return "grok-turn-" + strconv.FormatUint(f.x.ID, 10)
}

func (f *chatFlow) RequestBody(p []byte) {
	if f.checked || f.reqOver {
		return
	}
	if len(f.req)+len(p) > maxRequest {
		f.req, f.reqOver = nil, true
		return
	}
	f.req = append(f.req, p...)
}

func (f *chatFlow) Message(proxy.WSMessage) {}

func (f *chatFlow) Response(resp *http.Response) {
	if !f.checked {
		f.checked = true
		if f.reqOver {
			f.a.log.Debug("grok: prompt too large to read", "exchange", f.x.ID, "limit", maxRequest)
			f.a.sink.Unrecorded(f.src, adapter.WhyUnreadable)
			return
		}
		f.read(f.req)
		f.req = nil
	}
	if f.prompt == nil || f.reported || resp.StatusCode != http.StatusOK {
		return
	}
	ct, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	// grok.com streams JSON objects as application/json or text/plain; never require SSE.
	switch ct {
	case "application/json", "text/plain", "application/x-ndjson", "text/event-stream", "":
	default:
		if !strings.HasPrefix(ct, "application/") && !strings.HasPrefix(ct, "text/") {
			return
		}
	}
	dec, err := stream.NewDecoder(resp.Header.Get("Content-Encoding"), f.decoded1, f.ended)
	if err != nil {
		f.a.log.Debug("grok: answer not read", "exchange", f.x.ID, "err", err)
		f.a.sink.Unrecorded(f.src, adapter.WhyUnsupportedEncoding)
		return
	}
	f.dec = dec
}

func (f *chatFlow) ResponseBody(p []byte) {
	if f.dec != nil {
		f.dec.Write(p)
	}
}

func (f *chatFlow) Close(err error) {
	if f.dec != nil {
		f.dec.Close(err)
		return
	}
	f.sendPrompt()
}

func (f *chatFlow) decoded1(p []byte) {
	if f.lost || f.reported {
		return
	}
	if f.decoded += len(p); f.decoded > maxStream {
		f.lose("answer over the limit")
		return
	}
	if err := f.objs.Feed(p, f.frame); err != nil {
		f.lose(err.Error())
	}
}

func (f *chatFlow) ended(err error) {
	if !f.lost {
		f.objs.Flush(f.frame)
	}
	var de *stream.DecodeError
	if !f.lost && !f.completed && (errors.As(err, &de) || errors.Is(err, stream.ErrOverflow)) {
		f.lose("answer not decoded")
	}
	// Prefer a finished modelResponse; if the stream ended cleanly after tokens only, still report
	// what arrived. A stream that was cut off or set aside is not a reply.
	if !f.completed && !f.lost && err == nil && f.text.Len() > 0 {
		f.completed = true
	}
	f.sendPrompt()
	f.report()
}

func (f *chatFlow) lose(why string) {
	f.lost = true
	f.a.log.Debug("grok: answer no longer read", "exchange", f.x.ID, "why", why)
	f.a.sink.Unrecorded(f.src, adapter.WhyUnreadable)
}

// frame reads one JSON object from the stream.
func (f *chatFlow) frame(raw []byte) {
	if f.reported {
		return
	}
	var root map[string]any
	if json.Unmarshal(bytes.TrimSpace(raw), &root) != nil || root == nil {
		return
	}
	result, _ := root["result"].(map[string]any)
	if result == nil {
		return
	}
	if conversation, _ := result["conversation"].(map[string]any); conversation != nil {
		if id := str(conversation["conversationId"]); id != "" {
			f.conv = id
			f.sendPrompt()
		}
	}
	// New-chat frames nest under result.response; follow-ups often put fields on result itself.
	response, _ := result["response"].(map[string]any)
	if response == nil {
		response = result
	}
	f.applyResponse(response)
}

func (f *chatFlow) applyResponse(response map[string]any) {
	if user, _ := response["userResponse"].(map[string]any); user != nil {
		// Echo of the prompt; keep conversation progress only.
		_ = user
	}
	if modelResponse, _ := response["modelResponse"].(map[string]any); modelResponse != nil {
		if id := str(modelResponse["responseId"]); id != "" {
			f.answerID = id
		}
		if m := str(modelResponse["model"]); m != "" {
			f.model = m
		}
		if m := str(modelResponse["modelName"]); m != "" {
			f.model = m
		}
		if msg := str(modelResponse["message"]); msg != "" {
			f.text.Reset()
			f.text.WriteString(msg)
		}
		f.completed = true
		f.sendPrompt()
		f.report()
		return
	}
	token := str(response["token"])
	if token == "" {
		return
	}
	thinking, _ := response["isThinking"].(bool)
	tag := str(response["messageTag"])
	if tag == "tool_usage_card" {
		return
	}
	if thinking {
		f.thinking.WriteString(token)
		return
	}
	if tag == "final" || tag == "" {
		f.text.WriteString(token)
	}
}

func (f *chatFlow) report() {
	if f.reported || !f.completed || f.prompt == nil {
		return
	}
	f.reported = true
	f.sendPrompt()
	r := adapter.Reply{
		Conversation: f.conv,
		Prompt:       f.promptID,
		ID:           f.answerID,
		Text:         f.text.String(),
		Model:        f.model,
		Time:         f.a.now(),
	}
	if r.Conversation == "" {
		r.Conversation = "grok-unknown-" + strconv.FormatUint(f.x.ID, 10)
	}
	if r.Model == "" {
		r.Model = f.prompt.Model
	}
	if think := strings.TrimSpace(f.thinking.String()); think != "" {
		r.Reasoning = []string{think}
	}
	f.a.sink.Reply(f.src, r)
}

func str(v any) string {
	s, _ := v.(string)
	return s
}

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
		return nil, errors.New("grok: request is not a JSON object")
	}
	return m, nil
}

type errEncoding string

func (e errEncoding) Error() string { return "grok: content encoding " + string(e) }

func why(err error) string {
	var e errEncoding
	if errors.As(err, &e) {
		return adapter.WhyUnsupportedEncoding
	}
	return adapter.WhyUnreadable
}

func denied(reason string) *http.Response {
	body, _ := json.Marshal(map[string]string{"error": reason})
	return &http.Response{
		StatusCode:    http.StatusForbidden,
		Header:        http.Header{"Content-Type": {"application/json"}},
		Body:          io.NopCloser(bytes.NewReader(body)),
		ContentLength: int64(len(body)),
	}
}
