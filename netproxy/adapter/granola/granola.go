// Package granola reads the questions people ask Granola, the meeting-notes app, about a meeting,
// and its answers, from the app's traffic to stream.api.granola.ai.
//
// A question is POST /v1/chat-with-documents: a JSON request naming the chat thread, the questions
// asked so far (the last is the new one), the model, and the meeting as prompt input values. Those
// values also carry the meeting's whole transcript, its summary, the notes and the people's
// profiles, so this adapter copies an allowlist of them and nothing else: the meeting's document
// id, title, date and time, and participants. The answer streams back as JSON objects separated by
// "-----CHUNK_BOUNDARY-----", ending with a stream_completed object that holds the whole answer.
package granola

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/mail"
	"strconv"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/netproxy/adapter"
	"github.com/asymptote-labs/agent-beacon/netproxy/adapter/stream"
	"github.com/asymptote-labs/agent-beacon/netproxy/policy"
	"github.com/asymptote-labs/agent-beacon/netproxy/proxy"
	"github.com/asymptote-labs/agent-beacon/netproxy/wire"
)

const (
	// Host is the host Granola's questions go to.
	Host = "stream.api.granola.ai"
	// ChatPath is the call a question travels on.
	ChatPath = "/v1/chat-with-documents"
	// boundary separates the objects of an answer's stream.
	boundary = "-----CHUNK_BOUNDARY-----"
	// maxChunk bounds one object of the stream, and maxStream the whole answer.
	maxChunk  = 8 << 20
	maxStream = 16 << 20
	// maxParticipants bounds the participants copied from a meeting.
	maxParticipants = 64
	// maxRequest bounds a question's request read after it was sent: one over proxy.MaxHeldBody is
	// forwarded without Check (a long meeting's transcript makes it large) and is read from its
	// pieces instead, without a policy decision.
	maxRequest = 32 << 20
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

// Adapter reads Granola questions and answers from the exchanges it is given through Open.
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

// Source names the app behind a connection to Granola's servers.
func Source(host string, peer proxy.Peer) adapter.Source {
	return adapter.Source{Harness: "granola", Provider: "granola", Host: host, Peer: peer}
}

// Open returns the flow for an exchange this adapter reads, or nil.
func (a *Adapter) Open(x *proxy.Exchange) proxy.Flow {
	if x.Request.Method != http.MethodPost || x.Request.URL.Path != ChatPath {
		return nil
	}
	return &chatFlow{a: a, x: x}
}

// chatFlow reads one question and the answer it streams back.
type chatFlow struct {
	a      *Adapter
	x      *proxy.Exchange
	src    adapter.Source
	prompt *adapter.Prompt
	dec    *stream.Decoder

	// checked says Check saw the request. Otherwise its pieces are kept here, up to maxRequest.
	checked bool
	req     []byte
	reqOver bool

	// Read on the decoder's goroutine only.
	pending  []byte
	decoded  int
	done     bool
	lost     bool
	replyMsg string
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
	f.prompt = nil // its answer will never come
	return denied(d.Reason)
}

// read reads the question from the request body and reports it, or reports why it could not.
func (f *chatFlow) read(body []byte) *adapter.Prompt {
	f.src = Source(f.x.Host, f.x.Peer)
	req, err := jsonBody(f.x.Request.Header, body)
	if err != nil {
		f.a.log.Debug("granola: question not read", "exchange", f.x.ID, "err", err)
		f.a.sink.Unrecorded(f.src, why(err))
		return nil
	}
	text := lastQuestion(req)
	if text == "" {
		return nil
	}
	values, _ := dig(req, "prompt_config", "input_values").(map[string]any)
	p := adapter.Prompt{
		Conversation: str(req["thread_id"]),
		ID:           str(req["assistant_message_id"]),
		Text:         text,
		Model:        str(dig(req, "prompt_config", "model")),
		Meeting:      meeting(req, values),
		Time:         f.a.now(),
	}
	if p.Conversation == "" {
		p.Conversation = "granola-unknown-" + strconv.FormatUint(f.x.ID, 10)
	}
	f.prompt = &p
	f.replyMsg = p.ID
	f.a.sink.Prompt(f.src, p)
	return &p
}

// lastQuestion is the text of the last question in the request's history: the one being asked.
func lastQuestion(req map[string]any) string {
	history, _ := req["chat_history"].([]any)
	for i := len(history) - 1; i >= 0; i-- {
		m, _ := history[i].(map[string]any)
		if strings.EqualFold(str(m["role"]), "user") {
			return strings.TrimSpace(str(m["text"]))
		}
	}
	return ""
}

// meeting copies what identifies the meeting from the prompt's input values, and nothing else.
func meeting(req map[string]any, values map[string]any) *adapter.Meeting {
	if str(req["chat_context"]) != "" && str(req["chat_context"]) != "meeting" {
		return nil
	}
	m := adapter.Meeting{
		ID:           str(values["document_id"]),
		Title:        strings.TrimSpace(str(values["calendar_event_title"])),
		Start:        strings.TrimSpace(strings.TrimSpace(str(values["date"])) + " " + strings.TrimSpace(str(values["time"]))),
		Participants: participants(str(values["participants"])),
	}
	if m.ID == "" {
		if ids, _ := req["document_ids"].([]any); len(ids) == 1 {
			m.ID = str(ids[0])
		}
	}
	if m.ID == "" && m.Title == "" && m.Start == "" && len(m.Participants) == 0 {
		return nil
	}
	return &m
}

// participants splits Granola's list of participants ("Name <address>, ...") into one entry each.
func participants(s string) []string {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	var out []string
	if list, err := mail.ParseAddressList(s); err == nil {
		for _, a := range list {
			entry := a.Address
			if a.Name != "" {
				entry = a.Name + " <" + a.Address + ">"
			}
			out = append(out, entry)
		}
	} else {
		for _, part := range strings.Split(s, ",") {
			if part = strings.TrimSpace(part); part != "" {
				out = append(out, part)
			}
		}
	}
	if len(out) > maxParticipants {
		out = out[:maxParticipants]
	}
	return out
}

// RequestBody keeps the pieces of a request too large for Check, to read when the answer starts.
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
			f.src = Source(f.x.Host, f.x.Peer)
			f.a.log.Debug("granola: question too large to read", "exchange", f.x.ID, "limit", maxRequest)
			f.a.sink.Unrecorded(f.src, adapter.WhyUnreadable)
			return
		}
		f.read(f.req)
		f.req = nil
	}
	if f.prompt == nil || resp.StatusCode != http.StatusOK {
		return
	}
	dec, err := stream.NewDecoder(resp.Header.Get("Content-Encoding"), f.decoded1, f.ended)
	if err != nil {
		f.a.log.Debug("granola: answer not read", "exchange", f.x.ID, "err", err)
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
	}
}

// decoded1 reads a piece of the decoded answer, on the decoder's goroutine.
func (f *chatFlow) decoded1(p []byte) {
	if f.done || f.lost {
		return
	}
	if f.decoded += len(p); f.decoded > maxStream {
		f.lose("answer over the limit")
		return
	}
	f.pending = append(f.pending, p...)
	for !f.done && !f.lost {
		i := bytes.Index(f.pending, []byte(boundary))
		if i < 0 {
			if len(f.pending) > maxChunk {
				f.lose("chunk over the limit")
			}
			return
		}
		chunk := f.pending[:i]
		f.chunk(chunk)
		f.pending = append(f.pending[:0], f.pending[i+len(boundary):]...)
	}
}

// ended finishes the answer. An object the stream ended without a boundary after is read too.
func (f *chatFlow) ended(err error) {
	if !f.done && !f.lost && len(bytes.TrimSpace(f.pending)) > 0 {
		f.chunk(f.pending)
	}
	var de *stream.DecodeError
	if !f.lost && !f.done && (errors.As(err, &de) || errors.Is(err, stream.ErrOverflow)) {
		f.lose("answer not decoded")
	}
}

func (f *chatFlow) lose(why string) {
	f.lost = true
	f.a.log.Debug("granola: answer no longer read", "exchange", f.x.ID, "why", why)
	f.a.sink.Unrecorded(f.src, adapter.WhyUnreadable)
}

// chunk reads one object of the answer's stream. Only the last, stream_completed, matters: it holds
// the whole answer.
func (f *chatFlow) chunk(b []byte) {
	b = bytes.TrimSpace(b)
	if len(b) == 0 {
		return
	}
	var obj map[string]any
	if json.Unmarshal(b, &obj) != nil {
		f.lose("chunk is not JSON")
		return
	}
	if str(obj["type"]) != "stream_completed" {
		return
	}
	f.done = true
	p := f.prompt
	r := adapter.Reply{
		Conversation: p.Conversation,
		Prompt:       p.ID,
		ID:           f.replyMsg,
		Text:         strings.TrimSpace(str(obj["responseText"])),
		Model:        str(dig(obj, "metadata", "model")),
		Meeting:      p.Meeting,
		Time:         f.a.now(),
	}
	if r.Model == "" {
		r.Model = p.Model
	}
	if s := strings.TrimSpace(str(dig(obj, "reasoning", "text"))); s != "" {
		r.Reasoning = []string{s}
	}
	calls, _ := obj["toolCalls"].([]any)
	for i, c := range calls {
		call, _ := c.(map[string]any)
		name := firstString(call, "name", "toolName", "tool")
		if name == "" {
			continue
		}
		id := firstString(call, "id", "toolCallId")
		if id == "" {
			id = r.ID + ":tool:" + strconv.Itoa(i)
		}
		r.Tools = append(r.Tools, adapter.ToolCall{ID: id, Name: name, Input: input(call)})
	}
	f.a.sink.Reply(f.src, r)
}

func firstString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if s := str(m[k]); s != "" {
			return s
		}
	}
	return ""
}

// input is a tool call's arguments as JSON, when it names them.
func input(call map[string]any) string {
	for _, k := range []string{"arguments", "args", "input"} {
		switch v := call[k].(type) {
		case string:
			return v
		case map[string]any, []any:
			b, _ := json.Marshal(v)
			return string(b)
		}
	}
	return ""
}

func dig(v any, path ...string) any {
	for _, k := range path {
		m, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		v = m[k]
	}
	return v
}

func str(v any) string {
	s, _ := v.(string)
	return s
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
		return nil, errors.New("granola: request is not a JSON object")
	}
	return m, nil
}

type errEncoding string

func (e errEncoding) Error() string { return "granola: content encoding " + string(e) }

func why(err error) string {
	var e errEncoding
	if errors.As(err, &e) {
		return adapter.WhyUnsupportedEncoding
	}
	return adapter.WhyUnreadable
}

// denied is the answer to a question the policy refused.
func denied(reason string) *http.Response {
	body, _ := json.Marshal(map[string]string{"error": reason})
	return &http.Response{
		StatusCode:    http.StatusForbidden,
		Header:        http.Header{"Content-Type": {"application/json"}},
		Body:          io.NopCloser(bytes.NewReader(body)),
		ContentLength: int64(len(body)),
	}
}
