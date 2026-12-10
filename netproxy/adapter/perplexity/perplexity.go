// Package perplexity reads the questions people ask Perplexity on www.perplexity.ai, and its
// answers, from the site's traffic.
//
// A question is POST /rest/sse/perplexity_ask: a JSON request with the question as query_str and
// the client's settings as params. The answer streams back as server-sent "message" events, each
// repeating the thread's metadata (context_uuid names the thread, backend_uuid the answer,
// display_model the model that answered) and carrying blocks keyed by intended_usage. A block holds
// a whole document (workflow_block, web_result_block, ...) or a diff_block of RFC 6902 JSON Patch
// operations against the document of the same usage. The answer is the workflow_root document's
// text items; its search_web steps hold the queries Perplexity ran. A message with
// final_sse_message, or an end_of_stream event, finishes the answer.
//
// This follows the browser extension's Perplexity adapter, field for field. Only the question,
// the model, the thread and answer ids, the answer and the search queries are read: never
// read_write_token (a capability for the thread), the cookies, visitor or account ids, location,
// browsing history or attachment URLs that the same traffic carries.
package perplexity

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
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
	// Host is the host Perplexity's app is served from; the apex redirects there and runs no page.
	Host = "www.perplexity.ai"
	// AskPath is the call a question travels on.
	AskPath = "/rest/sse/perplexity_ask"
	// maxStream bounds an answer's decoded stream.
	maxStream = 16 << 20
	// maxDocuments bounds the documents one answer keeps, by intended usage.
	maxDocuments = 64
	// maxRequest bounds a question's request read after it was sent: one over proxy.MaxHeldBody is
	// forwarded without Check and read from its pieces instead, without a policy decision.
	maxRequest = 8 << 20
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

// Adapter reads Perplexity questions and answers from the exchanges it is given through Open.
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

// Source names the app behind a connection to www.perplexity.ai: the site, in whichever browser
// (Perplexity's own Comet included) opened it.
func Source(host string, peer proxy.Peer) adapter.Source {
	return adapter.Source{Harness: "perplexity_web", Provider: "perplexity", Host: host, Peer: peer}
}

// Open returns the flow for an exchange this adapter reads, or nil. A resumed answer
// (/rest/sse/perplexity_ask/reconnect/<id>) is not read, as the extension does not read it.
func (a *Adapter) Open(x *proxy.Exchange) proxy.Flow {
	if x.Request.Method != http.MethodPost || x.Request.URL.Path != AskPath {
		return nil
	}
	return &askFlow{a: a, x: x, src: Source(x.Host, x.Peer), docs: map[string]any{}}
}

// askFlow reads one question and the answer it streams back. Its methods run on the relay's
// goroutine, and the decoded answer on the decoder's, one at a time; ended is the last call.
type askFlow struct {
	a   *Adapter
	x   *proxy.Exchange
	src adapter.Source
	dec *stream.Decoder
	sse stream.SSE

	// checked says Check saw the request. Otherwise its pieces are kept here, up to maxRequest.
	checked bool
	req     []byte
	reqOver bool

	prompt     *adapter.Prompt
	promptSent bool
	frontendID string

	// Read on the decoder's goroutine, and on the relay's once the stream has ended.
	conv, answerID, model string
	docs                  map[string]any
	decoded               int
	completed, reported   bool
	lost                  bool
}

func (f *askFlow) Check(body []byte) *http.Response {
	f.checked = true
	p := f.read(body)
	if p == nil {
		return nil
	}
	d := f.a.policy.Decide(f.x.Request.Context(), policy.Request{Source: f.src, Prompt: *p})
	if !d.Deny {
		return nil
	}
	f.sendPrompt() // a refused question is still one the person asked
	f.reported = true
	return denied(d.Reason)
}

// read reads the question from the request body, or reports why it could not.
func (f *askFlow) read(body []byte) *adapter.Prompt {
	req, err := jsonBody(f.x.Request.Header, body)
	if err != nil {
		f.a.log.Debug("perplexity: question not read", "exchange", f.x.ID, "err", err)
		f.a.sink.Unrecorded(f.src, why(err))
		return nil
	}
	text := strings.TrimSpace(str(req["query_str"]))
	if text == "" {
		return nil
	}
	params, _ := req["params"].(map[string]any)
	f.frontendID = str(params["frontend_uuid"])
	f.prompt = &adapter.Prompt{Text: text, Model: str(params["model_preference"]), Time: f.a.now()}
	return f.prompt
}

// sendPrompt reports the question once, with the thread and turn it was given, or names that the
// thread is unknown.
func (f *askFlow) sendPrompt() {
	if f.prompt == nil || f.promptSent {
		return
	}
	f.promptSent = true
	p := *f.prompt
	p.Conversation, p.ID = f.conv, f.turnID()
	if p.Conversation == "" {
		p.Conversation = "perplexity-unknown-" + strconv.FormatUint(f.x.ID, 10)
	}
	f.a.sink.Prompt(f.src, p)
}

// turnID names the turn: the answer's id, else the id the page gave the question.
func (f *askFlow) turnID() string {
	if f.answerID != "" {
		return f.answerID
	}
	return f.frontendID
}

// RequestBody keeps the pieces of a request too large for Check, to read when the answer starts.
func (f *askFlow) RequestBody(p []byte) {
	if f.checked || f.reqOver {
		return
	}
	if len(f.req)+len(p) > maxRequest {
		f.req, f.reqOver = nil, true
		return
	}
	f.req = append(f.req, p...)
}

func (f *askFlow) Message(proxy.WSMessage) {}

func (f *askFlow) Response(resp *http.Response) {
	if !f.checked {
		f.checked = true
		if f.reqOver {
			f.a.log.Debug("perplexity: question too large to read", "exchange", f.x.ID, "limit", maxRequest)
			f.a.sink.Unrecorded(f.src, adapter.WhyUnreadable)
			return
		}
		f.read(f.req)
		f.req = nil
	}
	if f.prompt == nil || f.reported || resp.StatusCode != http.StatusOK {
		return
	}
	if ct, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type")); ct != "text/event-stream" {
		return
	}
	dec, err := stream.NewDecoder(resp.Header.Get("Content-Encoding"), f.decoded1, f.ended)
	if err != nil {
		f.a.log.Debug("perplexity: answer not read", "exchange", f.x.ID, "err", err)
		f.a.sink.Unrecorded(f.src, adapter.WhyUnsupportedEncoding)
		return
	}
	f.dec = dec
}

func (f *askFlow) ResponseBody(p []byte) {
	if f.dec != nil {
		f.dec.Write(p)
	}
}

func (f *askFlow) Close(err error) {
	if f.dec != nil {
		f.dec.Close(err)
		return
	}
	f.sendPrompt() // the answer was never read: a refused, failed or unreadable question
}

// decoded1 reads a piece of the decoded answer, on the decoder's goroutine.
func (f *askFlow) decoded1(p []byte) {
	if f.lost || f.reported {
		return
	}
	if f.decoded += len(p); f.decoded > maxStream {
		f.lose("answer over the limit")
		return
	}
	if err := f.sse.Feed(p, f.event); err != nil {
		f.lose(err.Error())
	}
}

// ended finishes the answer: the question is reported whatever happened, the answer only when the
// stream said it was complete.
func (f *askFlow) ended(err error) {
	if !f.lost {
		f.sse.Flush(f.event)
	}
	var de *stream.DecodeError
	if !f.lost && !f.completed && (errors.As(err, &de) || errors.Is(err, stream.ErrOverflow)) {
		f.lose("answer not decoded")
	}
	f.sendPrompt()
	f.report()
}

func (f *askFlow) lose(why string) {
	f.lost = true
	f.a.log.Debug("perplexity: answer no longer read", "exchange", f.x.ID, "why", why)
	f.a.sink.Unrecorded(f.src, adapter.WhyUnreadable)
}

func (f *askFlow) event(e stream.Event) {
	if f.reported {
		return
	}
	switch e.Name {
	case "end_of_stream":
		f.completed = true
		f.report()
		return
	case "message":
	default:
		return // an error event, or one Perplexity adds, leaves the answer unfinished
	}
	var msg map[string]any
	if json.Unmarshal(bytes.TrimSpace(e.Data), &msg) != nil || msg == nil {
		return
	}
	if s := str(msg["context_uuid"]); s != "" {
		f.conv = s
	}
	if s := str(msg["backend_uuid"]); s != "" {
		f.answerID = s
	}
	if s := str(msg["display_model"]); s != "" {
		f.model = s
	}
	if f.conv != "" {
		f.sendPrompt()
	}
	blocks, _ := msg["blocks"].([]any)
	for _, b := range blocks {
		f.apply(b)
	}
	if final, _ := msg["final_sse_message"].(bool); final {
		f.completed = true
		f.report()
	}
}

// apply applies one block: a whole document, or patches to the document of the same usage.
func (f *askFlow) apply(v any) {
	block, _ := v.(map[string]any)
	usage := str(block["intended_usage"])
	if usage == "" {
		return
	}
	if _, kept := f.docs[usage]; !kept && len(f.docs) >= maxDocuments {
		return
	}
	if diff, ok := block["diff_block"].(map[string]any); ok {
		doc, ok := f.docs[usage]
		if !ok {
			doc = map[string]any{}
		}
		patches, _ := diff["patches"].([]any)
		for _, p := range patches {
			if op, ok := patchOf(p); ok {
				doc = applyPatch(doc, op)
			}
		}
		f.docs[usage] = doc
		return
	}
	for k, val := range block {
		if strings.HasSuffix(k, "_block") {
			switch val.(type) {
			case map[string]any, []any:
				f.docs[usage] = val
				return
			}
		}
	}
}

// report reports the finished answer, once.
func (f *askFlow) report() {
	if f.reported || !f.completed || f.prompt == nil {
		return
	}
	f.reported = true
	f.sendPrompt()
	r := adapter.Reply{
		Conversation: f.conv,
		Prompt:       f.turnID(),
		ID:           f.answerID,
		Text:         f.answerText(),
		Model:        f.model,
		Time:         f.a.now(),
	}
	if r.Conversation == "" {
		r.Conversation = "perplexity-unknown-" + strconv.FormatUint(f.x.ID, 10)
	}
	if r.Model == "" {
		r.Model = f.prompt.Model
	}
	if search, ok := f.searchCall(); ok {
		r.Tools = []adapter.ToolCall{search}
	}
	f.a.sink.Reply(f.src, r)
}

// answerText is the workflow's text items, else the answer block of earlier builds.
func (f *askFlow) answerText() string {
	var texts []string
	for _, item := range f.workflowItems("WORKFLOW_ITEM_TEXT") {
		payload, _ := dig(item, "payload", "text_payload").(map[string]any)
		if t := textOf(payload["text"], payload["chunks"]); t != "" {
			texts = append(texts, t)
		}
	}
	if len(texts) > 0 {
		return strings.Join(texts, "\n\n")
	}
	// ask_text before its mirror, so a mirrored answer is read once.
	for _, usage := range []string{"ask_text", "ask_text_0_markdown"} {
		doc := f.docs[usage]
		md, _ := dig(doc, "markdown_block").(map[string]any)
		if md == nil {
			md, _ = doc.(map[string]any)
		}
		if t := textOf(md["answer"], md["chunks"]); t != "" {
			return t
		}
	}
	return ""
}

// searchCall is one web_search call for the turn: the queries Perplexity ran.
func (f *askFlow) searchCall() (adapter.ToolCall, bool) {
	var queries []string
	for _, step := range f.workflowSteps() {
		if str(step["tool_name"]) != "search_web" {
			continue
		}
		items, _ := step["items"].([]any)
		for _, it := range items {
			qs, _ := dig(it, "payload", "queries_payload", "queries").([]any)
			for _, q := range qs {
				if s := str(q); s != "" && !contains(queries, s) {
					queries = append(queries, s)
				}
			}
		}
	}
	if len(queries) == 0 {
		return adapter.ToolCall{}, false
	}
	input, _ := json.Marshal(map[string]any{"queries": queries})
	key := f.turnID()
	if key == "" {
		key = "r" + strconv.FormatUint(f.x.ID, 10)
	}
	return adapter.ToolCall{ID: key + ":search", Name: "web_search", Input: string(input)}, true
}

func (f *askFlow) workflowSteps() []map[string]any {
	steps, _ := dig(f.docs["workflow_root"], "steps").([]any)
	var out []map[string]any
	for _, s := range steps {
		if m, ok := s.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

func (f *askFlow) workflowItems(typ string) []map[string]any {
	var out []map[string]any
	for _, step := range f.workflowSteps() {
		items, _ := step["items"].([]any)
		for _, it := range items {
			if m, ok := it.(map[string]any); ok && str(m["type"]) == typ {
				out = append(out, m)
			}
		}
	}
	return out
}

// textOf is a text payload's whole text: text when set, else its chunks joined.
func textOf(text, chunks any) string {
	if s := str(text); s != "" {
		return s
	}
	parts, _ := chunks.([]any)
	var b strings.Builder
	for _, p := range parts {
		b.WriteString(str(p))
	}
	return b.String()
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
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
		return nil, errors.New("perplexity: request is not a JSON object")
	}
	return m, nil
}

type errEncoding string

func (e errEncoding) Error() string { return "perplexity: content encoding " + string(e) }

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
