// Package envoy adapts Envoy's External Processing filter (ext_proc). Envoy opens one gRPC stream
// per HTTP exchange and sends the request and response headers and bodies through it; the adapter
// hands the raw model-call bodies to the pipeline and turns a block into an ImmediateResponse.
//
// Envoy's body modes are inferred, not configured: a body that arrives whole (BUFFERED) can still
// be replaced, so its verdict is enforced; a response that arrives in chunks (STREAMED) has already
// reached the client, so its verdict is only recorded.
package envoy

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/asymptote-labs/agent-beacon/gateway"
	"github.com/asymptote-labs/agent-beacon/gateway/internal/jsonscan"
	"github.com/asymptote-labs/agent-beacon/gateway/llm"
	"github.com/asymptote-labs/agent-beacon/gateway/llm/codec"
)

const (
	defaultName        = "envoy"
	defaultAddr        = "127.0.0.1:4021"
	defaultBlockStatus = http.StatusForbidden
	defaultMaxBody     = 32 << 20

	// blockedDetails lands in Envoy's access log (%RESPONSE_CODE_DETAILS%), so operators can tell
	// a Beacon block from an upstream error.
	blockedDetails = "beacon_gateway_blocked"
	// defaultReason answers a blocked client when policy gave no message.
	defaultReason = "blocked by Beacon gateway policy"
	// stopTimeout bounds how long shutdown waits for open exchanges; a long streamed reply would
	// otherwise hold it for minutes.
	stopTimeout = 5 * time.Second
)

// Config configures the ext_proc server.
type Config struct {
	Name string `yaml:"name"`
	Addr string `yaml:"addr"`
	// BlockStatus is the HTTP status of the reply that replaces a blocked call.
	BlockStatus int `yaml:"block_status"`
	// MaxBody caps the bytes held per body (after decompression), so that one exchange cannot
	// exhaust memory: larger bodies pass unanalyzed, except a streamed reply, analyzed up to it.
	MaxBody int `yaml:"max_body"`
	// IdentityHeaders names the request headers that carry the caller's identity, as set by
	// Envoy (jwt_authn claim_to_headers) or the gateway in front of it.
	IdentityHeaders IdentityHeaders `yaml:"identity_headers"`
	// XFFTrustedHops is how many proxies in front of Envoy append to X-Forwarded-For, as
	// Envoy's own xff_num_trusted_hops: the caller's address is that many entries left of the
	// last. With none, the address is Envoy's source.address attribute when ext_proc sends it.
	XFFTrustedHops int `yaml:"xff_trusted_hops"`
}

// IdentityHeaders names a request header per identity field; empty names are not read.
type IdentityHeaders struct {
	User  string `yaml:"user"`
	Email string `yaml:"email"`
	Team  string `yaml:"team"`
	Org   string `yaml:"org"`
	Key   string `yaml:"key"`
}

// Adapter serves Envoy's ExternalProcessor service.
type Adapter struct {
	cfg Config
	log *slog.Logger
	// encodings holds the content encodings already reported as passed through undecoded, so
	// each is logged once rather than per reply.
	encodings sync.Map
}

// New validates cfg and applies defaults.
func New(cfg Config, log *slog.Logger) (gateway.Adapter, error) {
	if cfg.Name == "" {
		cfg.Name = defaultName
	}
	if cfg.Addr == "" {
		cfg.Addr = defaultAddr
	}
	if cfg.BlockStatus == 0 {
		cfg.BlockStatus = defaultBlockStatus
	}
	// Envoy rejects an ImmediateResponse whose status is not a defined StatusCode.
	if _, ok := typev3.StatusCode_name[int32(cfg.BlockStatus)]; !ok || cfg.BlockStatus < 400 {
		return nil, fmt.Errorf("envoy %s: block_status %d is not an HTTP error status Envoy accepts", cfg.Name, cfg.BlockStatus)
	}
	switch {
	case cfg.MaxBody == 0:
		cfg.MaxBody = defaultMaxBody
	case cfg.MaxBody < 0:
		return nil, fmt.Errorf("envoy %s: max_body %d is negative", cfg.Name, cfg.MaxBody)
	}
	if cfg.XFFTrustedHops < 0 {
		return nil, fmt.Errorf("envoy %s: xff_trusted_hops %d is negative", cfg.Name, cfg.XFFTrustedHops)
	}
	ids := &cfg.IdentityHeaders
	for _, name := range []*string{&ids.User, &ids.Email, &ids.Team, &ids.Org, &ids.Key} {
		*name = strings.ToLower(*name)
		// Identity is recorded with every call; a credential header would put the secret there.
		// A verified claim's header (x-jwt-claim-sub), what jwt_authn's claim_to_headers names
		// the caller with, is not one (gateway.IsCredentialHeader).
		if *name != "" && gateway.IsCredentialHeader(*name) {
			return nil, fmt.Errorf("envoy %s: identity header %q carries a credential", cfg.Name, *name)
		}
	}
	return &Adapter{cfg: cfg, log: log}, nil
}

// Name returns the adapter instance's name.
func (a *Adapter) Name() string { return a.cfg.Name }

// Serve listens on cfg.Addr and processes Envoy's streams until ctx is cancelled.
func (a *Adapter) Serve(ctx context.Context, h gateway.Handler) error {
	lis, err := net.Listen("tcp", a.cfg.Addr)
	if err != nil {
		return fmt.Errorf("envoy %s: %w", a.cfg.Name, err)
	}
	a.log.Info("envoy ext_proc server listening", "gateway", a.cfg.Name, "addr", lis.Addr().String())
	return a.serve(ctx, lis, h)
}

func (a *Adapter) serve(ctx context.Context, lis net.Listener, h gateway.Handler) error {
	// Envoy sends a BUFFERED body as one message; gRPC's default 4 MiB receive limit would reject
	// bodies the adapter is configured to accept. Headers and framing ride on top of the body.
	srv := grpc.NewServer(grpc.MaxRecvMsgSize(a.cfg.MaxBody + 1<<20))
	extprocv3.RegisterExternalProcessorServer(srv, &processor{a: a, h: h})
	served := make(chan error, 1)
	go func() { served <- srv.Serve(lis) }()

	select {
	case err := <-served:
		return fmt.Errorf("envoy %s: %w", a.cfg.Name, err)
	case <-ctx.Done():
	}
	stopped := make(chan struct{})
	go func() {
		srv.GracefulStop()
		close(stopped)
	}()
	select {
	case <-stopped:
	case <-time.After(stopTimeout):
		srv.Stop()
		<-stopped
	}
	<-served
	return nil
}

type processor struct {
	extprocv3.UnimplementedExternalProcessorServer
	a *Adapter
	h gateway.Handler
}

// Process runs one HTTP exchange: Envoy sends a message per phase and waits for each answer.
func (p *processor) Process(stream extprocv3.ExternalProcessor_ProcessServer) error {
	x := &exchange{a: p.a, h: p.h}
	// The request is kept for the reply until the exchange ends (requestBody), so the budget
	// counts the two as one call, and a request holding the whole budget leaves room for its reply.
	x.response.res.After(&x.request.res)
	defer x.request.free()
	defer x.response.free()
	ctx := stream.Context()
	for {
		req, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		resp, err := x.process(ctx, req)
		if err != nil {
			return err
		}
		if err := stream.Send(resp); err != nil {
			return err
		}
	}
}

// exchange is the state of one HTTP exchange across its stream's messages.
type exchange struct {
	a        *Adapter
	h        gateway.Handler
	id       string
	client   gateway.Client
	protocol llm.Protocol
	// encoding and requestEncoding are the reply's and the request's content encodings.
	encoding, requestEncoding string
	// accept is the Accept-Encoding the request goes on with, when the adapter narrowed it.
	accept string
	// model is the model the request named, and requestBody the request's body, for the reply.
	model       string
	stream      bool
	requestBody []byte
	request     body
	response    body
}

// body accumulates one direction's body.
type body struct {
	// skip marks a body that is not analyzed: not a model call, an error reply, or refused for
	// want of memory.
	skip bool
	// streamed records that chunks arrived before the end, so Envoy already forwarded them.
	streamed bool
	overflow bool
	// cut marks a reply kept only up to max_body and analyzed there (finish); Envoy's remaining
	// chunks pass unread.
	cut  bool
	done bool
	buf  []byte
	// declared is the length the body's headers declared, -1 when they declared none.
	declared int64
	// res is the memory reserved for the body as it arrived, released by free.
	res gateway.Reservation
}

// free lets go of the body's buffer and releases its reservation.
func (b *body) free() { b.res.Release(); b.buf = nil }

// firstChunk is the most a body that declares its length reserves and allocates before it has
// sent that much, as gateway.ReadBody does for a callout: a body declaring 32 MiB that sends
// nothing holds 1 MiB.
const firstChunk = 1 << 20

// grownSize is the capacity a body's buffer grows to for need bytes. A body of declared length
// gets room for all of it once it is small or has sent firstChunk, and for four times what it has
// sent otherwise; one of unknown length (a streamed reply, usually small) grows by doubling, as
// append does. Never past limit.
func grownSize(have, need int, declared int64, limit int) int {
	size := max(need, 2*have)
	if declared >= int64(need) {
		size = int(min(declared, int64(max(need, firstChunk, 4*have))))
	}
	return min(size, limit)
}

// receive takes one chunk of b, reserving the memory it is kept in before keeping it: memory is
// reserved for bytes that arrived, never for a length only declared. Reserving the declared
// length at the headers let a client that declared large bodies and sent them slowly (Envoy
// buffers a body before sending it) hold the whole budget, so every other call was refused and
// went through unrecorded. complete reports a body to analyze; ok is false when b was refused
// for want of memory, with the overload verdict.
//
// A chunk is the bytes of its message, which gRPC decodes into a buffer of their own that nothing
// else holds: a body that arrives whole (BUFFERED) is kept as that buffer rather than copied, and
// one that arrives in chunks is gathered in a buffer that grows as they arrive.
//
// A request past max_body is let go and not analyzed. A reply is kept up to max_body and complete
// there, so its buffer, and what is reserved for it, never grows past max_body: finish analyzes
// the events of a stream that ended before the cut.
func (x *exchange) receive(ctx context.Context, b *body, chunk []byte, end bool) (complete bool, refused gateway.Verdict, ok bool) {
	if b.skip || b.done {
		return false, gateway.Verdict{}, true
	}
	if !end {
		b.streamed = true
	}
	limit := x.a.cfg.MaxBody
	if !b.overflow && len(b.buf)+len(chunk) > limit {
		if b == &x.response {
			// A reply is kept up to max_body and analyzed now, as far as its events go; the
			// rest passes as it arrives (done). Dropping it whole let a client that asked for
			// enough output (n, logprobs) keep the model's tool calls out of the record.
			chunk, b.cut, end = chunk[:limit-len(b.buf)], true, true
		} else {
			b.overflow = true
			b.free()
		}
	}
	switch {
	case b.overflow:
	case b.buf == nil && end && !b.cut:
		if !b.res.Grow(ctx, x.h, int64(len(chunk))) {
			return false, x.refuse(b), false
		}
		b.buf = chunk
	default:
		if need := len(b.buf) + len(chunk); need > cap(b.buf) {
			size := grownSize(cap(b.buf), need, b.declared, limit)
			if !b.res.Grow(ctx, x.h, int64(size)) {
				return false, x.refuse(b), false
			}
			b.buf = append(make([]byte, 0, size), b.buf...)
		}
		b.buf = append(b.buf, chunk...)
	}
	b.done = end
	return end, gateway.Verdict{}, true
}

// refuse skips b, refused for want of memory: what the call held is released (a refused reply's
// request was kept only for it), Envoy's remaining chunks are dropped as they arrive, and the call
// is reported as gone through unrecorded. It returns the overload verdict.
func (x *exchange) refuse(b *body) gateway.Verdict {
	refused := b.res.Refused()
	b.skip = true
	b.free()
	if b == &x.response {
		x.request.free()
		x.requestBody = nil
	}
	x.unrecorded(b, gateway.Overloaded, "body budget")
	return refused
}

func (x *exchange) process(ctx context.Context, req *extprocv3.ProcessingRequest) (*extprocv3.ProcessingResponse, error) {
	switch r := req.Request.(type) {
	case *extprocv3.ProcessingRequest_RequestHeaders:
		x.declare(&x.request, x.requestHeaders(r.RequestHeaders, req.GetAttributes()), true)
		return &extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_RequestHeaders{
			RequestHeaders: x.requestHeadersResponse(),
		}}, nil
	case *extprocv3.ProcessingRequest_RequestBody:
		complete, refused, ok := x.receive(ctx, &x.request, r.RequestBody.GetBody(), r.RequestBody.GetEndOfStream())
		switch {
		case !ok && refused.Action == gateway.Block:
			return x.blocked(refused.Reason), nil
		case complete:
			if v, ok := x.finish(ctx, gateway.PhaseRequest, &x.request); ok && v.Action == gateway.Block {
				return x.blocked(v.Reason), nil
			}
		}
		return &extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_RequestBody{
			RequestBody: &extprocv3.BodyResponse{},
		}}, nil
	case *extprocv3.ProcessingRequest_ResponseHeaders:
		declared, json := x.responseHeaders(r.ResponseHeaders)
		x.declare(&x.response, declared, json)
		return &extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_ResponseHeaders{
			ResponseHeaders: &extprocv3.HeadersResponse{},
		}}, nil
	case *extprocv3.ProcessingRequest_ResponseBody:
		complete, refused, ok := x.receive(ctx, &x.response, r.ResponseBody.GetBody(), r.ResponseBody.GetEndOfStream())
		switch {
		case !ok && refused.Action == gateway.Block && !x.response.streamed:
			return x.blocked(refused.Reason), nil
		case complete:
			if v, ok := x.finish(ctx, gateway.PhaseResponse, &x.response); ok && v.Action == gateway.Block && !x.response.streamed {
				return x.blocked(v.Reason), nil
			}
		}
		return &extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_ResponseBody{
			ResponseBody: &extprocv3.BodyResponse{},
		}}, nil
	case *extprocv3.ProcessingRequest_RequestTrailers:
		return &extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_RequestTrailers{
			RequestTrailers: &extprocv3.TrailersResponse{},
		}}, nil
	case *extprocv3.ProcessingRequest_ResponseTrailers:
		return &extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_ResponseTrailers{
			ResponseTrailers: &extprocv3.TrailersResponse{},
		}}, nil
	}
	// A message kind this adapter does not know has no answer it could give in kind.
	return nil, status.Errorf(codes.InvalidArgument, "unsupported ext_proc request %T", req.Request)
}

// requestHeaders reads the request's identity and protocol and returns its declared body length,
// -1 when it declares none.
func (x *exchange) requestHeaders(h *extprocv3.HttpHeaders, attrs map[string]*structpb.Struct) int64 {
	pseudo, headers := splitHeaders(h.GetHeaders())
	x.id = headers["x-request-id"]
	if x.id == "" {
		x.id = rand.Text()
	}
	x.client = gateway.Client{
		UserAgent: headers["user-agent"],
		Headers:   gateway.ClientHeaders(headers, ""),
		Identity:  x.a.identity(h.GetHeaders()),
		Address:   x.a.clientAddress(attrs, headers["x-forwarded-for"]),
	}
	// Only a POST with a body to a model endpoint is a model call: GET on the same paths lists
	// stored completions, and everything else (models, token counting, embeddings) passes.
	if pseudo[":method"] == http.MethodPost && !h.GetEndOfStream() {
		requestPath := pseudo[":path"]
		x.protocol = codec.Detect(requestPath)
		if x.protocol == llm.GeminiGenerateContent {
			x.model = codec.PathModel(requestPath)
			x.stream = codec.PathStream(requestPath)
		}
	}
	if x.protocol == "" {
		x.request.skip, x.response.skip = true, true
		return contentLength(headers)
	}
	x.requestEncoding = strings.ToLower(strings.TrimSpace(headers["content-encoding"]))
	if accept, changed := acceptable(headers["accept-encoding"]); changed {
		x.accept = accept
	}
	return contentLength(headers)
}

// requestHeadersResponse answers a request's headers: unchanged, or with Accept-Encoding narrowed
// to the codings the adapter reads (acceptable).
func (x *exchange) requestHeadersResponse() *extprocv3.HeadersResponse {
	if x.accept == "" {
		return &extprocv3.HeadersResponse{}
	}
	return &extprocv3.HeadersResponse{Response: &extprocv3.CommonResponse{
		HeaderMutation: &extprocv3.HeaderMutation{SetHeaders: []*corev3.HeaderValueOption{{
			Header:       &corev3.HeaderValue{Key: "accept-encoding", RawValue: []byte(x.accept)},
			AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD,
		}}},
	}}
}

// responseHeaders reads the reply's status and encoding and returns its declared body length, -1
// when it declares none (a streamed reply usually does not), and whether its content type is JSON.
func (x *exchange) responseHeaders(h *extprocv3.HttpHeaders) (declared int64, json bool) {
	pseudo, headers := splitHeaders(h.GetHeaders())
	// Error replies are the provider's, not model output.
	if code, err := strconv.Atoi(pseudo[":status"]); err != nil || code < 200 || code > 299 {
		x.response.skip = true
	}
	x.encoding = strings.ToLower(strings.TrimSpace(headers["content-encoding"]))
	return contentLength(headers), isJSON(headers["content-type"])
}

// isJSON reports that a content type names JSON (application/json, or a +json type).
func isJSON(contentType string) bool {
	t, _, _ := strings.Cut(contentType, ";")
	t = strings.TrimSpace(t)
	return strings.EqualFold(t, "application/json") || len(t) > 5 && strings.EqualFold(t[len(t)-5:], "+json")
}

func contentLength(headers map[string]string) int64 {
	n, err := strconv.ParseInt(strings.TrimSpace(headers["content-length"]), 10, 64)
	if err != nil || n < 0 {
		return -1
	}
	return n
}

// declare records the length a body's headers declared: nothing is reserved for it (receive). A
// body that declares more than max_body and is analyzed only whole (a request, a JSON reply) is
// not read, and is reported when it ends. Any other reply is read up to max_body, as a stream is
// analyzed up to there (finish). A stream declares a length only once something in front of
// Envoy buffered it, and such a proxy may label it text/plain or not at all, so a reply is skipped
// at its headers only when they name JSON.
func (x *exchange) declare(b *body, declared int64, whole bool) {
	b.declared = declared
	if !b.skip && whole && declared > int64(x.a.cfg.MaxBody) {
		b.overflow = true
	}
}

// unrecorded reports b's phase of the exchange as gone through unrecorded, with what is known of
// the call: its headers, and the model once the request was read.
func (x *exchange) unrecorded(b *body, why gateway.Unrecorded, detail string) {
	phase := gateway.PhaseRequest
	if b == &x.response {
		phase = gateway.PhaseResponse
	}
	x.h.Unrecorded(&gateway.Call{
		Gateway: x.a.cfg.Name, ID: x.id, Phase: phase, Time: time.Now(), Client: x.client, Model: x.model, Protocol: x.protocol,
	}, why, detail)
}

// finish hands a completed body to the pipeline; ok is false when the body was not analyzed. A
// reply's buffer and reservation are let go when analysis ends; a request's are held until the
// exchange ends, as its body is kept for the reply (requestBody). A body inflated from gzip or
// deflate reserves its inflated buffer as it grows (decode); a call refused there gets the
// overload verdict.
//
// A reply that ran past max_body, before or after decompression, is analyzed up to there when it
// is an event stream: the events that ended before the cut carry the text and tool calls the
// client acted on as they arrived, and the pipeline records that the rest went unread
// (Call.Truncated). A JSON body does not decode in part, so one over max_body is not analyzed;
// that includes Gemini's non-SSE JSON-array streaming form, for which there is no array cutter.
func (x *exchange) finish(ctx context.Context, phase gateway.Phase, b *body) (v gateway.Verdict, ok bool) {
	if phase == gateway.PhaseResponse {
		defer b.free()
	}
	if b.overflow {
		x.a.log.Warn("body exceeds max_body, not analyzed", "gateway", x.a.cfg.Name, "call", x.id, "phase", phase.String(), "max_body", x.a.cfg.MaxBody)
		x.unrecorded(b, gateway.TooLarge, "max_body "+strconv.Itoa(x.a.cfg.MaxBody))
		return v, false
	}
	data := b.buf
	encoding := x.requestEncoding
	if phase == gateway.PhaseResponse {
		encoding = x.encoding
	}
	decoded, inflatedOver, ok := x.decode(ctx, b, data, encoding, b.cut)
	if !ok {
		return x.refuse(b), true
	}
	if b.cut || inflatedOver {
		events, ok := []byte(nil), false
		if phase == gateway.PhaseResponse {
			events, ok = codec.CutStream(decoded)
		}
		if !ok {
			x.a.log.Warn("body exceeds max_body, not analyzed", "gateway", x.a.cfg.Name, "call", x.id, "phase", phase.String(), "max_body", x.a.cfg.MaxBody, "decompressed", inflatedOver)
			detail := "max_body " + strconv.Itoa(x.a.cfg.MaxBody)
			if inflatedOver {
				detail = "decompressed body over " + detail
			}
			x.unrecorded(b, gateway.TooLarge, detail)
			return v, false
		}
		x.a.log.Warn("reply exceeds max_body, analyzed up to it", "gateway", x.a.cfg.Name, "call", x.id, "max_body", x.a.cfg.MaxBody, "analyzed", len(events))
		decoded = events
	}
	data = decoded
	var requestBody []byte
	if phase == gateway.PhaseResponse {
		requestBody = x.requestBody
	} else {
		// The model the client asked for names both phases' events; the reply names the
		// provider's own model separately. Most request models are left to the pipeline, which
		// decodes the body as a provider reads it (of two "model" members, the last). Gemini is
		// different: its model is in the path, which the pipeline never sees. The reply's comes
		// before that decode, so it is the first member: reading the last means scanning the whole
		// body, which cost more than half of decoding it. The body goes to the reply too, which
		// the pipeline names a session from as it named the request's. Neither is modified or
		// reused.
		if x.protocol != llm.GeminiGenerateContent {
			x.model = jsonscan.FirstString(data, "model")
		}
		x.requestBody = data
	}
	model := x.model
	if phase == gateway.PhaseRequest && x.protocol != llm.GeminiGenerateContent {
		model = ""
	}
	// A request is held until its last chunk is answered, so a block still stops it; a streamed
	// reply has already reached the client.
	enforce := phase == gateway.PhaseRequest || !b.streamed
	v = x.h.Handle(ctx, &gateway.Call{
		Gateway:     x.a.cfg.Name,
		ID:          x.id,
		Phase:       phase,
		Enforce:     enforce,
		Time:        time.Now(),
		Client:      x.client,
		Model:       model,
		Protocol:    x.protocol,
		Stream:      x.stream,
		Body:        data,
		Truncated:   b.cut || inflatedOver,
		RequestBody: requestBody,
	})
	if v.Action == gateway.Block {
		x.a.log.Warn("call blocked", "gateway", x.a.cfg.Name, "call", x.id, "phase", phase.String(), "rules", v.Rules, "enforced", enforce)
	}
	return v, true
}

// decodable reports whether the adapter reads a body in content encoding enc.
func decodable(enc string) bool {
	switch enc {
	case "", "identity", "gzip", "x-gzip", "deflate":
		return true
	}
	return false
}

// acceptable is a client's Accept-Encoding with every coding the adapter cannot read removed, and
// whether that changed it. A reply in such a coding was passed on unread, so a client that asked
// for br or zstd (which its HTTP library decodes without the agent noticing) kept its replies, and
// the tool calls in them, out of the record. The codings the client listed that the adapter reads
// keep their order and weights; when none is left, identity.
func acceptable(header string) (string, bool) {
	var kept []string
	changed := false
	for tok := range strings.SplitSeq(header, ",") {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		name, _, _ := strings.Cut(tok, ";")
		if name = strings.ToLower(strings.TrimSpace(name)); name == "" || name == "*" || !decodable(name) {
			changed = true
			continue
		}
		kept = append(kept, tok)
	}
	switch {
	case !changed:
		return header, false
	case len(kept) == 0:
		return "identity", true
	}
	return strings.Join(kept, ", "), true
}

// decode undoes a body's content encoding, so the pipeline sees the JSON or SSE text. A body that
// inflates past max_body is cut there, and over reports it: the cap applies to the inflated size
// too, as a small body can inflate enormously. A cut body (the start of a reply, kept up to
// max_body) inflates as far as its bytes go. A body that does not decompress, or in a coding the
// adapter does not read, goes on raw: the pipeline, not the adapter, decides what an unreadable
// body means. ok is false when b's reservation was refused room to inflate into; nothing past
// what was reserved has been allocated then.
func (x *exchange) decode(ctx context.Context, b *body, data []byte, encoding string, cut bool) (_ []byte, over, ok bool) {
	var zr io.Reader
	var err error
	switch encoding {
	case "", "identity":
		return data, false, true
	case "gzip", "x-gzip":
		zr, err = gzip.NewReader(bytes.NewReader(data))
	case "deflate":
		// HTTP's deflate is zlib-wrapped, and some servers send it raw.
		if zr, err = zlib.NewReader(bytes.NewReader(data)); err != nil {
			zr, err = flate.NewReader(bytes.NewReader(data)), nil
		}
	default:
		if _, seen := x.a.encodings.LoadOrStore(encoding, struct{}{}); !seen {
			x.a.log.Debug("content encoding not decoded, passing raw bytes", "gateway", x.a.cfg.Name, "encoding", encoding)
		}
		return data, false, true
	}
	if err == nil {
		var out []byte
		limit := x.a.cfg.MaxBody
		if out, ok, err = x.inflate(ctx, b, zr, len(data)); !ok {
			return nil, false, false
		}
		switch {
		case len(out) > limit:
			return out[:limit], true, true
		case err == nil, cut && errors.Is(err, io.ErrUnexpectedEOF):
			return out, false, true
		}
	}
	x.a.log.Warn("body does not decompress, passing it raw", "gateway", x.a.cfg.Name, "call", x.id, "encoding", encoding, "err", err)
	return data, false, true
}

// inflateFirst is the most an inflated buffer starts at before it has been filled: a body's
// compressed size says little about what it inflates to.
const inflateFirst = 64 << 10

// inflate reads zr to its end or to max_body+1 bytes, whichever comes first, into a buffer that
// b's reservation grows to before the buffer does: the inflated bytes are counted on top of the
// compressed body b already holds, and a growth the budget refuses stops the read with nothing
// more allocated. The buffer doubles as it fills, never past max_body+1. Reading into the
// reservation's buffer rather than io.ReadAll's let a few compressed bodies of some kilobytes each
// allocate max_body several times over before any of it was reserved. ok is false when refused,
// with b's reservation released.
func (x *exchange) inflate(ctx context.Context, b *body, zr io.Reader, compressed int) (out []byte, ok bool, err error) {
	most := x.a.cfg.MaxBody + 1
	base := b.res.Held()
	for {
		if len(out) == cap(out) {
			size := min(max(2*cap(out), 4*compressed, inflateFirst), most)
			if size == cap(out) {
				return out, true, nil
			}
			if !b.res.Grow(ctx, x.h, base+int64(size)) {
				return nil, false, nil
			}
			out = append(make([]byte, 0, size), out...)
		}
		var n int
		n, err = zr.Read(out[len(out):cap(out)])
		out = out[:len(out)+n]
		if err != nil {
			if errors.Is(err, io.EOF) {
				err = nil
			}
			return out, true, err
		}
	}
}

// blocked replaces the exchange's reply with an error in the provider's own shape, so the client
// handles it like any provider refusal.
func (x *exchange) blocked(reason string) *extprocv3.ProcessingResponse {
	if reason == "" {
		reason = defaultReason
	}
	// protocol is set: only model-call bodies reach a verdict.
	c, _ := codec.For(x.protocol)
	code := x.a.cfg.BlockStatus
	return &extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_ImmediateResponse{
		ImmediateResponse: &extprocv3.ImmediateResponse{
			Status: &typev3.HttpStatus{Code: typev3.StatusCode(code)},
			Headers: &extprocv3.HeaderMutation{SetHeaders: []*corev3.HeaderValueOption{{
				Header:       &corev3.HeaderValue{Key: "content-type", RawValue: []byte("application/json")},
				AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD,
			}}},
			Body:    c.ErrorBody(code, reason),
			Details: blockedDetails,
		},
	}}
}

// splitHeaders separates Envoy's pseudo-headers (":path", ":status") from the HTTP headers.
// Names are lowercased and repeated headers joined, as HTTP folds them.
func splitHeaders(m *corev3.HeaderMap) (pseudo, headers map[string]string) {
	pseudo, headers = map[string]string{}, map[string]string{}
	for _, h := range m.GetHeaders() {
		v := headerValue(h)
		k := strings.ToLower(h.GetKey())
		dst := headers
		if strings.HasPrefix(k, ":") {
			dst = pseudo
		}
		if prev, ok := dst[k]; ok {
			v = prev + ", " + v
		}
		dst[k] = v
	}
	return pseudo, headers
}

// headerValue is a header's value: Envoy fills raw_value; value is only set by older releases.
func headerValue(h *corev3.HeaderValue) string {
	if v := h.GetRawValue(); len(v) > 0 {
		return string(v)
	}
	return h.GetValue()
}

// identity reads the caller's identity from the configured headers, each from its last
// occurrence. A filter that sets one after verifying the caller appends it (jwt_authn's
// claim_to_headers adds a header rather than replacing it), so a copy the client sent comes
// first: joined, as other headers are, "alice@corp, mallory" named a caller of the client's
// choosing.
func (a *Adapter) identity(m *corev3.HeaderMap) gateway.Identity {
	ids := &a.cfg.IdentityHeaders
	var id gateway.Identity
	if *ids == (IdentityHeaders{}) {
		return id
	}
	for _, h := range m.GetHeaders() {
		k := h.GetKey()
		for _, f := range [...]struct {
			name string
			dst  *string
		}{{ids.User, &id.User}, {ids.Email, &id.Email}, {ids.Team, &id.Team}, {ids.Org, &id.Org}, {ids.Key, &id.Key}} {
			if f.name != "" && strings.EqualFold(k, f.name) {
				*f.dst = headerValue(h)
			}
		}
	}
	return id
}

// extProcFilter is the name Envoy keys ext_proc's request attributes by.
const extProcFilter = "envoy.filters.http.ext_proc"

// clientAddress is the address of a call's caller. With no trusted proxies in front of Envoy it is
// Envoy's source.address attribute, the peer of the client connection, when ext_proc is
// configured to send it (request_attributes). Otherwise it is read from X-Forwarded-For from the
// right: Envoy (use_remote_address) appends the peer it saw, and each trusted proxy before it the
// one it saw, so the caller is XFFTrustedHops entries left of the last. The first entry, which
// was taken for the address, is whatever the client wrote.
func (a *Adapter) clientAddress(attrs map[string]*structpb.Struct, xff string) string {
	if a.cfg.XFFTrustedHops == 0 {
		if s := attrs[extProcFilter].GetFields()["source.address"].GetStringValue(); s != "" {
			if host, _, err := net.SplitHostPort(s); err == nil {
				return host
			}
			return s
		}
	}
	if xff == "" {
		return ""
	}
	end := len(xff)
	for hop := 0; ; hop++ {
		i := strings.LastIndexByte(xff[:end], ',')
		if hop == a.cfg.XFFTrustedHops || i < 0 {
			return strings.TrimSpace(xff[i+1 : end])
		}
		end = i
	}
}
