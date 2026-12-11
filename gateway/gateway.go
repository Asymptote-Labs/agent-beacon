// Package gateway is the contract between gateway adapters and the shared pipeline.
//
// An adapter translates one gateway's hook (a guardrail callout, an Envoy ext_proc stream, a log
// export) into Calls, hands each to a Handler, and translates the Verdict back into the gateway's
// wire format. That is all an adapter does: decoding provider protocols, sessions, analysis,
// policy and delivery belong to the pipeline, so an adapter stays a few hundred lines.
//
// Gateways expose three shapes of hook, and the contract covers each:
//
//   - Callout: the gateway calls out before and after the model with a normalized view and waits
//     for a verdict (LiteLLM, Portkey, TrueFoundry, agentgateway, Kong). The adapter fills
//     Request/Response itself, sets Normalized, and Enforce.
//   - Filter: the gateway streams the raw HTTP exchange through the adapter (Envoy ext_proc).
//     The adapter sets Protocol and Body and the pipeline decodes them; Enforce.
//   - Mirror: the gateway exports finished calls after the fact (log webhooks, OTLP). The adapter
//     delivers the request phase then the response phase, without Enforce; the verdict is
//     advisory.
package gateway

import (
	"context"
	"time"

	"github.com/asymptote-labs/agent-beacon/gateway/llm"
)

// Phase is the point of the model call a Call describes.
type Phase uint8

// Phases.
const (
	// PhaseRequest is the request on its way to the provider.
	PhaseRequest Phase = iota + 1
	// PhaseResponse is the provider's reply on its way back to the client.
	PhaseResponse
)

func (p Phase) String() string {
	switch p {
	case PhaseRequest:
		return "request"
	case PhaseResponse:
		return "response"
	}
	return "unknown"
}

// Call is one phase of one model call, as a gateway saw it.
type Call struct {
	// Gateway names the adapter instance that saw the call ("litellm", "envoy-prod").
	Gateway string
	// ID is the gateway's id for the model call; both phases of a call carry the same one.
	ID    string
	Phase Phase
	// Enforce reports that the gateway acts on the verdict. A mirrored call has already
	// happened, so its verdict only records what policy would have decided.
	Enforce bool
	Time    time.Time
	Client  Client
	// Model is the model or route the client asked for, as the gateway names it.
	Model string

	// Content arrives in one of two forms. A filter adapter sets Protocol and Body to the bytes
	// on the wire, and the pipeline decodes them (a response Body may be a JSON reply or an SSE
	// stream). A callout or mirror adapter sets Request or Response to the gateway's own view and
	// sets Normalized.
	Protocol llm.Protocol
	Body     []byte
	// Stream is set by a filter adapter when the request path, rather than its body, selects a
	// streamed reply. The pipeline carries it into a decoded Request.
	Stream   bool
	Request  *llm.Request
	Response *llm.Response
	// Normalized reports that the content is the gateway's translation of what the client sent,
	// not the bytes themselves: fields the gateway does not translate are absent.
	Normalized bool
	// Truncated, on a response-phase call, reports that Body is only the start of a streamed
	// reply that ran past the adapter's limit, cut where its last whole event ended. The
	// pipeline analyzes and records the events Body holds, and records that the rest of the reply
	// went through unrecorded (TooLarge).
	Truncated bool
	// RequestBody is, on a response-phase call, the body of the request it answers, in Protocol,
	// when the adapter has it (Envoy holds both on one stream; Portkey's reply payload carries the
	// request). When nothing else names the call's session, the pipeline names the reply's from
	// it exactly as it named the request's, so the reply joins its request's session without
	// waiting for the request's analysis or asking the store.
	RequestBody []byte
	// BodyMessages, when set, are the elements of the message array in a request's Body, in order,
	// as slices of Body, split by an adapter that walked them while reading its own payload. The
	// pipeline decodes Body without walking the array again; the split is checked against Body,
	// not trusted, and one that does not match is ignored (codec.SkimSplitRequest).
	BodyMessages [][]byte
	// ReplyUnseen, on a request-phase call, reports that the adapter will not hand the Handler
	// this call's reply (Portkey passes a streamed reply through unparsed). The pipeline checks a
	// model turn a later request resends against the replies it recorded; the turn that follows
	// this request cannot be checked, and is taken as the reply.
	ReplyUnseen bool
	// Release, when set, is called by the Handler once, when it will read nothing of Body or
	// RequestBody again, which may be after Handle returns. An adapter that reads bodies into
	// pooled buffers returns them here (ReadBody); nothing derived from a body refers to it.
	Release func()
	// BodyBytes, when set, is the memory Body and RequestBody keep until Release: the buffers
	// they are slices of, each counted once (one pooled buffer may hold both, and more than
	// either). A Handler still reading the bodies after Handle returns counts it against its
	// body budget until then; unset, it counts the bodies' lengths.
	BodyBytes int64
}

// Client is what the gateway knows about who made the call.
type Client struct {
	UserAgent string
	// Headers are the request headers the gateway exposed, lowercase names. A gateway that
	// withholds a header's value must not appear to supply one: adapters drop placeholders.
	Headers map[string]string
	// Session is the gateway's own conversation or trace id, when it has one.
	Session  string
	Identity Identity
	Address  string
}

// Identity is the authenticated principal, as far as the gateway resolved it.
type Identity struct {
	User  string `json:"user,omitempty"`
	Email string `json:"email,omitempty"`
	Team  string `json:"team,omitempty"`
	Org   string `json:"org,omitempty"`
	// Key identifies the API key or virtual key (a hash or alias, never the secret).
	Key string `json:"key,omitempty"`
}

// Action is what the gateway should do with the call.
type Action uint8

// Actions.
const (
	Allow Action = iota
	Block
)

func (a Action) String() string {
	if a == Block {
		return "block"
	}
	return "allow"
}

// Verdict is the pipeline's answer for one Call.
type Verdict struct {
	Action Action
	// Reason is the message for the client when the call is blocked.
	Reason string
	// Rules are the ids of the findings that decided the verdict.
	Rules []string
}

// Handler processes calls. It never fails: when analysis cannot complete, the pipeline's policy
// decides the verdict, so an adapter always has an answer to give its gateway.
//
// An adapter reserves memory for a body's content as it arrives, through a Reservation, and calls
// Handle only once the body is in. Admit grows one call's reservation from held bytes, what its
// bodies were admitted for so far (0 for a new call), to size, and release gives that growth back.
// The pipeline counts a call for at most its whole budget, however far it grows, so that one call
// larger than the budget can still run, alone. When the bodies being read and analyzed fill the
// budget, a call's first reservation waits briefly, and a growth of a call that already holds
// some of the budget does not wait at all, as a holder that waited could hold what the calls
// queued ahead of it wait for. Admit then refuses with the verdict the policy gives an overloaded
// call, and the adapter releases what the call holds and answers its gateway with that verdict at
// once, reading no further. Handle in turn waits for capacity to analyze, and gives the same
// verdict when there is none. Memory and processors are rationed separately so that a call being
// uploaded never holds a processor, and neither lets calls queue until the gateway gives up on
// them. An admitted adapter releases its reservation when Handle returns.
//
// Handle may answer before analysis ends, when nothing analysis finds could change the verdict;
// the pipeline then keeps reading the Call. An adapter hands over a Call and everything it points
// to (Body, Client.Headers, Request, Response) and never modifies or reuses them afterwards; it
// reuses the Body's buffer only once the Handler calls Release, which it does exactly once for
// every Call handed to Handle.
//
// A call that goes through without reaching Handle (refused at admission, larger than the
// adapter's limit, unreadable) is reported to Unrecorded, with what the adapter knows of it at
// that point: at least Gateway and Time, and Phase, ID, Client and Model once known. Nothing it
// carries is content, and the Handler reads no Body; the call is not recorded, but that it went
// through unrecorded is.
type Handler interface {
	Admit(ctx context.Context, held, size int64) (release func(), refused Verdict, ok bool)
	Handle(ctx context.Context, c *Call) Verdict
	Unrecorded(c *Call, why Unrecorded, detail string)
}

// Reporter is a Handler that can take a finished call reported after the fact, such as a
// gateway's usage callback, only when it has room for it. A call no model request waits on
// should not be recorded as gone through unrecorded when the pipeline is full: its reporter can
// send it again.
type Reporter interface {
	// Report handles c as Handle does when an analysis slot frees within the queue wait, and
	// otherwise records nothing and returns false. Either way c's bodies are released.
	Report(ctx context.Context, c *Call) bool
}

// Unrecorded is why a call went through without its content being analyzed or recorded.
type Unrecorded string

// Reasons a call goes unrecorded. They are written as the event's error.type, which survives
// metadata-only retention, so they are a stable, closed set.
const (
	// Overloaded: refused because the bodies being read or the calls being analyzed filled the
	// pipeline's capacity.
	Overloaded Unrecorded = "overloaded"
	// TooLarge: the body, or its decompressed form, exceeded the adapter's limit.
	TooLarge Unrecorded = "too_large"
	// Unreadable: the body could not be read or decoded.
	Unreadable Unrecorded = "unreadable"
)

// Adapter connects one gateway to a Handler. Serve runs until ctx is cancelled or the adapter's
// listener fails, and returns nil on cancellation.
type Adapter interface {
	Name() string
	Serve(ctx context.Context, h Handler) error
}
