package proxy

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Tap observes what the proxy relays for the hosts it decrypts. It sees copies: nothing it does
// changes what is relayed, and a panic in it stops the observation, not the relay.
type Tap interface {
	// Open is called for each decrypted request just before it is forwarded. A nil Flow
	// observes nothing more of that exchange.
	Open(x *Exchange) Flow
	// Bypassed is called when an app refused the proxy's certificate. That app's connections to
	// the host are then tunneled without decryption until the bypass expires.
	Bypassed(b Bypass)
}

// Peer is the program at the client end of a connection, as Config.Identify named it. What it
// could not learn is left empty.
type Peer struct {
	// UID is the account that owns the client's socket.
	UID string
	// PID is the process using the socket.
	PID int
	// Executable is the path of the process's program.
	Executable string
	// Package is the Windows package family name of the process ("Claude_pzs8sxrjxfjjc"), for a
	// program installed as an MSIX package. It is empty for any other program and on every other
	// platform.
	Package string
}

// Bypass describes an app refusing the proxy's certificate.
type Bypass struct {
	Host   string
	Client net.Addr
	Peer   Peer
	// Err is the handshake failure, which names the alert the app sent.
	Err error
}

// Exchange describes one decrypted request.
type Exchange struct {
	// ID numbers exchanges in the order they were opened, from 1.
	ID uint64
	// Host is the host the app's connection was opened for.
	Host string
	// Client is the app's end of its connection to the proxy.
	Client net.Addr
	// Peer is the program that opened the connection, as Config.Identify named it.
	Peer Peer
	// Request is the request as it is forwarded. Its Body must not be read: the request body
	// reaches the Flow as it is sent.
	Request *http.Request
	Start   time.Time
}

// Flow receives one exchange. Its methods are never called concurrently, must not block, and
// must not keep the slices they are given. Bodies are as they cross the wire, still encoded by
// any Content-Encoding.
type Flow interface {
	// RequestBody is called with each piece of the request body as it is sent upstream.
	RequestBody(p []byte)
	// Response is called with the response status and headers, before its body. Its Body
	// must not be read.
	Response(resp *http.Response)
	// ResponseBody is called with each piece of the response body as it is sent to the app.
	ResponseBody(p []byte)
	// Message is called with each complete WebSocket data message after a 101 response.
	Message(m WSMessage)
	// Close is called once when the exchange ends: nil when the response body was read to
	// its end or the WebSocket closed, otherwise the reason it ended early.
	Close(err error)
}

// A Gate is a Flow that must see a request's whole body before the request is forwarded: a
// request a policy may refuse, or one an adapter must read before the reply it causes can arrive
// on another connection. The proxy reads the body, up to MaxHeldBody, and calls Check before
// anything is sent upstream; the body then reaches RequestBody as it is sent, as for any Flow. A
// larger body is forwarded unchecked, as it arrives. A body the proxy has no room to hold
// (Config.HeldBodyBudget) is never forwarded unchecked: the app is answered 503 instead, and the
// Flow is closed with ErrHoldBudget.
type Gate interface {
	Flow
	// Check is called with the whole request body as the app sent it, still encoded by any
	// Content-Encoding. A nil answer forwards the request. Any other answer is sent to the app
	// instead, and the request never reaches the host.
	Check(body []byte) *http.Response
}

// ErrHoldBudget is the Close error for a request a Gate would have held when the proxy had no room
// to hold it; the app is answered 503 and the request never reaches the host.
var ErrHoldBudget = errors.New("proxy: no room to hold the request body for checking")

// ErrIncomplete is the Close error for a response the app stopped reading before its end.
var ErrIncomplete = errors.New("proxy: response closed before its end")

// guardedFlow serializes a Flow's calls, drops calls after Close, and turns a panic into the end
// of the observation.
type guardedFlow struct {
	mu   sync.Mutex
	f    Flow
	done bool
	log  *slog.Logger
	id   uint64
}

func (g *guardedFlow) call(fn func(Flow)) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.done {
		return
	}
	defer func() {
		if r := recover(); r != nil {
			g.done = true
			g.log.Error("tap panicked; no longer observing this exchange", "exchange", g.id, "panic", r)
		}
	}()
	fn(g.f)
}

func (g *guardedFlow) close(err error) {
	g.call(func(f Flow) { f.Close(err) })
	g.mu.Lock()
	g.done = true
	g.mu.Unlock()
}

// tapTransport hands each forwarded request to the Tap and tees its bodies.
type tapTransport struct {
	p  *Proxy
	rt http.RoundTripper
}

func (t *tapTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	info := connInfoFrom(req.Context())
	if t.p.tap == nil || info == nil {
		return t.rt.RoundTrip(req)
	}
	x := &Exchange{ID: t.p.ids.Add(1), Host: info.host, Client: info.client, Peer: info.peer, Request: req, Start: time.Now()}
	g := &guardedFlow{log: t.p.log, id: x.ID}
	g.call(func(Flow) { g.f = t.p.tap.Open(x) })
	if g.f == nil {
		return t.rt.RoundTrip(req)
	}
	if gate, ok := g.f.(Gate); ok {
		answer, err := t.hold(req, gate, g, info.peer.UID)
		if errors.Is(err, ErrHoldBudget) {
			g.close(err)
			return holdBudgetAnswer(req), nil
		}
		if err != nil {
			g.close(err)
			return nil, err
		}
		if answer != nil {
			if answer.Request == nil {
				answer.Request = req
			}
			if answer.Body == nil {
				answer.Body = http.NoBody
			}
			g.call(func(f Flow) { f.Response(answer) })
			answer.Body = &responseTee{rc: answer.Body, g: g}
			return answer, nil
		}
	}
	if req.Body != nil && req.Body != http.NoBody {
		req.Body = &requestTee{rc: req.Body, g: g}
	}
	resp, err := t.rt.RoundTrip(req)
	if err != nil {
		g.close(err)
		return nil, err
	}
	g.call(func(f Flow) { f.Response(resp) })
	if resp.StatusCode == http.StatusSwitchingProtocols {
		if rwc, ok := resp.Body.(io.ReadWriteCloser); ok {
			resp.Body = newWSTap(rwc, resp.Header, g)
			return resp, nil
		}
	}
	resp.Body = &responseTee{rc: resp.Body, g: g}
	return resp, nil
}

// hold reads req's body and asks gate about it. It returns gate's answer, or nil with req ready
// to forward, its body replaced by what was read. A body over MaxHeldBody is not checked: req is
// left to send what was read followed by the rest, as the relay must go on. A body that would take
// the proxy past what it may hold in total or for the account (Config.HeldBodyBudget) waits up to
// the hold's idle timeout for room and otherwise ends with ErrHoldBudget, never unchecked: one
// account filling the budget must not let any request past a policy. A body whose next piece does
// not arrive within the hold's idle timeout ends the request with an error.
//
// A hold reserves what it will read before it reads any of it, and only then waits (HTTP/1 only;
// an HTTP/2 request is answered at once, see below): its declared
// length and a byte to read the end, or maxHold when the length is not declared, never more than
// the budget can ever give one account. No request waits while it keeps part of the budget, so
// requests that each hold part of it can never wait on one another until all of them time out. A
// body that runs past what it reserved (a length the budget cut short) takes more only when room
// is free at once, and otherwise ends with ErrHoldBudget.
func (t *tapTransport) hold(req *http.Request, gate Gate, g *guardedFlow, account string) (*http.Response, error) {
	var held []byte
	release := func() {}
	if req.Body != nil && req.Body != http.NoBody {
		var reserved int64
		var once sync.Once
		release = func() { once.Do(func() { t.p.held.give(account, reserved) }) }
		rc, _ := req.Context().Value(readDeadlineKey{}).(*http.ResponseController)
		setDeadline := func(at time.Time) {
			if rc != nil {
				_ = rc.SetReadDeadline(at)
			}
		}
		var chunk [holdChunk]byte
		overBudget := false
		var err error
		// Only a request alone on its connection waits for room. HTTP/2 streams share their
		// connection's receive window, and the body of a stream waiting here is not read, so
		// it would use up that window and stall every other hold on the connection until all
		// of them timed out; such a request is answered at once instead, for the app to retry.
		wait := t.p.holdIdle
		if req.ProtoMajor >= 2 {
			wait = 0
		}
		whole := holdReservation(req.ContentLength, t.p.held.limit())
		if t.p.held.take(req.Context(), account, whole, wait) {
			reserved = whole
		} else {
			overBudget = true
		}
		for !overBudget && len(held) <= MaxHeldBody {
			want := min(holdChunk, maxHold-len(held))
			if room := reserved - int64(len(held)); room <= 0 {
				if !t.p.held.take(req.Context(), account, holdChunk, 0) {
					overBudget = true
					break
				}
				reserved += holdChunk
			} else {
				want = min(want, int(room))
			}
			setDeadline(time.Now().Add(t.p.holdIdle))
			var n int
			n, err = req.Body.Read(chunk[:want])
			held = append(held, chunk[:n]...)
			if err != nil {
				break
			}
		}
		setDeadline(time.Time{})
		if err != nil && !errors.Is(err, io.EOF) {
			release()
			req.Body.Close()
			return nil, fmt.Errorf("proxy: reading the request body: %w", err)
		}
		if overBudget {
			release()
			req.Body.Close()
			if t.p.heldWarn.allow(time.Now(), limitWarnEvery) {
				t.p.log.Warn("too many request bodies held at once; refused this one",
					"host", req.Host, "path", req.URL.Path, "uid", account)
			}
			return nil, ErrHoldBudget
		}
		if len(held) > MaxHeldBody {
			// The body did not end within MaxHeldBody: send what was read, then the rest.
			t.p.log.Warn("request body too large to check; forwarding it unchecked",
				"host", req.Host, "path", req.URL.Path, "limit", MaxHeldBody)
			req.Body = &heldBody{held: bytes.NewReader(held), rest: req.Body, orig: req.Body, release: release}
			return nil, nil
		}
		req.Body = &heldBody{held: bytes.NewReader(held), orig: req.Body, release: release}
		req.ContentLength = int64(len(held))
	}
	var answer *http.Response
	g.call(func(Flow) { answer = gate.Check(held) })
	if answer != nil && req.Body != nil {
		req.Body.Close()
		release()
	}
	return answer, nil
}

// holdReservation is what a hold reserves before it reads a body of the declared contentLength
// (negative when not declared): the length and a byte to read its end, at most maxHold, and never
// more than limit, the most the budget can ever give one account. The length is compared before
// anything is added to it, because a client may declare any length up to math.MaxInt64.
func holdReservation(contentLength, limit int64) int64 {
	whole := int64(maxHold)
	if contentLength >= 0 && contentLength < MaxHeldBody {
		whole = contentLength + 1
	}
	return max(min(whole, limit), 1)
}

// holdBudgetAnswer is the reply to a request the proxy had no room to hold: 503, to be tried again.
func holdBudgetAnswer(req *http.Request) *http.Response {
	const msg = "beacon-netd: too many requests held for checking; try again\n"
	return &http.Response{
		Status:        "503 Service Unavailable",
		StatusCode:    http.StatusServiceUnavailable,
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        http.Header{"Content-Type": {"text/plain; charset=utf-8"}, "Retry-After": {"1"}},
		Body:          io.NopCloser(strings.NewReader(msg)),
		ContentLength: int64(len(msg)),
		Request:       req,
	}
}

// readDeadlineKey carries the http.ResponseController of the app's request, through which a hold
// sets read deadlines on the app's connection (or HTTP/2 stream).
type readDeadlineKey struct{}

// heldBody reads a request body back from what was held, then from rest if the body did not end
// there, closing the original with it. It gives back what the hold took from the proxy's budget
// once the held part is sent or the body is closed.
type heldBody struct {
	held    *bytes.Reader
	rest    io.Reader // nil when the held part is the whole body
	orig    io.Closer
	release func()
}

func (b *heldBody) Read(p []byte) (int, error) {
	if b.held != nil {
		n, _ := b.held.Read(p)
		if b.held.Len() == 0 {
			b.held = nil
			b.release()
		}
		if n > 0 {
			return n, nil
		}
	}
	if b.rest == nil {
		return 0, io.EOF
	}
	return b.rest.Read(p)
}

func (b *heldBody) Close() error {
	b.release()
	return b.orig.Close()
}

type requestTee struct {
	rc io.ReadCloser
	g  *guardedFlow
}

func (r *requestTee) Read(p []byte) (int, error) {
	n, err := r.rc.Read(p)
	if n > 0 {
		r.g.call(func(f Flow) { f.RequestBody(p[:n]) })
	}
	return n, err
}

func (r *requestTee) Close() error { return r.rc.Close() }

type responseTee struct {
	rc   io.ReadCloser
	g    *guardedFlow
	err  error // the first read error; io.EOF once the body ended
	once sync.Once
}

func (r *responseTee) Read(p []byte) (int, error) {
	n, err := r.rc.Read(p)
	if n > 0 {
		r.g.call(func(f Flow) { f.ResponseBody(p[:n]) })
	}
	if err != nil && r.err == nil {
		r.err = err
	}
	return n, err
}

func (r *responseTee) Close() error {
	r.once.Do(func() {
		switch {
		case errors.Is(r.err, io.EOF):
			r.g.close(nil)
		case r.err != nil:
			r.g.close(r.err)
		default:
			r.g.close(ErrIncomplete)
		}
	})
	return r.rc.Close()
}
