package proxy

import (
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"
)

// Tap observes what the proxy relays for the hosts it decrypts. It sees copies: nothing it does
// changes what is relayed, and a panic in it stops the observation, not the relay.
type Tap interface {
	// Open is called for each decrypted request just before it is forwarded. A nil Flow
	// observes nothing more of that exchange.
	Open(x *Exchange) Flow
	// Bypassed is called when an app refused the proxy's certificate for host. Connections to
	// host are then tunneled without decryption until the bypass expires.
	Bypassed(host string, client net.Addr, err error)
}

// Exchange describes one decrypted request.
type Exchange struct {
	// ID numbers exchanges in the order they were opened, from 1.
	ID uint64
	// Host is the host the app's connection was opened for.
	Host string
	// Client is the app's end of its connection to the proxy, which names the process that
	// opened it.
	Client net.Addr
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
	x := &Exchange{ID: t.p.ids.Add(1), Host: info.host, Client: info.client, Request: req, Start: time.Now()}
	g := &guardedFlow{log: t.p.log, id: x.ID}
	g.call(func(Flow) { g.f = t.p.tap.Open(x) })
	if g.f == nil {
		return t.rt.RoundTrip(req)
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
