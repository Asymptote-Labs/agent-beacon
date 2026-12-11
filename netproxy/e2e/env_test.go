// Package e2e runs the real proxy between real TLS clients and fake upstream servers on loopback.
package e2e

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/netproxy/ca"
	"github.com/asymptote-labs/agent-beacon/netproxy/proxy"
)

// env is one proxy with its CA, a separate CA for the fake upstreams, and a routing table that
// sends the proxy's upstream connections for test hostnames to local servers.
type env struct {
	t         *testing.T
	proxyCA   *ca.Authority
	upCA      *ca.Authority
	p         *proxy.Proxy
	proxyAddr string
	tap       *recordTap

	mu     sync.Mutex
	routes map[string]string // "host:443" → local address
	app    string            // the program Identify names for new connections
	uid    string            // and the account
}

// setApp makes the proxy name program, run by account 501, as the app behind every connection
// opened from now on.
func (e *env) setApp(program string) { e.setPeer("501", program) }

// setPeer makes the proxy name program, run by account uid, behind new connections.
func (e *env) setPeer(uid, program string) {
	e.mu.Lock()
	e.uid, e.app = uid, program
	e.mu.Unlock()
}

func newEnv(t *testing.T, hosts ...string) *env {
	t.Helper()
	return newEnvWithTap(t, &recordTap{}, hosts...)
}

func newEnvWithTap(t *testing.T, tap proxy.Tap, hosts ...string) *env {
	t.Helper()
	return newEnvWithConfig(t, tap, nil, hosts...)
}

// newEnvWithConfig is newEnvWithTap with configure applied to the proxy's Config last.
func newEnvWithConfig(t *testing.T, tap proxy.Tap, configure func(*proxy.Config), hosts ...string) *env {
	t.Helper()
	list, err := proxy.ParseHosts(hosts)
	if err != nil {
		t.Fatal(err)
	}
	// The proxy's CA is constrained to the listed hosts, as the daemon's is, so every test also
	// shows clients accept certificates from a name-constrained root.
	proxyCA, err := ca.New("Beacon Test Proxy CA", 24*time.Hour, list.Domains())
	if err != nil {
		t.Fatal(err)
	}
	upCA, err := ca.New("Test Upstream CA", 24*time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, proxyCA: proxyCA, upCA: upCA, routes: map[string]string{}}
	if rt, ok := tap.(*recordTap); ok {
		e.tap = rt
	}
	var logOut io.Writer = io.Discard
	if testing.Verbose() {
		logOut = os.Stderr
	}
	cfg := proxy.Config{
		Hosts:         list,
		CA:            proxyCA,
		Tap:           tap,
		Dial:          e.dial,
		UpstreamRoots: pool(upCA),
		Identify: func(client, local net.Addr) proxy.Peer {
			e.mu.Lock()
			defer e.mu.Unlock()
			if e.app == "" {
				return proxy.Peer{}
			}
			return proxy.Peer{UID: e.uid, PID: 4242, Executable: e.app}
		},
		Logger: slog.New(slog.NewTextHandler(logOut, &slog.HandlerOptions{Level: slog.LevelDebug})),
	}
	if configure != nil {
		configure(&cfg)
	}
	p, err := proxy.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	e.p, e.proxyAddr = p, l.Addr().String()
	served := make(chan error, 1)
	go func() { served <- p.Serve(l) }()
	t.Cleanup(func() {
		p.Close()
		if err := <-served; err != nil {
			t.Errorf("Serve: %v", err)
		}
	})
	return e
}

func (e *env) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	e.mu.Lock()
	to, ok := e.routes[addr]
	e.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("test: no route for %s", addr)
	}
	var d net.Dialer
	return d.DialContext(ctx, network, to)
}

func (e *env) route(host, addr string) {
	e.mu.Lock()
	e.routes[net.JoinHostPort(host, "443")] = addr
	e.mu.Unlock()
}

// upstream starts an HTTPS server, HTTP/2 enabled, whose certificates the upstream CA signs for
// whatever name the client asks for, and routes each host to it.
func (e *env) upstream(h http.Handler, hosts ...string) *httptest.Server {
	e.t.Helper()
	srv := httptest.NewUnstartedServer(h)
	srv.EnableHTTP2 = true
	srv.TLS = &tls.Config{GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		return e.upCA.Leaf(hello.ServerName)
	}}
	srv.StartTLS()
	e.t.Cleanup(srv.Close)
	for _, host := range hosts {
		e.route(host, srv.Listener.Addr().String())
	}
	return srv
}

type x509UnknownAuthority = x509.UnknownAuthorityError

func pool(cas ...*ca.Authority) *x509.CertPool {
	p := x509.NewCertPool()
	for _, a := range cas {
		p.AddCert(a.Certificate())
	}
	return p
}

// client is an HTTP client that reaches HTTPS URLs through the proxy, trusting the given CAs.
func (e *env) client(h2 bool, trust ...*ca.Authority) *http.Client {
	tr := &http.Transport{
		Proxy:              http.ProxyURL(&url.URL{Scheme: "http", Host: e.proxyAddr}),
		TLSClientConfig:    &tls.Config{RootCAs: pool(trust...)},
		ForceAttemptHTTP2:  h2,
		DisableCompression: true,
	}
	if !h2 {
		tr.TLSClientConfig.NextProtos = []string{"http/1.1"}
	}
	e.t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: 30 * time.Second}
}

// connect opens a raw CONNECT tunnel through the proxy and returns the connection after the
// proxy's answer, or the status it refused with.
func (e *env) connect(target string) (net.Conn, int) {
	e.t.Helper()
	c, err := net.Dial("tcp", e.proxyAddr)
	if err != nil {
		e.t.Fatal(err)
	}
	fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		e.t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		c.Close()
		return nil, resp.StatusCode
	}
	if br.Buffered() > 0 {
		e.t.Fatal("proxy sent bytes after its CONNECT answer")
	}
	e.t.Cleanup(func() { c.Close() })
	return c, resp.StatusCode
}

// recordTap keeps every exchange and bypass it is told about.
type recordTap struct {
	mu       sync.Mutex
	flows    []*recFlow
	bypassed []proxy.Bypass
}

func (r *recordTap) Open(x *proxy.Exchange) proxy.Flow {
	f := &recFlow{x: x, closed: make(chan struct{})}
	r.mu.Lock()
	r.flows = append(r.flows, f)
	r.mu.Unlock()
	return f
}

func (r *recordTap) Bypassed(b proxy.Bypass) {
	r.mu.Lock()
	r.bypassed = append(r.bypassed, b)
	r.mu.Unlock()
}

// bypasses returns each bypass reported, as host or host:program.
func (r *recordTap) bypasses() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for _, b := range r.bypassed {
		if b.Peer.Executable != "" {
			out = append(out, b.Host+":"+b.Peer.UID+":"+b.Peer.Executable)
		} else {
			out = append(out, b.Host)
		}
	}
	return out
}

// waitBypasses waits until n bypasses have been reported. An app gives up as soon as it sends its
// alert, and the proxy reads the alert just after, so a retry can race the bypass being recorded.
func (r *recordTap) waitBypasses(t *testing.T, n int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for len(r.bypasses()) < n {
		if time.Now().After(deadline) {
			t.Fatalf("%d bypasses reported, want %d", len(r.bypasses()), n)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// closedFlows waits until n flows exist and are closed, and returns them.
func (r *recordTap) closedFlows(t *testing.T, n int) []*recFlow {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		r.mu.Lock()
		flows := append([]*recFlow(nil), r.flows...)
		r.mu.Unlock()
		if len(flows) >= n {
			for _, f := range flows[:n] {
				select {
				case <-f.closed:
				case <-time.After(time.Until(deadline)):
					t.Fatalf("exchange %d never closed", f.x.ID)
				}
			}
			if len(flows) > n {
				t.Fatalf("tap saw %d exchanges, want %d", len(flows), n)
			}
			return flows
		}
		if time.Now().After(deadline) {
			t.Fatalf("tap saw %d exchanges, want %d", len(flows), n)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (r *recordTap) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.flows)
}

// recFlow is read only after closed is closed, which orders it after every call.
type recFlow struct {
	x        *proxy.Exchange
	status   int
	reqBody  bytes.Buffer
	reqLen   int
	respBody bytes.Buffer
	chunks   int
	messages []proxy.WSMessage
	err      error
	closed   chan struct{}
}

// RequestBody keeps the first MiB and counts the rest, so a large upload measures the proxy's
// memory and not the test's.
func (f *recFlow) RequestBody(p []byte) {
	f.reqLen += len(p)
	if keep := 1<<20 - f.reqBody.Len(); keep > 0 {
		f.reqBody.Write(p[:min(keep, len(p))])
	}
}

func (f *recFlow) Response(resp *http.Response) { f.status = resp.StatusCode }
func (f *recFlow) ResponseBody(p []byte)        { f.respBody.Write(p); f.chunks++ }
func (f *recFlow) Message(m proxy.WSMessage)    { f.messages = append(f.messages, m) }
func (f *recFlow) Close(err error)              { f.err = err; close(f.closed) }
