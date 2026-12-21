// Package proxy is the plumbing of beacon-netd: a forward proxy on loopback that decrypts the
// connections apps open to a short list of hosts, relays them unchanged, and hands a copy of what
// passes to a Tap.
//
// An app reaches it through the PAC file it serves, which sends only the listed hosts here. For
// each one the app asks the proxy to CONNECT to host:443. The proxy then completes the app's TLS
// handshake itself with a certificate its local CA signs for that host, opens its own TLS
// connection to the real host, and relays each request and its streamed reply between the two
// (HTTP/1.1, HTTP/2, server-sent events and WebSockets). Hosts that are not listed are refused.
// When an app refuses the proxy's certificate (it pins the vendor's own, or does not trust the
// CA yet), that host is tunneled without decryption for that app for a while instead.
package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"reflect"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/asymptote-labs/agent-beacon/netproxy/ca"
)

const (
	handshakeTimeout = 10 * time.Second
	dialTimeout      = 10 * time.Second
	// DefaultBypassFor is how long a host is tunneled after an app refused the certificate.
	DefaultBypassFor = 24 * time.Hour
	// MaxHeldBody bounds the request body a Gate holds back until it has checked it.
	MaxHeldBody = 4 << 20
	// maxBypasses bounds the bypass list. A bypass is kept per program, and any local account can
	// start programs from as many paths as it likes, so the list must not grow with them.
	maxBypasses = 1024
)

// Config configures a Proxy.
type Config struct {
	// Hosts lists the hosts the proxy decrypts. CONNECT to any other host is refused.
	Hosts Hosts
	// CA signs the certificates presented to apps.
	CA *ca.Authority
	// Tap observes decrypted exchanges. Nil observes nothing.
	Tap Tap
	// Identify names the program at the client end of each connection the proxy accepts, given
	// the connection's client and local addresses. Its answer reaches the Tap on every Exchange
	// and keys the bypass list, so an app that refused the certificate is tunneled while other
	// apps on the same host are still decrypted. Both Peer.UID and Peer.Executable must be set
	// for a persistent bypass to be recorded; unidentified or partially identified clients are
	// never merged into a shared bypass.
	Identify func(client, local net.Addr) Peer
	// Dial opens upstream connections. Nil dials directly and refuses loopback, unspecified
	// and link-local addresses, so the proxy cannot be used to reach services on this machine.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// UpstreamRoots verifies upstream certificates. Nil uses the system roots.
	UpstreamRoots *x509.CertPool
	// BypassFor is how long a host is tunneled after an app refused the certificate. Zero
	// means DefaultBypassFor.
	BypassFor time.Duration
	// DisableBypass prevents an unidentified client from changing how other clients
	// are handled when the platform cannot distinguish programs.
	DisableBypass bool
	// Logger receives the proxy's diagnostics. Nil discards them.
	Logger *slog.Logger
	// HeldBodyBudget bounds the request bytes held for every Gate at once, and
	// HeldBodyBudgetPerAccount those held for one account's connections. A request that would
	// take either past its bound waits up to HoldIdleTimeout for room and is otherwise answered
	// 503, never forwarded unchecked. Zero means DefaultHeldBodyBudget and
	// DefaultHeldBodyBudgetPerAccount.
	HeldBodyBudget, HeldBodyBudgetPerAccount int64
	// HoldIdleTimeout is how long the proxy waits for the next piece of a body it is holding, or
	// for room in the held-body budget to hold it, before it gives up on the request. Zero means DefaultHoldIdleTimeout.
	HoldIdleTimeout time.Duration
	// MaxConnsPerAccount bounds the connections one account has open through the proxy; a
	// CONNECT past it is refused. Zero means DefaultMaxConnsPerAccount.
	MaxConnsPerAccount int
}

// Proxy is a running forward proxy. Create it with New and run it with Serve.
type Proxy struct {
	hosts    Hosts
	ca       *ca.Authority
	tap      Tap
	identify func(client, local net.Addr) Peer
	dial     func(ctx context.Context, network, addr string) (net.Conn, error)
	log      *slog.Logger

	front         *http.Server // CONNECT, the PAC file and /healthz
	inner         *http.Server // decrypted requests
	innerLn       *chanListener
	upstream      *http.Transport
	bypass        *bypassList
	disableBypass bool
	conns         connSet
	pending       sync.Map // *tls.Conn → *connInfo, until the inner server takes the connection
	ids           atomic.Uint64

	held             *heldBudget
	holdIdle         time.Duration
	accounts         *accountConns
	heldWarn         throttle
	connsWarn        throttle
	unidentifiedWarn throttle

	addr      atomic.Value // string: the listener's address, for the PAC file
	serveOnce sync.Once
	closed    atomic.Bool
	// handlers counts the requests the front and inner servers are handling: a handshake that
	// ends in a bypass, or a relayed chat, hands the Tap its record from one, and Serve waits for
	// them so the record reaches the Tap before Serve returns and the caller closes what the Tap
	// writes to.
	handlers handlerSet
}

// handlerSet counts running handlers. Once closed, it starts none, so Wait cannot race an Add.
type handlerSet struct {
	mu     sync.Mutex
	n      int
	closed bool
	idle   chan struct{} // closed when n reaches 0 after close
}

func (h *handlerSet) start() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return false
	}
	h.n++
	return true
}

func (h *handlerSet) done() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.n--
	if h.closed && h.n == 0 && h.idle != nil {
		close(h.idle)
		h.idle = nil
	}
}

// wait stops new handlers and waits up to limit for the running ones to return.
func (h *handlerSet) wait(limit time.Duration) {
	h.mu.Lock()
	h.closed = true
	if h.n == 0 {
		h.mu.Unlock()
		return
	}
	if h.idle == nil {
		h.idle = make(chan struct{})
	}
	idle := h.idle
	h.mu.Unlock()
	select {
	case <-idle:
	case <-time.After(limit):
	}
}

// tracked runs next as a counted handler, or refuses the request once the proxy is shutting down.
func (p *Proxy) tracked(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !p.handlers.start() {
			http.Error(w, "beacon-netd: shutting down", http.StatusServiceUnavailable)
			return
		}
		defer p.handlers.done()
		next(w, r)
	}
}

// shutdownWait bounds how long Serve waits, once the proxy is closed, for handlers still running:
// closing the proxy closes their connections, so they end at once unless a Tap is slow.
const shutdownWait = 5 * time.Second

// New checks cfg and builds a Proxy.
func New(cfg Config) (*Proxy, error) {
	if cfg.CA == nil {
		return nil, errors.New("proxy: no CA")
	}
	log := cfg.Logger
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	dial := cfg.Dial
	if dial == nil {
		d := &net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second, Control: refuseLocal}
		dial = d.DialContext
	}
	bypassFor := cfg.BypassFor
	if bypassFor == 0 {
		bypassFor = DefaultBypassFor
	}
	heldTotal, heldPer := cfg.HeldBodyBudget, cfg.HeldBodyBudgetPerAccount
	if heldTotal <= 0 {
		heldTotal = DefaultHeldBodyBudget
	}
	if heldPer <= 0 {
		heldPer = DefaultHeldBodyBudgetPerAccount
	}
	holdIdle := cfg.HoldIdleTimeout
	if holdIdle <= 0 {
		holdIdle = DefaultHoldIdleTimeout
	}
	maxConns := cfg.MaxConnsPerAccount
	if maxConns <= 0 {
		maxConns = DefaultMaxConnsPerAccount
	}
	p := &Proxy{
		held:          newHeldBudget(heldTotal, heldPer),
		holdIdle:      holdIdle,
		accounts:      newAccountConns(maxConns),
		hosts:         cfg.Hosts,
		ca:            cfg.CA,
		tap:           cfg.Tap,
		identify:      cfg.Identify,
		dial:          dial,
		log:           log,
		innerLn:       newChanListener(),
		bypass:        newBypassList(bypassFor),
		disableBypass: cfg.DisableBypass,
	}
	p.upstream = &http.Transport{
		Proxy:               nil, // never through another proxy
		DialContext:         dial,
		TLSClientConfig:     &tls.Config{RootCAs: cfg.UpstreamRoots, MinVersion: tls.VersionTLS12},
		ForceAttemptHTTP2:   true,
		TLSHandshakeTimeout: handshakeTimeout,
		// Pass the app's Accept-Encoding and the server's encoding through untouched.
		DisableCompression:  true,
		MaxIdleConnsPerHost: 16,
		IdleConnTimeout:     90 * time.Second,
	}
	errLog := slog.NewLogLogger(log.Handler(), slog.LevelDebug)
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme = "https"
			pr.Out.URL.Host = connInfoFrom(pr.In.Context()).host
			pr.Out.Host = ""
		},
		Transport: &tapTransport{p: p, rt: p.upstream},
		// Forward every piece of a streamed reply the moment it arrives.
		FlushInterval: -1,
		ErrorLog:      errLog,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			p.log.Warn("upstream request failed", "host", r.Host, "path", r.URL.Path, "err", err)
			w.WriteHeader(http.StatusBadGateway)
		},
	}
	p.inner = &http.Server{
		Handler: p.tracked(func(w http.ResponseWriter, r *http.Request) {
			info := connInfoFrom(r.Context())
			if info == nil {
				http.Error(w, "beacon-netd: connection not recognized", http.StatusInternalServerError)
				return
			}
			// A request must be for the host its connection was opened for, so a
			// listed host's connection can never carry a request for another host.
			if !sameHost(r.Host, info.host) {
				http.Error(w, "beacon-netd: request is for another host", http.StatusMisdirectedRequest)
				return
			}
			// A Gate's hold sets read deadlines through the request's own connection, so a body
			// that stalls cannot hold the proxy's memory or a goroutine forever.
			r = r.WithContext(context.WithValue(r.Context(), readDeadlineKey{}, http.NewResponseController(w)))
			rp.ServeHTTP(w, r)
		}),
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			if v, ok := p.pending.LoadAndDelete(c); ok {
				return context.WithValue(ctx, connInfoKey{}, v)
			}
			return ctx
		},
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       5 * time.Minute,
		ErrorLog:          errLog,
	}
	p.front = &http.Server{
		Handler:           p.tracked(p.serveFront),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       time.Minute,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          errLog,
	}
	return p, nil
}

// Serve accepts connections on l until Close. l must listen on a loopback address: the proxy
// relays for apps on this machine only.
func (p *Proxy) Serve(l net.Listener) error {
	tcp, ok := l.Addr().(*net.TCPAddr)
	if !ok || !tcp.IP.IsLoopback() {
		return fmt.Errorf("proxy: refusing to listen on %v, which is not a loopback address", l.Addr())
	}
	if p.closed.Load() {
		return nil
	}
	p.addr.Store(l.Addr().String())
	p.serveOnce.Do(func() {
		go func() { _ = p.inner.Serve(p.innerLn) }()
	})
	err := p.front.Serve(&trackingListener{Listener: l, conns: &p.conns})
	// http.Server.Close does not wait for handlers, and a hijacked CONNECT is no longer the
	// server's at all: wait for them here, so what they hand the Tap arrives before Serve returns.
	if p.closed.Load() {
		p.handlers.wait(shutdownWait)
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// Close stops the proxy and closes every connection it holds, tunnels included.
func (p *Proxy) Close() error {
	p.closed.Store(true)
	err := p.front.Close()
	p.innerLn.Close()
	p.inner.Close()
	p.conns.closeAll()
	p.upstream.CloseIdleConnections()
	return err
}

func (p *Proxy) serveFront(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.connect(w, r)
		return
	}
	if r.URL.IsAbs() {
		http.Error(w, "beacon-netd relays HTTPS only (CONNECT)", http.StatusMethodNotAllowed)
		return
	}
	switch r.URL.Path {
	case "/proxy.pac":
		addr, _ := p.addr.Load().(string)
		w.Header().Set("Content-Type", "application/x-ns-proxy-autoconfig")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = io.WriteString(w, PAC(addr, p.hosts))
	case "/healthz":
		_, _ = io.WriteString(w, "ok\n")
	default:
		http.NotFound(w, r)
	}
}

type connInfo struct {
	host   string
	client net.Addr
	peer   Peer
}

// bypassKey names what a bypass covers: the host for one reliably identified program run by one
// account. It returns ("", false) when either the account or program could not be identified, so
// failed attribution never creates a shared bypass identity across unrelated clients.
func (i *connInfo) bypassKey() (string, bool) {
	if i.peer.UID == "" || i.peer.Executable == "" {
		return "", false
	}
	return i.host + "\x00" + i.peer.UID + "\x00" + i.peer.Executable + "\x00" + i.peer.Package, true
}

// peerOf names the program at the client end of conn, while conn is open.
func (p *Proxy) peerOf(conn net.Conn) (peer Peer) {
	if p.identify == nil {
		return Peer{}
	}
	defer func() {
		if r := recover(); r != nil {
			p.log.Error("identifying the app panicked", "panic", r)
			peer = Peer{}
		}
	}()
	return p.identify(conn.RemoteAddr(), conn.LocalAddr())
}

type connInfoKey struct{}

func connInfoFrom(ctx context.Context) *connInfo {
	v, _ := ctx.Value(connInfoKey{}).(*connInfo)
	return v
}

func (p *Proxy) connect(w http.ResponseWriter, r *http.Request) {
	host, port, err := splitTarget(r.Host)
	if err != nil {
		http.Error(w, "beacon-netd: bad CONNECT target", http.StatusBadRequest)
		return
	}
	if port != 443 || !p.hosts.Match(host) {
		p.log.Debug("refused CONNECT for an unlisted target", "target", r.Host, "client", r.RemoteAddr)
		http.Error(w, "beacon-netd: target not on the proxy's list", http.StatusForbidden)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "beacon-netd: cannot take over the connection", http.StatusInternalServerError)
		return
	}
	conn, brw, err := hj.Hijack()
	if err != nil {
		return
	}
	info := &connInfo{host: host, client: conn.RemoteAddr(), peer: p.peerOf(conn)}
	// Any account on the machine can connect, so one account's connections are bounded: each
	// holds buffers in a daemon that runs as root.
	done, ok := p.accounts.open(info.peer.UID)
	if !ok {
		if p.connsWarn.allow(time.Now(), limitWarnEvery) {
			p.log.Warn("refused a connection: the account has too many open through the proxy",
				"uid", info.peer.UID, "app", info.peer.Executable, "host", host)
		}
		_, _ = io.WriteString(conn, "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		conn.Close()
		return
	}
	if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		done()
		conn.Close()
		return
	}
	var client net.Conn = conn
	if brw.Reader.Buffered() > 0 {
		// The app sent the start of its TLS handshake without waiting for the 200.
		client = &bufferedConn{Conn: conn, r: brw.Reader}
	}
	client = &countedConn{Conn: client, done: done}
	if key, ok := info.bypassKey(); ok && p.bypass.active(key) {
		p.tunnel(client, net.JoinHostPort(host, "443"))
		return
	}
	p.intercept(client, info)
}

func (p *Proxy) intercept(client net.Conn, info *connInfo) {
	tlsConn := tls.Server(client, &tls.Config{
		NextProtos: []string{"h2", "http/1.1"},
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return p.ca.Leaf(info.host)
		},
	})
	ctx, cancel := context.WithTimeout(context.Background(), handshakeTimeout)
	err := tlsConn.HandshakeContext(ctx)
	cancel()
	if err != nil {
		client.Close()
		if !refusedCertificate(err) {
			p.log.Debug("app's TLS handshake failed", "host", info.host, "client", info.client, "err", err)
			return
		}
		if p.disableBypass {
			p.log.Warn("client refused the proxy's certificate; check browser trust policy", "host", info.host)
			return
		}
		key, ok := info.bypassKey()
		if !ok {
			if p.unidentifiedWarn.allow(time.Now(), limitWarnEvery) {
				p.log.Warn("unidentified client refused the proxy's certificate; not adding a shared bypass without account and program attribution",
					"host", info.host, "client", info.client, "uid", info.peer.UID, "app", info.peer.Executable, "err", err)
			}
			return
		}
		if p.bypass.add(key) {
			p.log.Warn("app refused the proxy's certificate; tunneling this host for it without decryption",
				"host", info.host, "client", info.client, "app", info.peer.Executable, "err", err)
			if p.tap != nil {
				p.notifyBypass(info, err)
			}
		}
		return
	}
	p.pending.Store(tlsConn, info)
	if !p.innerLn.push(tlsConn) {
		p.pending.Delete(tlsConn)
		tlsConn.Close()
	}
}

func (p *Proxy) notifyBypass(info *connInfo, err error) {
	defer func() {
		if r := recover(); r != nil {
			p.log.Error("tap panicked on a bypass", "panic", r)
		}
	}()
	p.tap.Bypassed(Bypass{Host: info.host, Client: info.client, Peer: info.peer, Err: err})
}

// certificateAlerts are the TLS alerts (RFC 8446 section 6.2) a client sends when it will not
// accept the certificate it was shown.
var certificateAlerts = map[uint64]bool{
	42: true, // bad_certificate
	43: true, // unsupported_certificate
	44: true, // certificate_revoked
	45: true, // certificate_expired
	46: true, // certificate_unknown
	48: true, // unknown_ca
	49: true, // access_denied
}

// refusedCertificate reports whether a failed handshake ended with the app sending one of the
// certificate alerts. An app that hangs up, cancels or fails the handshake for another reason is
// not counted. crypto/tls reports a received alert as a *net.OpError whose Err is its own
// unexported alert type, a uint8.
func refusedCertificate(err error) bool {
	var op *net.OpError
	if !errors.As(err, &op) || op.Op != "remote error" || op.Err == nil {
		return false
	}
	v := reflect.ValueOf(op.Err)
	if v.Type().PkgPath() != "crypto/tls" || v.Kind() != reflect.Uint8 {
		return false
	}
	return certificateAlerts[v.Uint()]
}

// tunnel copies bytes both ways between the app and addr without looking at them.
func (p *Proxy) tunnel(client net.Conn, addr string) {
	ctx, cancel := context.WithTimeout(context.Background(), dialTimeout)
	up, err := p.dial(ctx, "tcp", addr)
	cancel()
	if err != nil {
		p.log.Debug("tunnel dial failed", "target", addr, "err", err)
		client.Close()
		return
	}
	p.conns.add(up)
	defer p.conns.remove(up)
	errc := make(chan error, 2)
	pipe := func(dst, src net.Conn) {
		_, err := io.Copy(dst, src)
		if err == nil {
			closeWrite(dst) // pass the end of one direction on, keep the other open
		} else {
			dst.Close()
			src.Close()
		}
		errc <- err
	}
	go pipe(up, client)
	go pipe(client, up)
	<-errc
	<-errc
	client.Close()
	up.Close()
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
		return
	}
	c.Close()
}

// refuseLocal stops the default dialer from reaching this machine or its link.
func refuseLocal(network, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	if ip == nil || ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsMulticast() {
		return fmt.Errorf("proxy: refusing to connect to %s", address)
	}
	return nil
}

// bufferedConn reads first what the CONNECT request's reader already buffered.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

func (c *bufferedConn) CloseWrite() error {
	closeWrite(c.Conn)
	return nil
}

// bypassList remembers the hosts, each for one app or for all, whose certificate an app refused.
type bypassList struct {
	mu    sync.Mutex
	until map[string]time.Time
	ttl   time.Duration
	now   func() time.Time
}

func newBypassList(ttl time.Duration) *bypassList {
	return &bypassList{until: map[string]time.Time{}, ttl: ttl, now: time.Now}
}

func (b *bypassList) active(host string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	t, ok := b.until[host]
	if ok && b.now().After(t) {
		delete(b.until, host)
		return false
	}
	return ok
}

// add starts or extends a bypass and reports whether the host was not bypassed before. When the
// list grows past maxBypasses, expired bypasses are dropped, then the ones that expire soonest.
func (b *bypassList) add(host string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	t, ok := b.until[host]
	b.until[host] = now.Add(b.ttl)
	if !ok && len(b.until) > maxBypasses {
		for k, until := range b.until {
			if now.After(until) {
				delete(b.until, k)
			}
		}
		for len(b.until) > maxBypasses {
			soonest, at := "", time.Time{}
			for k, until := range b.until {
				if k != host && (soonest == "" || until.Before(at)) {
					soonest, at = k, until
				}
			}
			delete(b.until, soonest)
		}
	}
	return !ok || now.After(t)
}

// connSet holds every connection the proxy has open, so Close can end them all. A connection
// added after closeAll is closed at once.
type connSet struct {
	mu     sync.Mutex
	m      map[net.Conn]struct{}
	closed bool
}

func (s *connSet) add(c net.Conn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		c.Close()
		return
	}
	if s.m == nil {
		s.m = map[net.Conn]struct{}{}
	}
	s.m[c] = struct{}{}
}

func (s *connSet) remove(c net.Conn) {
	s.mu.Lock()
	delete(s.m, c)
	s.mu.Unlock()
}

func (s *connSet) closeAll() {
	s.mu.Lock()
	conns := s.m
	s.m, s.closed = nil, true
	s.mu.Unlock()
	for c := range conns {
		c.Close()
	}
}

type trackingListener struct {
	net.Listener
	conns *connSet
}

func (l *trackingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	tc := &trackedConn{Conn: c, conns: l.conns}
	l.conns.add(tc)
	return tc, nil
}

type trackedConn struct {
	net.Conn
	conns *connSet
	once  sync.Once
}

func (c *trackedConn) Close() error {
	c.once.Do(func() { c.conns.remove(c) })
	return c.Conn.Close()
}

func (c *trackedConn) CloseWrite() error {
	closeWrite(c.Conn)
	return nil
}

// chanListener hands decrypted connections to the inner HTTP server. They are passed as
// *tls.Conn, unwrapped, because that is how net/http recognizes a connection that negotiated
// HTTP/2.
type chanListener struct {
	ch   chan net.Conn
	done chan struct{}
	once sync.Once
}

func newChanListener() *chanListener {
	return &chanListener{ch: make(chan net.Conn), done: make(chan struct{})}
}

func (l *chanListener) push(c net.Conn) bool {
	select {
	case l.ch <- c:
		return true
	case <-l.done:
		return false
	}
}

func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *chanListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *chanListener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)} }
