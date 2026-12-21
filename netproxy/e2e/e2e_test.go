package e2e

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/netproxy/proxy"
)

func protocols(t *testing.T, fn func(t *testing.T, h2 bool)) {
	t.Run("http1", func(t *testing.T) { fn(t, false) })
	t.Run("http2", func(t *testing.T) { fn(t, true) })
}

func TestDecryptsListedHostAndRelaysUnchanged(t *testing.T) {
	protocols(t, func(t *testing.T, h2 bool) {
		e := newEnv(t, "chat.test")
		e.upstream(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			w.Header().Set("X-Upstream-Host", r.Host)
			w.Header().Set("X-Upstream-Agent", r.Header.Get("User-Agent"))
			fmt.Fprintf(w, "%s %s %s", r.Method, r.URL.RequestURI(), body)
		}), "chat.test")

		req, _ := http.NewRequest(http.MethodPost, "https://chat.test/api/send?x=1", strings.NewReader("hello upstream"))
		req.Header.Set("User-Agent", "TestApp/1.0")
		resp, err := e.client(h2, e.proxyCA).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()

		if got, want := string(body), "POST /api/send?x=1 hello upstream"; got != want {
			t.Fatalf("body %q, want %q", got, want)
		}
		if issuer := resp.TLS.PeerCertificates[0].Issuer.CommonName; issuer != e.proxyCA.Certificate().Subject.CommonName {
			t.Fatalf("app saw a certificate issued by %q, not the proxy's CA", issuer)
		}
		if h2 && resp.ProtoMajor != 2 {
			t.Fatalf("app spoke %s to the proxy, want HTTP/2", resp.Proto)
		}
		if got := resp.Header.Get("X-Upstream-Host"); got != "chat.test" {
			t.Fatalf("upstream saw Host %q", got)
		}
		if got := resp.Header.Get("X-Upstream-Agent"); got != "TestApp/1.0" {
			t.Fatalf("upstream saw User-Agent %q, want the app's own", got)
		}

		f := e.tap.closedFlows(t, 1)[0]
		if f.x.Host != "chat.test" || f.x.Request.URL.Path != "/api/send" || f.x.Request.Method != http.MethodPost {
			t.Fatalf("tap saw %s %s on %s", f.x.Request.Method, f.x.Request.URL.Path, f.x.Host)
		}
		if f.x.Client == nil || !strings.HasPrefix(f.x.Client.String(), "127.0.0.1:") {
			t.Fatalf("tap's client address %v", f.x.Client)
		}
		if f.status != 200 || f.reqBody.String() != "hello upstream" || f.respBody.String() != string(body) || f.err != nil {
			t.Fatalf("tap saw status %d, request %q, response %q, err %v", f.status, f.reqBody.String(), f.respBody.String(), f.err)
		}
	})
}

// Each server-sent event must reach the app before the server sends the next one: the server
// waits for the app to acknowledge every event, so a proxy that buffers stalls the stream.
func TestStreamsEachEventBeforeTheNextIsSent(t *testing.T) {
	protocols(t, func(t *testing.T, h2 bool) {
		e := newEnv(t, "chat.test")
		const events = 5
		acks := make(chan int)
		e.upstream(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			for i := range events {
				fmt.Fprintf(w, "data: %d\n\n", i)
				w.(http.Flusher).Flush()
				select {
				case got := <-acks:
					if got != i {
						t.Errorf("ack %d for event %d", got, i)
						return
					}
				case <-time.After(5 * time.Second):
					t.Errorf("event %d never reached the app", i)
					return
				}
			}
		}), "chat.test")

		resp, err := e.client(h2, e.proxyCA).Get("https://chat.test/stream")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		br := bufio.NewReader(resp.Body)
		for i := range events {
			line, err := br.ReadString('\n')
			if err != nil {
				t.Fatalf("event %d: %v", i, err)
			}
			if line != fmt.Sprintf("data: %d\n", i) {
				t.Fatalf("event %d: %q", i, line)
			}
			_, _ = br.ReadString('\n')
			acks <- i
		}
		f := e.tap.closedFlows(t, 1)[0]
		if f.chunks < events {
			t.Fatalf("tap saw %d body pieces, want one per event at least", f.chunks)
		}
	})
}

func TestRefusesTargetsNotOnTheList(t *testing.T) {
	e := newEnv(t, "chat.test", ".granola.test")
	for target, want := range map[string]int{
		"other.test:443":          http.StatusForbidden,
		"chat.test:8443":          http.StatusForbidden,
		"127.0.0.1:443":           http.StatusForbidden,
		"notchat.test:443":        http.StatusForbidden,
		"granola.test.evil.x:443": http.StatusForbidden,
		"chat.test":               http.StatusBadRequest,
	} {
		if _, got := e.connect(target); got != want {
			t.Errorf("CONNECT %s answered %d, want %d", target, got, want)
		}
	}
	if n := e.tap.count(); n != 0 {
		t.Fatalf("tap saw %d exchanges", n)
	}
}

func TestMisdirectedRequestIsRefused(t *testing.T) {
	e := newEnv(t, "chat.test")
	reached := atomic.Bool{}
	e.upstream(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached.Store(true) }), "chat.test")
	req, _ := http.NewRequest(http.MethodGet, "https://chat.test/", nil)
	req.Host = "other.test"
	resp, err := e.client(false, e.proxyCA).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMisdirectedRequest || reached.Load() {
		t.Fatalf("status %d, upstream reached %v", resp.StatusCode, reached.Load())
	}
}

// An app that does not accept the proxy's certificate (it pins the vendor's, or does not trust
// the CA yet) fails once; after that the host is tunneled and the app reaches the real server.
func TestAppThatRefusesTheCertificateIsTunneledAfterwards(t *testing.T) {
	e := newEnv(t, "pinned.test")
	const pinner = "/Applications/Pinner.app/Contents/MacOS/Pinner"
	e.setApp(pinner)
	e.upstream(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "real server")
	}), "pinned.test")
	app := e.client(true, e.upCA) // trusts the real server's CA only

	_, err := app.Get("https://pinned.test/")
	var unknown x509UnknownAuthority
	if err == nil || !errors.As(err, &unknown) {
		t.Fatalf("first request: %v, want an unknown-authority failure", err)
	}
	e.tap.waitBypasses(t, 1)
	resp, err := app.Get("https://pinned.test/")
	if err != nil {
		t.Fatalf("retry: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "real server" {
		t.Fatalf("retry body %q", body)
	}
	if issuer := resp.TLS.PeerCertificates[0].Issuer.CommonName; issuer != e.upCA.Certificate().Subject.CommonName {
		t.Fatalf("retry saw a certificate issued by %q, want the real server's", issuer)
	}
	if got := e.tap.bypasses(); len(got) != 1 || got[0] != "pinned.test:501:"+pinner {
		t.Fatalf("bypasses reported: %v", got)
	}
	if n := e.tap.count(); n != 0 {
		t.Fatalf("tap saw %d exchanges of a tunneled host", n)
	}
}

// A bypass covers the app that refused the certificate. Another app on the same host is still
// decrypted, and the tap is told which app each exchange came from.
func TestBypassCoversOnlyTheAppThatRefused(t *testing.T) {
	e := newEnv(t, "pinned.test")
	e.upstream(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "real server")
	}), "pinned.test")
	const pinner, trusting = "/Applications/Pinner.app/Contents/MacOS/Pinner", "/Applications/Trusting.app/Contents/MacOS/Trusting"

	e.setApp(pinner)
	refusing := e.client(true, e.upCA)
	if _, err := refusing.Get("https://pinned.test/"); err == nil {
		t.Fatal("the pinning app accepted the proxy's certificate")
	}
	e.tap.waitBypasses(t, 1)
	if got := e.tap.bypasses(); len(got) != 1 || got[0] != "pinned.test:501:"+pinner {
		t.Fatalf("bypasses reported: %v", got)
	}

	// The same app run by another account on the Mac is still read.
	e.setPeer("502", pinner)
	resp, err := e.client(true, e.proxyCA).Get("https://pinned.test/")
	if err != nil {
		t.Fatalf("another account's run of the app: %v", err)
	}
	resp.Body.Close()
	if issuer := resp.TLS.PeerCertificates[0].Issuer.CommonName; issuer != e.proxyCA.Certificate().Subject.CommonName {
		t.Fatalf("another account's run of the app saw %q; one account's bypass must not cover it", issuer)
	}

	e.setApp(trusting)
	resp, err = e.client(true, e.proxyCA).Get("https://pinned.test/")
	if err != nil {
		t.Fatalf("the other app: %v", err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if issuer := resp.TLS.PeerCertificates[0].Issuer.CommonName; issuer != e.proxyCA.Certificate().Subject.CommonName {
		t.Fatalf("the other app saw a certificate issued by %q, want the proxy's", issuer)
	}
	flows := e.tap.closedFlows(t, 2)
	if got := flows[1].x.Peer.Executable; got != trusting {
		t.Fatalf("exchange came from %q, want %q", got, trusting)
	}

	e.setApp(pinner)
	resp, err = refusing.Get("https://pinned.test/")
	if err != nil {
		t.Fatalf("the pinning app's retry: %v", err)
	}
	resp.Body.Close()
	if issuer := resp.TLS.PeerCertificates[0].Issuer.CommonName; issuer != e.upCA.Certificate().Subject.CommonName {
		t.Fatalf("the pinning app's retry saw %q, want the real server's certificate", issuer)
	}
}

// Regression test for NP-04: failed or partial peer attribution (empty peer, missing UID, missing
// executable, nil Identify, or panicking Identify) must never create a shared TLS bypass that
// suppresses decryption for other clients.
func TestUnidentifiedPeerRefusalDoesNotBypassOtherClients(t *testing.T) {
	cases := []struct {
		name     string
		identify func(net.Addr, net.Addr) proxy.Peer
	}{
		{"empty peer", func(net.Addr, net.Addr) proxy.Peer { return proxy.Peer{} }},
		{"uid without executable", func(net.Addr, net.Addr) proxy.Peer { return proxy.Peer{UID: "501"} }},
		{"executable without uid", func(net.Addr, net.Addr) proxy.Peer {
			return proxy.Peer{Executable: "/Applications/Pinner.app/Contents/MacOS/Pinner"}
		}},
		{"nil identify", nil},
		{"panicking identify", func(net.Addr, net.Addr) proxy.Peer { panic("lookup failed") }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tap := &recordTap{}
			e := newEnvWithConfig(t, tap, func(cfg *proxy.Config) {
				cfg.Identify = tc.identify
			}, "chat.test")
			e.upstream(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				io.WriteString(w, "secret reply")
			}), "chat.test")

			// First client refuses the proxy's certificate (unknown_ca).
			refusing := e.client(true, e.upCA)
			if _, err := refusing.Get("https://chat.test/"); err == nil {
				t.Fatal("refusing client unexpectedly trusted proxy CA")
			}

			// Second client trusting the proxy's CA under the same unidentified condition must
			// still be decrypted and observed by the tap, never tunneled directly upstream.
			trusting := e.client(true, e.proxyCA)
			resp, err := trusting.Get("https://chat.test/hello")
			if err != nil {
				t.Fatalf("trusting client failed (was it bypassed?): %v", err)
			}
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if string(body) != "secret reply" {
				t.Fatalf("body = %q", body)
			}
			if issuer := resp.TLS.PeerCertificates[0].Issuer.CommonName; issuer != e.proxyCA.Certificate().Subject.CommonName {
				t.Fatalf("trusting client saw %q, want proxy CA (cross-client bypass occurred)", issuer)
			}
			if got := tap.bypasses(); len(got) != 0 {
				t.Fatalf("unidentified peer recorded bypasses: %v", got)
			}
			flows := tap.closedFlows(t, 1)
			if flows[0].x.Request.URL.Path != "/hello" {
				t.Fatalf("tap observed path %q, want /hello", flows[0].x.Request.URL.Path)
			}
		})
	}
}

// A tunnel carries arbitrary bytes both ways, unchanged, and passes on the end of each direction
// separately.
func TestTunnelIsByteForByteWithHalfClose(t *testing.T) {
	e := newEnv(t, "pinned.test")
	e.setApp("/Applications/Pinner.app/Contents/MacOS/Pinner")
	echo := echoServer(t)
	e.route("pinned.test", echo)
	refuseCertificate(t, e, "pinned.test")

	c, status := e.connect("pinned.test:443")
	if status != http.StatusOK {
		t.Fatalf("CONNECT answered %d", status)
	}
	sent := make([]byte, 1<<20)
	rand.Read(sent)
	go func() {
		c.Write(sent)
		c.(*net.TCPConn).CloseWrite()
	}()
	got, err := io.ReadAll(c)
	if err != nil {
		t.Fatal(err)
	}
	if want := append(append([]byte(nil), sent...), []byte("end")...); !bytes.Equal(got, want) {
		t.Fatalf("tunnel returned %d bytes, want %d echoed plus the server's reply to the end", len(got), len(want))
	}
}

// echoServer echoes what it reads and answers the end of its input with "end".
func echoServer(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				io.Copy(c, c)
				io.WriteString(c, "end")
			}()
		}
	}()
	return l.Addr().String()
}

// refuseCertificate makes a TLS client refuse the proxy's certificate for host, which bypasses it.
func refuseCertificate(t *testing.T, e *env, host string) {
	t.Helper()
	c, status := e.connect(host + ":443")
	if status != http.StatusOK {
		t.Fatalf("CONNECT answered %d", status)
	}
	tc := tls.Client(c, &tls.Config{ServerName: host, RootCAs: pool(e.upCA)})
	if err := tc.Handshake(); err == nil {
		t.Fatal("handshake with an untrusted certificate succeeded")
	}
	deadline := time.Now().Add(5 * time.Second)
	for len(e.tap.bypasses()) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("proxy never bypassed the host")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestLargeUploadStreamsWithBoundedMemory(t *testing.T) {
	e := newEnv(t, "chat.test")
	e.upstream(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, _ := io.Copy(io.Discard, r.Body)
		fmt.Fprint(w, n)
	}), "chat.test")

	const size = 96 << 20
	runtime.GC()
	var base runtime.MemStats
	runtime.ReadMemStats(&base)
	var peak atomic.Uint64
	stop := make(chan struct{})
	sampled := make(chan struct{})
	go func() {
		defer close(sampled)
		var m runtime.MemStats
		for {
			select {
			case <-stop:
				return
			case <-time.After(5 * time.Millisecond):
			}
			runtime.ReadMemStats(&m)
			if m.HeapInuse > peak.Load() {
				peak.Store(m.HeapInuse)
			}
		}
	}()
	resp, err := e.client(true, e.proxyCA).Post("https://chat.test/upload", "application/octet-stream", io.LimitReader(zeros{}, size))
	close(stop)
	<-sampled
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != strconv.Itoa(size) {
		t.Fatalf("upstream received %s bytes, want %d", body, size)
	}
	if grew := int64(peak.Load()) - int64(base.HeapInuse); grew > 32<<20 {
		t.Fatalf("heap grew by %d MiB while relaying %d MiB", grew>>20, size>>20)
	}
	if f := e.tap.closedFlows(t, 1)[0]; f.reqLen != size {
		t.Fatalf("tap saw %d request bytes", f.reqLen)
	}
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

func TestATapThatPanicsDoesNotBreakTheRelay(t *testing.T) {
	e := newEnvWithTap(t, panicTap{}, "chat.test")
	e.upstream(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, strings.Repeat("x", 100000))
	}), "chat.test")
	resp, err := e.client(true, e.proxyCA).Get("https://chat.test/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if len(body) != 100000 {
		t.Fatalf("app received %d bytes", len(body))
	}
}

type panicTap struct{}

func (panicTap) Open(*proxy.Exchange) proxy.Flow { return panicFlow{} }
func (panicTap) Bypassed(proxy.Bypass)           {}

type panicFlow struct{}

func (panicFlow) RequestBody([]byte)      {}
func (panicFlow) Response(*http.Response) {}
func (panicFlow) ResponseBody([]byte)     { panic("tap bug") }
func (panicFlow) Message(proxy.WSMessage) {}
func (panicFlow) Close(error)             {}

// When the proxy stops, its port refuses connections at once, which is what makes an app whose
// PAC answer is "PROXY …; DIRECT" go direct instead of failing; connections it held are closed.
func TestStoppedProxyRefusesAtOnceAndDropsItsConnections(t *testing.T) {
	e := newEnv(t, "chat.test")
	e.setApp("/Applications/Pinner.app/Contents/MacOS/Pinner")
	echo := echoServer(t)
	e.route("chat.test", echo)
	refuseCertificate(t, e, "chat.test")
	tunnel, _ := e.connect("chat.test:443")

	e.p.Close()

	start := time.Now()
	if c, err := net.DialTimeout("tcp", e.proxyAddr, 2*time.Second); err == nil {
		c.Close()
		t.Fatal("stopped proxy still accepts connections")
	}
	if waited := time.Since(start); waited > time.Second {
		t.Fatalf("dialing the stopped proxy took %v; an app would wait that long before going direct", waited)
	}
	tunnel.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := tunnel.Read(make([]byte, 1)); err == nil || isTimeout(err) {
		t.Fatalf("open tunnel not closed by Close: %v", err)
	}
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func TestServesPACAndHealth(t *testing.T) {
	e := newEnv(t, "chat.test", ".granola.test")
	resp, err := http.Get("http://" + e.proxyAddr + "/proxy.pac")
	if err != nil {
		t.Fatal(err)
	}
	pac, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if ct := resp.Header.Get("Content-Type"); ct != "application/x-ns-proxy-autoconfig" {
		t.Fatalf("PAC content type %q", ct)
	}
	if !strings.Contains(string(pac), "PROXY "+e.proxyAddr+"; DIRECT") {
		t.Fatalf("PAC does not name the proxy's address:\n%s", pac)
	}
	resp, err = http.Get("http://" + e.proxyAddr + "/healthz")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("healthz: %v %v", resp, err)
	}
	resp.Body.Close()
}
