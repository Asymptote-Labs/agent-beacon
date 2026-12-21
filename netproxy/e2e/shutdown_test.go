package e2e

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/netproxy/ca"
	"github.com/asymptote-labs/agent-beacon/netproxy/proxy"
)

// blockingTap holds a bypass report until the test releases it, as a Tap writing to a slow disk
// would.
type blockingTap struct {
	entered, release chan struct{}
	reported         chan proxy.Bypass
}

func (b *blockingTap) Open(*proxy.Exchange) proxy.Flow { return nil }

func (b *blockingTap) Bypassed(by proxy.Bypass) {
	close(b.entered)
	<-b.release
	b.reported <- by
}

// Serve returns only once the handlers still running when the proxy closed have handed the Tap
// their records: the daemon closes its event writer when Serve returns, and a bypass reported
// after that was dropped, so the runtime log missed it.
func TestServeWaitsForHandlersOnClose(t *testing.T) {
	hosts, err := proxy.ParseHosts([]string{"pinned.test"})
	if err != nil {
		t.Fatal(err)
	}
	authority, err := ca.New("Beacon Test Proxy CA", time.Hour, hosts.Domains())
	if err != nil {
		t.Fatal(err)
	}
	tap := &blockingTap{entered: make(chan struct{}), release: make(chan struct{}), reported: make(chan proxy.Bypass, 1)}
	p, err := proxy.New(proxy.Config{
		Hosts: hosts,
		CA:    authority,
		Tap:   tap,
		Identify: func(net.Addr, net.Addr) proxy.Peer {
			return proxy.Peer{UID: "501", Executable: "/Applications/Pinner.app/Contents/MacOS/Pinner"}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	served := make(chan error, 1)
	go func() { served <- p.Serve(l) }()

	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write([]byte("CONNECT pinned.test:443 HTTP/1.1\r\nHost: pinned.test:443\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len("HTTP/1.1 200 Connection Established\r\n\r\n"))
	if _, err := c.Read(buf); err != nil {
		t.Fatal(err)
	}
	tc := tls.Client(c, &tls.Config{ServerName: "pinned.test", RootCAs: x509.NewCertPool()})
	if err := tc.Handshake(); err == nil {
		t.Fatal("a client that trusts nothing accepted the proxy's certificate")
	}
	select {
	case <-tap.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the bypass never reached the tap")
	}

	p.Close()
	select {
	case err := <-served:
		t.Fatalf("Serve returned (%v) while a handler was still reporting to the tap", err)
	case <-time.After(200 * time.Millisecond):
	}
	close(tap.release)
	select {
	case err := <-served:
		if err != nil {
			t.Fatalf("Serve: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return once the handler finished")
	}
	select {
	case b := <-tap.reported:
		if b.Host != "pinned.test" {
			t.Fatalf("bypass for %q", b.Host)
		}
	default:
		t.Fatal("the bypass was not reported before Serve returned")
	}
}
