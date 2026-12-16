package e2e

import (
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

// beacon-netd terminates an app's TLS and opens its own to the upstream, so the key exchange the
// app and the service would have agreed on is replaced by two the proxy chooses. Apps (Chromium,
// Electron, Go) and the chat services offer hybrid post-quantum key exchange, and traffic
// recorded today can be decrypted later by whoever breaks the classical half alone. These tests
// hold both legs to X25519MLKEM768, so a change that narrows either tls.Config (CurvePreferences,
// a MaxVersion below TLS 1.3, a godebug of tlsmlkem=0) fails here instead of silently downgrading
// every decrypted conversation.

func TestBothLegsNegotiateHybridPostQuantumKeyExchange(t *testing.T) {
	protocols(t, func(t *testing.T, h2 bool) {
		e := newEnv(t, "chat.test")
		upstreamCurve := make(chan tls.CurveID, 1)
		e.upstream(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			upstreamCurve <- r.TLS.CurveID
			fmt.Fprint(w, "ok")
		}), "chat.test")

		resp, err := e.client(h2, e.proxyCA).Get("https://chat.test/api/send")
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()

		if got := resp.TLS.CurveID; got != tls.X25519MLKEM768 {
			t.Errorf("app to proxy negotiated %v, want %v", got, tls.X25519MLKEM768)
		}
		select {
		case got := <-upstreamCurve:
			if got != tls.X25519MLKEM768 {
				t.Errorf("proxy to upstream negotiated %v, want %v", got, tls.X25519MLKEM768)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("upstream never saw the request")
		}
	})
}

// A peer that offers only classical groups is still served: the proxy prefers hybrid key exchange
// and never requires it, since the apps and services decide what they support.
func TestClassicalOnlyPeersStillConnect(t *testing.T) {
	classical := []tls.CurveID{tls.X25519, tls.CurveP256}

	e := newEnv(t, "chat.test")
	upstreamCurve := make(chan tls.CurveID, 1)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCurve <- r.TLS.CurveID
		fmt.Fprint(w, "ok")
	}))
	srv.TLS = &tls.Config{
		CurvePreferences: classical,
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			return e.upCA.Leaf(hello.ServerName)
		},
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	e.route("chat.test", srv.Listener.Addr().String())

	tr := &http.Transport{
		Proxy:           http.ProxyURL(&url.URL{Scheme: "http", Host: e.proxyAddr}),
		TLSClientConfig: &tls.Config{RootCAs: pool(e.proxyCA), CurvePreferences: classical},
	}
	t.Cleanup(tr.CloseIdleConnections)
	resp, err := (&http.Client{Transport: tr, Timeout: 30 * time.Second}).Get("https://chat.test/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "ok" {
		t.Fatalf("status %d, body %q", resp.StatusCode, body)
	}
	if got := resp.TLS.CurveID; got != tls.X25519 {
		t.Errorf("classical app negotiated %v with the proxy, want %v", got, tls.X25519)
	}
	if got := <-upstreamCurve; got != tls.X25519 {
		t.Errorf("proxy negotiated %v with a classical upstream, want %v", got, tls.X25519)
	}
}
