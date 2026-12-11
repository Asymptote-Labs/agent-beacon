package e2e

import (
	"bytes"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/netproxy/proxy"
)

// gateUpstream answers every request after reading its body, and counts the bodies it received.
func gateUpstream(t *testing.T, e *env, seen *atomic.Int64, received *[]string, mu *sync.Mutex) {
	t.Helper()
	e.upstream(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen.Add(1)
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		*received = append(*received, string(b))
		mu.Unlock()
		io.WriteString(w, "answered")
	}), "chat.test")
}

// What the proxy holds for Gates is bounded per account. A request that would take an account past
// it is forwarded unchecked instead of waiting or failing, and what a finished hold took is given
// back, so the next request is checked again.
func TestHeldBodiesAreBoundedPerAccount(t *testing.T) {
	protocols(t, func(t *testing.T, h2 bool) {
		var seen atomic.Int64
		tap := &gateTap{upstreamSeen: &seen}
		e := newEnvWithConfig(t, tap, func(c *proxy.Config) {
			c.HeldBodyBudgetPerAccount = 96 << 10
		}, "chat.test")
		e.setPeer("501", "/Applications/Attacker.app")
		var mu sync.Mutex
		var received []string
		gateUpstream(t, e, &seen, &received, &mu)
		post := func(app *http.Client, body io.Reader) int {
			t.Helper()
			resp, err := app.Post("https://chat.test/held", "application/proto", body)
			if err != nil {
				t.Error(err)
				return 0
			}
			defer resp.Body.Close()
			io.Copy(io.Discard, resp.Body)
			return resp.StatusCode
		}
		checked := func() []string {
			tap.mu.Lock()
			defer tap.mu.Unlock()
			return append([]string(nil), tap.checked...)
		}

		// The first request sends 40 KiB and stalls: the hold has taken the account's 96 KiB (it
		// reserves 32 KiB ahead of what it reads), so no 32 KiB is left for another.
		pr, pw := io.Pipe()
		first := make(chan int, 1)
		go func() { first <- post(e.client(h2, e.proxyCA), pr) }()
		pw.Write(bytes.Repeat([]byte("a"), 40<<10))

		// Once the stalled hold has taken the budget, a probe is forwarded without being checked.
		second := e.client(h2, e.proxyCA)
		count := func(list []string, want string) int {
			n := 0
			for _, s := range list {
				if s == want {
					n++
				}
			}
			return n
		}
		for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
			if code := post(second, strings.NewReader("probe")); code != http.StatusOK {
				t.Fatalf("probe: %d", code)
			}
			mu.Lock()
			sent := count(received, "probe")
			mu.Unlock()
			if count(checked(), "probe") < sent {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("every probe was checked; one past the account's budget must be forwarded unchecked")
			}
		}

		// The first request finishes and is checked whole; its budget comes back.
		pw.Write([]byte("end"))
		pw.Close()
		if code := <-first; code != http.StatusOK {
			t.Fatalf("held request: %d", code)
		}
		want := strings.Repeat("a", 40<<10) + "end"
		found := false
		for _, c := range checked() {
			if c == want {
				found = true
			}
		}
		if !found {
			t.Fatal("the held request was not checked whole")
		}
		if code := post(second, strings.NewReader("after")); code != http.StatusOK {
			t.Fatalf("after: %d", code)
		}
		found = false
		for _, c := range checked() {
			if c == "after" {
				found = true
			}
		}
		if !found {
			t.Fatal("a request after the held one finished was not checked: its budget was not given back")
		}
	})
}

// A held body that stops arriving ends its request instead of holding the proxy's memory and a
// goroutine for as long as the app keeps the connection open.
func TestAStalledHeldBodyEndsItsRequest(t *testing.T) {
	protocols(t, func(t *testing.T, h2 bool) {
		var seen atomic.Int64
		tap := &gateTap{upstreamSeen: &seen}
		e := newEnvWithConfig(t, tap, func(c *proxy.Config) {
			c.HoldIdleTimeout = 200 * time.Millisecond
		}, "chat.test")
		var mu sync.Mutex
		var received []string
		gateUpstream(t, e, &seen, &received, &mu)

		pr, pw := io.Pipe()
		defer pw.Close()
		done := make(chan error, 1)
		go func() {
			resp, err := e.client(h2, e.proxyCA).Post("https://chat.test/held", "application/proto", pr)
			if err == nil {
				io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					err = io.ErrUnexpectedEOF // stands for "answered", which must not happen
				}
			}
			done <- err
		}()
		pw.Write([]byte("abc"))
		select {
		case err := <-done:
			if err == io.ErrUnexpectedEOF {
				t.Fatal("a stalled held request was answered")
			}
		case <-time.After(10 * time.Second):
			t.Fatal("a stalled held request was still open after 10s")
		}
		if n := seen.Load(); n != 0 {
			t.Errorf("upstream saw %d requests; the stalled one must not reach it", n)
		}
		tap.mu.Lock()
		defer tap.mu.Unlock()
		if len(tap.checked) != 0 {
			t.Errorf("gate checked %q; a body that never ended must not be checked", tap.checked)
		}
	})
}

// One account's open connections through the proxy are bounded, and closing one frees its place.
// Another account is not affected.
func TestConnectionsAreBoundedPerAccount(t *testing.T) {
	e := newEnvWithConfig(t, &recordTap{}, func(c *proxy.Config) {
		c.MaxConnsPerAccount = 2
	}, "chat.test")
	e.setPeer("501", "/usr/bin/attacker")
	a, code := e.connect("chat.test:443")
	if code != http.StatusOK {
		t.Fatalf("first: %d", code)
	}
	if _, code := e.connect("chat.test:443"); code != http.StatusOK {
		t.Fatalf("second: %d", code)
	}
	if _, code := e.connect("chat.test:443"); code != http.StatusServiceUnavailable {
		t.Fatalf("third connection of the same account: %d, want 503", code)
	}
	e.setPeer("502", "/usr/bin/victim")
	if _, code := e.connect("chat.test:443"); code != http.StatusOK {
		t.Fatalf("another account's connection: %d", code)
	}
	e.setPeer("501", "/usr/bin/attacker")
	a.Close()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		c, code := e.connect("chat.test:443")
		if code == http.StatusOK {
			c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("closing a connection did not free its place: %d", code)
		}
	}
}
