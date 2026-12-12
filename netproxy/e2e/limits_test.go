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
// it waits for room and is otherwise refused with 503: it never reaches the host unchecked. What a
// finished hold took is given back, so a request waiting for it is then checked and forwarded.
func TestHeldBodiesAreBoundedPerAccount(t *testing.T) {
	protocols(t, func(t *testing.T, h2 bool) {
		var seen atomic.Int64
		tap := &gateTap{upstreamSeen: &seen}
		e := newEnvWithConfig(t, tap, func(c *proxy.Config) {
			c.HeldBodyBudgetPerAccount = 96 << 10
			c.HoldIdleTimeout = time.Second
		}, "chat.test")
		e.setPeer("501", "/Applications/Attacker.app")
		var mu sync.Mutex
		var received []string
		gateUpstream(t, e, &seen, &received, &mu)
		post := func(app *http.Client, body io.Reader) (int, http.Header) {
			t.Helper()
			resp, err := app.Post("https://chat.test/held", "application/proto", body)
			if err != nil {
				t.Error(err)
				return 0, nil
			}
			defer resp.Body.Close()
			io.Copy(io.Discard, resp.Body)
			return resp.StatusCode, resp.Header
		}
		has := func(list func() []string, want string) bool {
			for _, s := range list() {
				if s == want {
					return true
				}
			}
			return false
		}
		checked := func() []string {
			tap.mu.Lock()
			defer tap.mu.Unlock()
			return append([]string(nil), tap.checked...)
		}
		upstream := func() []string {
			mu.Lock()
			defer mu.Unlock()
			return append([]string(nil), received...)
		}

		// The first request sends 40 KiB and stalls, sending a little more now and then so the
		// hold's idle timeout does not end it: it declares no length, so its hold reserved all
		// the account's 96 KiB before reading any of it, and nothing is left for another.
		pr, pw := io.Pipe()
		first := make(chan int, 1)
		go func() { code, _ := post(e.client(h2, e.proxyCA), pr); first <- code }()
		pw.Write(bytes.Repeat([]byte("a"), 40<<10))
		stop := make(chan struct{})
		trickled := make(chan struct{})
		go func() {
			defer close(trickled)
			for {
				select {
				case <-stop:
					return
				case <-time.After(200 * time.Millisecond):
					pw.Write([]byte("b"))
				}
			}
		}()

		// A request past the budget waits for room, then is refused without reaching the host.
		second := e.client(h2, e.proxyCA)
		for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
			code, header := post(second, strings.NewReader("probe"))
			if code == http.StatusServiceUnavailable {
				if header.Get("Retry-After") == "" {
					t.Error("a refused request carries no Retry-After")
				}
				break
			}
			if code != http.StatusOK {
				t.Fatalf("probe: %d", code)
			}
			if time.Now().After(deadline) {
				t.Fatal("no probe was refused; one past the account's budget must be")
			}
		}
		for _, s := range upstream() {
			if s == "probe" && !has(checked, "probe") {
				t.Fatal("a probe reached the host without being checked")
			}
		}

		// A request waiting for room gets it when the held request finishes, and is checked. Only
		// HTTP/1 waits: an HTTP/2 request is answered at once (TestWaitingHoldDoesNotStallItsConnection),
		// so it is sent once the room is back.
		waiting := make(chan int, 1)
		if h2 {
			close(stop)
			<-trickled
			pw.Write([]byte("end"))
			pw.Close()
			if code := <-first; code != http.StatusOK {
				t.Fatalf("held request: %d", code)
			}
			code, _ := post(second, strings.NewReader("waited"))
			waiting <- code
		}
		if !h2 {
			go func() { code, _ := post(second, strings.NewReader("waited")); waiting <- code }()
			time.Sleep(200 * time.Millisecond)
			close(stop)
			<-trickled
			pw.Write([]byte("end"))
			pw.Close()
			if code := <-first; code != http.StatusOK {
				t.Fatalf("held request: %d", code)
			}
		}
		if code := <-waiting; code != http.StatusOK {
			t.Fatalf("a request waiting for room: %d, want 200 once the held request gave it back", code)
		}
		if !has(checked, "waited") {
			t.Fatal("a request that waited for room was not checked")
		}
		var whole bool
		for _, c := range checked() {
			if strings.HasPrefix(c, strings.Repeat("a", 40<<10)) && strings.HasSuffix(c, "end") {
				whole = true
			}
		}
		if !whole {
			t.Fatal("the held request was not checked whole")
		}
		if code, _ := post(second, strings.NewReader("after")); code != http.StatusOK {
			t.Fatalf("after: %d", code)
		}
		if !has(checked, "after") {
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

// Large requests one account sends at once, each of which fits the account's budget alone but not
// all together, go through one after another. A hold reserves what it will read before reading any
// of it, so a request waiting for room keeps none: holds that had each taken part of the budget
// once waited on one another until all of them timed out and were refused.
func TestConcurrentLargeHoldsTakeTurns(t *testing.T) {
	protocols(t, func(t *testing.T, h2 bool) {
		var seen atomic.Int64
		tap := &gateTap{upstreamSeen: &seen}
		const size = 200 << 10
		e := newEnvWithConfig(t, tap, func(c *proxy.Config) {
			c.HeldBodyBudgetPerAccount = 300 << 10 // one 200 KiB body at a time, not two
			c.HoldIdleTimeout = 3 * time.Second
		}, "chat.test")
		e.setPeer("501", "/Applications/Uploader.app")
		var mu sync.Mutex
		var received []string
		gateUpstream(t, e, &seen, &received, &mu)

		const n = 4
		app := e.client(h2, e.proxyCA)
		codes := make(chan int, n)
		writers := make([]*io.PipeWriter, n)
		for i := range n {
			pr, pw := io.Pipe()
			writers[i] = pw
			req, err := http.NewRequest(http.MethodPost, "https://chat.test/held", pr)
			if err != nil {
				t.Fatal(err)
			}
			req.ContentLength = size
			go func() {
				resp, err := app.Do(req)
				if err != nil {
					t.Error(err)
					codes <- 0
					return
				}
				io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				codes <- resp.StatusCode
			}()
		}
		// Every body arrives in two halves, the second only once all first halves were offered,
		// so the requests are held at the same time.
		var halves sync.WaitGroup
		for _, pw := range writers {
			halves.Add(1)
			go func() {
				defer halves.Done()
				pw.Write(bytes.Repeat([]byte("x"), size/2))
			}()
		}
		time.Sleep(200 * time.Millisecond)
		for _, pw := range writers {
			go func() {
				pw.Write(bytes.Repeat([]byte("y"), size/2))
				pw.Close()
			}()
		}
		start := time.Now()
		ok := 0
		for range n {
			switch code := <-codes; {
			case code == http.StatusOK:
				ok++
			case h2 && code == http.StatusServiceUnavailable:
				// HTTP/2 requests share a connection window and never wait: one with no room is
				// answered for the app to retry.
			default:
				t.Fatalf("a large request got %d", code)
			}
		}
		halves.Wait()
		if took := time.Since(start); took > 2*time.Second {
			t.Errorf("the requests took %v: they waited on one another rather than taking turns", took)
		}
		if !h2 && ok != n || ok == 0 {
			t.Errorf("%d of %d requests went through", ok, n)
		}
	})
}

// TestWaitingHoldDoesNotStallItsConnection: an HTTP/2 request with no room in the budget is not
// left unread on a connection other holds are reading on, where its body would use up the
// connection's receive window and stall them until they timed out.
func TestWaitingHoldDoesNotStallItsConnection(t *testing.T) {
	var seen atomic.Int64
	tap := &gateTap{upstreamSeen: &seen}
	const size = 3 << 20
	e := newEnvWithConfig(t, tap, func(c *proxy.Config) {
		c.HeldBodyBudgetPerAccount = size + 1 // one of these bodies at a time
		c.HoldIdleTimeout = 3 * time.Second
	}, "chat.test")
	e.setPeer("501", "/Applications/Uploader.app")
	var mu sync.Mutex
	var received []string
	gateUpstream(t, e, &seen, &received, &mu)
	app := e.client(true, e.proxyCA)

	send := func(pr *io.PipeReader, codes chan<- int) {
		req, err := http.NewRequest(http.MethodPost, "https://chat.test/held", pr)
		if err != nil {
			t.Error(err)
			codes <- 0
			return
		}
		req.ContentLength = size
		resp, err := app.Do(req)
		if err != nil {
			t.Error(err)
			codes <- 0
			return
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		codes <- resp.StatusCode
	}
	firstR, firstW := io.Pipe()
	first := make(chan int, 1)
	go send(firstR, first)
	firstW.Write(bytes.Repeat([]byte("x"), 64<<10)) // the first hold has its room and is reading

	secondR, secondW := io.Pipe()
	second := make(chan int, 1)
	go send(secondR, second)
	go func() {
		secondW.Write(bytes.Repeat([]byte("y"), size))
		secondW.Close()
	}()
	select {
	case code := <-second:
		if code != http.StatusServiceUnavailable {
			t.Fatalf("the request with no room got %d, want 503", code)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the request with no room was left waiting on the connection")
	}
	firstW.Write(bytes.Repeat([]byte("x"), size-64<<10))
	firstW.Close()
	if code := <-first; code != http.StatusOK {
		t.Fatalf("the first hold got %d, want it to finish", code)
	}
}
