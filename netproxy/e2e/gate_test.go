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

// gateTap holds back requests for /held and refuses any whose body is "deny me".
type gateTap struct {
	upstreamSeen *atomic.Int64 // requests the upstream has received

	mu      sync.Mutex
	checked []string
	seenAt  []int64 // upstreamSeen when each body was checked
	sent    []string
}

func (g *gateTap) Open(x *proxy.Exchange) proxy.Flow {
	if x.Request.URL.Path != "/held" {
		return nil
	}
	return &gateFlow{t: g}
}

func (g *gateTap) Bypassed(proxy.Bypass) {}

type gateFlow struct {
	t    *gateTap
	sent bytes.Buffer
}

func (f *gateFlow) Check(body []byte) *http.Response {
	f.t.mu.Lock()
	f.t.checked = append(f.t.checked, string(body))
	f.t.seenAt = append(f.t.seenAt, f.t.upstreamSeen.Load())
	f.t.mu.Unlock()
	if string(body) == "deny me" {
		return &http.Response{
			StatusCode: http.StatusForbidden,
			Header:     http.Header{"Content-Type": {"text/plain"}},
			Body:       io.NopCloser(strings.NewReader("blocked")),
		}
	}
	return nil
}

func (f *gateFlow) RequestBody(p []byte)    { f.sent.Write(p) }
func (f *gateFlow) Response(*http.Response) {}
func (f *gateFlow) ResponseBody([]byte)     {}
func (f *gateFlow) Message(proxy.WSMessage) {}
func (f *gateFlow) Close(error) {
	f.t.mu.Lock()
	f.t.sent = append(f.t.sent, f.sent.String())
	f.t.mu.Unlock()
}

// A Gate sees the whole body before anything reaches the host, can refuse the request, and a body
// too large to hold is forwarded unchecked.
func TestGateChecksTheWholeBodyBeforeForwarding(t *testing.T) {
	protocols(t, func(t *testing.T, h2 bool) {
		var seen atomic.Int64
		tap := &gateTap{upstreamSeen: &seen}
		e := newEnvWithTap(t, tap, "chat.test")
		var mu sync.Mutex
		var received []int
		e.upstream(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			seen.Add(1)
			b, _ := io.ReadAll(r.Body)
			mu.Lock()
			received = append(received, len(b))
			mu.Unlock()
			io.WriteString(w, "answered")
		}), "chat.test")
		app := e.client(h2, e.proxyCA)
		post := func(body io.Reader) (int, string) {
			t.Helper()
			resp, err := app.Post("https://chat.test/held", "application/proto", body)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			b, _ := io.ReadAll(resp.Body)
			return resp.StatusCode, string(b)
		}

		// The body arrives in pieces; the gate still sees it whole, before the host sees anything.
		pr, pw := io.Pipe()
		go func() {
			pw.Write([]byte("hel"))
			pw.Write([]byte("lo"))
			pw.Close()
		}()
		if code, body := post(pr); code != 200 || body != "answered" {
			t.Fatalf("allowed request: %d %q", code, body)
		}
		if code, body := post(strings.NewReader("deny me")); code != http.StatusForbidden || body != "blocked" {
			t.Fatalf("refused request: %d %q", code, body)
		}
		big := bytes.Repeat([]byte("x"), proxy.MaxHeldBody+1)
		if code, _ := post(bytes.NewReader(big)); code != 200 {
			t.Fatalf("oversized request: %d", code)
		}

		// The app has its answers, but the proxy closes each flow just after it sends the last of a
		// reply, so wait for all three.
		for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
			tap.mu.Lock()
			n := len(tap.sent)
			tap.mu.Unlock()
			if n >= 3 || time.Now().After(deadline) {
				break
			}
		}
		tap.mu.Lock()
		defer tap.mu.Unlock()
		mu.Lock()
		defer mu.Unlock()
		if strings.Join(tap.checked, ",") != "hello,deny me" {
			t.Errorf("gate checked %q, want hello and deny me, and nothing oversized", tap.checked)
		}
		if tap.seenAt[0] != 0 || tap.seenAt[1] != 1 {
			t.Errorf("upstream had %v requests when each body was checked; the gate must come first", tap.seenAt)
		}
		if len(received) != 2 || received[0] != 5 || received[1] != len(big) {
			t.Errorf("upstream received bodies of %v bytes; the refused request must never reach it", received)
		}
		if len(tap.sent) != 3 || tap.sent[0] != "hello" || tap.sent[1] != "" || len(tap.sent[2]) != len(big) {
			t.Errorf("flows saw %d bodies sent upstream; want hello, nothing, then the oversized body", len(tap.sent))
		}
	})
}
