package proxy

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestHostsMatch(t *testing.T) {
	h, err := ParseHosts([]string{"Claude.ai", ".granola.ai", " "})
	if err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]bool{
		"claude.ai":           true,
		"CLAUDE.AI.":          true,
		"api.claude.ai":       false,
		"granola.ai":          true,
		"ws.api.granola.ai":   true,
		"xgranola.ai":         false,
		"granola.ai.evil.com": false,
		"":                    false,
	} {
		if got := h.Match(host); got != want {
			t.Errorf("Match(%q) = %v, want %v", host, got, want)
		}
	}
	if got := strings.Join(h.Entries(), ","); got != "claude.ai,.granola.ai" {
		t.Errorf("entries %q", got)
	}
}

func TestParseHostsRefusesWhatIsNotAHostname(t *testing.T) {
	for _, bad := range []string{"*.claude.ai", "claude.ai:443", "https://claude.ai", "claude.ai/x", "localhost", "127.0.0.1", "::1", ".", "-a.com", "a..com"} {
		if _, err := ParseHosts([]string{bad}); err == nil {
			t.Errorf("ParseHosts accepted %q", bad)
		}
	}
}

func TestSplitTarget(t *testing.T) {
	for in, want := range map[string]string{
		"Claude.AI:443":  "claude.ai 443",
		"claude.ai.:443": "claude.ai 443",
		"[::1]:443":      "::1 443",
	} {
		h, p, err := splitTarget(in)
		if err != nil || h+" "+itoa(p) != want {
			t.Errorf("splitTarget(%q) = %q %d %v, want %q", in, h, p, err, want)
		}
	}
	for _, bad := range []string{"claude.ai", ":443", "claude.ai:0", "claude.ai:65536", "claude.ai:+443", "claude.ai:-1", "claude.ai:http"} {
		if _, _, err := splitTarget(bad); err == nil {
			t.Errorf("splitTarget accepted %q", bad)
		}
	}
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

func TestSameHost(t *testing.T) {
	for req, want := range map[string]bool{
		"claude.ai":       true,
		"Claude.AI:443":   true,
		"claude.ai.":      true,
		"claude.ai:8443":  false,
		"evil.com":        false,
		"claude.ai:":      false,
		"claude.ai:443:1": false,
	} {
		if got := sameHost(req, "claude.ai"); got != want {
			t.Errorf("sameHost(%q) = %v, want %v", req, got, want)
		}
	}
}

func FuzzSplitTarget(f *testing.F) {
	for _, s := range []string{"claude.ai:443", "[::1]:443", "a:b:c", ":", "claude.ai:0443"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		host, port, err := splitTarget(s)
		if err != nil {
			return
		}
		if host == "" || port < 1 || port > 65535 || host != strings.ToLower(host) {
			t.Fatalf("splitTarget(%q) = %q, %d", s, host, port)
		}
	})
}

func TestBypassExpires(t *testing.T) {
	b := newBypassList(time.Hour)
	now := time.Now()
	b.now = func() time.Time { return now }
	if !b.add("claude.ai") || b.add("claude.ai") {
		t.Fatal("add should report only the start of a bypass")
	}
	if !b.active("claude.ai") || b.active("granola.ai") {
		t.Fatal("wrong hosts bypassed")
	}
	now = now.Add(2 * time.Hour)
	if b.active("claude.ai") {
		t.Fatal("bypass outlived its time")
	}
	if !b.add("claude.ai") {
		t.Fatal("a new bypass after expiry was not reported")
	}
}

// A bypass is kept per program, so the list is bounded however many programs refuse: expired
// bypasses go first, then the ones that expire soonest, never the one being added.
func TestBypassListIsBounded(t *testing.T) {
	b := newBypassList(time.Hour)
	now := time.Now()
	b.now = func() time.Time { return now }
	b.add("expired")
	now = now.Add(2 * time.Hour)
	for i := 0; i < maxBypasses+100; i++ {
		b.add(fmt.Sprintf("claude.ai\x00/tmp/program%d", i))
		now = now.Add(time.Second)
	}
	if len(b.until) != maxBypasses {
		t.Fatalf("kept %d bypasses, want %d", len(b.until), maxBypasses)
	}
	if b.active("expired") || b.active("claude.ai\x00/tmp/program0") {
		t.Fatal("kept an expired bypass or the oldest one over the bound")
	}
	if !b.active(fmt.Sprintf("claude.ai\x00/tmp/program%d", maxBypasses+99)) {
		t.Fatal("dropped the bypass just added")
	}
}

// The PAC file is JavaScript that macOS and browsers run; this runs it under Node with the two
// helper functions a PAC environment provides.
func TestPACRoutesListedHTTPSHostsToTheProxy(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	h, _ := ParseHosts([]string{"claude.ai", ".granola.ai"})
	pac := PAC("127.0.0.1:8899", h)
	cases := map[[2]string]string{
		{"https://claude.ai/", "claude.ai"}:                     "PROXY 127.0.0.1:8899; DIRECT",
		{"https://claude.ai/", "CLAUDE.AI"}:                     "PROXY 127.0.0.1:8899; DIRECT",
		{"wss://ws.api.granola.ai/", "ws.api.granola.ai"}:       "PROXY 127.0.0.1:8899; DIRECT",
		{"https://granola.ai/", "granola.ai"}:                   "PROXY 127.0.0.1:8899; DIRECT",
		{"http://claude.ai/", "claude.ai"}:                      "DIRECT",
		{"https://api.claude.ai/", "api.claude.ai"}:             "DIRECT",
		{"https://xgranola.ai/", "xgranola.ai"}:                 "DIRECT",
		{"https://granola.ai.evil.com/", "granola.ai.evil.com"}: "DIRECT",
		{"https://example.com/", "example.com"}:                 "DIRECT",
		{"https://claude.ai:443/", "claude.ai"}:                 "PROXY 127.0.0.1:8899; DIRECT",
		{"https://claude.ai:8443/", "claude.ai"}:                "DIRECT",
		{"wss://ws.api.granola.ai:8443/", "ws.api.granola.ai"}:  "DIRECT",
	}
	var script strings.Builder
	script.WriteString("function dnsDomainIs(h, d) { return h.length >= d.length && h.substring(h.length - d.length) == d; }\n")
	script.WriteString(pac)
	script.WriteString("const out = {};\n")
	for c := range cases {
		key, _ := json.Marshal(c[0] + " " + c[1])
		u, _ := json.Marshal(c[0])
		host, _ := json.Marshal(c[1])
		script.WriteString("out[" + string(key) + "] = FindProxyForURL(" + string(u) + ", " + string(host) + ");\n")
	}
	script.WriteString("process.stdout.write(JSON.stringify(out));\n")
	out, err := exec.Command(node, "-e", script.String()).Output()
	if err != nil {
		t.Fatalf("node: %v\n%s", err, pac)
	}
	var got map[string]string
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatal(err)
	}
	for c, want := range cases {
		if g := got[c[0]+" "+c[1]]; g != want {
			t.Errorf("FindProxyForURL(%q, %q) = %q, want %q", c[0], c[1], g, want)
		}
	}
}

// Only the alerts a client sends to reject a certificate start a bypass; a client that cancels or
// fails the handshake for another reason does not switch decryption off.
func TestRefusedCertificateCountsOnlyCertificateAlerts(t *testing.T) {
	for code, want := range map[byte]bool{
		42: true,  // bad_certificate
		48: true,  // unknown_ca
		46: true,  // certificate_unknown
		90: false, // user_canceled
		70: false, // protocol_version
		40: false, // handshake_failure
		50: false, // decode_error
	} {
		client, server := net.Pipe()
		go func() {
			// A plaintext fatal alert record, as a client sends before or during the handshake.
			_, _ = client.Write([]byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, code})
			client.Close()
		}()
		err := tls.Server(server, &tls.Config{}).Handshake()
		server.Close()
		if err == nil {
			t.Fatalf("alert %d: handshake succeeded", code)
		}
		if got := refusedCertificate(err); got != want {
			t.Errorf("alert %d (%v): refusedCertificate = %v, want %v", code, err, got, want)
		}
	}
	if refusedCertificate(io.EOF) || refusedCertificate(&net.OpError{Op: "remote error", Err: io.EOF}) {
		t.Error("an error that is not a TLS alert was counted")
	}
}
