package asymptoteobserve

import (
	"strings"
	"testing"
)

func TestSanitizeNetwork(t *testing.T) {
	const secret = "0123456789abcdefghijklmnopqrstuvwxyz"
	e := Event{Network: &NetworkInfo{Host: "ghp_" + secret + ".example.com", Port: 443, Method: "GET", Path: "/a/ghp_" + secret, ServerName: "ghp_" + secret, Decision: NetworkAllowed}}
	got := *SanitizeEvent(e, 65536).Network
	if strings.Contains(got.Host+got.Path+got.ServerName, secret) {
		t.Errorf("a secret is left: %+v", got)
	}
	if !strings.HasSuffix(got.Host, ".example.com") || !strings.HasPrefix(got.Path, "/a/") || got.Port != 443 || got.Method != "GET" || got.Decision != NetworkAllowed {
		t.Errorf("more than the secrets was taken out: %+v", got)
	}
	// Whatever it holds, a query string is not kept.
	e.Network.Path = "/plain?user=ann"
	if got := SanitizeEvent(e, 65536).Network.Path; got != "/plain" {
		t.Errorf("path = %q", got)
	}
}
