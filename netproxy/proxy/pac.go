package proxy

import (
	"fmt"
	"strings"
)

// PAC returns a proxy auto-config script that sends HTTPS and secure WebSocket connections on
// port 443 for the listed hosts to the proxy at addr, falling back to a direct connection when
// the proxy does not answer, and sends everything else direct.
func PAC(addr string, hosts Hosts) string {
	var conds []string
	for _, e := range hosts.entries {
		if strings.HasPrefix(e, ".") {
			conds = append(conds, fmt.Sprintf("host == %q || dnsDomainIs(host, %q)", e[1:], e))
		} else {
			conds = append(conds, fmt.Sprintf("host == %q", e))
		}
	}
	match := "false"
	if len(conds) > 0 {
		match = strings.Join(conds, " ||\n      ")
	}
	// The proxy accepts port 443 only, so a URL with any other port goes direct: an app's
	// fallback to DIRECT covers a proxy that does not answer, not one that refuses.
	return fmt.Sprintf(`function FindProxyForURL(url, host) {
  host = host.toLowerCase();
  if (url.substring(0, 6) != "https:" && url.substring(0, 4) != "wss:") return "DIRECT";
  var authority = url.substring(url.indexOf("//") + 2).split("/")[0];
  var colon = authority.lastIndexOf(":");
  if (colon > authority.lastIndexOf("]") && authority.substring(colon + 1) != "443") return "DIRECT";
  if (%s) return "PROXY %s; DIRECT";
  return "DIRECT";
}
`, match, addr)
}
