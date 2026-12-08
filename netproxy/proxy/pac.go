package proxy

import (
	"fmt"
	"strings"
)

// PAC returns a proxy auto-config script that sends HTTPS and secure WebSocket connections for
// the listed hosts to the proxy at addr, falling back to a direct connection when the proxy does
// not answer, and sends everything else direct.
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
	return fmt.Sprintf(`function FindProxyForURL(url, host) {
  host = host.toLowerCase();
  if (url.substring(0, 6) != "https:" && url.substring(0, 4) != "wss:") return "DIRECT";
  if (%s) return "PROXY %s; DIRECT";
  return "DIRECT";
}
`, match, addr)
}
