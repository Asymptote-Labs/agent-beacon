package proxy

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

// Hosts is the list of hostnames the proxy handles. An entry "claude.ai" matches that host only;
// an entry ".granola.ai" matches granola.ai and every host under it.
type Hosts struct {
	entries  []string
	exact    map[string]bool
	suffixes []string // each with its leading dot
}

// ParseHosts validates entries and builds a Hosts. Entries are case-insensitive; ports, schemes,
// paths and wildcards are refused.
func ParseHosts(entries []string) (Hosts, error) {
	h := Hosts{exact: map[string]bool{}}
	for _, raw := range entries {
		e := strings.ToLower(strings.TrimSpace(raw))
		if e == "" {
			continue
		}
		name := strings.TrimPrefix(e, ".")
		if !validHostname(name) {
			return Hosts{}, fmt.Errorf("proxy: %q is not a hostname", raw)
		}
		h.entries = append(h.entries, e)
		if strings.HasPrefix(e, ".") {
			h.exact[name] = true
			h.suffixes = append(h.suffixes, e)
		} else {
			h.exact[e] = true
		}
	}
	return h, nil
}

// Entries returns the normalized entries, in the order given.
func (h Hosts) Entries() []string { return append([]string(nil), h.entries...) }

// Domains returns each entry without its leading dot, once: the domains a CA for this list must
// be able to sign for.
func (h Hosts) Domains() []string {
	var out []string
	seen := map[string]bool{}
	for _, e := range h.entries {
		d := strings.TrimPrefix(e, ".")
		if !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
	}
	return out
}

// Match reports whether host is on the list.
func (h Hosts) Match(host string) bool {
	host = normalizeHost(host)
	if h.exact[host] {
		return true
	}
	for _, s := range h.suffixes {
		if strings.HasSuffix(host, s) {
			return true
		}
	}
	return false
}

func normalizeHost(host string) string {
	return strings.ToLower(strings.TrimSuffix(host, "."))
}

// validHostname accepts DNS names made of letters, digits, hyphens and dots, with at least one
// dot; it refuses IP addresses, which the proxy never decrypts.
func validHostname(s string) bool {
	if len(s) == 0 || len(s) > 253 || !strings.Contains(s, ".") || net.ParseIP(s) != nil {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

// splitTarget parses the authority of a CONNECT request ("host:port").
func splitTarget(authority string) (host string, port int, err error) {
	h, p, err := net.SplitHostPort(authority)
	if err != nil {
		return "", 0, err
	}
	port, err = strconv.Atoi(p)
	if err != nil || port < 1 || port > 65535 || strings.TrimLeft(p, "0123456789") != "" {
		return "", 0, fmt.Errorf("proxy: bad port in %q", authority)
	}
	h = normalizeHost(h)
	if h == "" {
		return "", 0, fmt.Errorf("proxy: no host in %q", authority)
	}
	return h, port, nil
}

// sameHost reports whether the Host of a decrypted request names the host its connection was
// opened for. A port, when present, must be 443.
func sameHost(requestHost, host string) bool {
	h := requestHost
	if strings.LastIndexByte(h, ':') > strings.LastIndexByte(h, ']') {
		var p string
		var err error
		if h, p, err = net.SplitHostPort(h); err != nil || p != "443" {
			return false
		}
	}
	return normalizeHost(h) == host
}
