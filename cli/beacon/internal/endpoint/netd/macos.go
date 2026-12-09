package netd

import (
	"bufio"
	"fmt"
	"os"
	"strings"
)

// networkServices lists the enabled network services, as networksetup names them.
func networkServices() ([]string, error) {
	out, err := run("networksetup", "-listallnetworkservices")
	if err != nil {
		return nil, fmt.Errorf("networksetup -listallnetworkservices: %v: %s", err, strings.TrimSpace(out))
	}
	var services []string
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		// The first line explains the asterisk, which marks a disabled service.
		if line == "" || strings.HasPrefix(line, "*") || strings.HasPrefix(line, "An asterisk") {
			continue
		}
		services = append(services, line)
	}
	return services, nil
}

// proxySettings is one network service's proxy configuration.
type proxySettings struct {
	autoURL     string
	autoEnabled bool
	web         bool // HTTP proxy
	secureWeb   bool // HTTPS proxy
	socks       bool
	discovery   bool // automatic proxy discovery (WPAD)
}

// ours reports whether the service already points at beacon-netd's PAC file.
func (p proxySettings) ours() bool { return p.autoEnabled && p.autoURL == PACURL() }

// conflict names the other proxy a service uses, or is "" when beacon-netd can take it.
func (p proxySettings) conflict() string {
	switch {
	case p.autoEnabled && !p.ours():
		return "uses the proxy configuration at " + p.autoURL
	case p.web:
		return "uses an HTTP proxy"
	case p.secureWeb:
		return "uses an HTTPS proxy"
	case p.socks:
		return "uses a SOCKS proxy"
	case p.discovery:
		return "discovers its proxy automatically"
	}
	return ""
}

// readProxy reads a service's proxy configuration with networksetup.
func readProxy(service string) (proxySettings, error) {
	var p proxySettings
	auto, err := networksetup("-getautoproxyurl", service)
	if err != nil {
		return p, err
	}
	if url := auto["URL"]; url != "(null)" {
		p.autoURL = url
	}
	p.autoEnabled = auto["Enabled"] == "Yes"
	for _, get := range []struct {
		flag string
		into *bool
	}{
		{"-getwebproxy", &p.web},
		{"-getsecurewebproxy", &p.secureWeb},
		{"-getsocksfirewallproxy", &p.socks},
	} {
		fields, err := networksetup(get.flag, service)
		if err != nil {
			return p, err
		}
		*get.into = fields["Enabled"] == "Yes"
	}
	discovery, err := networksetup("-getproxyautodiscovery", service)
	if err != nil {
		return p, err
	}
	p.discovery = discovery["Auto Proxy Discovery"] == "On"
	return p, nil
}

// networksetup runs a networksetup query and returns its "Name: value" lines.
func networksetup(flag, service string) (map[string]string, error) {
	out, err := run("networksetup", flag, service)
	if err != nil {
		return nil, fmt.Errorf("networksetup %s %q: %v: %s", flag, service, err, strings.TrimSpace(out))
	}
	fields := map[string]string{}
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		if name, value, ok := strings.Cut(sc.Text(), ":"); ok {
			fields[strings.TrimSpace(name)] = strings.TrimSpace(value)
		}
	}
	return fields, nil
}

// setPAC points a service's automatic proxy configuration at beacon-netd, which also turns it on.
func setPAC(service string) error {
	if out, err := run("networksetup", "-setautoproxyurl", service, PACURL()); err != nil {
		return fmt.Errorf("networksetup -setautoproxyurl %q: %v: %s", service, err, strings.TrimSpace(out))
	}
	return nil
}

// restorePAC puts back a service's automatic proxy configuration as Enable found it.
func restorePAC(service string, prior PriorProxy) error {
	if prior.URL != "" {
		if out, err := run("networksetup", "-setautoproxyurl", service, prior.URL); err != nil {
			return fmt.Errorf("networksetup -setautoproxyurl %q: %v: %s", service, err, strings.TrimSpace(out))
		}
	}
	state := "off"
	if prior.Enabled {
		state = "on"
	}
	if out, err := run("networksetup", "-setautoproxystate", service, state); err != nil {
		return fmt.Errorf("networksetup -setautoproxystate %q %s: %v: %s", service, state, err, strings.TrimSpace(out))
	}
	return nil
}

// trustCA adds the CA to the System keychain, trusted as a root for TLS servers only. macOS asks the
// person at the Mac to approve the change, which is why only Enable does it.
func trustCA(cert string) error {
	if out, err := run("security", "add-trusted-cert", "-d", "-r", "trustRoot", "-p", "ssl", "-k", systemKeychain, cert); err != nil {
		return fmt.Errorf("trusting beacon-netd's CA: security add-trusted-cert: %v: %s", err, strings.TrimSpace(out))
	}
	return nil
}

// untrustCA removes the CA's trust setting and then the certificate. The trust setting goes first,
// while the certificate file still names it: deleting the certificate alone leaves its trust
// setting behind.
//
// When the trust setting cannot be removed, the certificate is kept too, so that trying again can
// still name it.
func untrustCA(ca CA) error {
	if ca.Cert != "" {
		if _, err := os.Stat(ca.Cert); err == nil {
			if out, err := run("security", "remove-trusted-cert", "-d", ca.Cert); err != nil && !notFound(out) {
				return fmt.Errorf("security remove-trusted-cert: %v: %s", err, strings.TrimSpace(out))
			}
		}
	}
	if ca.SHA1 != "" {
		if out, err := run("security", "delete-certificate", "-Z", ca.SHA1, systemKeychain); err != nil && !notFound(out) {
			return fmt.Errorf("security delete-certificate: %v: %s", err, strings.TrimSpace(out))
		}
	}
	return nil
}

func notFound(out string) bool {
	out = strings.ToLower(out)
	return strings.Contains(out, "could not be found") || strings.Contains(out, "not found") ||
		strings.Contains(out, "no trust settings")
}

// caTrusted reports whether the CA is in the System keychain with an admin trust setting. Both
// reads work without root.
func caTrusted(sha1 string) (bool, error) {
	if sha1 == "" {
		return false, nil
	}
	certs, err := run("security", "find-certificate", "-a", "-Z", systemKeychain)
	if err != nil {
		return false, fmt.Errorf("security find-certificate: %v", err)
	}
	if !strings.Contains(certs, "SHA-1 hash: "+sha1) {
		return false, nil
	}
	f, err := os.CreateTemp("", "beacon-trust-*.plist")
	if err != nil {
		return false, err
	}
	path := f.Name()
	f.Close()
	defer os.Remove(path)
	if out, err := run("security", "trust-settings-export", "-d", path); err != nil {
		if strings.Contains(strings.ToLower(out), "no trust settings") {
			return false, nil
		}
		return false, fmt.Errorf("security trust-settings-export: %v: %s", err, strings.TrimSpace(out))
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	return strings.Contains(string(data), "<key>"+sha1+"</key>"), nil
}
