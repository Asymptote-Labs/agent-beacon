package netd

import (
	"bufio"
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// macOS is the platform on macOS. Its proxy targets are the enabled network services, whose
// settings it reads and changes with networksetup (and scutil, for what networksetup cannot), and
// it trusts the CA in the System keychain with security. It builds on every OS, so tests run it
// against fake commands anywhere; platformFor chooses it only on macOS.
type macOS struct{}

func (macOS) text() platformText {
	return platformText{
		noTargets:  "this Mac has no enabled network service to point at beacon-netd",
		conflicts:  "beacon-netd cannot share these network services with another proxy, so nothing was changed: ",
		conflict:   func(target, why string) string { return fmt.Sprintf("%q %s", target, why) },
		noneTook:   "no network service took the proxy configuration: ",
		lost:       "these network services no longer use it: ",
		enableHint: "run `sudo beacon endpoint proxy enable --system` to restore",
	}
}

// systemKeychain holds the CA.
const systemKeychain = "/Library/Keychains/System.keychain"

// proxyTargets lists the enabled network services, as networksetup names them.
func (macOS) proxyTargets() ([]string, error) {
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

// readProxy reads a service's proxy configuration with networksetup.
func (macOS) readProxy(service string) (proxySettings, error) {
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
func (macOS) setPAC(service string) error {
	if out, err := run("networksetup", "-setautoproxyurl", service, PACURL()); err != nil {
		return fmt.Errorf("networksetup -setautoproxyurl %q: %v: %s", service, err, strings.TrimSpace(out))
	}
	return nil
}

// restorePAC puts back a service's automatic proxy configuration as Enable found it. A service that
// had no address keeps beacon-netd's, switched off, because networksetup refuses an empty one;
// clearPACURLs removes it.
func (macOS) restorePAC(service string, prior PriorProxy) error {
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

// restoreLeftover has nothing to do on macOS: a service that no longer points at the PAC file holds
// nothing else of Enable's, and clearPACURLs removes the address left on it.
func (macOS) restoreLeftover(string, PriorProxy) error { return nil }

// clearPACURLs removes beacon-netd's PAC address from every network service whose automatic proxy
// configuration is off, by editing the network preferences with scutil.
func (macOS) clearPACURLs() error {
	ids, err := servicesKeepingPACURL()
	if err != nil {
		return fmt.Errorf("finding network services that keep beacon-netd's proxy address: %w", err)
	}
	var errs []error
	for _, id := range ids {
		path := "/NetworkServices/" + id + "/Proxies"
		script := strings.Join([]string{"lock", "get " + path, "d.remove ProxyAutoConfigURLString", "set " + path, "commit", "apply", "unlock", "quit", ""}, "\n")
		out, err := runInput(script, "scutil", "--prefs")
		// scutil reports a command that fails on its output, and still exits 0.
		if msg := strings.TrimSpace(out); err != nil || msg != "" {
			if err == nil {
				err = errors.New(msg)
			} else if msg != "" {
				err = fmt.Errorf("%w: %s", err, msg)
			}
			errs = append(errs, fmt.Errorf("removing beacon-netd's proxy address from network service %s: scutil --prefs: %w", id, err))
		}
	}
	return errors.Join(errs...)
}

// serviceID is how the network preferences name a service. One goes into a scutil script only
// when it looks like one.
var serviceID = regexp.MustCompile(`^[0-9A-Fa-f-]+$`)

// servicesKeepingPACURL returns the IDs of the network services whose automatic proxy configuration
// is off and still names beacon-netd's PAC file.
func servicesKeepingPACURL() ([]string, error) {
	data, err := readNetworkPrefs()
	if err != nil {
		return nil, err
	}
	prefs, err := decodePlist(data)
	if err != nil {
		return nil, fmt.Errorf("reading the network preferences: %w", err)
	}
	root, _ := prefs.(map[string]any)
	services, _ := root["NetworkServices"].(map[string]any)
	var ids []string
	for id, s := range services {
		service, _ := s.(map[string]any)
		proxies, _ := service["Proxies"].(map[string]any)
		on, _ := proxies["ProxyAutoConfigEnable"].(int64)
		if proxies["ProxyAutoConfigURLString"] == PACURL() && on == 0 && serviceID.MatchString(id) {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	return ids, nil
}

// decodePlist decodes an XML property list into maps, slices, strings, int64s and bools. Any other
// value (data, a date, a real number) decodes as nil: the network preferences read here hold none
// that matter.
func decodePlist(data []byte) (any, error) {
	d := xml.NewDecoder(bytes.NewReader(data))
	for {
		tok, err := d.Token()
		if err != nil {
			return nil, err
		}
		if start, ok := tok.(xml.StartElement); ok && start.Name.Local != "plist" {
			return plistValue(d, start)
		}
	}
}

// plistValue decodes the value whose element start opened.
func plistValue(d *xml.Decoder, start xml.StartElement) (any, error) {
	switch start.Name.Local {
	case "dict":
		m := map[string]any{}
		key := ""
		err := plistChildren(d, func(child xml.StartElement) error {
			if child.Name.Local == "key" {
				return d.DecodeElement(&key, &child)
			}
			v, err := plistValue(d, child)
			m[key] = v
			return err
		})
		return m, err
	case "array":
		var a []any
		err := plistChildren(d, func(child xml.StartElement) error {
			v, err := plistValue(d, child)
			a = append(a, v)
			return err
		})
		return a, err
	case "string":
		var s string
		err := d.DecodeElement(&s, &start)
		return s, err
	case "integer":
		var s string
		if err := d.DecodeElement(&s, &start); err != nil {
			return nil, err
		}
		if n, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64); err == nil {
			return n, nil
		}
		return nil, nil // out of range: not a value read here
	case "true", "false":
		return start.Name.Local == "true", d.Skip()
	}
	return nil, d.Skip()
}

// plistChildren calls each for every element inside the one just opened, up to its end.
func plistChildren(d *xml.Decoder, each func(xml.StartElement) error) error {
	for {
		tok, err := d.Token()
		if err != nil {
			return err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if err := each(t); err != nil {
				return err
			}
		case xml.EndElement:
			return nil
		}
	}
}

// trustCA adds the CA to the System keychain, trusted as a root for TLS servers only. macOS asks the
// person at the Mac to approve the change, which is why only Enable does it.
func (macOS) trustCA(cert string) error {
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
func (macOS) untrustCA(ca CA) error {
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
func (macOS) caTrusted(sha1 string) (bool, error) {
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
