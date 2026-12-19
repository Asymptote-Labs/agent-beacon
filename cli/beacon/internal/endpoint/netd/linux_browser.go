package netd

import (
	"bytes"
	"crypto/sha1"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/atomicfile"
)

// Linux manages one browser for all accounts. Remember the selection in State.Services
// so installing another browser later cannot silently expand the scope or strand a policy.
type linuxBrowser struct {
	name, binary, policies string
}

var linuxBrowsers = []linuxBrowser{
	{"Google Chrome", "/opt/google/chrome/chrome", "/etc/opt/chrome/policies"},
	{"Debian Chromium", "/usr/lib/chromium/chromium", "/etc/chromium/policies"},
}

const policyFile = "beacon-netd.json"

type linuxPlatform struct {
	linuxBrowser
	prior             State
	previous, pending []byte
}

func linuxTarget() *linuxPlatform {
	s, _ := ReadState()
	p := &linuxPlatform{prior: s}
	for _, b := range linuxBrowsers {
		if len(s.Services) != 0 {
			if _, ok := s.Services[b.name]; !ok {
				continue
			}
		} else if _, err := os.Stat(b.binary); err != nil {
			continue
		}
		p.linuxBrowser = b
		break
	}
	return p
}

func (p *linuxPlatform) text() platformText {
	return platformText{
		noTargets:  "beacon-netd needs Google Chrome or Debian Chromium 132 or newer",
		conflicts:  "cannot change browser policy: ",
		conflict:   func(name, why string) string { return name + " " + why },
		noneTook:   "could not install browser policy: ",
		lost:       "browser policy missing or changed: ",
		enableHint: "check browser policies and run sudo beacon endpoint proxy enable --system",
	}
}

func (p *linuxPlatform) proxyTargets() ([]string, error) {
	if p.name == "" {
		return nil, nil
	}
	return []string{p.name}, nil
}

func (p *linuxPlatform) path() string {
	return filepath.Join(p.policies, "managed", policyFile)
}

// Chrome 132 added CACertificatesWithConstraints. Don't point an older browser at a
// proxy whose CA it won't trust. Refuse competing local policies, including legacy keys.
func (p *linuxPlatform) preflight() error {
	if p.name == "" {
		return errors.New(p.text().noTargets)
	}
	out, err := run(p.binary, "--version")
	if err != nil {
		return fmt.Errorf("checking %s version: %w", p.name, err)
	}
	if browserMajor(out) < 132 {
		return errors.New(p.text().noTargets)
	}
	return p.conflicts()
}

// browserMajor reads the major version from --version output. The output is combined
// with stderr, where Chrome may log warnings first, so the version can be on any line.
func browserMajor(out string) int {
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		version, ok := strings.CutPrefix(line, "Google Chrome ")
		if !ok {
			version, ok = strings.CutPrefix(line, "Chromium ")
		}
		if !ok {
			continue
		}
		major, _, _ := strings.Cut(version, ".")
		if n, err := strconv.Atoi(major); err == nil {
			return n
		}
	}
	return 0
}

func (p *linuxPlatform) conflicts() error {
	for _, level := range []string{"managed", "recommended"} {
		dir := filepath.Join(p.policies, level)
		files, err := os.ReadDir(dir)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		for _, file := range files {
			path := filepath.Join(dir, file.Name())
			// Chrome loads every file here whatever its name (corp-proxy, a .json.bak), so
			// every one is checked.
			if path == p.path() || file.IsDir() {
				continue
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			var policy map[string]json.RawMessage
			if json.Unmarshal(data, &policy) != nil || policy == nil {
				return fmt.Errorf("cannot check browser policy %s for conflicts", path)
			}
			for key := range policy {
				switch key {
				case "ProxySettings", "ProxyMode", "ProxyServer", "ProxyServerMode", "ProxyPacUrl", "ProxyBypassList", "ProxyPacMandatory", "CACertificatesWithConstraints":
					return fmt.Errorf("%s already sets %s", path, key)
				}
			}
		}
	}
	return nil
}

type chromeAnchor struct {
	Certificate string `json:"certificate"`
	Constraints struct {
		DNS []string `json:"permitted_dns_names"`
	} `json:"constraints"`
}

var chromePAC = map[string]string{"ProxyMode": "pac_script", "ProxyPacUrl": PACURL()}

func anchorMatches(raw json.RawMessage, s State) bool {
	var anchors []chromeAnchor
	if json.Unmarshal(raw, &anchors) != nil || len(anchors) != 1 {
		return false
	}
	der, err := base64.StdEncoding.DecodeString(anchors[0].Certificate)
	// The CA is built from hosts.Domains(); HostsFor keeps leading dots for PAC/proxy
	// matching (.grok.com). Compare against caDomains, the same undotted list.
	return err == nil && fmt.Sprintf("%X", sha1.Sum(der)) == s.CA.SHA1 &&
		slices.Equal(anchors[0].Constraints.DNS, caDomains(recordedApps(s)))
}

func pacMatches(raw json.RawMessage) bool {
	var settings map[string]string
	return json.Unmarshal(raw, &settings) == nil && len(settings) == 2 &&
		settings["ProxyMode"] == "pac_script" && settings["ProxyPacUrl"] == PACURL()
}

func (p *linuxPlatform) readPolicy() (map[string]json.RawMessage, []byte, error) {
	if p.name == "" {
		return nil, nil, errors.New(p.text().noTargets)
	}
	info, err := os.Lstat(p.path())
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("expected a regular file at %s", p.path())
	}
	data, err := os.ReadFile(p.path())
	if err != nil {
		return nil, nil, err
	}
	var policy map[string]json.RawMessage
	if json.Unmarshal(data, &policy) != nil || policy == nil {
		return nil, nil, fmt.Errorf("cannot read policy %s", p.path())
	}
	return policy, data, nil
}

func (p *linuxPlatform) readProxy(name string) (proxySettings, error) {
	if name != p.name {
		return proxySettings{}, fmt.Errorf("unknown Linux browser %q", name)
	}
	policy, _, err := p.readPolicy()
	if err != nil {
		return proxySettings{}, err
	}
	if pacMatches(policy["ProxySettings"]) && p.conflicts() == nil {
		return proxySettings{autoURL: PACURL(), autoEnabled: true}, nil
	}
	return proxySettings{}, nil
}

// The constrained trust anchor and PAC live in one browser policy. Stage both in memory
// until the service is healthy. No OS trust store or user's profile is ever written.
func (p *linuxPlatform) trustCA(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return errors.New("invalid beacon-netd CA")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !cert.IsCA || !cert.PermittedDNSDomainsCritical || len(cert.PermittedDNSDomains) == 0 {
		return errors.New("expected a name-constrained beacon-netd CA")
	}
	anchor := chromeAnchor{Certificate: base64.StdEncoding.EncodeToString(block.Bytes)}
	anchor.Constraints.DNS = cert.PermittedDNSDomains
	p.pending, err = json.MarshalIndent(map[string]any{"CACertificatesWithConstraints": []chromeAnchor{anchor}, "ProxySettings": chromePAC}, "", "  ")
	return err
}

// restorePAC removes trust together with the PAC. Rotation replaces both in one rename.
func (p *linuxPlatform) untrustCA(CA) error { return nil }
func (p *linuxPlatform) caTrusted(sha string) (bool, error) {
	policy, _, err := p.readPolicy()
	return sha == p.prior.CA.SHA1 && anchorMatches(policy["CACertificatesWithConstraints"], p.prior), err
}

func (p *linuxPlatform) checkOwned() ([]byte, error) {
	policy, data, err := p.readPolicy()
	if err != nil || data == nil {
		return nil, err
	}
	if p.prior.CA.SHA1 == "" || len(policy) == 0 {
		return nil, fmt.Errorf("%s already exists", p.path())
	}
	for key, value := range policy {
		if key == "ProxySettings" && pacMatches(value) || key == "CACertificatesWithConstraints" && anchorMatches(value, p.prior) {
			continue
		}
		return nil, fmt.Errorf("refusing to replace edited browser policy %s", p.path())
	}
	return data, nil
}

func (p *linuxPlatform) setPAC(string) error {
	if err := p.conflicts(); err != nil {
		return err
	}
	previous, err := p.checkOwned()
	if err != nil {
		return err
	}
	p.previous = previous
	if err := os.MkdirAll(filepath.Dir(p.path()), 0755); err != nil {
		return err
	}
	return atomicfile.Write(p.path(), p.pending, 0644)
}

func (p *linuxPlatform) restorePAC(_ string, _ PriorProxy) error {
	policy, data, err := p.readPolicy()
	if err != nil || data == nil {
		return err
	}
	if p.pending != nil { // Enable rolled back before saving the new state.
		if !bytes.Equal(p.pending, data) {
			return fmt.Errorf("%s changed during enable", p.path())
		}
		if p.previous != nil {
			return atomicfile.Write(p.path(), p.previous, 0644)
		}
		return os.Remove(p.path())
	}
	before := len(policy)
	if pacMatches(policy["ProxySettings"]) {
		delete(policy, "ProxySettings")
	}
	if anchorMatches(policy["CACertificatesWithConstraints"], p.prior) {
		delete(policy, "CACertificatesWithConstraints")
	}
	if len(policy) == before {
		return nil
	}
	if len(policy) == 0 {
		return os.Remove(p.path())
	}
	// Keep unrelated settings added by an administrator.
	rest, err := json.MarshalIndent(policy, "", "  ")
	if err != nil {
		return err
	}
	return atomicfile.Write(p.path(), rest, 0644)
}

func (p *linuxPlatform) restoreLeftover(name string, prior PriorProxy) error {
	return p.restorePAC(name, prior)
}

// clearPACURLs removes Beacon's policy when the state that records it is gone, as after it was
// deleted or an Enable was killed before saving it. Without the state the CA cannot be matched, so
// only a file holding exactly what Enable writes is removed: the PAC and one name-constrained
// anchor. An edited file is left for the administrator. With state, restorePAC owns the file, and
// during Enable its own rollback does.
func (p *linuxPlatform) clearPACURLs() error {
	if p.prior.CA.SHA1 != "" || p.pending != nil {
		return nil
	}
	var errs []error
	for _, b := range linuxBrowsers {
		path := filepath.Join(b.policies, "managed", policyFile)
		other := linuxPlatform{linuxBrowser: b}
		policy, data, err := other.readPolicy()
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if data == nil || !beaconOnlyPolicy(policy) {
			continue
		}
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// beaconOnlyPolicy reports whether policy is what trustCA writes, for some name-constrained CA.
func beaconOnlyPolicy(policy map[string]json.RawMessage) bool {
	if len(policy) != 2 || !pacMatches(policy["ProxySettings"]) {
		return false
	}
	var anchors []chromeAnchor
	if json.Unmarshal(policy["CACertificatesWithConstraints"], &anchors) != nil || len(anchors) != 1 {
		return false
	}
	der, err := base64.StdEncoding.DecodeString(anchors[0].Certificate)
	if err != nil {
		return false
	}
	cert, err := x509.ParseCertificate(der)
	return err == nil && cert.IsCA && cert.PermittedDNSDomainsCritical &&
		len(cert.PermittedDNSDomains) != 0 && slices.Equal(anchors[0].Constraints.DNS, cert.PermittedDNSDomains)
}
