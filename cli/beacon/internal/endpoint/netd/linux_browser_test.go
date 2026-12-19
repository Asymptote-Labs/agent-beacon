package netd

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// Exercise Enable's real file operations, including rotation and rollback. Only
// systemctl, browser version detection and beacon-netd init are fakes.
func linuxFixture(t *testing.T) (*fixture, string) {
	t.Helper()
	f := newFixture(t)
	goos = "linux"
	old := linuxBrowsers
	t.Cleanup(func() { linuxBrowsers = old })
	browser := linuxBrowser{"Google Chrome", filepath.Join(t.TempDir(), "chrome"), t.TempDir()}
	linuxBrowsers = []linuxBrowser{browser}
	if err := os.WriteFile(browser.binary, nil, 0755); err != nil {
		t.Fatal(err)
	}
	run = func(name string, args ...string) (string, error) {
		if name == browser.binary {
			return "Google Chrome 145.1.2.3", nil
		}
		if name != PackagedBinaryPath || args[0] != "init" {
			t.Fatalf("unexpected %s %v", name, args)
		}
		var cfg settings
		data, err := os.ReadFile(args[2])
		if err != nil || json.Unmarshal(data, &cfg) != nil || !cfg.SystemdSocket || cfg.Listen != "" || cfg.LaunchdSocket != "" {
			t.Fatalf("config %s: %v", data, err)
		}
		path := filepath.Join(cfg.CADir, "ca.pem")
		if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			cert := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(365 * 24 * time.Hour), BasicConstraintsValid: true, IsCA: true, PermittedDNSDomainsCritical: true, PermittedDNSDomains: hostDomains(cfg.Hosts)}
			der, err := x509.CreateCertificate(rand.Reader, cert, cert, key.Public(), key)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(cfg.CADir, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0644); err != nil {
				t.Fatal(err)
			}
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		block, _ := pem.Decode(raw)
		info, err := json.Marshal(CA{Cert: path, SHA1: fmt.Sprintf("%X", sha1.Sum(block.Bytes))})
		return string(info), err
	}
	return f, linuxTarget().path()
}

func TestLinuxBrowserLifecycle(t *testing.T) {
	f, path := linuxFixture(t)
	if err := Disable(); !errors.Is(err, ErrNotEnabled) || strings.Join(f.svc.calls, " ") != "unload remove" {
		t.Fatalf("disabled before enable: %v %v", err, f.svc.calls)
	}
	first := f.enable(t)
	st := ReadStatus()
	if !st.Enabled || !st.Answering || !st.CATrusted || len(st.Services) != 1 || !st.Services[0].Proxy {
		t.Fatalf("status %+v", st)
	}
	old, _ := os.ReadFile(path)
	f.healthy = errors.New("down")
	change := EnableOptions{LogPath: f.log, Apps: []string{"claude"}}
	if _, err := Enable(change); err == nil {
		t.Fatal("enabled without health check")
	}
	if now, _ := os.ReadFile(path); string(now) != string(old) || !ReadStatus().CATrusted {
		t.Fatal("changed policy after rollback")
	}
	f.healthy = nil
	result, err := Enable(change)
	if err != nil || first.CA.SHA1 == result.CA.SHA1 || !ReadStatus().CATrusted {
		t.Fatalf("rotation: %+v %v", result, err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if st := ReadStatus(); st.CATrusted || st.Services[0].Proxy {
		t.Fatalf("missing policy: %+v", st)
	}
	if res, err := Reconcile(ReconcileOptions{LogPath: f.log, Restart: true}); err != nil || res.Warning == "" {
		t.Fatalf("reconcile %+v %v", res, err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("repair granted trust")
	}
	f.enable(t)
	if err := Disable(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("policy after disable: %v", err)
	}
	if err := Disable(); !errors.Is(err, ErrNotEnabled) {
		t.Fatal(err)
	}
}

// An Enable killed after it started the daemon and before it wrote the state leaves the unit
// running with no state. Disable still stops it and removes the unit, so uninstall does too.
func TestLinuxDisableRemovesDaemonEnableLeftWithoutState(t *testing.T) {
	f, path := linuxFixture(t)
	f.enable(t)
	_, statePath, _ := paths(f.dir)
	if err := os.Remove(statePath); err != nil {
		t.Fatal(err)
	}
	f.svc.calls = nil
	if err := Disable(); !errors.Is(err, ErrNotEnabled) {
		t.Fatalf("Disable = %v, want ErrNotEnabled", err)
	}
	if strings.Join(f.svc.calls, " ") != "unload remove" || f.svc.unit != "" || f.svc.loaded {
		t.Fatalf("daemon left behind: calls %v, unit %q, loaded %v", f.svc.calls, f.svc.unit, f.svc.loaded)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Beacon's policy left behind: %v", err)
	}
	// Enabling again is not blocked by a policy nothing records.
	f.enable(t)
}

// Without state, a policy file an administrator edited is not Beacon's alone, so it is kept.
func TestLinuxDisableWithoutStateKeepsEditedPolicy(t *testing.T) {
	f, path := linuxFixture(t)
	f.enable(t)
	_, statePath, _ := paths(f.dir)
	if err := os.Remove(statePath); err != nil {
		t.Fatal(err)
	}
	var policy map[string]json.RawMessage
	data, _ := os.ReadFile(path)
	if err := json.Unmarshal(data, &policy); err != nil {
		t.Fatal(err)
	}
	policy["HomepageLocation"] = json.RawMessage(`"https://example.org"`)
	edited, _ := json.Marshal(policy)
	if err := os.WriteFile(path, edited, 0644); err != nil {
		t.Fatal(err)
	}
	if err := Disable(); !errors.Is(err, ErrNotEnabled) {
		t.Fatalf("Disable = %v, want ErrNotEnabled", err)
	}
	if now, _ := os.ReadFile(path); string(now) != string(edited) {
		t.Fatalf("edited policy changed: %s", now)
	}
}

func TestLinuxBrowserPolicyConflictsAndEdits(t *testing.T) {
	f, path := linuxFixture(t)
	write := func(path, data string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(data), 0644); err != nil {
			t.Fatal(err)
		}
	}
	other := filepath.Join(filepath.Dir(path), "admin.json")
	write(other, `{"ProxyMode":"auto_detect"}`)
	if _, err := Enable(EnableOptions{LogPath: f.log}); err == nil || !strings.Contains(err.Error(), "ProxyMode") || len(f.svc.calls) != 0 {
		t.Fatalf("conflict: %v %v", err, f.svc.calls)
	}
	write(other, `{"HomepageLocation":"https://example.org"}`)
	// Chrome reads a policy file whatever its name.
	for _, name := range []string{"corp-proxy", "corp.json.bak"} {
		unnamed := filepath.Join(filepath.Dir(path), "..", "recommended", name)
		write(unnamed, `{"ProxyServer":"corp.test:3128"}`)
		if _, err := Enable(EnableOptions{LogPath: f.log}); err == nil || !strings.Contains(err.Error(), "ProxyServer") || len(f.svc.calls) != 0 {
			t.Fatalf("conflict in %s: %v %v", name, err, f.svc.calls)
		}
		if err := os.Remove(unnamed); err != nil {
			t.Fatal(err)
		}
	}
	f.enable(t)
	data, _ := os.ReadFile(path)
	write(path, strings.Replace(string(data), PACURL(), "http://admin.test/config", 1))
	if st := ReadStatus(); st.Services[0].Proxy || !st.CATrusted {
		t.Fatalf("edited PAC: %+v", st)
	}
	if _, err := Enable(EnableOptions{LogPath: f.log}); err == nil {
		t.Fatal("replaced admin policy")
	}
	if err := Disable(); err != nil {
		t.Fatal(err)
	}
	data, _ = os.ReadFile(path)
	if !strings.Contains(string(data), "admin.test") || strings.Contains(string(data), "CACertificates") {
		t.Fatalf("after disable: %s", data)
	}
}

func TestLinuxBrowserPrerequisites(t *testing.T) {
	f, _ := linuxFixture(t)
	run = func(string, ...string) (string, error) { return "Google Chrome 131.0", nil }
	if _, err := Enable(EnableOptions{LogPath: f.log}); err == nil || len(f.svc.calls) != 0 {
		t.Fatal("accepted old Chrome")
	}
	linuxBrowsers = nil
	if _, err := Enable(EnableOptions{LogPath: f.log}); err == nil || len(f.svc.calls) != 0 {
		t.Fatal("enabled without a browser")
	}
}

// Grok's host is .grok.com (leading dot for suffix match). The CA stores grok.com; status,
// re-enable and disable must still treat the Chrome policy as Beacon's.
func TestLinuxBrowserGrokLeadingDotHost(t *testing.T) {
	f, path := linuxFixture(t)
	apps := []string{"claude", "chatgpt", "grok"}
	res, err := Enable(EnableOptions{LogPath: f.log, Apps: apps})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(res.Apps, apps) || !slices.Equal(settingsHosts(t, f), []string{"claude.ai", "chatgpt.com", ".grok.com"}) {
		t.Fatalf("apps %v hosts %v", res.Apps, settingsHosts(t, f))
	}
	st := ReadStatus()
	if !st.Enabled || !st.CATrusted || len(st.Services) != 1 || !st.Services[0].Proxy {
		t.Fatalf("status %+v", st)
	}
	wantDNS := []string{"claude.ai", "chatgpt.com", "grok.com"}
	if got := policyPermittedDNS(t, path); !slices.Equal(got, wantDNS) {
		t.Fatalf("policy DNS %v, want %v", got, wantDNS)
	}
	if _, err := Enable(EnableOptions{LogPath: f.log, Apps: apps}); err != nil {
		t.Fatalf("re-enable: %v", err)
	}
	if st := ReadStatus(); !st.CATrusted {
		t.Fatalf("CA untrusted after re-enable: %+v", st)
	}
	if err := Disable(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("policy after disable: %v", err)
	}
}

func policyPermittedDNS(t *testing.T, path string) []string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var policy struct {
		Anchors []chromeAnchor `json:"CACertificatesWithConstraints"`
	}
	if err := json.Unmarshal(data, &policy); err != nil || len(policy.Anchors) != 1 {
		t.Fatalf("policy %s: %v", data, err)
	}
	return policy.Anchors[0].Constraints.DNS
}

func TestBrowserMajorSkipsLoggedWarnings(t *testing.T) {
	for out, want := range map[string]int{
		"Google Chrome 145.1.2.3":                        145,
		"Chromium 132.0.6834.110 built on Debian 12.9\n": 132,
		"[1212/185531.732572:WARNING:chrome/app/chrome_main_linux.cc:84] Read channel stable from /opt/google/chrome/CHROME_VERSION_EXTRA\nGoogle Chrome 158.0.8127.88 \n": 158,
		"":                   0,
		"Google Chrome beta": 0,
	} {
		if got := browserMajor(out); got != want {
			t.Errorf("browserMajor(%q) = %d, want %d", out, got, want)
		}
	}
}
