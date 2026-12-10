package netd

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// A state.json as the released beacon-netd writes it loads, reconciles and disables: what it
// records about each network service is what Disable puts back.
func TestStateTheReleaseWroteStillWorks(t *testing.T) {
	f := newFixture(t)
	raw, err := os.ReadFile(filepath.Join("testdata", "state-release.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(f.dir, "ca"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.dir, "ca", "ca.pem"), []byte(testSHA1), 0o644); err != nil {
		t.Fatal(err)
	}
	dirJSON, _ := json.Marshal(f.dir)
	data := strings.ReplaceAll(string(raw), `"{{DIR}}`, strings.TrimSuffix(string(dirJSON), `"`))
	if err := os.WriteFile(filepath.Join(f.dir, "state.json"), []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
	// The Mac as that enable left it: both services on the PAC file, a VPN that refused it, the CA
	// trusted and the daemon running.
	f.mac.services = append(f.mac.services, "VPN")
	f.mac.proxies["Wi-Fi"] = &proxySettings{autoURL: PACURL(), autoEnabled: true}
	f.mac.proxies["Thunderbolt Bridge"] = &proxySettings{autoURL: PACURL(), autoEnabled: true}
	f.mac.proxies["VPN"] = &proxySettings{}
	f.mac.keychain[testSHA1], f.mac.trust[testSHA1] = true, true
	f.svc.unit, f.svc.loaded, f.svc.running = "/opt/beacon/bin/beacon-netd "+filepath.Join(f.dir, "netd.json"), true, true

	state, err := ReadState()
	if err != nil {
		t.Fatal(err)
	}
	if len(state.Services) != 2 || state.Services["Wi-Fi"] != (PriorProxy{URL: "http://wpad.example/old.pac", Enabled: true}) ||
		state.Services["Thunderbolt Bridge"] != (PriorProxy{}) || !slices.Equal(state.Skipped, []string{"VPN"}) ||
		!slices.Equal(state.Apps, []string{"claude", "chatgpt"}) || state.CA.SHA1 != testSHA1 || state.Disabling {
		t.Fatalf("state %+v", state)
	}
	res, err := Reconcile(ReconcileOptions{LogPath: f.log, Restart: true})
	if err != nil || !res.Restarted || res.Warning != "" {
		t.Fatalf("reconcile = %+v, %v", res, err)
	}
	if hosts := settingsHosts(t, f); !slices.Equal(hosts, []string{"claude.ai", "chatgpt.com"}) {
		t.Fatalf("hosts %v", hosts)
	}
	if st := ReadStatus(); !st.Enabled || !st.CATrusted || !slices.Equal(st.Services, []ServiceStatus{{"Wi-Fi", true}, {"Thunderbolt Bridge", true}}) {
		t.Fatalf("status %+v", st)
	}
	if err := Disable(); err != nil {
		t.Fatal(err)
	}
	if p := *f.mac.proxies["Wi-Fi"]; p != (proxySettings{autoURL: "http://wpad.example/old.pac", autoEnabled: true}) {
		t.Errorf("Wi-Fi %+v", p)
	}
	if p := *f.mac.proxies["Thunderbolt Bridge"]; p != (proxySettings{}) {
		t.Errorf("Thunderbolt Bridge %+v", p)
	}
	if f.mac.trust[testSHA1] || f.mac.keychain[testSHA1] {
		t.Error("CA still trusted")
	}
	if _, err := os.Stat(f.dir); !errors.Is(err, os.ErrNotExist) {
		t.Error("state directory kept")
	}
}
