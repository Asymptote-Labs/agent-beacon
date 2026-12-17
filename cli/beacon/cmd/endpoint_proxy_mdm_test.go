package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/diagnostics"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/netd"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/service"
)

// The kit needs no root, no system install and no Beacon on the admin's machine, and never
// replaces a file.
func TestProxyMDMKitWritesTheKit(t *testing.T) {
	stubNetd(t, false, false)
	dir := filepath.Join(t.TempDir(), "kit")
	out, err := runProxyCmd(t, "", "mdm-kit", "--apps", "claude,gemini", "--out", dir)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, want := range []string{"Claude and Gemini", netd.KitProfileFile, netd.KitScriptFile, "claude.ai, gemini.google.com", "private key"} {
		if !strings.Contains(out, want) {
			t.Fatalf("output lacks %q:\n%s", want, out)
		}
	}
	for _, name := range []string{netd.KitProfileFile, netd.KitScriptFile, netd.KitCertFile, netd.KitKeyFile} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := runProxyCmd(t, "", "mdm-kit", "--out", dir); err == nil {
		t.Fatal("wrote a kit over another")
	}
	if _, err := runProxyCmd(t, "", "mdm-kit", "--apps", "nope", "--out", t.TempDir()); err == nil {
		t.Fatal("made a kit for an unknown app")
	}
	if _, err := runProxyCmd(t, "", "mdm-kit"); err == nil || !strings.Contains(err.Error(), "out") {
		t.Fatalf("without --out: %v", err)
	}

	// --json carries the fingerprints, never the key.
	jsonDir := filepath.Join(t.TempDir(), "kit")
	out, err = runProxyCmd(t, "", "mdm-kit", "--out", jsonDir, "--json")
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Apps   []string `json:"apps"`
		SHA256 string   `json:"sha256"`
		Files  []string `json:"files"`
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil || !slices.Equal(got.Apps, netd.DefaultApps()) || len(got.SHA256) != 64 || len(got.Files) != 4 {
		t.Fatalf("json %q: %+v %v", out, got, err)
	}
	if strings.Contains(out, "PRIVATE KEY") {
		t.Fatal("--json printed the key")
	}
}

func stubManagedNetd(t *testing.T, tty bool) (*netd.EnableOptions, *int) {
	t.Helper()
	got, calls := stubNetd(t, true, tty)
	old := stagedKitApps
	stagedKitApps = func() ([]string, error) { return []string{"claude", "perplexity"}, nil }
	t.Cleanup(func() { stagedKitApps = old })
	enableNetd = func(o netd.EnableOptions) (netd.EnableResult, error) {
		*got = o
		*calls++
		return netd.EnableResult{Managed: true, Apps: []string{"claude", "perplexity"},
			CA: netd.CA{SHA256: "CAFE", NotAfter: time.Date(2029, 12, 15, 0, 0, 0, 0, time.UTC)}}, nil
	}
	return got, calls
}

func TestProxyEnableManaged(t *testing.T) {
	got, calls := stubManagedNetd(t, false)
	out, err := runProxyCmd(t, "", "enable", "--system", "--managed", "--yes")
	if err != nil || *calls != 1 || !got.Managed || got.Apps != nil {
		t.Fatalf("%v, %d calls, %+v\n%s", err, *calls, *got, out)
	}
	for _, want := range []string{"from the MDM kit", "Claude", "Perplexity", "CAFE", netd.KitProfileFile} {
		if !strings.Contains(out, want) {
			t.Fatalf("output lacks %q:\n%s", want, out)
		}
	}
	// With the profile installed, nothing is said about it.
	readNetd = func() netd.Status { return netd.Status{Enabled: true, CATrusted: true, ProxyInEffect: true} }
	if out, _ = runProxyCmd(t, "", "enable", "--system", "--managed", "--yes"); strings.Contains(out, netd.KitProfileFile) {
		t.Fatalf("named the profile although it is installed:\n%s", out)
	}

	if _, err := runProxyCmd(t, "", "enable", "--system", "--managed", "--yes", "--apps", "claude"); err == nil || !strings.Contains(err.Error(), "mdm-kit") {
		t.Fatalf("--apps with --managed: %v", err)
	}
	if _, err := runProxyCmd(t, "", "enable", "--system", "--managed"); err == nil || !strings.Contains(err.Error(), "--yes") {
		t.Fatalf("no terminal, no --yes: %v", err)
	}
	// A new kit whose profile has not arrived is staged and waits: the script's run succeeds.
	enableNetd = func(netd.EnableOptions) (netd.EnableResult, error) {
		return netd.EnableResult{}, netd.ErrKitAwaitsProfile
	}
	out, err = runProxyCmd(t, "", "enable", "--system", "--managed", "--yes")
	if err != nil || !strings.Contains(out, "Staged the new MDM kit. This Mac's proxy sends the apps to beacon-netd") {
		t.Fatalf("a kit waiting for its profile: %v\n%s", err, out)
	}
	stagedKitApps = func() ([]string, error) { return nil, errors.New("no MDM kit is staged") }
	if _, err := runProxyCmd(t, "", "enable", "--system", "--managed", "--yes"); err == nil {
		t.Fatal("enabled without a kit")
	}
	netdGOOS = func() string { return "windows" }
	if _, err := runProxyCmd(t, "", "enable", "--system", "--managed", "--yes"); err == nil || !strings.Contains(err.Error(), "macOS") {
		t.Fatalf("on Windows: %v", err)
	}
	if *calls != 2 {
		t.Fatalf("Enable ran %d times", *calls)
	}
}

// On a terminal, --managed asks with text that says the MDM's profile, not Beacon, trusts the CA
// and sets the proxy.
func TestProxyEnableManagedAsksOnATerminal(t *testing.T) {
	_, calls := stubManagedNetd(t, true)
	out, err := runProxyCmd(t, "n\n", "enable", "--system", "--managed")
	if err == nil || *calls != 0 {
		t.Fatalf("declined: %v, %d calls", err, *calls)
	}
	for _, want := range []string{"Perplexity: www.perplexity.ai in a browser (decrypts www.perplexity.ai)", "MDM kit", "configuration profile"} {
		if !strings.Contains(out, want) {
			t.Fatalf("consent lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "trust it in the System keychain") || strings.Contains(out, "point the automatic proxy") {
		t.Fatalf("the managed consent says Beacon changes trust or proxies:\n%s", out)
	}
}

func TestProxyDisableManagedNamesTheProfile(t *testing.T) {
	stubNetd(t, true, true)
	old := disableNetd
	disableNetd = func() error { return nil }
	t.Cleanup(func() { disableNetd = old })
	readNetd = func() netd.Status { return netd.Status{Enabled: true, State: &netd.State{Managed: true}} }
	out, err := runProxyCmd(t, "", "disable", "--system")
	if err != nil || !strings.Contains(out, "Remove "+netd.KitProfileFile) {
		t.Fatalf("%v\n%s", err, out)
	}
}

func TestProxyStatusManaged(t *testing.T) {
	stubNetd(t, true, true)
	st := netd.Status{Enabled: true, Answering: true, CATrusted: false, ProxyInEffect: false,
		Service: service.Status{Loaded: true, Running: true},
		State:   &netd.State{Managed: true, Apps: []string{"claude"}, CA: netd.CA{SHA1: "AB", NotAfter: time.Now().Add(1000 * 24 * time.Hour)}}}
	readNetd = func() netd.Status { return st }
	out, err := runProxyCmd(t, "", "status", "--system")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"NOT trusted", "Managed:", "install " + netd.KitProfileFile, "proxy does not use it"} {
		if !strings.Contains(out, want) {
			t.Fatalf("status lacks %q:\n%s", want, out)
		}
	}
}

func TestNetdDoctorCheckManaged(t *testing.T) {
	healthy := netd.Status{Enabled: true, Answering: true, CATrusted: true, ProxyInEffect: true,
		State:   &netd.State{Managed: true, CA: netd.CA{NotAfter: time.Now().Add(365 * 24 * time.Hour)}},
		Service: service.Status{Loaded: true, Running: true}}
	if c := netdCheck(healthy); c.Status != diagnostics.StatusOK {
		t.Fatalf("healthy: %+v", c)
	}
	for evidence, breakIt := range map[string]func(*netd.Status){
		"netd_ca_untrusted":           func(s *netd.Status) { s.CATrusted = false },
		"netd_proxy_settings_missing": func(s *netd.Status) { s.ProxyInEffect = false },
		"netd_kit_switch_failed": func(s *netd.Status) {
			s.KitSwitchFailure = "switching to the MDM kit staged on this Mac failed 2 times"
		},
		"netd_ca_expiring": func(s *netd.Status) {
			s.State = &netd.State{Managed: true, Apps: []string{"claude", "perplexity"}, CA: netd.CA{NotAfter: time.Now().Add(10 * 24 * time.Hour)}}
		},
	} {
		st := healthy
		breakIt(&st)
		c := netdCheck(st)
		if c.Evidence != evidence || c.Status == diagnostics.StatusOK {
			t.Errorf("%s: %+v", evidence, c)
		}
		// A new kit made as doctor says keeps the apps the fleet records, opt-in ones included.
		if evidence == "netd_ca_expiring" && !strings.Contains(c.Action, "--apps claude,perplexity") {
			t.Errorf("renewal advice %q drops the recorded apps", c.Action)
		}
		if evidence == "netd_kit_switch_failed" && (!strings.Contains(c.Message, "failed 2 times") || !strings.Contains(c.Action, "com.beacon.endpoint.netd-kit.err")) {
			t.Errorf("kit switch: %+v", c)
		}
		// The fix is the MDM's, never `enable`.
		if strings.Contains(c.Action, "proxy enable") {
			t.Errorf("%s: a managed Mac is told to %q", evidence, c.Action)
		}
	}
}

func TestProxyApplyKit(t *testing.T) {
	stubNetd(t, true, false)
	old := applyStagedKit
	t.Cleanup(func() { applyStagedKit = old })
	var gotLog string
	applyStagedKit = func(logPath string, w io.Writer) (bool, error) {
		gotLog = logPath
		fmt.Fprintln(w, "beacon-netd is running from the new MDM kit.")
		return true, nil
	}
	out, err := runProxyCmd(t, "", "apply-kit", "--system")
	if err != nil || !strings.Contains(out, "running from the new MDM kit") || gotLog == "" {
		t.Fatalf("applied: %v %q (log %q)", err, out, gotLog)
	}
	applyStagedKit = func(string, io.Writer) (bool, error) { return false, nil }
	if out, err := runProxyCmd(t, "", "apply-kit", "--system"); err != nil || out != "" {
		t.Fatalf("waiting: %v %q", err, out)
	}
	applyStagedKit = func(string, io.Writer) (bool, error) { return false, errors.New("health check failed") }
	if _, err := runProxyCmd(t, "", "apply-kit", "--system"); err == nil {
		t.Fatal("a failed apply exited 0")
	}
}
