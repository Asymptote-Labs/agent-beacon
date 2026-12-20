package cmd

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/diagnostics"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/lifecycle"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/netd"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/service"
)

// stubNetd replaces the netd calls and the platform checks; it returns the options Enable got and
// how many times it was called.
func stubNetd(t *testing.T, privileged, tty bool) (*netd.EnableOptions, *int) {
	t.Helper()
	var got netd.EnableOptions
	calls := 0
	oldEnable, oldPriv, oldTTY, oldGOOS, oldPlanned, oldRead := enableNetd, netdPrivileged, netdIsTTY, netdGOOS, plannedNetdApps, readNetd
	enableNetd = func(o netd.EnableOptions) (netd.EnableResult, error) {
		got = o
		calls++
		return netd.EnableResult{Services: []string{"Wi-Fi"}, Skipped: []string{"ProtonVPN: refused"},
			CA: netd.CA{Cert: "/x/ca/ca.pem", SHA1: "AB"}, Apps: o.Apps}, nil
	}
	plannedNetdApps = func(names []string) ([]string, error) {
		if names != nil {
			return netd.ParseApps(names)
		}
		return netd.DefaultApps(), nil
	}
	readNetd = func() netd.Status { return netd.Status{} }
	netdPrivileged = func() bool { return privileged }
	netdIsTTY = func() bool { return tty }
	netdGOOS = func() string { return "darwin" }
	for _, key := range []string{"CI", "CONTINUOUS_INTEGRATION", "GITHUB_ACTIONS", "GITLAB_CI", "BUILDKITE", "JENKINS_URL", "TEAMCITY_VERSION"} {
		t.Setenv(key, "")
	}
	t.Cleanup(func() {
		enableNetd, netdPrivileged, netdIsTTY, netdGOOS, plannedNetdApps, readNetd = oldEnable, oldPriv, oldTTY, oldGOOS, oldPlanned, oldRead
	})
	return &got, &calls
}

func runProxyCmd(t *testing.T, stdin string, args ...string) (string, error) {
	t.Helper()
	saved, savedYes, savedStdin, savedApps, savedManaged, savedOut := endpointOpts, netdConfirmYes, netdStdin, netdApps, netdManaged, netdKitOut
	t.Cleanup(func() {
		endpointOpts, netdConfirmYes, netdStdin, netdApps, netdManaged, netdKitOut = saved, savedYes, savedStdin, savedApps, savedManaged, savedOut
	})
	netdConfirmYes, netdApps, netdManaged, netdKitOut = false, nil, false, ""
	netdStdin = strings.NewReader(stdin)
	cmd := newEndpointProxyCommand()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs(args)
	err := cmd.Execute()
	return out.String(), err
}

func TestProxyEnableAsksFirst(t *testing.T) {
	got, calls := stubNetd(t, true, true)
	out, err := runProxyCmd(t, "n\n", "enable", "--system")
	if err == nil || *calls != 0 || !strings.Contains(out, "every account on this Mac") {
		t.Fatalf("declined: %v, %d calls\n%s", err, *calls, out)
	}
	out, err = runProxyCmd(t, "y\n", "enable", "--system")
	if err != nil || *calls != 1 || got.LogPath == "" {
		t.Fatalf("accepted: %v, %d calls, %+v\n%s", err, *calls, *got, out)
	}
	for _, want := range []string{"recording Claude and ChatGPT", "Wi-Fi", "Warning: not attached to ProtonVPN", "Quit and reopen the apps"} {
		if !strings.Contains(out, want) {
			t.Fatalf("output lacks %q:\n%s", want, out)
		}
	}
}

// Without a terminal to confirm on, enabling needs --yes: it records every account's chats.
func TestProxyEnableNeedsYesWithoutATerminal(t *testing.T) {
	_, calls := stubNetd(t, true, false)
	if _, err := runProxyCmd(t, "", "enable", "--system"); err == nil || !strings.Contains(err.Error(), "--yes") || *calls != 0 {
		t.Fatalf("no terminal: %v, %d calls", err, *calls)
	}
	if _, err := runProxyCmd(t, "", "enable", "--system", "--yes"); err != nil || *calls != 1 {
		t.Fatalf("--yes: %v, %d calls", err, *calls)
	}
}

func TestProxyRefusesUserModeUnprivilegedRunsAndOtherPlatforms(t *testing.T) {
	_, calls := stubNetd(t, true, true)
	if _, err := runProxyCmd(t, "y\n", "enable"); err == nil || !strings.Contains(err.Error(), "--system") {
		t.Fatalf("user mode: %v", err)
	}
	stubNetd(t, false, true)
	if _, err := runProxyCmd(t, "y\n", "enable", "--system"); err == nil || !strings.Contains(err.Error(), "elevated") {
		t.Fatalf("unprivileged: %v", err)
	}
	netdGOOS = func() string { return "freebsd" }
	if _, err := runProxyCmd(t, "y\n", "enable", "--system", "--yes"); err == nil || !strings.Contains(err.Error(), "macOS") {
		t.Fatalf("FreeBSD: %v", err)
	}
	if *calls != 0 {
		t.Fatalf("Enable ran %d times", *calls)
	}
}

func TestProxyDisableWhenNotEnabled(t *testing.T) {
	stubNetd(t, true, true)
	old := disableNetd
	disableNetd = func() error { return netd.ErrNotEnabled }
	t.Cleanup(func() { disableNetd = old })
	out, err := runProxyCmd(t, "", "disable", "--system")
	if err != nil || !strings.Contains(out, "not enabled") {
		t.Fatalf("%v\n%s", err, out)
	}
	disableNetd = func() error { return errors.New("launchctl failed") }
	if _, err := runProxyCmd(t, "", "disable", "--system"); err == nil {
		t.Fatal("a failed disable was reported as done")
	}
}

func TestProxyStatusLineNamesWhatIsWrong(t *testing.T) {
	old := netdGOOS
	netdGOOS = func() string { return "darwin" }
	t.Cleanup(func() { netdGOOS = old })
	if got := netdStatusLine(netd.Status{}); got != "beacon-netd: not enabled" {
		t.Fatalf("not enabled: %q", got)
	}
	if got := netdStatusLine(netd.Status{Unfinished: true}); !strings.Contains(got, "disable --system` again") {
		t.Fatalf("unfinished: %q", got)
	}
	healthy := netd.Status{Enabled: true, Answering: true, CATrusted: true,
		Service:  service.Status{Loaded: true, Running: true},
		Services: []netd.ServiceStatus{{Name: "Wi-Fi", Proxy: true}}}
	if got := netdStatusLine(healthy); strings.Contains(got, ";") {
		t.Fatalf("healthy: %q", got)
	}
	broken := healthy
	broken.CATrusted = false
	broken.Answering = false
	broken.Services = []netd.ServiceStatus{{Name: "Wi-Fi", Proxy: false}}
	got := netdStatusLine(broken)
	for _, want := range []string{"not answering", "CA is not trusted", "Wi-Fi no longer uses it"} {
		if !strings.Contains(got, want) {
			t.Fatalf("broken: %q lacks %q", got, want)
		}
	}
}

func TestNetdDoctorCheck(t *testing.T) {
	healthy := netd.Status{Enabled: true, Answering: true, CATrusted: true,
		State:    &netd.State{CA: netd.CA{NotAfter: time.Now().Add(365 * 24 * time.Hour)}},
		Service:  service.Status{Loaded: true, Running: true},
		Services: []netd.ServiceStatus{{Name: "Wi-Fi", Proxy: true}}}
	if c := netdCheck(healthy); c.Status != diagnostics.StatusOK {
		t.Fatalf("healthy: %+v", c)
	}
	for evidence, breakIt := range map[string]func(*netd.Status){
		"netd_not_running":            func(s *netd.Status) { s.Answering = false },
		"netd_ca_untrusted":           func(s *netd.Status) { s.CATrusted = false },
		"netd_proxy_settings_missing": func(s *netd.Status) { s.Services = []netd.ServiceStatus{{Name: "Wi-Fi"}} },
		"netd_ca_expiring": func(s *netd.Status) {
			s.State = &netd.State{CA: netd.CA{NotAfter: time.Now().Add(10 * 24 * time.Hour)}}
		},
		"netd_disable_unfinished": func(s *netd.Status) { *s = netd.Status{Unfinished: true} },
	} {
		st := healthy
		breakIt(&st)
		c := netdCheck(st)
		if c.Evidence != evidence || c.Status == diagnostics.StatusOK || c.Action == "" {
			t.Errorf("%s: %+v", evidence, c)
		}
		// doctor --fix never enables beacon-netd itself: that needs a person's consent.
		plan := planDoctorFixes(doctorResult{Checks: []diagnostics.Check{c}}, lifecycle.Status{})
		if len(plan.Fixes) != 0 || len(plan.Skipped) != 1 {
			t.Errorf("%s: doctor plan %+v", evidence, plan)
		}
	}
}

// The consent text names each app to be recorded and the hosts decrypted for it; --apps chooses
// them, and an app that does not exist is refused before anything is asked or changed.
func TestProxyEnableNamesTheAppsItRecords(t *testing.T) {
	got, calls := stubNetd(t, true, true)
	out, err := runProxyCmd(t, "y\n", "enable", "--system")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Claude: the desktop app and claude.ai in a browser (decrypts claude.ai)", "ChatGPT: the desktop app and chatgpt.com in a browser (decrypts chatgpt.com)", "--apps names it"} {
		if !strings.Contains(out, want) {
			t.Fatalf("consent lacks %q:\n%s", want, out)
		}
	}
	if strings.Join(got.Apps, ",") != "claude,chatgpt" {
		t.Fatalf("apps %v", got.Apps)
	}

	if strings.Contains(out, "Granola") {
		t.Fatalf("Granola was offered without being named:\n%s", out)
	}
	out, err = runProxyCmd(t, "y\n", "enable", "--system", "--apps", "claude,granola")
	if err != nil || strings.Join(got.Apps, ",") != "claude,granola" || !strings.Contains(out, "(decrypts stream.api.granola.ai)") {
		t.Fatalf("--apps claude,granola: %v %v\n%s", err, got.Apps, out)
	}
	out, err = runProxyCmd(t, "y\n", "enable", "--system", "--apps", "chatgpt")
	if err != nil || strings.Join(got.Apps, ",") != "chatgpt" || strings.Contains(out, "decrypts claude.ai") {
		t.Fatalf("--apps chatgpt: %v %v\n%s", err, got.Apps, out)
	}

	before := *calls
	for _, bad := range []string{"all", "copilot", ""} {
		if _, err := runProxyCmd(t, "y\n", "enable", "--system", "--apps", bad); err == nil {
			t.Errorf("--apps %q accepted", bad)
		}
	}
	if *calls != before {
		t.Fatal("Enable ran for apps that do not exist")
	}
}

func TestProxyAppsListsWhatCanBeRecorded(t *testing.T) {
	stubNetd(t, false, false)
	out, err := runProxyCmd(t, "", "apps")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"claude", "chatgpt", "Decrypts chatgpt.com; recorded unless --apps leaves it out",
		"granola", "Decrypts stream.api.granola.ai; recorded only when --apps names it", "never the transcript",
		"grok", "Decrypts .grok.com; recorded only when --apps names it",
		"not enabled on this Mac", "--apps <app>,<app>"} {
		if !strings.Contains(out, want) {
			t.Fatalf("apps output lacks %q:\n%s", want, out)
		}
	}
	readNetd = func() netd.Status {
		return netd.Status{Enabled: true, State: &netd.State{Apps: []string{"chatgpt"}}}
	}
	out, err = runProxyCmd(t, "", "apps", "--json")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, `"name":"chatgpt"`) || !strings.Contains(out, `"on":true`) || !strings.Contains(out, `"on":false`) {
		t.Fatalf("json %s", out)
	}
}

// On Windows, enable runs elevated in system mode, and the consent says what changes for the whole
// PC: the Root store, a machine-wide proxy configuration that overrides every account's own, even
// accounts not signed in, and that running apps may need a restart.
func TestProxyEnableOnWindows(t *testing.T) {
	_, calls := stubNetd(t, true, true)
	netdGOOS = func() string { return "windows" }
	out, err := runProxyCmd(t, "y\n", "enable", "--system")
	if err != nil || *calls != 1 {
		t.Fatalf("enable: %v, %d calls\n%s", err, *calls, out)
	}
	for _, want := range []string{"every account on this PC", "LocalMachine Root", "only for those hosts",
		"machine-wide proxy auto-configuration", "including accounts not signed in now", "overrides their own proxy",
		"may need a restart", "BeaconNetd", "Proxy settings: machine-wide"} {
		if !strings.Contains(out, want) {
			t.Fatalf("output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "sudo") || strings.Contains(out, "this Mac") || strings.Contains(out, "keychain") {
		t.Fatalf("Windows output names macOS:\n%s", out)
	}
	stubNetd(t, false, true)
	netdGOOS = func() string { return "windows" }
	if _, err := runProxyCmd(t, "y\n", "enable", "--system"); err == nil || !strings.Contains(err.Error(), "elevated") {
		t.Fatalf("not elevated: %v", err)
	}
	if _, err := runProxyCmd(t, "y\n", "enable"); err == nil || !strings.Contains(err.Error(), "--system") {
		t.Fatalf("user mode: %v", err)
	}
}

// Doctor on Windows names a port another program holds, and its commands run from an elevated
// shell rather than with sudo.
func TestNetdDoctorCheckOnWindows(t *testing.T) {
	old := netdGOOS
	netdGOOS = func() string { return "windows" }
	t.Cleanup(func() { netdGOOS = old })
	healthy := netd.Status{Enabled: true, Answering: true, CATrusted: true,
		State:    &netd.State{CA: netd.CA{NotAfter: time.Now().Add(365 * 24 * time.Hour)}},
		Service:  service.Status{Loaded: true, Running: true},
		Services: []netd.ServiceStatus{{Name: "machine", Proxy: true}}}
	if c := netdCheck(healthy); c.Status != diagnostics.StatusOK || c.Target != "BeaconNetd" {
		t.Fatalf("healthy: %+v", c)
	}
	for evidence, breakIt := range map[string]func(*netd.Status){
		"netd_port_owner_mismatch":    func(s *netd.Status) { s.PortHolder = "process 4242 (nginx.exe)" },
		"netd_not_running":            func(s *netd.Status) { s.Service.Running = false },
		"netd_ca_untrusted":           func(s *netd.Status) { s.CATrusted = false },
		"netd_proxy_settings_missing": func(s *netd.Status) { s.Services = []netd.ServiceStatus{{Name: "machine"}} },
		"netd_disable_unfinished":     func(s *netd.Status) { *s = netd.Status{Unfinished: true} },
	} {
		st := healthy
		breakIt(&st)
		c := netdCheck(st)
		if c.Evidence != evidence || c.Status == diagnostics.StatusOK || c.Action == "" || strings.Contains(c.Action, "sudo") ||
			!strings.Contains(c.Action, "elevated shell") {
			t.Errorf("%s: %+v", evidence, c)
		}
		if evidence == "netd_port_owner_mismatch" && !strings.Contains(c.Message, "nginx.exe") {
			t.Errorf("%s does not name the process: %s", evidence, c.Message)
		}
		plan := planDoctorFixes(doctorResult{Checks: []diagnostics.Check{c}}, lifecycle.Status{})
		if len(plan.Fixes) != 0 || len(plan.Skipped) != 1 {
			t.Errorf("%s: doctor plan %+v", evidence, plan)
		}
	}
	if line := netdStatusLine(netd.Status{Enabled: true, Answering: true, CATrusted: true, PortHolder: "process 4242 (nginx.exe)",
		Service: service.Status{Running: true}}); !strings.Contains(line, "held by process 4242") {
		t.Fatalf("status line %q", line)
	}
	if line := netdStatusLine(netd.Status{Unfinished: true}); !strings.Contains(line, "`beacon endpoint proxy disable --system` again from an elevated shell") {
		t.Fatalf("unfinished status line %q", line)
	}
	// Doctor run from a shell that is not elevated cannot ask the SCM about the service: a daemon
	// answering on its port is running, and one that does not answer is still reported.
	denied := healthy
	denied.Service = service.Status{Unknown: true, Message: "open the Windows Service Control Manager: Access is denied."}
	if c := netdCheck(denied); c.Status != diagnostics.StatusOK {
		t.Fatalf("a healthy daemon the SCM would not describe: %+v", c)
	}
	denied.Answering = false
	if c := netdCheck(denied); c.Evidence != "netd_not_running" {
		t.Fatalf("a daemon not answering, the SCM not asked: %+v", c)
	}
}

func TestLinuxProxyConsent(t *testing.T) {
	_, calls := stubNetd(t, true, true)
	netdGOOS = func() string { return "linux" }
	out, err := runProxyCmd(t, "n\n", "enable", "--system", "--apps", "claude")
	if err == nil || *calls != 0 {
		t.Fatalf("declined: %v calls %d", err, *calls)
	}
	for _, want := range []string{"every account", "Google Chrome", "Debian Chromium", "claude.ai", "systemd", "overrides", "disable --system"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %s: %s", want, out)
		}
	}
	if strings.Contains(out, "this Mac") || strings.Contains(out, "chatgpt.com") {
		t.Fatal(out)
	}
}
