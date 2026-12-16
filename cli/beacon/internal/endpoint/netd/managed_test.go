package netd

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
)

// newManagedFixture is the fake Mac with the clock at the kit's creation, so its CA is current.
func newManagedFixture(t *testing.T) *fixture {
	t.Helper()
	f := newFixture(t)
	oldNow := now
	now = func() time.Time { return kitTime }
	t.Cleanup(func() { now = oldNow })
	return f
}

// changedTrustOrProxy lists the calls that change trust or a network service's proxy settings,
// which only the MDM profile may do on a managed Mac.
func changedTrustOrProxy(f *fixture) []string {
	var out []string
	for _, c := range f.mutations() {
		if !strings.HasSuffix(strings.Fields(c)[0], "beacon-netd") && c != "scutil --proxy" {
			out = append(out, c)
		}
	}
	return out
}

func TestManagedEnableUsesTheKitAndChangesNoTrustOrProxy(t *testing.T) {
	testenv.RequirePOSIXFileModes(t)
	f := newManagedFixture(t)
	k := newTestKit(t, "claude", "chatgpt")
	stageKit(t, k, k.Apps)

	res, err := Enable(EnableOptions{LogPath: f.log, Managed: true})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Managed || !slices.Equal(res.Apps, k.Apps) || res.CA.SHA256 != k.SHA256 || len(res.Services) != 0 {
		t.Fatalf("result %+v", res)
	}
	if got := changedTrustOrProxy(f); len(got) != 0 {
		t.Fatalf("a managed enable changed trust or proxy settings: %v", got)
	}
	// beacon-netd loads the kit's CA from its own CA directory, kept as it keeps its own.
	_, _, caDir := paths(f.dir)
	key, _ := os.ReadFile(filepath.Join(caDir, "ca.key"))
	if !bytes.Equal(key, k.KeyPEM) {
		t.Fatal("the CA directory does not hold the kit's key")
	}
	for path, mode := range map[string]os.FileMode{caDir: 0o700, filepath.Join(caDir, "ca.key"): 0o600, filepath.Join(f.dir, managedCertFile): 0o644} {
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != mode {
			t.Errorf("%s is %v, want %v", path, fi.Mode().Perm(), mode)
		}
	}
	if got := settingsHosts(t, f); !slices.Equal(got, HostsFor(k.Apps)) {
		t.Fatalf("settings hosts %v", got)
	}
	state, err := ReadState()
	if err != nil || !state.Managed || state.CA.Cert != filepath.Join(f.dir, managedCertFile) || len(state.Services) != 0 {
		t.Fatalf("state %+v, %v", state, err)
	}
	if !f.svc.loaded {
		t.Fatal("the daemon was not started")
	}

	// Status asks macOS about the profile's trust and proxy, not the admin trust settings.
	st := ReadStatus()
	if !st.Enabled || st.CATrusted || st.ProxyInEffect || len(st.Services) != 0 {
		t.Fatalf("status before the profile: %+v", st)
	}
	if w := problems(nil, state); !strings.Contains(w, KitProfileFile) || strings.Contains(w, "enable") {
		t.Fatalf("problems before the profile: %q", w)
	}
	f.mac.profile = true
	if st = ReadStatus(); !st.CATrusted || !st.ProxyInEffect {
		t.Fatalf("status with the profile: %+v", st)
	}
	if w := problems(nil, state); w != "" {
		t.Fatalf("problems with the profile: %q", w)
	}

	// Enabling again from the same kit restarts in place and still changes nothing else.
	if _, err := Enable(EnableOptions{LogPath: f.log, Managed: true}); err != nil {
		t.Fatal(err)
	}
	if got := changedTrustOrProxy(f); len(got) != 0 {
		t.Fatalf("enabling again changed trust or proxy settings: %v", got)
	}
}

func TestManagedEnableRefuses(t *testing.T) {
	testenv.RequirePOSIXFileModes(t)
	t.Run("apps named on the command line", func(t *testing.T) {
		f := newManagedFixture(t)
		stageKit(t, newTestKit(t, "claude"), []string{"claude"})
		if _, err := Enable(EnableOptions{LogPath: f.log, Managed: true, Apps: []string{"claude"}}); err == nil {
			t.Fatal("took apps besides the kit's")
		}
	})
	t.Run("no kit", func(t *testing.T) {
		f := newManagedFixture(t)
		if _, err := Enable(EnableOptions{LogPath: f.log, Managed: true}); err == nil || !strings.Contains(err.Error(), KitScriptFile) {
			t.Fatalf("without a kit: %v", err)
		}
		if _, err := os.Stat(f.dir); err == nil {
			t.Fatal("a refused enable left a state directory")
		}
	})
	t.Run("a kit whose CA does not cover its apps", func(t *testing.T) {
		f := newManagedFixture(t)
		stageKit(t, newTestKit(t, "claude"), []string{"claude", "chatgpt"})
		if _, err := Enable(EnableOptions{LogPath: f.log, Managed: true}); err == nil || !strings.Contains(err.Error(), "chatgpt.com") {
			t.Fatalf("a CA that does not cover chatgpt.com: %v", err)
		}
	})
	t.Run("beacon-netd enabled here with a CA of its own", func(t *testing.T) {
		f := newManagedFixture(t)
		f.enable(t)
		stageKit(t, newTestKit(t, "claude"), []string{"claude"})
		before := len(f.mac.calls)
		if _, err := Enable(EnableOptions{LogPath: f.log, Managed: true}); err == nil || !strings.Contains(err.Error(), "disable") {
			t.Fatalf("over an unmanaged enable: %v", err)
		}
		if len(f.mac.calls) != before {
			t.Fatalf("a refused managed enable ran %v", f.mac.calls[before:])
		}
	})
	t.Run("a plain enable over a managed one", func(t *testing.T) {
		f := newManagedFixture(t)
		k := newTestKit(t, "claude")
		stageKit(t, k, k.Apps)
		if _, err := Enable(EnableOptions{LogPath: f.log, Managed: true}); err != nil {
			t.Fatal(err)
		}
		if _, err := Enable(EnableOptions{LogPath: f.log}); err == nil || !strings.Contains(err.Error(), "mdm-kit") {
			t.Fatalf("a plain enable over a managed one: %v", err)
		}
		if got := changedTrustOrProxy(f); len(got) != 0 {
			t.Fatalf("the refused enable changed %v", got)
		}
	})
	t.Run("off macOS", func(t *testing.T) {
		f := newManagedFixture(t)
		goos = "windows"
		if _, err := Enable(EnableOptions{LogPath: f.log, Managed: true}); err == nil || !strings.Contains(err.Error(), "macOS") {
			t.Fatalf("on Windows: %v", err)
		}
	})
}

func TestManagedEnableThatFailsPutsBackTheRunningKit(t *testing.T) {
	testenv.RequirePOSIXFileModes(t)
	f := newManagedFixture(t)
	first := newTestKit(t, "claude")
	stageKit(t, first, first.Apps)
	if _, err := Enable(EnableOptions{LogPath: f.log, Managed: true}); err != nil {
		t.Fatal(err)
	}
	second := newTestKit(t, "claude")
	stageKit(t, second, second.Apps)
	f.mac.profile = true
	f.healthy = os.ErrDeadlineExceeded
	if _, err := Enable(EnableOptions{LogPath: f.log, Managed: true}); err == nil {
		t.Fatal("enabled a daemon that did not answer")
	}
	_, _, caDir := paths(f.dir)
	if key, _ := os.ReadFile(filepath.Join(caDir, "ca.key")); !bytes.Equal(key, first.KeyPEM) {
		t.Fatal("the running kit's CA was not put back")
	}
	if state, _ := ReadState(); state.CA.SHA256 != first.SHA256 {
		t.Fatalf("state names %s", state.CA.SHA256)
	}
	// Status asks macOS about the public copy, so it is the running CA's again.
	if public, _ := os.ReadFile(filepath.Join(f.dir, managedCertFile)); !bytes.Equal(public, first.CertPEM()) {
		t.Fatal("the public copy of the CA is the new kit's, not the running one's")
	}
	if _, err := os.Stat(caDir + ".previous"); err == nil {
		t.Fatal("the set-aside CA was left behind")
	}
}

// TestKitInEitherOrder: the kit's script may run before Beacon is installed, in which case the
// package's reconcile turns beacon-netd on; or after, in which case the script does.
func TestKitInEitherOrder(t *testing.T) {
	testenv.RequirePOSIXFileModes(t)
	t.Run("script first, then the package", func(t *testing.T) {
		f := newManagedFixture(t)
		k := newTestKit(t, "claude")
		stageKit(t, k, k.Apps)
		// The package's install step starts nothing; its postinstall's reconcile does.
		if r, err := Reconcile(ReconcileOptions{LogPath: f.log, NoStart: true}); err != nil || !r.Skipped {
			t.Fatalf("reconcile without starting: %+v %v", r, err)
		}
		r, err := Reconcile(ReconcileOptions{LogPath: f.log, Restart: true})
		if err != nil || !r.FromKit || !strings.Contains(r.Message(), "MDM kit") {
			t.Fatalf("reconcile: %+v %v", r, err)
		}
		if !strings.Contains(r.Warning, KitProfileFile) {
			t.Fatalf("no profile yet, but the warning is %q", r.Warning)
		}
		if state, err := ReadState(); err != nil || !state.Managed || state.CA.SHA256 != k.SHA256 {
			t.Fatalf("state %+v %v", state, err)
		}
		// From then on it is an ordinary reconcile.
		f.mac.profile = true
		if r, err = Reconcile(ReconcileOptions{LogPath: f.log}); err != nil || r.FromKit || r.Warning != "" {
			t.Fatalf("second reconcile: %+v %v", r, err)
		}
		if got := changedTrustOrProxy(f); len(got) != 0 {
			t.Fatalf("changed %v", got)
		}
	})
	t.Run("a newly staged kit the script could not turn on", func(t *testing.T) {
		f := newManagedFixture(t)
		first := newTestKit(t, "claude")
		stageKit(t, first, first.Apps)
		if _, err := Enable(EnableOptions{LogPath: f.log, Managed: true}); err != nil {
			t.Fatal(err)
		}
		second := newTestKit(t, "claude", "chatgpt")
		stageKit(t, second, second.Apps)
		f.mac.profile = true
		r, err := Reconcile(ReconcileOptions{LogPath: f.log, Restart: true})
		if err != nil || !r.FromKit {
			t.Fatalf("reconcile: %+v %v", r, err)
		}
		if state, _ := ReadState(); state.CA.SHA256 != second.SHA256 || !slices.Equal(state.Apps, second.Apps) {
			t.Fatalf("state %+v", state)
		}
	})
	t.Run("no kit, nothing enabled", func(t *testing.T) {
		f := newManagedFixture(t)
		if r, err := Reconcile(ReconcileOptions{LogPath: f.log, Restart: true}); err != nil || !r.Skipped {
			t.Fatalf("reconcile: %+v %v", r, err)
		}
	})
	t.Run("a kit beside an unmanaged enable", func(t *testing.T) {
		f := newManagedFixture(t)
		f.enable(t)
		stageKit(t, newTestKit(t, "claude"), []string{"claude"})
		if r, err := Reconcile(ReconcileOptions{LogPath: f.log}); err != nil || r.FromKit {
			t.Fatalf("reconcile took over an unmanaged enable: %+v %v", r, err)
		}
	})
}

func TestManagedDisableLeavesTheProfileAlone(t *testing.T) {
	testenv.RequirePOSIXFileModes(t)
	f := newManagedFixture(t)
	f.mac.profile = true
	k := newTestKit(t, "claude")
	stageKit(t, k, k.Apps)
	if _, err := Enable(EnableOptions{LogPath: f.log, Managed: true}); err != nil {
		t.Fatal(err)
	}
	if err := Disable(); err != nil {
		t.Fatal(err)
	}
	if got := changedTrustOrProxy(f); len(got) != 0 {
		t.Fatalf("a managed disable changed trust or proxy settings: %v", got)
	}
	for _, c := range f.mac.calls {
		if strings.HasPrefix(c, "networksetup -listallnetworkservices") {
			continue
		}
		if strings.HasPrefix(c, "networksetup") || strings.HasPrefix(c, "scutil --prefs") {
			t.Fatalf("a managed disable read or changed the network services: %s", c)
		}
	}
	for _, dir := range []string{f.dir, KitDir()} {
		if _, err := os.Stat(dir); err == nil {
			t.Fatalf("%s is still there", dir)
		}
	}
	if f.svc.loaded || f.svc.unit != "" {
		t.Fatal("the daemon was not removed")
	}
	if err := Disable(); err != ErrNotEnabled {
		t.Fatalf("a second disable: %v", err)
	}
	// A kit staged on a Mac where beacon-netd never ran is removed too, so no later reconcile
	// turns it on.
	stageKit(t, k, k.Apps)
	if err := Disable(); err != nil {
		t.Fatalf("disable with only a kit: %v", err)
	}
	if KitStaged() {
		t.Fatal("the kit is still staged")
	}
}

// A Mac running one kit that gets a newer kit's script before its profile keeps the running CA:
// the earlier profile still sends the apps to beacon-netd, and leaves from a CA they do not trust
// would break them. It switches once macOS trusts the new CA.
func TestNewKitWaitsForItsProfile(t *testing.T) {
	testenv.RequirePOSIXFileModes(t)
	f := newManagedFixture(t)
	first := newTestKit(t, "claude")
	stageKit(t, first, first.Apps)
	if _, err := Enable(EnableOptions{LogPath: f.log, Managed: true}); err != nil {
		t.Fatal(err)
	}
	second := newTestKit(t, "claude", "chatgpt")
	stageKit(t, second, second.Apps)
	before := len(f.mac.calls)
	running := func() string {
		t.Helper()
		_, _, caDir := paths(f.dir)
		key, _ := os.ReadFile(filepath.Join(caDir, "ca.key"))
		state, _ := ReadState()
		switch {
		case bytes.Equal(key, first.KeyPEM) && state.CA.SHA256 == first.SHA256:
			return "first"
		case bytes.Equal(key, second.KeyPEM) && state.CA.SHA256 == second.SHA256:
			return "second"
		}
		return "mixed"
	}

	if _, err := Enable(EnableOptions{LogPath: f.log, Managed: true}); !errors.Is(err, ErrKitAwaitsProfile) {
		t.Fatalf("enable before the profile: %v", err)
	}
	for _, c := range f.mac.calls[before:] {
		if strings.Contains(c, "kickstart") || strings.Contains(c, "bootstrap") || strings.HasSuffix(strings.Fields(c)[0], "beacon-netd") {
			t.Fatalf("a waiting kit touched the daemon: %s", c)
		}
	}
	if r, err := Reconcile(ReconcileOptions{LogPath: f.log, Restart: true}); err != nil || r.FromKit {
		t.Fatalf("reconcile before the profile: %+v %v", r, err)
	}
	if switched, err := SwitchToStagedKit(f.log); err != nil || switched {
		t.Fatalf("switch before the profile: %v %v", switched, err)
	}
	if got := running(); got != "first" || !KitStaged() {
		t.Fatalf("running %s, staged %v", got, KitStaged())
	}

	f.mac.profile = true
	if switched, err := SwitchToStagedKit(f.log); err != nil || !switched {
		t.Fatalf("switch with the profile: %v %v", switched, err)
	}
	if got := running(); got != "second" {
		t.Fatalf("running %s after the switch", got)
	}
	if state, _ := ReadState(); !slices.Equal(state.Apps, second.Apps) {
		t.Fatalf("apps %v", state.Apps)
	}
	if switched, err := SwitchToStagedKit(f.log); err != nil || switched {
		t.Fatalf("a second switch: %v %v", switched, err)
	}
	if got := changedTrustOrProxy(f); len(got) != 0 {
		t.Fatalf("changed %v", got)
	}
}

func TestSwitchToStagedKitLeavesOtherMacsAlone(t *testing.T) {
	testenv.RequirePOSIXFileModes(t)
	f := newManagedFixture(t)
	f.mac.profile = true
	// No kit: nothing to do.
	if switched, err := SwitchToStagedKit(f.log); err != nil || switched {
		t.Fatalf("no kit: %v %v", switched, err)
	}
	// A kit on a Mac where beacon-netd is off: the job never turns it on.
	k := newTestKit(t, "claude")
	stageKit(t, k, k.Apps)
	if switched, err := SwitchToStagedKit(f.log); err != nil || switched {
		t.Fatalf("not enabled: %v %v", switched, err)
	}
	if _, err := ReadState(); !errors.Is(err, ErrNotEnabled) {
		t.Fatalf("state: %v", err)
	}
	// A kit beside an enable of its own: left to the person who ran it.
	f2 := newManagedFixture(t)
	f2.mac.profile = true
	f2.enable(t)
	stageKit(t, k, k.Apps)
	if switched, err := SwitchToStagedKit(f2.log); err != nil || switched {
		t.Fatalf("unmanaged: %v %v", switched, err)
	}
}

func TestPACInEffectReadsTheTopLevelOnly(t *testing.T) {
	ours := "  ProxyAutoConfigEnable : 1\n  ProxyAutoConfigURLString : " + PACURL() + "\n"
	scoped := func(inner string) string {
		return "  __SCOPED__ : <dictionary> {\n    en0 : <dictionary> {\n" + inner + "    }\n  }\n"
	}
	for name, tc := range map[string]struct {
		out  string
		want bool
	}{
		"ours":              {"<dictionary> {\n" + ours + "}\n", true},
		"ours, scoped off":  {"<dictionary> {\n" + ours + scoped("      ProxyAutoConfigEnable : 0\n") + "}\n", true},
		"off, scoped ours":  {"<dictionary> {\n  HTTPEnable : 0\n" + scoped("  "+strings.ReplaceAll(ours, "\n  ", "\n    ")) + "}\n", false},
		"another PAC":       {"<dictionary> {\n  ProxyAutoConfigEnable : 1\n  ProxyAutoConfigURLString : http://wpad/proxy.pac\n}\n", false},
		"ours, not enabled": {"<dictionary> {\n  ProxyAutoConfigEnable : 0\n  ProxyAutoConfigURLString : " + PACURL() + "\n}\n", false},
		"exceptions list":   {"<dictionary> {\n  ExceptionsList : <array> {\n    0 : *.local\n  }\n" + ours + "}\n", true},
	} {
		if got := pacInEffect(tc.out); got != tc.want {
			t.Errorf("%s: %v, want %v\n%s", name, got, tc.want, tc.out)
		}
	}
}
