package netd

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/service"
)

const testSHA1 = "0123456789ABCDEF0123456789ABCDEF01234567"

// fakeMac stands in for networksetup, security and beacon-netd init.
type fakeMac struct {
	t        *testing.T
	dir      string
	services []string
	proxies  map[string]*proxySettings
	keychain map[string]bool
	trust    map[string]bool
	refuse   map[string]bool // services whose proxy configuration cannot be set
	failInit bool
	calls    []string
}

func (f *fakeMac) run(name string, args ...string) (string, error) {
	f.calls = append(f.calls, name+" "+strings.Join(args, " "))
	switch name {
	case "networksetup":
		return f.networksetup(args)
	case "security":
		return f.security(args)
	}
	if len(args) == 3 && args[0] == "init" {
		if f.failInit {
			return "the CA directory is open to other accounts", errors.New("exit status 1")
		}
		cert := filepath.Join(f.dir, "ca", "ca.pem")
		_ = os.MkdirAll(filepath.Dir(cert), 0o700)
		_ = os.WriteFile(cert, []byte("cert"), 0o644)
		return fmt.Sprintf(`{"cert":%q,"sha1":%q,"sha256":"AB","not_after":"2028-12-08T00:00:00Z"}`, cert, testSHA1), nil
	}
	return "", fmt.Errorf("unexpected command %s %v", name, args)
}

func (f *fakeMac) networksetup(args []string) (string, error) {
	if args[0] == "-listallnetworkservices" {
		return "An asterisk (*) denotes that a network service is disabled.\n" + strings.Join(f.services, "\n") + "\n*Disabled One\n", nil
	}
	p, ok := f.proxies[args[1]]
	if !ok {
		return "** Error: The parameters were not valid.", errors.New("exit status 4")
	}
	yes := func(b bool) string {
		if b {
			return "Yes"
		}
		return "No"
	}
	switch args[0] {
	case "-getautoproxyurl":
		url := p.autoURL
		if url == "" {
			url = "(null)"
		}
		return "URL: " + url + "\nEnabled: " + yes(p.autoEnabled) + "\n", nil
	case "-getwebproxy":
		return "Enabled: " + yes(p.web) + "\nServer: \nPort: 0\n", nil
	case "-getsecurewebproxy":
		return "Enabled: " + yes(p.secureWeb) + "\nServer: \nPort: 0\n", nil
	case "-getsocksfirewallproxy":
		return "Enabled: " + yes(p.socks) + "\nServer: \nPort: 0\n", nil
	case "-getproxyautodiscovery":
		if p.discovery {
			return "Auto Proxy Discovery: On\n", nil
		}
		return "Auto Proxy Discovery: Off\n", nil
	case "-setautoproxyurl":
		if f.refuse[args[1]] {
			return "** Error: The parameters were not valid.", errors.New("exit status 4")
		}
		p.autoURL, p.autoEnabled = args[2], true
		return "", nil
	case "-setautoproxystate":
		p.autoEnabled = args[2] == "on"
		return "", nil
	}
	return "", fmt.Errorf("unexpected networksetup %v", args)
}

func (f *fakeMac) security(args []string) (string, error) {
	switch args[0] {
	case "add-trusted-cert":
		f.keychain[testSHA1], f.trust[testSHA1] = true, true
		return "", nil
	case "remove-trusted-cert":
		if !f.keychain[testSHA1] {
			f.t.Errorf("trust removed after the certificate: %v", f.calls)
		}
		delete(f.trust, testSHA1)
		return "", nil
	case "delete-certificate":
		delete(f.keychain, args[2])
		return "", nil
	case "find-certificate":
		var b strings.Builder
		for sha := range f.keychain {
			b.WriteString("SHA-1 hash: " + sha + "\n")
		}
		return b.String(), nil
	case "trust-settings-export":
		var b strings.Builder
		b.WriteString("<plist><dict><key>trustList</key><dict>")
		for sha := range f.trust {
			b.WriteString("<key>" + sha + "</key><dict></dict>")
		}
		b.WriteString("</dict></dict></plist>")
		return "", os.WriteFile(args[2], []byte(b.String()), 0o600)
	}
	return "", fmt.Errorf("unexpected security %v", args)
}

// fakeService stands in for the launchd job.
type fakeService struct {
	unit     string
	loaded   bool
	running  bool
	failLoad bool
	calls    []string
}

func (s *fakeService) Supported() bool           { return true }
func (s *fakeService) UnsupportedReason() string { return "" }
func (s *fakeService) WriteUnit(bin, config string) (string, error) {
	s.calls = append(s.calls, "write")
	s.unit = bin + " " + config
	return "/Library/LaunchDaemons/" + Label + ".plist", nil
}
func (s *fakeService) UnitCurrent(bin, config string) (bool, error) {
	return s.unit == bin+" "+config, nil
}
func (s *fakeService) Load() error {
	s.calls = append(s.calls, "load")
	if s.failLoad {
		return errors.New("bootstrap failed")
	}
	s.loaded, s.running = true, true
	return nil
}
func (s *fakeService) Restart() error {
	s.calls = append(s.calls, "restart")
	s.running = true
	return nil
}
func (s *fakeService) Unload() error {
	s.calls = append(s.calls, "unload")
	s.loaded, s.running = false, false
	return nil
}
func (s *fakeService) RemoveUnits() { s.calls = append(s.calls, "remove"); s.unit = "" }
func (s *fakeService) Status() service.Status {
	return service.Status{Label: Label, Loaded: s.loaded, Running: s.running}
}

type fixture struct {
	mac       *fakeMac
	svc       *fakeService
	dir       string
	healthy   error
	portTaken error
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	root := t.TempDir()
	f := &fixture{dir: filepath.Join(root, "netd"), svc: &fakeService{}}
	f.mac = &fakeMac{
		t: t, dir: f.dir, services: []string{"Wi-Fi", "Thunderbolt Bridge"},
		proxies: map[string]*proxySettings{
			"Wi-Fi":              {autoURL: "http://wpad.example/old.pac"}, // set once, turned off
			"Thunderbolt Bridge": {},
		},
		keychain: map[string]bool{}, trust: map[string]bool{}, refuse: map[string]bool{},
	}
	oldDir, oldRules, oldService, oldGOOS, oldRun, oldFind, oldHealthy, oldPort := Dir, RulesDir, newService, goos, run, findBinary, healthy, portFree
	Dir = func() string { return f.dir }
	RulesDir = func() string { return filepath.Join(root, "rules") }
	newService = func() daemonService { return f.svc }
	goos = "darwin"
	run = f.mac.run
	findBinary = func() (string, error) { return "/opt/beacon/bin/beacon-netd", nil }
	healthy = func(time.Duration) error { return f.healthy }
	portFree = func() error { return f.portTaken }
	t.Cleanup(func() {
		Dir, RulesDir, newService, goos, run, findBinary, healthy, portFree = oldDir, oldRules, oldService, oldGOOS, oldRun, oldFind, oldHealthy, oldPort
	})
	return f
}

func (f *fixture) mutations() []string {
	var out []string
	for _, c := range f.mac.calls {
		if strings.Contains(c, " -setautoproxy") || strings.Contains(c, "add-trusted") || strings.Contains(c, "delete-cert") ||
			strings.Contains(c, "remove-trusted") || strings.HasSuffix(strings.Fields(c)[0], "beacon-netd") {
			out = append(out, c)
		}
	}
	return out
}

func TestEnablePointsEveryServiceAtTheDaemon(t *testing.T) {
	f := newFixture(t)
	res, err := Enable(EnableOptions{LogPath: "/var/log/beacon-agent/runtime.jsonl"})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(res.Services, []string{"Wi-Fi", "Thunderbolt Bridge"}) || res.CA.SHA1 != testSHA1 {
		t.Fatalf("result %+v", res)
	}
	for name, p := range f.mac.proxies {
		if !p.ours() {
			t.Errorf("%s not pointed at beacon-netd: %+v", name, p)
		}
	}
	if !f.mac.trust[testSHA1] || !f.mac.keychain[testSHA1] {
		t.Error("CA not trusted")
	}
	if !slices.Equal(f.svc.calls, []string{"write", "load"}) {
		t.Errorf("service calls %v", f.svc.calls)
	}
	config, err := os.ReadFile(filepath.Join(f.dir, "netd.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"hosts": [`, `"claude.ai"`, `"log_path": "/var/log/beacon-agent/runtime.jsonl"`, `"launchd_socket": "Listener"`, `.excerpt-plan-2.json"`} {
		if !strings.Contains(string(config), want) {
			t.Errorf("settings lack %s:\n%s", want, config)
		}
	}
	// Nothing here is secret (the CA's key is in a root-only directory beacon-netd makes), so any
	// account can read the state and status works without sudo; only root writes it.
	if info, _ := os.Stat(f.dir); info.Mode().Perm() != 0o755 {
		t.Errorf("state directory mode %v", info.Mode().Perm())
	}
	for _, name := range []string{"netd.json", "state.json"} {
		if info, _ := os.Stat(filepath.Join(f.dir, name)); info.Mode().Perm() != 0o644 {
			t.Errorf("%s mode %v", name, info.Mode().Perm())
		}
	}
	state, err := ReadState()
	if err != nil {
		t.Fatal(err)
	}
	if state.Services["Wi-Fi"] != (PriorProxy{URL: "http://wpad.example/old.pac"}) || state.Services["Thunderbolt Bridge"] != (PriorProxy{}) {
		t.Fatalf("recorded %+v", state.Services)
	}
}

// A service already using another proxy is not taken over, and nothing at all changes.
func TestEnableRefusesServicesUsingAnotherProxy(t *testing.T) {
	for name, set := range map[string]func(*proxySettings){
		"another PAC":    func(p *proxySettings) { p.autoURL, p.autoEnabled = "http://corp/proxy.pac", true },
		"HTTPS proxy":    func(p *proxySettings) { p.secureWeb = true },
		"HTTP proxy":     func(p *proxySettings) { p.web = true },
		"SOCKS":          func(p *proxySettings) { p.socks = true },
		"auto discovery": func(p *proxySettings) { p.discovery = true },
		"port taken":     func(*proxySettings) {},
	} {
		f := newFixture(t)
		set(f.mac.proxies["Thunderbolt Bridge"])
		want := "Thunderbolt Bridge"
		if name == "port taken" {
			f.portTaken = errors.New("address already in use")
			want = "in use by another program"
		}
		_, err := Enable(EnableOptions{LogPath: "/var/log/beacon-agent/runtime.jsonl"})
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: Enable = %v", name, err)
		}
		if m := f.mutations(); len(m) > 0 || len(f.svc.calls) > 0 {
			t.Errorf("%s: changed things before refusing: %v %v", name, m, f.svc.calls)
		}
		if _, err := os.Stat(f.dir); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s: left a state directory", name)
		}
	}
}

// A failure partway undoes everything done so far: the Mac is left as it was.
func TestEnableUndoesAFailure(t *testing.T) {
	for name, breakIt := range map[string]func(*fixture){
		"init fails":       func(f *fixture) { f.mac.failInit = true },
		"load fails":       func(f *fixture) { f.svc.failLoad = true },
		"daemon is silent": func(f *fixture) { f.healthy = errors.New("no answer") },
		"no service takes it": func(f *fixture) {
			f.mac.refuse["Wi-Fi"], f.mac.refuse["Thunderbolt Bridge"] = true, true
		},
	} {
		f := newFixture(t)
		breakIt(f)
		if _, err := Enable(EnableOptions{LogPath: "/var/log/beacon-agent/runtime.jsonl"}); err == nil {
			t.Errorf("%s: Enable succeeded", name)
			continue
		}
		if f.mac.trust[testSHA1] || f.mac.keychain[testSHA1] {
			t.Errorf("%s: left the CA trusted", name)
		}
		if f.svc.unit != "" {
			t.Errorf("%s: left the launchd job", name)
		}
		for svc, p := range f.mac.proxies {
			if p.ours() {
				t.Errorf("%s: left %s pointed at beacon-netd", name, svc)
			}
		}
		if _, err := os.Stat(f.dir); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s: left the state directory", name)
		}
	}
}

// A service that will not take a proxy configuration is reported, and the rest are set.
func TestEnableReportsAServiceThatRefuses(t *testing.T) {
	f := newFixture(t)
	f.mac.refuse["Thunderbolt Bridge"] = true
	res, err := Enable(EnableOptions{LogPath: "/var/log/beacon-agent/runtime.jsonl"})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(res.Services, []string{"Wi-Fi"}) || len(res.Skipped) != 1 || !strings.HasPrefix(res.Skipped[0], "Thunderbolt Bridge: ") {
		t.Fatalf("result %+v", res)
	}
	if state, _ := ReadState(); len(state.Services) != 1 {
		t.Fatalf("recorded %+v; a service left alone has nothing to put back", state.Services)
	}
}

// Enabling again keeps what the first time found on each service, so Disable puts back the
// original configuration rather than beacon-netd's own.
func TestEnableAgainKeepsWhatWasFirstRecorded(t *testing.T) {
	f := newFixture(t)
	if _, err := Enable(EnableOptions{LogPath: "/var/log/beacon-agent/runtime.jsonl"}); err != nil {
		t.Fatal(err)
	}
	first, _ := ReadState()
	if _, err := Enable(EnableOptions{LogPath: "/var/log/beacon-agent/runtime.jsonl"}); err != nil {
		t.Fatal(err)
	}
	second, _ := ReadState()
	if second.Services["Wi-Fi"] != first.Services["Wi-Fi"] || !second.EnabledAt.Equal(first.EnabledAt) {
		t.Fatalf("first %+v, second %+v", first, second)
	}
	if !f.mac.proxies["Wi-Fi"].ours() {
		t.Fatal("enabling again took Wi-Fi off beacon-netd")
	}
}

func TestDisablePutsTheMacBack(t *testing.T) {
	f := newFixture(t)
	f.mac.services = append(f.mac.services, "iPhone USB")
	f.mac.proxies["iPhone USB"] = &proxySettings{}
	if _, err := Enable(EnableOptions{LogPath: "/var/log/beacon-agent/runtime.jsonl"}); err != nil {
		t.Fatal(err)
	}
	// Someone points one service elsewhere after Enable; Disable leaves it alone.
	f.mac.proxies["iPhone USB"].autoURL = "http://elsewhere/proxy.pac"
	if err := Disable(); err != nil {
		t.Fatal(err)
	}
	if p := f.mac.proxies["Wi-Fi"]; p.autoURL != "http://wpad.example/old.pac" || p.autoEnabled {
		t.Errorf("Wi-Fi %+v, want its old URL back, off", p)
	}
	if p := f.mac.proxies["Thunderbolt Bridge"]; p.autoEnabled {
		t.Errorf("Thunderbolt Bridge %+v, want off", p)
	}
	if p := f.mac.proxies["iPhone USB"]; p.autoURL != "http://elsewhere/proxy.pac" || !p.autoEnabled {
		t.Errorf("iPhone USB %+v, want left as someone set it", p)
	}
	if f.mac.trust[testSHA1] || f.mac.keychain[testSHA1] {
		t.Error("CA still trusted")
	}
	if f.svc.unit != "" || f.svc.loaded {
		t.Error("launchd job still there")
	}
	if _, err := os.Stat(f.dir); !errors.Is(err, os.ErrNotExist) {
		t.Error("state directory still there")
	}
	if err := Disable(); !errors.Is(err, ErrNotEnabled) {
		t.Errorf("second Disable = %v, want ErrNotEnabled", err)
	}
}

func TestReconcile(t *testing.T) {
	f := newFixture(t)
	if res, err := Reconcile(ReconcileOptions{LogPath: "/var/log/beacon-agent/runtime.jsonl", Restart: true}); err != nil || !res.Skipped {
		t.Fatalf("Reconcile before Enable = %+v, %v", res, err)
	}
	if _, err := Enable(EnableOptions{LogPath: "/var/log/beacon-agent/runtime.jsonl"}); err != nil {
		t.Fatal(err)
	}
	f.svc.calls = nil
	f.mac.calls = nil

	// An upgrade restarts the daemon in place, so launchd keeps holding the port.
	res, err := Reconcile(ReconcileOptions{LogPath: "/var/log/beacon-agent/runtime.jsonl", Restart: true})
	if err != nil || !res.Restarted || res.Warning != "" || !slices.Equal(f.svc.calls, []string{"restart"}) {
		t.Fatalf("upgrade reconcile = %+v, %v; service calls %v", res, err, f.svc.calls)
	}
	// Nothing changed and nothing asked for a restart.
	f.svc.calls = nil
	res, err = Reconcile(ReconcileOptions{LogPath: "/var/log/beacon-agent/runtime.jsonl"})
	if err != nil || !res.Unchanged || len(f.svc.calls) != 0 {
		t.Fatalf("idle reconcile = %+v, %v; service calls %v", res, err, f.svc.calls)
	}
	// A new log path rewrites the settings and restarts in place.
	res, err = Reconcile(ReconcileOptions{LogPath: "/var/log/beacon-agent/other.jsonl"})
	if err != nil || !res.Restarted || !slices.Equal(f.svc.calls, []string{"restart"}) {
		t.Fatalf("log path reconcile = %+v, %v; service calls %v", res, err, f.svc.calls)
	}
	// A rewritten job is loaded again.
	f.svc.unit, f.svc.calls = "stale", nil
	res, err = Reconcile(ReconcileOptions{LogPath: "/var/log/beacon-agent/other.jsonl"})
	if err != nil || !res.Restarted || !slices.Equal(f.svc.calls, []string{"write", "load"}) {
		t.Fatalf("unit reconcile = %+v, %v; service calls %v", res, err, f.svc.calls)
	}
	// It never touches trust or proxy settings, only says when they are gone.
	delete(f.mac.trust, testSHA1)
	f.mac.proxies["Wi-Fi"].autoEnabled = false
	f.svc.calls = nil
	res, err = Reconcile(ReconcileOptions{LogPath: "/var/log/beacon-agent/other.jsonl", NoStart: true})
	if err != nil || !res.NotStarted || len(f.svc.calls) != 0 {
		t.Fatalf("no-start reconcile = %+v, %v; service calls %v", res, err, f.svc.calls)
	}
	if !strings.Contains(res.Warning, "no longer trusted") || !strings.Contains(res.Warning, "Wi-Fi") {
		t.Fatalf("warning %q", res.Warning)
	}
	if m := f.mutations(); len(m) > 0 {
		t.Fatalf("reconcile changed trust or proxy settings: %v", m)
	}
}

func TestStatus(t *testing.T) {
	f := newFixture(t)
	if st := ReadStatus(); st.Enabled {
		t.Fatalf("status before Enable: %+v", st)
	}
	if _, err := Enable(EnableOptions{LogPath: "/var/log/beacon-agent/runtime.jsonl"}); err != nil {
		t.Fatal(err)
	}
	f.mac.proxies["Thunderbolt Bridge"].autoEnabled = false
	st := ReadStatus()
	if !st.Enabled || !st.CATrusted || !st.Answering || !st.Service.Running {
		t.Fatalf("status %+v", st)
	}
	if !slices.Equal(st.Services, []ServiceStatus{{"Wi-Fi", true}, {"Thunderbolt Bridge", false}}) {
		t.Fatalf("services %+v", st.Services)
	}
}

func TestEnableIsMacOSOnly(t *testing.T) {
	newFixture(t)
	goos = "linux"
	if _, err := Enable(EnableOptions{LogPath: "/var/log/beacon-agent/runtime.jsonl"}); err == nil {
		t.Fatal("Enable ran on Linux")
	}
	if res, err := Reconcile(ReconcileOptions{}); err != nil || !res.Skipped {
		t.Fatalf("Reconcile on Linux = %+v, %v", res, err)
	}
}
