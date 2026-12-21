package netd

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"html"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/service"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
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
	// sha names the certificate beacon-netd init last wrote to ca/ca.pem.
	sha         string
	failUntrust bool
	failTrust   bool
	scutilFails bool
	// profile says an MDM profile trusts the kit's CA and sets the proxy to the PAC file.
	profile bool
	// profiles are installed kit profiles, by the SHA-256 of the CA each trusts; each also sets the
	// proxy to the PAC file. installProfile adds one.
	profiles map[string]bool
	calls    []string
}

func (f *fakeMac) installProfile(k Kit) {
	if f.profiles == nil {
		f.profiles = map[string]bool{}
	}
	f.profiles[strings.ToLower(k.SHA256)] = true
}

// pacInEffect is what scutil --proxy reports: an installed profile sets the PAC file.
func (f *fakeMac) pacInEffect() bool { return f.profile || len(f.profiles) > 0 }

// validDays is how long the certificate in the file is valid for.
func validDays(certFile string) int {
	data, _ := os.ReadFile(certFile)
	block, _ := pem.Decode(data)
	if block == nil {
		return 0
	}
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return 0
	}
	return int(c.NotAfter.Sub(c.NotBefore).Hours() / 24)
}

// trusts says whether an installed profile trusts the certificate in the file.
func (f *fakeMac) trusts(certFile string) bool {
	if f.profile {
		return true
	}
	data, err := os.ReadFile(certFile)
	if err != nil {
		return false
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return false
	}
	sum := sha256.Sum256(block.Bytes)
	return f.profiles[hex.EncodeToString(sum[:])]
}

// fakeServiceID names a service in the fake network preferences: its name in hex.
func fakeServiceID(name string) string { return strings.ToUpper(hex.EncodeToString([]byte(name))) }

// prefs writes the network preferences as the fake's services stand.
func (f *fakeMac) prefs() ([]byte, error) {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n" +
		`<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">` + "\n" +
		`<plist version="1.0"><dict><key>NetworkServices</key><dict>`)
	for name, p := range f.proxies {
		on := 0
		if p.autoEnabled {
			on = 1
		}
		fmt.Fprintf(&b, "<key>%s</key><dict><key>Proxies</key><dict><key>ProxyAutoConfigEnable</key><integer>%d</integer>", fakeServiceID(name), on)
		if p.autoURL != "" {
			b.WriteString("<key>ProxyAutoConfigURLString</key><string>" + html.EscapeString(p.autoURL) + "</string>")
		}
		b.WriteString("</dict></dict>")
	}
	b.WriteString("</dict></dict></plist>\n")
	return []byte(b.String()), nil
}

// runInput stands in for scutil --prefs removing a service's PAC address.
func (f *fakeMac) runInput(input, name string, args ...string) (string, error) {
	f.calls = append(f.calls, name+" "+strings.Join(args, " "))
	if name != "scutil" || !slices.Equal(args, []string{"--prefs"}) {
		return "", fmt.Errorf("unexpected command %s %v", name, args)
	}
	if f.scutilFails {
		return "SCPreferencesLock() failed: Permission denied\n", nil
	}
	id := ""
	for _, line := range strings.Split(input, "\n") {
		if rest, ok := strings.CutPrefix(line, "get /NetworkServices/"); ok {
			id = strings.TrimSuffix(rest, "/Proxies")
		}
	}
	raw, err := hex.DecodeString(id)
	p := f.proxies[string(raw)]
	want := "lock\nget /NetworkServices/" + id + "/Proxies\nd.remove ProxyAutoConfigURLString\nset /NetworkServices/" + id + "/Proxies\ncommit\napply\nunlock\nquit\n"
	if err != nil || p == nil || input != want {
		f.t.Errorf("unexpected scutil script:\n%s", input)
		return "", nil
	}
	p.autoURL = ""
	return "", nil
}

func (f *fakeMac) run(name string, args ...string) (string, error) {
	f.calls = append(f.calls, name+" "+strings.Join(args, " "))
	switch name {
	case "networksetup":
		return f.networksetup(args)
	case "security":
		return f.security(args)
	case "scutil":
		if slices.Equal(args, []string{"--proxy"}) {
			// Each interface's dictionary under __SCOPED__ says the opposite of the configuration in
			// effect, which is the top-level one.
			if f.pacInEffect() {
				return "<dictionary> {\n  ProxyAutoConfigEnable : 1\n  ProxyAutoConfigURLString : " + PACURL() +
					"\n  __SCOPED__ : <dictionary> {\n    en0 : <dictionary> {\n      ProxyAutoConfigEnable : 0\n    }\n  }\n}\n", nil
			}
			return "<dictionary> {\n  HTTPEnable : 0\n  __SCOPED__ : <dictionary> {\n    utun3 : <dictionary> {\n      ProxyAutoConfigEnable : 1\n      ProxyAutoConfigURLString : " + PACURL() +
				"\n    }\n  }\n}\n", nil
		}
	}
	if len(args) == 3 && args[0] == "init" {
		// A CA already in place (an MDM kit's) is loaded, as beacon-netd init does.
		if data, err := os.ReadFile(filepath.Join(f.dir, "ca", "ca.pem")); err == nil {
			if b, _ := pem.Decode(data); b != nil {
				s1, s256 := sha1.Sum(b.Bytes), sha256.Sum256(b.Bytes)
				return fmt.Sprintf(`{"cert":%q,"sha1":%q,"sha256":%q,"not_after":"2029-12-15T12:00:00Z"}`, filepath.Join(f.dir, "ca", "ca.pem"),
					strings.ToUpper(hex.EncodeToString(s1[:])), strings.ToUpper(hex.EncodeToString(s256[:]))), nil
			}
		}
		if f.failInit {
			return "the CA directory is open to other accounts", errors.New("exit status 1")
		}
		cert := filepath.Join(f.dir, "ca", "ca.pem")
		_ = os.MkdirAll(filepath.Dir(cert), 0o700)
		_ = os.WriteFile(cert, []byte(f.sha), 0o644)
		return fmt.Sprintf(`{"cert":%q,"sha1":%q,"sha256":"AB","not_after":"2028-12-08T00:00:00Z"}`, cert, f.sha), nil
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
	case "add-trusted-cert", "remove-trusted-cert":
		// Both name the certificate by its file, which holds whichever CA init last wrote.
		data, _ := os.ReadFile(args[len(args)-1])
		sha := string(data)
		if args[0] == "add-trusted-cert" {
			if f.failTrust {
				return "SecTrustSettingsSetTrustSettings: The authorization was denied", errors.New("exit status 1")
			}
			f.keychain[sha], f.trust[sha] = true, true
			return "", nil
		}
		if f.failUntrust {
			return "SecTrustSettingsSetTrustSettings: The authorization was denied", errors.New("exit status 1")
		}
		if !f.keychain[sha] {
			f.t.Errorf("trust removed after the certificate: %v", f.calls)
		}
		delete(f.trust, sha)
		return "", nil
	case "delete-certificate":
		delete(f.keychain, args[2])
		return "", nil
	case "verify-cert":
		// As macOS does, the TLS server policy refuses a root valid for longer than 825 days, which
		// it evaluates as the leaf here; the kit's CA is valid for three years.
		i, p := slices.Index(args, "-c"), slices.Index(args, "-p")
		if i >= 0 && i+1 < len(args) && p >= 0 && p+1 < len(args) && f.trusts(args[i+1]) &&
			(args[p+1] == "basic" || args[p+1] == "ssl" && validDays(args[i+1]) <= 825) {
			return "", nil
		}
		return "Cert Verify Result: CSSMERR_TP_NOT_TRUSTED", errors.New("exit status 1")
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
	unit      string
	loaded    bool
	running   bool
	failLoad  bool
	failWrite bool
	calls     []string
}

func (s *fakeService) Supported() bool           { return true }
func (s *fakeService) UnsupportedReason() string { return "" }
func (s *fakeService) WriteUnit(bin, config string) (string, error) {
	s.calls = append(s.calls, "write")
	if s.failWrite {
		return "", errors.New("CreateService: access is denied")
	}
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
func (s *fakeService) Stop() error {
	s.calls = append(s.calls, "stop")
	s.running = false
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
	kitJob    *fakeKitJob
	dir       string
	log       string // the runtime log path, absolute on every platform
	healthy   error
	portTaken error
}

func (f *fixture) enable(t *testing.T) EnableResult {
	t.Helper()
	res, err := Enable(EnableOptions{LogPath: f.log})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	root := t.TempDir()
	f := &fixture{dir: filepath.Join(root, "netd"), log: filepath.Join(root, "logs", "runtime.jsonl"), svc: &fakeService{}}
	f.mac = &fakeMac{
		t: t, dir: f.dir, sha: testSHA1, services: []string{"Wi-Fi", "Thunderbolt Bridge"},
		proxies: map[string]*proxySettings{
			"Wi-Fi":              {autoURL: "http://wpad.example/old.pac"}, // set once, turned off
			"Thunderbolt Bridge": {},
		},
		keychain: map[string]bool{}, trust: map[string]bool{}, refuse: map[string]bool{},
	}
	oldDir, oldRules, oldService, oldGOOS, oldRun, oldFind, oldHealthy, oldPort := Dir, RulesDir, newService, goos, run, findBinary, healthy, portFree
	oldRunInput, oldPrefs := runInput, readNetworkPrefs
	oldKitWatcher, oldKitProgram := newKitWatcher, kitJobProgram
	f.kitJob = &fakeKitJob{path: filepath.Join(root, "LaunchDaemons", service.NetdKitLabel+".plist")}
	newKitWatcher = func() kitWatcher { return f.kitJob }
	kitJobProgram = func() (string, error) { return "/opt/beacon/bin/beacon", nil }
	Dir = func() string { return f.dir }
	RulesDir = func() string { return filepath.Join(root, "rules") }
	newService = func() daemonService { return f.svc }
	goos = "darwin"
	run = f.mac.run
	runInput = f.mac.runInput
	readNetworkPrefs = f.mac.prefs
	findBinary = func() (string, error) { return "/opt/beacon/bin/beacon-netd", nil }
	healthy = func(time.Duration) error { return f.healthy }
	portFree = func() error { return f.portTaken }
	t.Cleanup(func() {
		Dir, RulesDir, newService, goos, run, findBinary, healthy, portFree = oldDir, oldRules, oldService, oldGOOS, oldRun, oldFind, oldHealthy, oldPort
		runInput, readNetworkPrefs = oldRunInput, oldPrefs
		newKitWatcher, kitJobProgram = oldKitWatcher, oldKitProgram
	})
	return f
}

// fakeKitJob stands in for the launchd job that applies a staged MDM kit: a unit file and counts.
type fakeKitJob struct {
	path           string
	program        string
	loads, unloads int
	loadErr        error
}

func (j *fakeKitJob) UnitPath() (string, error) { return j.path, nil }
func (j *fakeKitJob) WriteUnit(program string) (string, error) {
	j.program = program
	if err := os.MkdirAll(filepath.Dir(j.path), 0o755); err != nil {
		return "", err
	}
	return j.path, os.WriteFile(j.path, []byte(program), 0o644)
}
func (j *fakeKitJob) Load() error   { j.loads++; return j.loadErr }
func (j *fakeKitJob) Unload() error { j.unloads++; return nil }
func (j *fakeKitJob) RemoveUnits()  { _ = os.Remove(j.path) }

// installed says the job's unit is in place.
func (j *fakeKitJob) installed() bool {
	_, err := os.Stat(j.path)
	return err == nil
}

func (f *fixture) mutations() []string {
	var out []string
	for _, c := range f.mac.calls {
		if strings.Contains(c, " -setautoproxy") || strings.HasPrefix(c, "scutil ") || strings.Contains(c, "add-trusted") || strings.Contains(c, "delete-cert") ||
			strings.Contains(c, "remove-trusted") || strings.HasSuffix(strings.Fields(c)[0], "beacon-netd") {
			out = append(out, c)
		}
	}
	return out
}

func TestEnablePointsEveryServiceAtTheDaemon(t *testing.T) {
	f := newFixture(t)
	res, err := Enable(EnableOptions{LogPath: f.log})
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
	logJSON, _ := json.Marshal(f.log)
	for _, want := range []string{`"hosts": [`, `"claude.ai"`, `"log_path": ` + string(logJSON), `"launchd_socket": "Listener"`, `.excerpt-plan-2.json"`} {
		if !strings.Contains(string(config), want) {
			t.Errorf("settings lack %s:\n%s", want, config)
		}
	}
	// Nothing here is secret (the CA's key is in a root-only directory beacon-netd makes), so any
	// account can read the state and status works without sudo; only root writes it.
	if testenv.HasPOSIXFileModes() {
		if info, _ := os.Stat(f.dir); info.Mode().Perm() != 0o755 {
			t.Errorf("state directory mode %v", info.Mode().Perm())
		}
		for _, name := range []string{"netd.json", "state.json"} {
			if info, _ := os.Stat(filepath.Join(f.dir, name)); info.Mode().Perm() != 0o644 {
				t.Errorf("%s mode %v", name, info.Mode().Perm())
			}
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
		_, err := Enable(EnableOptions{LogPath: f.log})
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
		if _, err := Enable(EnableOptions{LogPath: f.log}); err == nil {
			t.Errorf("%s: Enable succeeded", name)
			continue
		}
		if f.mac.trust[testSHA1] || f.mac.keychain[testSHA1] {
			t.Errorf("%s: left the CA trusted", name)
		}
		if f.svc.unit != "" {
			t.Errorf("%s: left the launchd job", name)
		}
		if p := f.mac.proxies["Wi-Fi"]; p.autoURL != "http://wpad.example/old.pac" || p.autoEnabled {
			t.Errorf("%s: Wi-Fi %+v, want its old URL back, off", name, p)
		}
		if p := *f.mac.proxies["Thunderbolt Bridge"]; p != (proxySettings{}) {
			t.Errorf("%s: Thunderbolt Bridge %+v, want no proxy configuration, as before", name, p)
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
	res, err := Enable(EnableOptions{LogPath: f.log})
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
	if _, err := Enable(EnableOptions{LogPath: f.log}); err != nil {
		t.Fatal(err)
	}
	first, _ := ReadState()
	if _, err := Enable(EnableOptions{LogPath: f.log}); err != nil {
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
	if _, err := Enable(EnableOptions{LogPath: f.log}); err != nil {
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
	// It had no address before; networksetup cannot clear one, so scutil removed beacon-netd's.
	if p := *f.mac.proxies["Thunderbolt Bridge"]; p != (proxySettings{}) {
		t.Errorf("Thunderbolt Bridge %+v, want no proxy configuration, as Enable found it", p)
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
	if res, err := Reconcile(ReconcileOptions{LogPath: f.log, Restart: true}); err != nil || !res.Skipped {
		t.Fatalf("Reconcile before Enable = %+v, %v", res, err)
	}
	if _, err := Enable(EnableOptions{LogPath: f.log}); err != nil {
		t.Fatal(err)
	}
	f.svc.calls = nil
	f.mac.calls = nil

	// An upgrade restarts the daemon in place, so launchd keeps holding the port.
	res, err := Reconcile(ReconcileOptions{LogPath: f.log, Restart: true})
	if err != nil || !res.Restarted || res.Warning != "" || !slices.Equal(f.svc.calls, []string{"restart"}) {
		t.Fatalf("upgrade reconcile = %+v, %v; service calls %v", res, err, f.svc.calls)
	}
	// Nothing changed and nothing asked for a restart.
	f.svc.calls = nil
	res, err = Reconcile(ReconcileOptions{LogPath: f.log})
	if err != nil || !res.Unchanged || len(f.svc.calls) != 0 {
		t.Fatalf("idle reconcile = %+v, %v; service calls %v", res, err, f.svc.calls)
	}
	// A new log path rewrites the settings and restarts in place.
	res, err = Reconcile(ReconcileOptions{LogPath: f.log + ".other"})
	if err != nil || !res.Restarted || !slices.Equal(f.svc.calls, []string{"restart"}) {
		t.Fatalf("log path reconcile = %+v, %v; service calls %v", res, err, f.svc.calls)
	}
	// A rewritten job is loaded again.
	f.svc.unit, f.svc.calls = "stale", nil
	res, err = Reconcile(ReconcileOptions{LogPath: f.log + ".other"})
	if err != nil || !res.Restarted || !slices.Equal(f.svc.calls, []string{"write", "load"}) {
		t.Fatalf("unit reconcile = %+v, %v; service calls %v", res, err, f.svc.calls)
	}
	// It never touches trust or proxy settings, only says when they are gone.
	delete(f.mac.trust, testSHA1)
	f.mac.proxies["Wi-Fi"].autoEnabled = false
	f.svc.calls = nil
	res, err = Reconcile(ReconcileOptions{LogPath: f.log + ".other", NoStart: true})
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
	if _, err := Enable(EnableOptions{LogPath: f.log}); err != nil {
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

func TestEnableOnUnsupportedPlatform(t *testing.T) {
	f := newFixture(t)
	goos = "freebsd"
	if _, err := Enable(EnableOptions{LogPath: f.log}); err == nil {
		t.Fatal("Enable ran on FreeBSD")
	}
	if res, err := Reconcile(ReconcileOptions{}); err != nil || !res.Skipped {
		t.Fatalf("Reconcile on FreeBSD = %+v, %v", res, err)
	}
}

// On an unsupported platform beacon-netd never runs, so disabling it (which every system uninstall does) touches
// nothing: no launchd, systemd or keychain call.
func TestDisableOnUnsupportedPlatform(t *testing.T) {
	f := newFixture(t)
	goos = "freebsd"
	if err := Disable(); !errors.Is(err, ErrNotEnabled) {
		t.Fatalf("Disable on FreeBSD = %v, want ErrNotEnabled", err)
	}
	if len(f.svc.calls) != 0 || len(f.mac.calls) != 0 {
		t.Fatalf("Disable on FreeBSD ran %v %v", f.svc.calls, f.mac.calls)
	}
}

// When the CA's files were lost and enable makes a new CA, the old one's trust goes by its SHA-1
// alone: the certificate path now holds the new CA, which must stay trusted.
func TestEnableAgainWithANewCAKeepsTheNewOneTrusted(t *testing.T) {
	f := newFixture(t)
	f.enable(t)
	const newSHA = "FEDCBA9876543210FEDCBA9876543210FEDCBA98"
	f.mac.sha = newSHA
	res := f.enable(t)
	if res.CA.SHA1 != newSHA {
		t.Fatalf("CA %+v", res.CA)
	}
	if !f.mac.trust[newSHA] || !f.mac.keychain[newSHA] {
		t.Fatal("the new CA is not trusted")
	}
	if f.mac.keychain[testSHA1] {
		t.Fatal("the old CA is still in the keychain")
	}
}

// A disable that cannot remove the CA's trust keeps the state and the certificate, and says so,
// so running it again finishes the job.
func TestDisableThatFailsCanBeFinished(t *testing.T) {
	f := newFixture(t)
	f.enable(t)
	f.mac.failUntrust = true
	if err := Disable(); err == nil || !strings.Contains(err.Error(), "running disable again") {
		t.Fatalf("Disable = %v", err)
	}
	if !f.mac.keychain[testSHA1] {
		t.Fatal("the certificate was deleted though its trust setting could not be removed")
	}
	if _, err := ReadState(); err != nil {
		t.Fatalf("state lost after a failed disable: %v", err)
	}
	for name, p := range f.mac.proxies {
		if p.ours() {
			t.Errorf("%s still points at beacon-netd", name)
		}
	}
	// beacon-netd is off now: install, repair and upgrades must not bring it back, and status
	// says the disable did not finish.
	f.svc.calls = nil
	if res, err := Reconcile(ReconcileOptions{LogPath: f.log, Restart: true}); err != nil || !res.Skipped || len(f.svc.calls) != 0 {
		t.Fatalf("reconcile after a half-done disable = %+v, %v; service calls %v", res, err, f.svc.calls)
	}
	if st := ReadStatus(); st.Enabled || !st.Unfinished {
		t.Fatalf("status after a half-done disable: %+v", st)
	}
	f.mac.failUntrust = false
	if err := Disable(); err != nil {
		t.Fatalf("second Disable = %v", err)
	}
	if f.mac.trust[testSHA1] || f.mac.keychain[testSHA1] {
		t.Fatal("CA still trusted after the second disable")
	}
	if _, err := os.Stat(f.dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("state directory still there")
	}
}

// The package's install step reconciles without starting anything; a job it rewrote must still be
// loaded by the reconcile after it, though the file on disk is current by then.
func TestAJobRewrittenWithoutStartingIsLoadedNextTime(t *testing.T) {
	f := newFixture(t)
	f.enable(t)
	f.svc.unit, f.svc.calls = "stale", nil
	if res, err := Reconcile(ReconcileOptions{LogPath: f.log, NoStart: true}); err != nil || !res.NotStarted {
		t.Fatalf("no-start reconcile = %+v, %v", res, err)
	}
	f.svc.calls = nil
	res, err := Reconcile(ReconcileOptions{LogPath: f.log, Restart: true})
	if err != nil || !res.Restarted || !slices.Equal(f.svc.calls, []string{"load"}) {
		t.Fatalf("reconcile after = %+v, %v; service calls %v, want a load", res, err, f.svc.calls)
	}
	f.svc.calls = nil
	if _, err := Reconcile(ReconcileOptions{LogPath: f.log, Restart: true}); err != nil || !slices.Equal(f.svc.calls, []string{"restart"}) {
		t.Fatalf("the reload is done once; then service calls %v", f.svc.calls)
	}
}

// A service that refused the proxy configuration is reported once, by enable, and never afterwards
// as one that lost it: enable cannot set it.
func TestARefusingServiceIsNotReportedAsLost(t *testing.T) {
	f := newFixture(t)
	f.mac.refuse["Thunderbolt Bridge"] = true
	f.enable(t)
	res, err := Reconcile(ReconcileOptions{LogPath: f.log})
	if err != nil || res.Warning != "" {
		t.Fatalf("reconcile = %+v, %v; want no warning", res, err)
	}
	st := ReadStatus()
	if !slices.Equal(st.Services, []ServiceStatus{{"Wi-Fi", true}}) || !slices.Equal(st.State.Skipped, []string{"Thunderbolt Bridge"}) {
		t.Fatalf("status services %+v, skipped %v", st.Services, st.State.Skipped)
	}
}

// Enabling after a disable that did not finish starts beacon-netd again and keeps what each service
// had before Enable first ran.
func TestEnableAfterAHalfDoneDisable(t *testing.T) {
	f := newFixture(t)
	f.enable(t)
	f.mac.failUntrust = true
	_ = Disable()
	f.mac.failUntrust = false
	f.enable(t)
	state, err := ReadState()
	if err != nil || state.Disabling || state.Services["Wi-Fi"] != (PriorProxy{URL: "http://wpad.example/old.pac"}) {
		t.Fatalf("state %+v, %v", state, err)
	}
	if !f.svc.loaded {
		t.Fatal("beacon-netd not started again")
	}
}

// A network service added after Enable, such as a dock's Ethernet, is reported as not using
// beacon-netd, so enabling again sets it up.
func TestANewServiceIsReported(t *testing.T) {
	f := newFixture(t)
	f.enable(t)
	f.mac.services = append(f.mac.services, "USB LAN")
	f.mac.proxies["USB LAN"] = &proxySettings{}
	res, err := Reconcile(ReconcileOptions{LogPath: f.log})
	if err != nil || !strings.Contains(res.Warning, "USB LAN") {
		t.Fatalf("reconcile = %+v, %v; want a warning naming the new service", res, err)
	}
	f.enable(t)
	if !f.mac.proxies["USB LAN"].ours() {
		t.Fatal("enabling again did not set up the new service")
	}
}

// A service already pointed at beacon-netd with nothing recorded about it, as after the state was
// lost, is turned off by disable rather than left on a proxy that is gone.
func TestAServiceAlreadyPointedAtTheDaemonIsTurnedOffByDisable(t *testing.T) {
	f := newFixture(t)
	f.mac.proxies["Thunderbolt Bridge"].autoURL, f.mac.proxies["Thunderbolt Bridge"].autoEnabled = PACURL(), true
	f.enable(t)
	if err := Disable(); err != nil {
		t.Fatal(err)
	}
	if p := f.mac.proxies["Thunderbolt Bridge"]; p.autoEnabled {
		t.Fatalf("Thunderbolt Bridge %+v, want its proxy configuration off", p)
	}
}

// A failure to remove beacon-netd's switched-off address is reported, but keeps no state: the
// next disable looks for the address again.
func TestAnAddressLeftBehindIsRemovedByTheNextDisable(t *testing.T) {
	f := newFixture(t)
	f.enable(t)
	f.mac.scutilFails = true
	if err := Disable(); err == nil || !strings.Contains(err.Error(), "scutil --prefs: SCPreferencesLock() failed") {
		t.Fatalf("Disable = %v", err)
	}
	if p := f.mac.proxies["Thunderbolt Bridge"]; p.autoURL != PACURL() || p.autoEnabled {
		t.Fatalf("Thunderbolt Bridge %+v, want beacon-netd's address left, off", p)
	}
	if _, err := os.Stat(f.dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("state kept for an address that is switched off")
	}
	f.mac.scutilFails = false
	if err := Disable(); !errors.Is(err, ErrNotEnabled) {
		t.Fatalf("second Disable = %v, want ErrNotEnabled", err)
	}
	if p := *f.mac.proxies["Thunderbolt Bridge"]; p != (proxySettings{}) {
		t.Fatalf("Thunderbolt Bridge %+v after the second disable", p)
	}
}

const networkPrefs = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CurrentSet</key>
	<string>/Sets/0A1B</string>
	<key>NetworkServices</key>
	<dict>
		<key>0000AAAA-0001</key>
		<dict>
			<key>IPv4</key>
			<dict>
				<key>ConfigMethod</key>
				<string>DHCP</string>
			</dict>
			<key>Proxies</key>
			<dict>
				<key>ExceptionsList</key>
				<array>
					<string>*.local</string>
					<string>169.254/16</string>
				</array>
				<key>FTPPassive</key>
				<integer>1</integer>
				<key>ProxyAutoConfigEnable</key>
				<integer>0</integer>
				<key>ProxyAutoConfigURLString</key>
				<string>{{PAC}}</string>
			</dict>
		</dict>
		<key>0000AAAA-0002</key>
		<dict>
			<key>Proxies</key>
			<dict>
				<key>ProxyAutoConfigEnable</key>
				<integer>1</integer>
				<key>ProxyAutoConfigURLString</key>
				<string>{{PAC}}</string>
			</dict>
		</dict>
		<key>0000AAAA-0003</key>
		<dict>
			<key>Proxies</key>
			<dict>
				<key>ProxyAutoConfigEnable</key>
				<integer>0</integer>
				<key>ProxyAutoConfigURLString</key>
				<string>http://wpad.example/proxy.pac?a=1&amp;b=2</string>
			</dict>
		</dict>
		<key>0000AAAA-0004</key>
		<dict>
			<key>Interface</key>
			<dict>
				<key>Blob</key>
				<data>AAECAw==</data>
				<key>Seen</key>
				<date>2026-12-09T18:00:00Z</date>
				<key>Weight</key>
				<real>0.5</real>
				<key>Hidden</key>
				<true/>
			</dict>
		</dict>
		<key>0000AAAA-0005</key>
		<dict>
			<key>Proxies</key>
			<dict>
				<key>ProxyAutoConfigURLString</key>
				<string>{{PAC}}</string>
			</dict>
		</dict>
		<key>quit
lock</key>
		<dict>
			<key>Proxies</key>
			<dict>
				<key>ProxyAutoConfigEnable</key>
				<integer>0</integer>
				<key>ProxyAutoConfigURLString</key>
				<string>{{PAC}}</string>
			</dict>
		</dict>
	</dict>
	<key>System</key>
	<dict>
		<key>Huge</key>
		<integer>18446744073709551615</integer>
	</dict>
</dict>
</plist>
`

// Only a service whose automatic proxy is off and names beacon-netd's PAC file is cleared, and only
// one whose ID can go into a scutil script as it is.
func TestServicesKeepingPACURL(t *testing.T) {
	old := readNetworkPrefs
	t.Cleanup(func() { readNetworkPrefs = old })
	readNetworkPrefs = func() ([]byte, error) { return []byte(strings.ReplaceAll(networkPrefs, "{{PAC}}", PACURL())), nil }
	ids, err := servicesKeepingPACURL()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(ids, []string{"0000AAAA-0001", "0000AAAA-0005"}) {
		t.Fatalf("services %v", ids)
	}
	readNetworkPrefs = func() ([]byte, error) { return []byte("bplist00\x00\x01"), nil }
	if _, err := servicesKeepingPACURL(); err == nil {
		t.Fatal("a binary property list read as XML")
	}
}

func settingsHosts(t *testing.T, f *fixture) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(f.dir, "netd.json"))
	if err != nil {
		t.Fatal(err)
	}
	var s struct{ Hosts []string }
	if err := json.Unmarshal(data, &s); err != nil {
		t.Fatal(err)
	}
	return s.Hosts
}

// A first enable records Claude and ChatGPT; naming apps records exactly those.
func TestEnableRecordsTheDefaultOrTheNamedApps(t *testing.T) {
	f := newFixture(t)
	res := f.enable(t)
	if !slices.Equal(res.Apps, []string{"claude", "chatgpt"}) || !slices.Equal(settingsHosts(t, f), []string{"claude.ai", "chatgpt.com"}) {
		t.Fatalf("apps %v hosts %v", res.Apps, settingsHosts(t, f))
	}
	if st, _ := ReadState(); !slices.Equal(st.Apps, []string{"claude", "chatgpt"}) {
		t.Fatalf("state apps %v", st.Apps)
	}

	g := newFixture(t)
	res, err := Enable(EnableOptions{LogPath: g.log, Apps: []string{"ChatGPT"}})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(res.Apps, []string{"chatgpt"}) || !slices.Equal(settingsHosts(t, g), []string{"chatgpt.com"}) {
		t.Fatalf("apps %v hosts %v", res.Apps, settingsHosts(t, g))
	}
}

func TestParseApps(t *testing.T) {
	got, err := ParseApps([]string{" chatgpt", "CLAUDE", "chatgpt", ""})
	if err != nil || !slices.Equal(got, []string{"claude", "chatgpt"}) {
		t.Fatalf("%v %v", got, err)
	}
	for _, bad := range [][]string{{"all"}, {"claude", "copilot"}, {}, {" "}} {
		if _, err := ParseApps(bad); err == nil {
			t.Errorf("%q accepted", bad)
		} else if !strings.Contains(err.Error(), "claude, chatgpt") {
			t.Errorf("%q: the error does not list the apps: %v", bad, err)
		}
	}
	if !slices.Equal(DefaultApps(), []string{"claude", "chatgpt"}) {
		t.Fatalf("defaults %v", DefaultApps())
	}
	// Granola is recorded only when named.
	got, err = ParseApps([]string{"granola", "claude"})
	if err != nil || !slices.Equal(got, []string{"claude", "granola"}) || !slices.Equal(HostsFor(got), []string{"claude.ai", "stream.api.granola.ai"}) {
		t.Fatalf("%v %v %v", got, err, HostsFor(got))
	}
	// So are Perplexity and Gemini, whose answers stream from a host of their own.
	got, err = ParseApps([]string{"gemini", "perplexity", "chatgpt"})
	if err != nil || !slices.Equal(got, []string{"chatgpt", "perplexity", "gemini"}) ||
		!slices.Equal(HostsFor(got), []string{"chatgpt.com", "www.perplexity.ai", "gemini.google.com", "geminiweb-pa.clients6.google.com"}) {
		t.Fatalf("%v %v %v", got, err, HostsFor(got))
	}
	got, err = ParseApps([]string{"grok", "chatgpt"})
	if err != nil || !slices.Equal(got, []string{"chatgpt", "grok"}) || !slices.Equal(HostsFor(got), []string{"chatgpt.com", ".grok.com"}) {
		t.Fatalf("%v %v %v", got, err, HostsFor(got))
	}
}

// Every app beacon-netd records only when named is left out of the defaults, and no two apps
// decrypt the same host, so enabling one app never decrypts another's.
func TestOptInAppsAreNotDefaultsAndShareNoHost(t *testing.T) {
	seen := map[string]string{}
	for _, a := range Apps {
		if a.Default != (a.Name == "claude" || a.Name == "chatgpt") {
			t.Errorf("%s: default %v", a.Name, a.Default)
		}
		if len(a.Hosts) == 0 || a.Title == "" || a.Records == "" {
			t.Errorf("%s: incomplete %+v", a.Name, a)
		}
		for _, h := range a.Hosts {
			if other, ok := seen[h]; ok {
				t.Errorf("%s and %s both decrypt %s", other, a.Name, h)
			}
			seen[h] = a.Name
		}
	}
}

// Another set of apps needs a CA constrained to their hosts: enable makes one, restarts the daemon
// in place, and removes the old CA's trust only once the new one serves. Enabling again without
// naming apps keeps them.
func TestChangingAppsReplacesTheCA(t *testing.T) {
	f := newFixture(t)
	f.enable(t)
	old := f.mac.sha
	f.mac.sha = "FEDCBA9876543210FEDCBA9876543210FEDCBA98"
	f.svc.calls = nil
	res, err := Enable(EnableOptions{LogPath: f.log, Apps: []string{"claude"}})
	if err != nil {
		t.Fatal(err)
	}
	if res.CA.SHA1 != f.mac.sha || !f.mac.trust[f.mac.sha] {
		t.Fatalf("new CA %+v not trusted", res.CA)
	}
	if f.mac.trust[old] || f.mac.keychain[old] {
		t.Fatal("the old CA is still trusted")
	}
	if !slices.Equal(settingsHosts(t, f), []string{"claude.ai"}) {
		t.Fatalf("hosts %v", settingsHosts(t, f))
	}
	if !slices.Contains(f.svc.calls, "restart") || slices.Contains(f.svc.calls, "load") {
		t.Fatalf("service calls %v: want a restart in place", f.svc.calls)
	}
	if _, err := os.Stat(filepath.Join(f.dir, "ca.previous")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the old CA's files were left aside")
	}

	f.svc.calls = nil
	res, err = Enable(EnableOptions{LogPath: f.log})
	if err != nil || !slices.Equal(res.Apps, []string{"claude"}) || res.CA.SHA1 != f.mac.sha {
		t.Fatalf("enable again: %+v %v", res, err)
	}
}

// A change of apps that fails leaves the daemon on its old CA and settings, still trusted.
func TestAFailedChangeOfAppsPutsTheOldOnesBack(t *testing.T) {
	for name, breakIt := range map[string]func(*fixture){
		"trust refused":    func(f *fixture) { f.mac.failTrust = true },
		"daemon is silent": func(f *fixture) { f.healthy = errors.New("no answer") },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.enable(t)
			old := f.mac.sha
			before, _ := os.ReadFile(filepath.Join(f.dir, "netd.json"))
			f.mac.sha = "FEDCBA9876543210FEDCBA9876543210FEDCBA98"
			breakIt(f)
			if _, err := Enable(EnableOptions{LogPath: f.log, Apps: []string{"claude"}}); err == nil {
				t.Fatal("enable succeeded")
			}
			if !f.mac.trust[old] || f.mac.trust[f.mac.sha] {
				t.Fatalf("trust %v: want only the old CA", f.mac.trust)
			}
			after, _ := os.ReadFile(filepath.Join(f.dir, "netd.json"))
			if !bytes.Equal(before, after) {
				t.Fatalf("settings not put back:\n%s", after)
			}
			cert, _ := os.ReadFile(filepath.Join(f.dir, "ca", "ca.pem"))
			if string(cert) != old {
				t.Fatalf("CA files not put back: %q", cert)
			}
			if st, _ := ReadState(); !slices.Equal(st.Apps, []string{"claude", "chatgpt"}) || st.CA.SHA1 != old {
				t.Fatalf("state changed: %+v", st)
			}
		})
	}
}

// Install, repair and upgrades render the recorded apps' hosts.
func TestReconcileKeepsTheRecordedApps(t *testing.T) {
	f := newFixture(t)
	if _, err := Enable(EnableOptions{LogPath: f.log, Apps: []string{"chatgpt"}}); err != nil {
		t.Fatal(err)
	}
	os.Remove(filepath.Join(f.dir, "netd.json"))
	if _, err := Reconcile(ReconcileOptions{LogPath: f.log, Restart: true}); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(settingsHosts(t, f), []string{"chatgpt.com"}) {
		t.Fatalf("hosts %v", settingsHosts(t, f))
	}
}

// A CA that a disable which did not finish left behind is replaced when it does not fit the apps
// now chosen, and its trust removed; one whose state is gone is replaced whatever the apps.
func TestALeftoverCAThatDoesNotFitIsReplaced(t *testing.T) {
	f := newFixture(t)
	if _, err := Enable(EnableOptions{LogPath: f.log, Apps: []string{"claude"}}); err != nil {
		t.Fatal(err)
	}
	old := f.mac.sha
	f.mac.failUntrust = true
	if err := Disable(); err == nil {
		t.Fatal("disable finished though the trust could not be removed")
	}
	f.mac.failUntrust = false
	f.mac.sha = "FEDCBA9876543210FEDCBA9876543210FEDCBA98"
	res, err := Enable(EnableOptions{LogPath: f.log})
	if err != nil {
		t.Fatal(err)
	}
	if res.CA.SHA1 != f.mac.sha || !slices.Equal(res.Apps, []string{"claude", "chatgpt"}) {
		t.Fatalf("result %+v", res)
	}
	if f.mac.trust[old] || f.mac.keychain[old] {
		t.Fatal("the leftover CA is still trusted")
	}

	g := newFixture(t)
	g.enable(t)
	os.Remove(filepath.Join(g.dir, "state.json")) // the state is lost; the CA's files are not
	g.mac.sha = "FEDCBA9876543210FEDCBA9876543210FEDCBA98"
	if res, err := Enable(EnableOptions{LogPath: g.log}); err != nil || res.CA.SHA1 != g.mac.sha {
		t.Fatalf("enable with lost state: %+v %v", res, err)
	}
}

// Enabling again renews a CA that expires within CARenewal and keeps the recorded apps, which a
// disable and enable would put back to the defaults. A CA further from expiry is kept.
func TestEnableRenewsAnExpiringCAForTheSameApps(t *testing.T) {
	f := newFixture(t)
	if _, err := Enable(EnableOptions{LogPath: f.log, Apps: []string{"claude"}}); err != nil {
		t.Fatal(err)
	}
	// Rotation sets the CA directory aside and deletes it; a CA that is kept keeps this file.
	kept := filepath.Join(f.dir, "ca", "kept")
	if err := os.WriteFile(kept, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Enable(EnableOptions{LogPath: f.log}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(kept); err != nil {
		t.Fatalf("a CA far from expiry was replaced: %v", err)
	}

	old := f.mac.sha
	f.mac.sha = "FEDCBA9876543210FEDCBA9876543210FEDCBA98"
	t.Cleanup(func() { now = time.Now })
	now = func() time.Time { return time.Date(2028, 11, 20, 0, 0, 0, 0, time.UTC) } // the fake CA ends 2028-12-08
	f.svc.calls = nil
	res, err := Enable(EnableOptions{LogPath: f.log})
	if err != nil {
		t.Fatal(err)
	}
	if res.CA.SHA1 != f.mac.sha || !f.mac.trust[f.mac.sha] {
		t.Fatalf("CA %+v not renewed", res.CA)
	}
	if f.mac.trust[old] || f.mac.keychain[old] {
		t.Fatal("the expiring CA is still trusted")
	}
	if !slices.Equal(res.Apps, []string{"claude"}) || !slices.Equal(settingsHosts(t, f), []string{"claude.ai"}) {
		t.Fatalf("apps %v hosts %v: want the recorded apps", res.Apps, settingsHosts(t, f))
	}
	if !slices.Contains(f.svc.calls, "restart") {
		t.Fatalf("service calls %v: want a restart in place", f.svc.calls)
	}
}

// A job the package rewrote without loading is loaded by the next enable, not restarted in place,
// since launchd still has the old one.
func TestEnableLoadsAJobLeftForReload(t *testing.T) {
	f := newFixture(t)
	f.enable(t)
	marker := filepath.Join(f.dir, "reload-pending")
	if err := os.WriteFile(marker, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	f.svc.calls = nil
	f.enable(t)
	if !slices.Contains(f.svc.calls, "load") || slices.Contains(f.svc.calls, "restart") {
		t.Fatalf("service calls %v: want a load", f.svc.calls)
	}
	if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the reload marker was left behind")
	}
	f.svc.calls = nil
	f.enable(t)
	if !slices.Contains(f.svc.calls, "restart") || slices.Contains(f.svc.calls, "load") {
		t.Fatalf("service calls %v: want a restart in place", f.svc.calls)
	}
}
