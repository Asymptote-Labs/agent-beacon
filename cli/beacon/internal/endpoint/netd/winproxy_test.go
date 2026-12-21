package netd

import (
	"bytes"
	"crypto/sha1"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// fakeRegistry is the registry as a map of key -> value name -> value.
type fakeRegistry struct {
	keys map[string]map[string]regValue
	// failSet and failDelete name values whose writes fail; unreadable names keys whose reads fail.
	failSet    map[string]bool
	failDelete map[string]bool
	unreadable map[string]bool
	writes     []string
}

func newFakeRegistry() *fakeRegistry {
	return &fakeRegistry{keys: map[string]map[string]regValue{}, failSet: map[string]bool{}, failDelete: map[string]bool{}, unreadable: map[string]bool{}}
}

func (r *fakeRegistry) value(key, name string) (regValue, bool, error) {
	if r.unreadable[key] {
		return regValue{}, false, errors.New("access is denied")
	}
	v, ok := r.keys[key][name]
	return regValue{Type: v.Type, Data: slices.Clone(v.Data)}, ok, nil
}

func (r *fakeRegistry) setValue(key, name string, v regValue) error {
	r.writes = append(r.writes, "set "+key+`\`+name)
	if r.failSet[name] {
		return errors.New("access is denied")
	}
	if r.keys[key] == nil {
		r.keys[key] = map[string]regValue{}
	}
	r.keys[key][name] = regValue{Type: v.Type, Data: slices.Clone(v.Data)}
	return nil
}

func (r *fakeRegistry) deleteValue(key, name string) error {
	r.writes = append(r.writes, "delete "+key+`\`+name)
	if r.failDelete[name] {
		return errors.New("access is denied")
	}
	delete(r.keys[key], name)
	return nil
}

func (r *fakeRegistry) valueNames(key string) ([]string, error) {
	if r.unreadable[key] {
		return nil, errors.New("access is denied")
	}
	return slices.Sorted(maps.Keys(r.keys[key])), nil
}

func (r *fakeRegistry) subkeys(key string) ([]string, error) {
	seen := map[string]bool{}
	for k := range r.keys {
		if rest, ok := strings.CutPrefix(k, key+`\`); ok {
			sub, _, _ := strings.Cut(rest, `\`)
			seen[sub] = true
		}
	}
	return slices.Sorted(maps.Keys(seen)), nil
}

// dump is the registry's content, to compare before and after.
func (r *fakeRegistry) dump() string {
	var lines []string
	for key, values := range r.keys {
		for name, v := range values {
			lines = append(lines, fmt.Sprintf(`%s\%s = %d:%x`, key, name, v.Type, v.Data))
		}
	}
	slices.Sort(lines)
	return strings.Join(lines, "\n")
}

// fakeCertStore is the Root store as a set of SHA-1s.
type fakeCertStore struct {
	certs      map[string]bool
	failAdd    bool
	failRemove bool
}

func (s *fakeCertStore) add(der []byte) error {
	if s.failAdd {
		return errors.New("access is denied")
	}
	sum := sha1.Sum(der)
	s.certs[strings.ToUpper(hex.EncodeToString(sum[:]))] = true
	return nil
}

func (s *fakeCertStore) remove(sha []byte) error {
	if s.failRemove {
		return errors.New("access is denied")
	}
	delete(s.certs, strings.ToUpper(hex.EncodeToString(sha)))
	return nil
}

func (s *fakeCertStore) contains(sha []byte) (bool, error) {
	return s.certs[strings.ToUpper(hex.EncodeToString(sha))], nil
}

type winFixture struct {
	*fixture
	reg          *fakeRegistry
	certs        *fakeCertStore
	notified     int
	portReserved bool
	failReserve  error
	failRelease  error
	reserveCalls int
	releaseCalls int
	// ca names the certificate beacon-netd init writes; changing it makes a new CA.
	ca string
}

// caDER is the fake certificate's bytes (trustCA only reads the PEM block).
func caDER(name string) []byte { return []byte("beacon-netd test CA " + name) }

func caSHA(name string) string {
	sum := sha1.Sum(caDER(name))
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

const accountKey = `HKU\S-1-5-21-1004336348-1177238915-682003330-1001\` + userInternetSettings

// newWinFixture is a Windows PC with the defaults Windows sets: automatic detection on in the
// machine's connection settings, each account with its own settings, and one signed-in account with
// no proxy.
func newWinFixture(t *testing.T) *winFixture {
	t.Helper()
	base := newFixture(t)
	f := &winFixture{fixture: base, reg: newFakeRegistry(), certs: &fakeCertStore{certs: map[string]bool{}}, ca: "one"}
	def := blobHex(t, win11Default)
	f.reg.keys[connectionsKey] = map[string]regValue{
		defaultConnection: {Type: regBinary, Data: def},
		savedLegacy:       {Type: regBinary, Data: def},
	}
	f.reg.keys[internetSettingsKey] = map[string]regValue{"ActiveXCache": {Type: regSZ, Data: szData(`C:\Windows\Downloaded Program Files`)}}
	f.reg.keys[accountKey] = map[string]regValue{"ProxyEnable": {Type: regDWORD, Data: dwordData(0)}}
	f.reg.keys[accountKey+`\Connections`] = map[string]regValue{defaultConnection: {Type: regBinary, Data: def}}
	// Service accounts and _Classes hives are not accounts whose settings Enable overrides.
	f.reg.keys[`HKU\S-1-5-18\`+userInternetSettings] = map[string]regValue{"ProxyEnable": {Type: regDWORD, Data: dwordData(1)}}
	f.reg.keys[`HKU\S-1-5-21-1004336348-1177238915-682003330-1001_Classes\`+userInternetSettings] = map[string]regValue{"ProxyEnable": {Type: regDWORD, Data: dwordData(1)}}

	oldReg, oldCerts, oldNotify, oldHolder, oldOnlySvc, oldNoListeners, oldReserve, oldRelease := winReg, winCerts, winNotify, portHolder, onlyServiceHoldsPort, noPortListeners, winReservePort, winReleasePort
	oldRetryFor, oldRetryEvery := reserveRetryFor, reserveRetryEvery
	winReg = func() winRegistry { return f.reg }
	winCerts = func() winCertStore { return f.certs }
	winNotify = func() error { f.notified++; return nil }
	portHolder = func() string { return "" }
	onlyServiceHoldsPort = func() bool { return f.svc.running }
	noPortListeners = func() bool { return !f.svc.running }
	reserveRetryFor = 25 * time.Millisecond
	reserveRetryEvery = 5 * time.Millisecond
	winReservePort = func(port uint16) (bool, error) {
		f.reserveCalls++
		if f.failReserve != nil {
			return false, f.failReserve
		}
		if f.portReserved {
			return false, nil
		}
		f.portReserved = true
		return true, nil
	}
	winReleasePort = func(port uint16) error {
		f.releaseCalls++
		if f.failRelease != nil {
			return f.failRelease
		}
		f.portReserved = false
		return nil
	}
	goos = "windows"
	run = func(name string, args ...string) (string, error) {
		if len(args) != 3 || args[0] != "init" {
			return "", fmt.Errorf("unexpected command %s %v", name, args)
		}
		if base.mac.failInit {
			return "the CA directory is open to other accounts", errors.New("exit status 1")
		}
		cert := filepath.Join(base.dir, "ca", "ca.pem")
		_ = os.MkdirAll(filepath.Dir(cert), 0o700)
		_ = os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER(f.ca)}), 0o644)
		return fmt.Sprintf(`{"cert":%q,"sha1":%q,"sha256":"AB","not_after":"2028-12-08T00:00:00Z"}`, cert, caSHA(f.ca)), nil
	}
	findBinary = func() (string, error) { return `C:\Program Files\Beacon\bin\beacon-netd.exe`, nil }
	t.Cleanup(func() {
		winReg, winCerts, winNotify, portHolder, onlyServiceHoldsPort, noPortListeners, winReservePort, winReleasePort = oldReg, oldCerts, oldNotify, oldHolder, oldOnlySvc, oldNoListeners, oldReserve, oldRelease
		reserveRetryFor, reserveRetryEvery = oldRetryFor, oldRetryEvery
	})
	return f
}

func (f *winFixture) machine(t *testing.T) machineConfig {
	t.Helper()
	snap, err := windowsPlatform{reg: f.reg}.snapshot()
	if err != nil {
		t.Fatal(err)
	}
	return decodeMachine(snap)
}

func TestWindowsEnable(t *testing.T) {
	f := newWinFixture(t)
	before := f.reg.dump()
	defBefore, _ := decodeConnectionSettings(f.reg.keys[connectionsKey][defaultConnection].Data)
	res := f.enable(t)
	if !slices.Equal(res.Services, []string{machineTarget}) || res.CA.SHA1 != caSHA("one") || len(res.Skipped) != 0 {
		t.Fatalf("result %+v", res)
	}
	if !f.certs.certs[caSHA("one")] || len(f.certs.certs) != 1 {
		t.Fatalf("Root store %v", f.certs.certs)
	}
	for _, name := range []string{defaultConnection, savedLegacy} {
		v := f.reg.keys[connectionsKey][name]
		c, err := decodeConnectionSettings(v.Data)
		if err != nil || v.Type != regBinary {
			t.Fatalf("%s: %v", name, err)
		}
		if c.Flags != proxyTypeDirect|proxyTypeAutoURL || c.AutoURL != PACURL() || c.Counter != defBefore.Counter+1 ||
			!bytes.Equal(c.Trailing, defBefore.Trailing) || c.Version != 0x46 {
			t.Errorf("%s = %+v", name, c)
		}
	}
	if v := f.reg.keys[internetSettingsKey][autoConfigURL]; v.Type != regSZ || stringOf(v.Type, v.Data) != PACURL() {
		t.Errorf("AutoConfigURL = %+v", v)
	}
	if v := f.reg.keys[policyKey][perUserValue]; v.Type != regDWORD || !bytes.Equal(v.Data, []byte{0, 0, 0, 0}) {
		t.Errorf("ProxySettingsPerUser = %+v", v)
	}
	if f.notified == 0 {
		t.Error("WinINet was not told the settings changed")
	}
	if !slices.Equal(f.svc.calls, []string{"write", "load"}) {
		t.Errorf("service calls %v", f.svc.calls)
	}
	config, _ := os.ReadFile(filepath.Join(f.dir, "netd.json"))
	if !strings.Contains(string(config), `"listen": "127.0.0.1:8899"`) || strings.Contains(string(config), "launchd_socket") {
		t.Errorf("settings:\n%s", config)
	}
	// The state records every value as it was: the two connection settings byte for byte, and the
	// two values that did not exist as absent.
	state, err := ReadState()
	if err != nil {
		t.Fatal(err)
	}
	prior := state.Services[machineTarget].Windows
	if prior == nil || len(prior.Values) != 4 {
		t.Fatalf("recorded %+v", state.Services)
	}
	for _, v := range prior.Values {
		switch v.Name {
		case defaultConnection, savedLegacy:
			if !v.Present || v.Type != regBinary || !bytes.Equal(v.Data, blobHex(t, win11Default)) {
				t.Errorf("recorded %s = %+v", v.Name, v)
			}
		default:
			if v.Present || v.Data != nil {
				t.Errorf("recorded %s = %+v, want absent", v.Name, v)
			}
		}
	}
	// And Disable puts back exactly that.
	if err := Disable(); err != nil {
		t.Fatal(err)
	}
	if got := f.reg.dump(); got != before {
		t.Fatalf("registry after disable:\n%s\nwant:\n%s", got, before)
	}
	if len(f.certs.certs) != 0 || f.svc.unit != "" || f.svc.loaded {
		t.Fatalf("left behind: certs %v, unit %q, loaded %v", f.certs.certs, f.svc.unit, f.svc.loaded)
	}
	if _, err := os.Stat(f.dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("state directory still there")
	}
}

// The state file's shape: what a Windows enable records under services.machine.
func TestWindowsStateRecordsExactPriors(t *testing.T) {
	f := newWinFixture(t)
	f.enable(t)
	data, err := os.ReadFile(filepath.Join(f.dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	var raw struct {
		Services map[string]json.RawMessage `json:"services"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"windows": {`, `"key": "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\CurrentVersion\\Internet Settings"`,
		`"name": "ProxySettingsPerUser"`, `"present": false`, `"name": "DefaultConnectionSettings"`, `"present": true`, `"type": 3`, `"data": "RgAAABoAAAAJ`} {
		if !strings.Contains(string(raw.Services[machineTarget]), want) {
			t.Errorf("state lacks %s:\n%s", want, data)
		}
	}
}

// Enable refuses, changing nothing, when another proxy configuration is already set on the machine
// or for any signed-in account, or when another program holds the port. Automatic detection,
// which Windows turns on by default, is not another proxy.
func TestWindowsEnableRefuses(t *testing.T) {
	proxyBlob := func(t *testing.T) []byte { return blobHex(t, corpProxy) }
	for name, tc := range map[string]struct {
		set  func(*testing.T, *winFixture)
		want string
	}{
		"HKLM proxy server": {func(t *testing.T, f *winFixture) {
			f.reg.keys[connectionsKey][defaultConnection] = regValue{Type: regBinary, Data: proxyBlob(t)}
		}, "machine-wide connection settings (HKLM) use the proxy server proxy.corp.example:8080"},
		"HKLM PAC": {func(t *testing.T, f *winFixture) {
			c, _ := decodeConnectionSettings(blobHex(t, win11Default))
			c.Flags, c.AutoURL = proxyTypeDirect|proxyTypeAutoURL, "https://user:secret@pac.corp.example/proxy.pac?token=x"
			f.reg.keys[connectionsKey][defaultConnection] = regValue{Type: regBinary, Data: c.encode()}
		}, "use the proxy configuration at https://pac.corp.example/proxy.pac"},
		"HKLM AutoConfigURL": {func(t *testing.T, f *winFixture) {
			f.reg.keys[internetSettingsKey][autoConfigURL] = regValue{Type: regSZ, Data: szData("http://pac.corp.example/gpo.pac")}
		}, "HKLM's AutoConfigURL names the proxy configuration at http://pac.corp.example/gpo.pac"},
		"HKLM ProxyEnable": {func(t *testing.T, f *winFixture) {
			f.reg.keys[internetSettingsKey]["ProxyEnable"] = regValue{Type: regDWORD, Data: dwordData(1)}
		}, "HKLM's ProxyEnable"},
		"machine-wide policy already set": {func(t *testing.T, f *winFixture) {
			f.reg.keys[policyKey] = map[string]regValue{perUserValue: {Type: regDWORD, Data: dwordData(0)}}
		}, "ProxySettingsPerUser is 0"},
		"account proxy server": {func(t *testing.T, f *winFixture) {
			f.reg.keys[accountKey]["ProxyEnable"] = regValue{Type: regDWORD, Data: dwordData(1)}
			f.reg.keys[accountKey]["ProxyServer"] = regValue{Type: regSZ, Data: szData("127.0.0.1:9000")}
		}, "account S-1-5-21-1004336348-1177238915-682003330-1001 uses the proxy server 127.0.0.1:9000"},
		"account PAC": {func(t *testing.T, f *winFixture) {
			f.reg.keys[accountKey][autoConfigURL] = regValue{Type: regSZ, Data: szData("http://pac.example/a.pac")}
		}, "uses the proxy configuration at http://pac.example/a.pac"},
		"account connection settings": {func(t *testing.T, f *winFixture) {
			f.reg.keys[accountKey+`\Connections`][defaultConnection] = regValue{Type: regBinary, Data: proxyBlob(t)}
		}, "uses the proxy server proxy.corp.example:8080 (connection settings)"},
		"Entra ID account proxy server": {func(t *testing.T, f *winFixture) {
			f.reg.keys[`HKU\S-1-12-1-3311427386-1243225447-2849137806-4012584291\`+userInternetSettings] = map[string]regValue{
				"ProxyEnable": {Type: regDWORD, Data: dwordData(1)}, "ProxyServer": {Type: regSZ, Data: szData("proxy.entra.example:3128")}}
		}, "account S-1-12-1-3311427386-1243225447-2849137806-4012584291 uses the proxy server proxy.entra.example:3128"},
		"policy keeping per-account settings": {func(t *testing.T, f *winFixture) {
			f.reg.keys[policyKey] = map[string]regValue{perUserValue: {Type: regDWORD, Data: dwordData(1)}}
		}, "group policy keeps each account's own proxy settings"},
		"VPN connection proxy server": {func(t *testing.T, f *winFixture) {
			f.reg.keys[connectionsKey]["Contoso VPN"] = regValue{Type: regBinary, Data: proxyBlob(t)}
		}, "settings of the connection Contoso VPN (HKLM) use the proxy server proxy.corp.example:8080"},
		"port taken": {func(_ *testing.T, f *winFixture) {
			f.portTaken = errors.New("process 4242 (nginx.exe) listens on it")
		}, "in use by another program, so nothing was changed: process 4242 (nginx.exe)"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newWinFixture(t)
			tc.set(t, f)
			before := f.reg.dump()
			_, err := Enable(EnableOptions{LogPath: f.log})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Enable = %v, want it to name %q", err, tc.want)
			}
			if strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), "token=") {
				t.Fatalf("the refusal prints what may be a credential: %v", err)
			}
			if len(f.reg.writes) != 0 || f.reg.dump() != before || len(f.certs.certs) != 0 || len(f.svc.calls) != 0 {
				t.Fatalf("changed things before refusing: %v certs %v service %v", f.reg.writes, f.certs.certs, f.svc.calls)
			}
			if _, err := os.Stat(f.dir); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("left a state directory")
			}
		})
	}
}

// A process listening on the port is named by the port check, not only a failed bind.
func TestWindowsPortCheckNamesTheProcess(t *testing.T) {
	old := portListener
	t.Cleanup(func() { portListener = old })
	portListener = func() (uint32, string, error) { return 4242, "process 4242 (nginx.exe)", nil }
	if err := realPortFree(); err == nil || !strings.Contains(err.Error(), "process 4242 (nginx.exe) listens on it") {
		t.Fatalf("portFree = %v", err)
	}
}

// realPortFree is the port check before any fixture replaces it.
var realPortFree = portFree

// A failure at any step undoes what this enable did: the registry is byte for byte what it was,
// the Root store holds no CA, no service is left, and no state directory.
func TestWindowsEnableUndoesAFailure(t *testing.T) {
	for name, breakIt := range map[string]func(*winFixture){
		"init fails":              func(f *winFixture) { f.mac.failInit = true },
		"trust fails":             func(f *winFixture) { f.certs.failAdd = true },
		"service write fails":     func(f *winFixture) { f.svc.failWrite = true },
		"service start fails":     func(f *winFixture) { f.svc.failLoad = true },
		"daemon is silent":        func(f *winFixture) { f.healthy = errors.New("no answer") },
		"connection settings":     func(f *winFixture) { f.reg.failSet[defaultConnection] = true },
		"saved legacy settings":   func(f *winFixture) { f.reg.failSet[savedLegacy] = true },
		"AutoConfigURL":           func(f *winFixture) { f.reg.failSet[autoConfigURL] = true },
		"per-user policy":         func(f *winFixture) { f.reg.failSet[perUserValue] = true },
		"state cannot be written": func(f *winFixture) { stateWriteFails(f) },
	} {
		t.Run(name, func(t *testing.T) {
			f := newWinFixture(t)
			before := f.reg.dump()
			breakIt(f)
			if _, err := Enable(EnableOptions{LogPath: f.log}); err == nil {
				t.Fatal("Enable succeeded")
			}
			// A value that failed to be written was never changed; the rest are put back.
			if got := f.reg.dump(); got != before {
				t.Fatalf("registry:\n%s\nwant:\n%s", got, before)
			}
			if len(f.certs.certs) != 0 {
				t.Fatalf("Root store %v", f.certs.certs)
			}
			if f.svc.unit != "" || f.svc.loaded {
				t.Fatalf("service left: %q loaded %v", f.svc.unit, f.svc.loaded)
			}
			if _, err := os.Stat(f.dir); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("state directory left")
			}
		})
	}
}

// stateWriteFails puts a directory where state.json goes once the daemon answers, after every
// other step but the proxy settings, so the last step of Enable fails.
func stateWriteFails(f *winFixture) {
	healthy = func(time.Duration) error {
		return os.MkdirAll(filepath.Join(f.dir, "state.json", "in-the-way"), 0o755)
	}
}

// A disable that cannot remove the CA, or cannot put the registry back, keeps the state marked
// unfinished, and leaves the proxy pointed at beacon-netd's address rather than half restored; the
// next disable finishes, putting back exactly what was there.
func TestWindowsDisableThatFailsCanBeFinished(t *testing.T) {
	for name, breakIt := range map[string]func(*winFixture, bool){
		"CA removal":       func(f *winFixture, broken bool) { f.certs.failRemove = broken },
		"registry restore": func(f *winFixture, broken bool) { f.reg.failSet[savedLegacy] = broken },
		"policy restore":   func(f *winFixture, broken bool) { f.reg.failDelete[perUserValue] = broken },
	} {
		t.Run(name, func(t *testing.T) {
			f := newWinFixture(t)
			before := f.reg.dump()
			f.enable(t)
			breakIt(f, true)
			if err := Disable(); err == nil || !strings.Contains(err.Error(), "running disable again") {
				t.Fatalf("Disable = %v", err)
			}
			state, err := ReadState()
			if err != nil || !state.Disabling {
				t.Fatalf("state after a failed disable: %+v, %v", state, err)
			}
			if name != "CA removal" && !f.machine(t).ours() {
				t.Fatal("a failed restore left the proxy settings half restored")
			}
			if st := ReadStatus(); !st.Unfinished {
				t.Fatalf("status %+v", st)
			}
			breakIt(f, false)
			if err := Disable(); err != nil {
				t.Fatalf("second Disable = %v", err)
			}
			if got := f.reg.dump(); got != before {
				t.Fatalf("registry:\n%s\nwant:\n%s", got, before)
			}
			if len(f.certs.certs) != 0 {
				t.Fatalf("Root store %v", f.certs.certs)
			}
			if _, err := os.Stat(f.dir); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("state directory still there")
			}
		})
	}
}

// Enabling again keeps what the first enable recorded, and a new CA replaces the old one in the
// Root store.
func TestWindowsEnableAgain(t *testing.T) {
	f := newWinFixture(t)
	before := f.reg.dump()
	f.enable(t)
	first, _ := ReadState()
	f.ca = "two"
	res := f.enable(t)
	if res.CA.SHA1 != caSHA("two") {
		t.Fatalf("CA %+v", res.CA)
	}
	if !f.certs.certs[caSHA("two")] || f.certs.certs[caSHA("one")] {
		t.Fatalf("Root store %v, want only the new CA", f.certs.certs)
	}
	again, _ := ReadState()
	a, _ := json.Marshal(first.Services)
	b, _ := json.Marshal(again.Services)
	if !bytes.Equal(a, b) {
		t.Fatalf("recorded priors changed:\n%s\n%s", a, b)
	}
	if err := Disable(); err != nil {
		t.Fatal(err)
	}
	if got := f.reg.dump(); got != before {
		t.Fatalf("registry:\n%s\nwant:\n%s", got, before)
	}
	if len(f.certs.certs) != 0 {
		t.Fatalf("Root store %v", f.certs.certs)
	}
}

// Changing the apps makes a new CA for their hosts; the old one leaves the Root store once the new
// one serves.
func TestWindowsChangingAppsReplacesTheCA(t *testing.T) {
	f := newWinFixture(t)
	f.enable(t)
	f.ca = "granola"
	if _, err := Enable(EnableOptions{LogPath: f.log, Apps: []string{"claude", "granola"}}); err != nil {
		t.Fatal(err)
	}
	if !f.certs.certs[caSHA("granola")] || f.certs.certs[caSHA("one")] {
		t.Fatalf("Root store %v", f.certs.certs)
	}
}

// Reconcile restarts the service in place and never touches the Root store or the registry; it
// only warns when either has lost what Enable set.
func TestWindowsReconcile(t *testing.T) {
	f := newWinFixture(t)
	f.enable(t)
	f.reg.writes, f.svc.calls = nil, nil
	certs := maps.Clone(f.certs.certs)
	res, err := Reconcile(ReconcileOptions{LogPath: f.log, Restart: true})
	if err != nil || !res.Restarted || res.Warning != "" || !slices.Equal(f.svc.calls, []string{"restart"}) {
		t.Fatalf("reconcile = %+v, %v; service calls %v", res, err, f.svc.calls)
	}
	delete(f.certs.certs, caSHA("one"))
	delete(f.reg.keys[policyKey], perUserValue)
	res, err = Reconcile(ReconcileOptions{LogPath: f.log})
	if err != nil || !strings.Contains(res.Warning, "no longer trusted") || !strings.Contains(res.Warning, "machine-wide proxy configuration no longer uses it") ||
		!strings.Contains(res.Warning, "elevated shell") || strings.Contains(res.Warning, "sudo") {
		t.Fatalf("reconcile = %+v, %v", res, err)
	}
	if len(f.reg.writes) != 0 || len(f.certs.certs) != 0 || len(certs) != 1 {
		t.Fatalf("reconcile changed trust or the registry: %v %v", f.reg.writes, f.certs.certs)
	}
}

func TestWindowsStatus(t *testing.T) {
	f := newWinFixture(t)
	f.enable(t)
	st := ReadStatus()
	if !st.Enabled || !st.CATrusted || !slices.Equal(st.Services, []ServiceStatus{{machineTarget, true}}) || st.PortHolder != "" {
		t.Fatalf("status %+v", st)
	}
	portHolder = func() string { return "process 4242 (nginx.exe)" }
	if st := ReadStatus(); st.PortHolder != "process 4242 (nginx.exe)" {
		t.Fatalf("port holder %q", st.PortHolder)
	}
	// An account that set its own proxy since does not make the machine-wide one stop being
	// beacon-netd's.
	f.reg.keys[accountKey]["ProxyEnable"] = regValue{Type: regDWORD, Data: dwordData(1)}
	if st := ReadStatus(); !st.Services[0].Proxy {
		t.Fatalf("status %+v", st)
	}
}

// Enable finding the machine already pointed at beacon-netd with no state (lost) records nothing
// about it, and disable then takes beacon-netd's configuration out rather than leave apps on a
// proxy that is gone.
func TestWindowsAlreadyPointedWithoutStateIsTurnedOffByDisable(t *testing.T) {
	f := newWinFixture(t)
	f.enable(t)
	if err := os.Remove(filepath.Join(f.dir, "state.json")); err != nil {
		t.Fatal(err)
	}
	f.enable(t)
	state, _ := ReadState()
	if p := state.Services[machineTarget]; p.Windows != nil {
		t.Fatalf("recorded %+v for a configuration that was already beacon-netd's", p)
	}
	if err := Disable(); err != nil {
		t.Fatal(err)
	}
	m := f.machine(t)
	if !m.perUser || m.perUserSet || m.conn.ours() || m.conn.AutoURL != "" || m.autoConfig != "" {
		t.Fatalf("after disable %+v", m)
	}
}

// What a disable could not put back that names beacon-netd's address, with the machine-wide
// policy already off, is taken out by the next disable.
func TestWindowsAnAddressLeftBehindIsRemoved(t *testing.T) {
	f := newWinFixture(t)
	c, _ := decodeConnectionSettings(blobHex(t, win11Default))
	f.reg.keys[connectionsKey][savedLegacy] = regValue{Type: regBinary, Data: c.withPAC().encode()}
	f.reg.keys[internetSettingsKey][autoConfigURL] = regValue{Type: regSZ, Data: szData(PACURL())}
	if err := Disable(); !errors.Is(err, ErrNotEnabled) {
		t.Fatalf("Disable = %v", err)
	}
	if _, ok := f.reg.keys[internetSettingsKey][autoConfigURL]; ok {
		t.Error("AutoConfigURL still names beacon-netd")
	}
	left, _ := decodeConnectionSettings(f.reg.keys[connectionsKey][savedLegacy].Data)
	if left.AutoURL != "" || left.Flags&proxyTypeAutoURL != 0 {
		t.Errorf("SavedLegacySettings %+v", left)
	}
	if f.notified == 0 {
		t.Error("WinINet was not told")
	}
}

// Every system uninstall disables beacon-netd. On a PC where it was never enabled that writes no
// registry value and only makes sure no BeaconNetd service is left.
func TestWindowsDisableWhenNeverEnabled(t *testing.T) {
	f := newWinFixture(t)
	before := f.reg.dump()
	if err := Disable(); !errors.Is(err, ErrNotEnabled) {
		t.Fatalf("Disable = %v", err)
	}
	if len(f.reg.writes) != 0 || f.reg.dump() != before || f.notified != 0 {
		t.Fatalf("registry writes %v", f.reg.writes)
	}
	if !slices.Equal(f.svc.calls, []string{"unload", "remove"}) {
		t.Fatalf("service calls %v", f.svc.calls)
	}
	if res, err := Reconcile(ReconcileOptions{LogPath: f.log, Restart: true}); err != nil || !res.Skipped {
		t.Fatalf("Reconcile = %+v, %v", res, err)
	}
}

// The CA leaves the Root store named by its SHA-1 alone, or by its certificate file alone.
func TestWindowsUntrust(t *testing.T) {
	store := &fakeCertStore{certs: map[string]bool{caSHA("one"): true, caSHA("two"): true}}
	w := windowsPlatform{certs: store}
	if err := w.untrustCA(CA{SHA1: caSHA("one")}); err != nil || store.certs[caSHA("one")] {
		t.Fatalf("by SHA-1: %v %v", err, store.certs)
	}
	cert := filepath.Join(t.TempDir(), "ca.pem")
	_ = os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER("two")}), 0o644)
	if err := w.untrustCA(CA{Cert: cert}); err != nil || len(store.certs) != 0 {
		t.Fatalf("by file: %v %v", err, store.certs)
	}
	// Not there is already untrusted.
	if err := w.untrustCA(CA{SHA1: caSHA("one")}); err != nil {
		t.Fatal(err)
	}
	if err := w.untrustCA(CA{}); err != nil {
		t.Fatal(err)
	}
	if ok, err := w.caTrusted(""); ok || err != nil {
		t.Fatal("an unknown CA reads as trusted")
	}
}

func TestListenerTables(t *testing.T) {
	row4 := func(addr [4]byte, port uint16, pid uint32) []byte {
		r := make([]byte, 24)
		binary.LittleEndian.PutUint32(r[0:], 2) // LISTEN
		copy(r[4:8], addr[:])
		binary.BigEndian.PutUint16(r[8:], port)
		binary.LittleEndian.PutUint32(r[20:], pid)
		return r
	}
	table := binary.LittleEndian.AppendUint32(nil, 4)
	table = append(table, row4([4]byte{127, 0, 0, 1}, 8899, 100)...)
	table = append(table, row4([4]byte{0, 0, 0, 0}, 8899, 200)...)
	table = append(table, row4([4]byte{192, 168, 1, 5}, 8899, 300)...) // another address: no conflict
	table = append(table, row4([4]byte{127, 0, 0, 1}, 8898, 400)...)
	if got := listeners4(table, 8899); !slices.Equal(got, []uint32{100, 200}) {
		t.Fatalf("listeners4 = %v", got)
	}
	if got := allListeners4(table, 8899); !slices.Equal(got, []uint32{100, 200, 300}) {
		t.Fatalf("allListeners4 = %v", got)
	}
	if got := listeners4(table[:30], 8899); got != nil {
		t.Fatalf("a cut table gave %v", got)
	}
	row6 := func(addr [16]byte, port uint16, pid uint32) []byte {
		r := make([]byte, 56)
		copy(r[0:16], addr[:])
		binary.BigEndian.PutUint16(r[20:], port)
		binary.LittleEndian.PutUint32(r[48:], 2)
		binary.LittleEndian.PutUint32(r[52:], pid)
		return r
	}
	loop6 := [16]byte{15: 1}
	table6 := binary.LittleEndian.AppendUint32(nil, 2)
	table6 = append(table6, row6([16]byte{}, 8899, 500)...)
	table6 = append(table6, row6(loop6, 8899, 600)...)
	if got := listeners6(table6, 8899); !slices.Equal(got, []uint32{500}) {
		t.Fatalf("listeners6 = %v", got)
	}
	if got := allListeners6(table6, 8899); !slices.Equal(got, []uint32{500, 600}) {
		t.Fatalf("allListeners6 = %v", got)
	}
}

func TestWindowsFindsTheBinaryBesideBeacon(t *testing.T) {
	t.Setenv("ProgramFiles", `D:\Apps`)
	if got := windowsPackagedBinary(); got != filepath.Join(`D:\Apps`, "Beacon", "bin", "beacon-netd.exe") {
		t.Fatalf("packaged path %q", got)
	}
}

// Enabling again (other apps, a new CA, restored trust) is not refused for an account that set its
// own proxy since: the machine-wide configuration already overrides it, as the consent said.
func TestWindowsEnableAgainWithAnAccountProxy(t *testing.T) {
	f := newWinFixture(t)
	f.enable(t)
	f.reg.keys[accountKey]["ProxyEnable"] = regValue{Type: regDWORD, Data: dwordData(1)}
	f.ca = "two"
	if _, err := Enable(EnableOptions{LogPath: f.log}); err != nil {
		t.Fatalf("enable again = %v", err)
	}
}

// Dial-up and VPN connections keep their own settings, which WinINet reads while they are up:
// Enable points each at the PAC file and records it, a connection added since is reported and set
// by enabling again, and Disable puts every one back. WinHTTP's setting is not WinINet's and stays.
func TestWindowsVPNConnections(t *testing.T) {
	f := newWinFixture(t)
	def := blobHex(t, win11Default)
	winhttp := regValue{Type: regBinary, Data: []byte{0x18, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0}}
	f.reg.keys[connectionsKey]["Contoso VPN"] = regValue{Type: regBinary, Data: def}
	f.reg.keys[connectionsKey][winHTTPSettings] = winhttp
	before := f.reg.dump()
	f.enable(t)
	if c, err := decodeConnectionSettings(f.reg.keys[connectionsKey]["Contoso VPN"].Data); err != nil || !c.ours() {
		t.Fatalf("the VPN connection does not use beacon-netd: %+v, %v", c, err)
	}
	if !bytes.Equal(f.reg.keys[connectionsKey][winHTTPSettings].Data, winhttp.Data) {
		t.Fatal("Enable changed WinHTTP's proxy setting")
	}
	if !f.machine(t).ours() {
		t.Fatal("the machine does not read as pointed at beacon-netd")
	}

	// A connection added since Enable is not covered until enable runs again.
	f.reg.keys[connectionsKey]["Branch VPN"] = regValue{Type: regBinary, Data: def}
	if st := ReadStatus(); st.Services[0].Proxy {
		t.Fatalf("status counts a connection beacon-netd does not reach: %+v", st)
	}
	f.enable(t)
	if !f.machine(t).ours() {
		t.Fatal("enabling again did not set up the new connection")
	}
	// Disable puts the new connection back as enabling again found it, and the rest as the first
	// Enable did.
	if err := Disable(); err != nil {
		t.Fatal(err)
	}
	want := strings.Join(slices.Sorted(slices.Values(append(strings.Split(before, "\n"),
		fmt.Sprintf(`%s\%s = %d:%x`, connectionsKey, "Branch VPN", regBinary, def)))), "\n")
	if got := f.reg.dump(); got != want {
		t.Fatalf("registry:\n%s\nwant:\n%s", got, want)
	}
}

// After the machine-wide settings stop pointing at beacon-netd as a whole (an administrator edits
// them, or the policy is reset), Disable still puts back each value that holds what Enable wrote,
// so the policy never keeps every account on the machine's settings with nothing left to undo it.
// A value someone changed since is theirs and stays.
func TestWindowsDisablePutsBackWhatEnableLeft(t *testing.T) {
	t.Run("settings changed", func(t *testing.T) {
		f := newWinFixture(t)
		before := f.reg.dump()
		f.enable(t)
		admin := regValue{Type: regBinary, Data: blobHex(t, corpProxy)}
		f.reg.keys[connectionsKey][defaultConnection] = admin
		if err := Disable(); err != nil {
			t.Fatal(err)
		}
		if _, ok := f.reg.keys[policyKey][perUserValue]; ok {
			t.Fatal("the ProxySettingsPerUser policy Enable set is still there")
		}
		if _, ok := f.reg.keys[internetSettingsKey][autoConfigURL]; ok {
			t.Fatal("AutoConfigURL still names beacon-netd")
		}
		if !bytes.Equal(f.reg.keys[connectionsKey][defaultConnection].Data, admin.Data) {
			t.Fatal("Disable replaced the settings an administrator wrote since")
		}
		if !bytes.Equal(f.reg.keys[connectionsKey][savedLegacy].Data, blobOf(t, before, savedLegacy).Data) {
			t.Fatal("SavedLegacySettings was not put back")
		}
		if _, err := os.Stat(f.dir); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("state directory still there")
		}
	})
	t.Run("policy reset", func(t *testing.T) {
		f := newWinFixture(t)
		before := f.reg.dump()
		f.enable(t)
		delete(f.reg.keys[policyKey], perUserValue)
		if err := Disable(); err != nil {
			t.Fatal(err)
		}
		// The connection settings come back exactly, automatic detection included.
		if got := f.reg.dump(); got != before {
			t.Fatalf("registry:\n%s\nwant:\n%s", got, before)
		}
	})
}

// A dial-up or VPN connection added since Enable leaves the policy and LAN settings Enable's, so
// Disable still puts back what Enable recorded rather than treating the machine as someone else's.
// The connection Enable never saw keeps what it has.
func TestWindowsDisableWithAConnectionAddedSince(t *testing.T) {
	f := newWinFixture(t)
	def := blobHex(t, win11Default)
	before := f.reg.dump()
	f.enable(t)
	f.reg.keys[connectionsKey]["Branch VPN"] = regValue{Type: regBinary, Data: def}
	if err := Disable(); err != nil {
		t.Fatal(err)
	}
	want := strings.Join(slices.Sorted(slices.Values(append(strings.Split(before, "\n"),
		fmt.Sprintf(`%s\%s = %d:%x`, connectionsKey, "Branch VPN", regBinary, def)))), "\n")
	if got := f.reg.dump(); got != want {
		t.Fatalf("registry:\n%s\nwant:\n%s", got, want)
	}
}

// On a PC with no connection settings yet (as on the CI runner), Windows rewrites the values Enable
// wrote, turning automatic detection back on and moving the counter on. They are still Enable's,
// so Disable removes them and the registry is as it was.
func TestWindowsDisableAfterWindowsRewroteTheSettings(t *testing.T) {
	f := newWinFixture(t)
	delete(f.reg.keys[connectionsKey], defaultConnection)
	delete(f.reg.keys[connectionsKey], savedLegacy)
	before := f.reg.dump()
	f.enable(t)
	for _, name := range []string{defaultConnection, savedLegacy} {
		c, err := decodeConnectionSettings(f.reg.keys[connectionsKey][name].Data)
		if err != nil {
			t.Fatal(err)
		}
		c.Counter++
		c.Flags |= proxyTypeAutoDetect
		f.reg.keys[connectionsKey][name] = regValue{Type: regBinary, Data: c.encode()}
	}
	if err := Disable(); err != nil {
		t.Fatal(err)
	}
	if got := f.reg.dump(); got != before {
		t.Fatalf("registry:\n%s\nwant:\n%s", got, before)
	}
}

// A dial-up or VPN connection an administrator gives its own proxy after Enable is theirs: Disable,
// which still finds the policy and LAN settings Enable's, puts those back and leaves that
// connection as the administrator set it.
func TestWindowsDisableKeepsAConnectionChangedSince(t *testing.T) {
	f := newWinFixture(t)
	f.reg.keys[connectionsKey]["Contoso VPN"] = regValue{Type: regBinary, Data: blobHex(t, win11Default)}
	before := f.reg.dump()
	f.enable(t)
	admin := regValue{Type: regBinary, Data: blobHex(t, corpProxy)}
	f.reg.keys[connectionsKey]["Contoso VPN"] = admin
	if !f.machine(t).pointed() {
		t.Fatal("the policy and LAN settings no longer read as Enable's")
	}
	if err := Disable(); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(f.reg.keys[connectionsKey]["Contoso VPN"].Data, admin.Data) {
		t.Fatal("Disable replaced the proxy an administrator set on the VPN connection")
	}
	f.reg.keys[connectionsKey]["Contoso VPN"] = blobOf(t, before, "Contoso VPN")
	if got := f.reg.dump(); got != before {
		t.Fatalf("registry:\n%s\nwant:\n%s", got, before)
	}
}

// Enabling again after the state was lost, with a connection added since, records nothing for a
// configuration that was already beacon-netd's: the LAN settings it found are Enable's own, and
// recording them would have Disable put the PAC file back. Disable turns it all off instead.
func TestWindowsEnableAfterLostStateWithAConnectionAddedSince(t *testing.T) {
	f := newWinFixture(t)
	f.enable(t)
	if err := os.Remove(filepath.Join(f.dir, "state.json")); err != nil {
		t.Fatal(err)
	}
	f.reg.keys[connectionsKey]["Branch VPN"] = regValue{Type: regBinary, Data: blobHex(t, win11Default)}
	f.enable(t)
	if !f.machine(t).ours() {
		t.Fatal("enabling again did not set up the new connection")
	}
	state, _ := ReadState()
	if p := state.Services[machineTarget]; p.Windows != nil {
		t.Fatalf("recorded %+v for a configuration that was already beacon-netd's", p)
	}
	if err := Disable(); err != nil {
		t.Fatal(err)
	}
	m := f.machine(t)
	if !m.perUser || m.perUserSet || m.conn.AutoURL != "" || m.autoConfig != "" {
		t.Fatalf("after disable %+v", m)
	}
	for name, c := range m.others {
		if c.AutoURL != "" || c.Flags&proxyTypeAutoURL != 0 {
			t.Fatalf("%s still names beacon-netd: %+v", name, c)
		}
	}
}

// Internet Options keeps the script URL when its box is cleared, so an administrator who turns
// beacon-netd's PAC off and sets a proxy server leaves a value that still names the PAC file. That
// value is theirs: Disable keeps the proxy server and takes out only the leftover URL.
func TestWindowsDisableKeepsAProxyServerSetSince(t *testing.T) {
	f := newWinFixture(t)
	f.enable(t)
	c, err := decodeConnectionSettings(f.reg.keys[connectionsKey][defaultConnection].Data)
	if err != nil {
		t.Fatal(err)
	}
	c.Counter++
	c.Flags = proxyTypeDirect | proxyTypeProxy
	c.Proxy = "proxy.corp.example:8080"
	f.reg.keys[connectionsKey][defaultConnection] = regValue{Type: regBinary, Data: c.encode()}
	if err := Disable(); err != nil {
		t.Fatal(err)
	}
	got, err := decodeConnectionSettings(f.reg.keys[connectionsKey][defaultConnection].Data)
	if err != nil {
		t.Fatal(err)
	}
	if got.Proxy != c.Proxy || got.Flags&proxyTypeProxy == 0 {
		t.Fatalf("Disable replaced the proxy server an administrator set: %+v", got)
	}
	if got.AutoURL != "" {
		t.Fatalf("the PAC URL is still there: %+v", got)
	}
	if _, ok := f.reg.keys[policyKey][perUserValue]; ok {
		t.Fatal("the ProxySettingsPerUser policy Enable set is still there")
	}
}

// blobOf is a Connections value as a dump of the registry recorded it.
func blobOf(t *testing.T, dump, name string) regValue {
	t.Helper()
	prefix := connectionsKey + `\` + name + " = 3:"
	for _, line := range strings.Split(dump, "\n") {
		if rest, ok := strings.CutPrefix(line, prefix); ok {
			data, err := hex.DecodeString(rest)
			if err != nil {
				t.Fatal(err)
			}
			return regValue{Type: regBinary, Data: data}
		}
	}
	t.Fatalf("no %s in the dump", name)
	return regValue{}
}

// A registry value Disable cannot read may still hold what Enable set, so the record of what it was
// is kept and running disable again finishes.
func TestWindowsDisableKeepsTheRecordWhenTheRegistryCannotBeRead(t *testing.T) {
	f := newWinFixture(t)
	before := f.reg.dump()
	f.enable(t)
	f.reg.unreadable[policyKey] = true
	if err := Disable(); err == nil || !strings.Contains(err.Error(), "running disable again") {
		t.Fatalf("Disable = %v", err)
	}
	if state, err := ReadState(); err != nil || !state.Disabling || state.Services[machineTarget].Windows == nil {
		t.Fatalf("state after the failed read: %+v, %v", state, err)
	}
	f.reg.unreadable[policyKey] = false
	if err := Disable(); err != nil {
		t.Fatal(err)
	}
	if got := f.reg.dump(); got != before {
		t.Fatalf("registry:\n%s\nwant:\n%s", got, before)
	}
}

// registeredService is a Windows service: Unload deletes its SCM registration (matching
// service.ForwarderManager / removeService), Load requires a registered unit, and Reconcile
// registers it again via WriteUnit.
type registeredService struct{ *fakeService }

func (s registeredService) UnitCurrent(bin, config string) (bool, error) {
	if s.unit == "" {
		return false, errors.New("The specified service does not exist as an installed service.")
	}
	return s.fakeService.UnitCurrent(bin, config)
}
func (s registeredService) Unload() error {
	err := s.fakeService.Unload()
	s.unit = ""
	return err
}
func (s registeredService) Load() error {
	if s.unit == "" {
		return errors.New("open the BeaconNetd service (was it installed?)")
	}
	return s.fakeService.Load()
}
func (s registeredService) Installed() bool            { return s.unit != "" }
func (s registeredService) RestoresRegistration() bool { return true }

// The MSI's uninstall at the start of an upgrade stops beacon-netd and removes its service so
// beacon-netd.exe can be replaced, keeping it enabled: its state, the CA's trust and the proxy
// settings. The install that follows registers and starts it again.
func TestWindowsUpgradeSuspendsAndReconcileRestores(t *testing.T) {
	f := newWinFixture(t)
	f.enable(t)
	newService = func() daemonService { return registeredService{f.svc} }
	enabled := f.reg.dump()
	f.svc.calls = nil
	if err := Suspend(); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(f.svc.calls, []string{"unload", "remove"}) || f.svc.unit != "" {
		t.Fatalf("service calls %v, unit %q", f.svc.calls, f.svc.unit)
	}
	if _, err := ReadState(); err != nil || f.reg.dump() != enabled || !f.certs.certs[caSHA("one")] {
		t.Fatalf("Suspend changed what keeps beacon-netd enabled: %v", err)
	}
	f.svc.calls = nil
	res, err := Reconcile(ReconcileOptions{LogPath: f.log, Restart: true})
	if err != nil || !res.Restarted || !slices.Equal(f.svc.calls, []string{"write", "load"}) || !f.svc.running {
		t.Fatalf("Reconcile = %+v, %v; service calls %v", res, err, f.svc.calls)
	}
	if !f.portReserved {
		t.Fatal("port reservation was not kept across Suspend and Reconcile")
	}
}

// Regression tests for NP-06: Windows persistent TCP port reservation lifecycle across Enable,
// rollback, Suspend, Reconcile (including upgrading a pre-reservation install), unfinished
// Disable, and completed Disable.
func TestWindowsPersistentPortReservationLifecycle(t *testing.T) {
	t.Run("enable reserves, suspend keeps, disable releases", func(t *testing.T) {
		f := newWinFixture(t)
		f.enable(t)
		if !f.portReserved || f.reserveCalls != 1 {
			t.Fatalf("after Enable: reserved=%v calls=%d", f.portReserved, f.reserveCalls)
		}
		if err := Suspend(); err != nil {
			t.Fatal(err)
		}
		if !f.portReserved || f.releaseCalls != 0 {
			t.Fatalf("Suspend must keep the port reserved across MSI upgrade: reserved=%v releases=%d", f.portReserved, f.releaseCalls)
		}
		if err := Disable(); err != nil {
			t.Fatal(err)
		}
		if f.portReserved || f.releaseCalls != 1 {
			t.Fatalf("after Disable: reserved=%v releases=%d", f.portReserved, f.releaseCalls)
		}
	})

	t.Run("enable rollback releases reservation it created", func(t *testing.T) {
		f := newWinFixture(t)
		f.reg.failSet[perUserValue] = true
		if _, err := Enable(EnableOptions{LogPath: f.log}); err == nil {
			t.Fatal("Enable succeeded despite policy write failure")
		}
		if f.portReserved || f.releaseCalls != 1 {
			t.Fatalf("Enable rollback did not release port reservation: reserved=%v releases=%d", f.portReserved, f.releaseCalls)
		}
	})

	t.Run("unfinished disable keeps reservation until proxy settings are restored", func(t *testing.T) {
		f := newWinFixture(t)
		f.enable(t)
		f.reg.failDelete[perUserValue] = true
		if err := Disable(); err == nil {
			t.Fatal("Disable succeeded despite registry delete failure")
		}
		if !f.portReserved || f.releaseCalls != 0 {
			t.Fatalf("unfinished Disable released port while proxy settings remain: reserved=%v releases=%d", f.portReserved, f.releaseCalls)
		}
		f.reg.failDelete[perUserValue] = false
		if err := Disable(); err != nil {
			t.Fatalf("second Disable failed: %v", err)
		}
		if f.portReserved || f.releaseCalls != 1 {
			t.Fatalf("completed Disable did not release port reservation: reserved=%v releases=%d", f.portReserved, f.releaseCalls)
		}
	})

	t.Run("reconcile upgrades a pre-reservation running service", func(t *testing.T) {
		f := newWinFixture(t)
		f.enable(t)
		// Simulate an older install where BeaconNetd is running without a persistent reservation:
		// the first reserve call hits ERROR_SHARING_VIOLATION while our service holds the port,
		// and succeeds once Reconcile unloads our service (after one transient busy retry).
		st, err := ReadState()
		if err != nil {
			t.Fatal(err)
		}
		st.PortReserved = false
		if err := writeState(f.dir, st); err != nil {
			t.Fatal(err)
		}
		f.portReserved = false
		f.svc.calls = nil
		afterUnloadAttempts := 0
		winReservePort = func(port uint16) (bool, error) {
			f.reserveCalls++
			if f.svc.running {
				return false, fmt.Errorf("reserving TCP port %d persistently: %w", port, errPortReservationBusy)
			}
			afterUnloadAttempts++
			if afterUnloadAttempts == 1 {
				return false, fmt.Errorf("reserving TCP port %d persistently: %w", port, errPortReservationBusy)
			}
			f.portReserved = true
			return true, nil
		}
		res, err := Reconcile(ReconcileOptions{LogPath: f.log})
		if err != nil || !res.Restarted || !f.portReserved || !f.svc.running {
			t.Fatalf("Reconcile = %+v, %v; reserved=%v running=%v calls=%v", res, err, f.portReserved, f.svc.running, f.svc.calls)
		}
		if !slices.Equal(f.svc.calls, []string{"stop", "load"}) {
			t.Fatalf("service calls = %v, want [stop load]", f.svc.calls)
		}
		st, err = ReadState()
		if err != nil || !st.PortReserved {
			t.Fatalf("Reconcile did not record PortReserved in state: %+v, %v", st, err)
		}
	})

	t.Run("service stays registered without deleting SCM entry during reservation retry wait", func(t *testing.T) {
		f := newWinFixture(t)
		newService = func() daemonService { return registeredService{f.svc} }
		f.enable(t)
		f.portReserved = false
		f.svc.calls = nil
		sawRegisteredDuringWait := false
		winReservePort = func(port uint16) (bool, error) {
			f.reserveCalls++
			if f.svc.running {
				return false, fmt.Errorf("reserving TCP port %d persistently: %w", port, errPortReservationBusy)
			}
			// Stop must never delete the SCM registration, so unit remains present throughout the
			// wait without any delete-then-recreate cycle.
			if f.svc.unit != "" {
				sawRegisteredDuringWait = true
			}
			f.portReserved = true
			return true, nil
		}
		res, err := Reconcile(ReconcileOptions{LogPath: f.log})
		if err != nil || !res.Restarted || !sawRegisteredDuringWait || slices.Contains(f.svc.calls, "unload") {
			t.Fatalf("Reconcile = %+v, %v; sawRegisteredDuringWait=%v calls=%v", res, err, sawRegisteredDuringWait, f.svc.calls)
		}
	})

	t.Run("stopped service with foreign listener fails fast without waiting reserveRetryFor", func(t *testing.T) {
		f := newWinFixture(t)
		newService = func() daemonService { return registeredService{f.svc} }
		f.enable(t)
		if err := Suspend(); err != nil {
			t.Fatal(err)
		}
		f.portReserved = false
		f.reserveCalls = 0
		f.svc.calls = nil
		noPortListeners = func() bool { return false }
		reserveRetryFor = 5 * time.Second
		reserveRetryEvery = 200 * time.Millisecond
		f.failReserve = fmt.Errorf("reserving TCP port %d persistently: %w", Port, errPortReservationBusy)

		start := time.Now()
		res, err := Reconcile(ReconcileOptions{LogPath: f.log, Restart: true})
		elapsed := time.Since(start)
		if err != nil || !res.Restarted || !f.svc.running {
			t.Fatalf("Reconcile = %+v, %v; running=%v calls=%v", res, err, f.svc.running, f.svc.calls)
		}
		if elapsed > time.Second || f.reserveCalls != 1 {
			t.Fatalf("Reconcile waited %v (%d reserve calls) on a live foreign listener, want immediate return", elapsed, f.reserveCalls)
		}
	})

	t.Run("reconcile still registers and starts service if reservation fails after suspend", func(t *testing.T) {
		f := newWinFixture(t)
		f.enable(t)
		newService = func() daemonService { return registeredService{f.svc} }
		if err := Suspend(); err != nil {
			t.Fatal(err)
		}
		f.svc.calls = nil
		f.failReserve = fmt.Errorf("reserving TCP port %d persistently: %w", Port, errPortReservationBusy)
		res, err := Reconcile(ReconcileOptions{LogPath: f.log, Restart: true})
		if err != nil || !res.Restarted || !f.svc.running || !slices.Equal(f.svc.calls, []string{"write", "load"}) {
			t.Fatalf("Reconcile = %+v, %v; running=%v calls=%v", res, err, f.svc.running, f.svc.calls)
		}
		if !strings.Contains(res.Warning, "could not reserve port") {
			t.Fatalf("expected reservation warning, got %q", res.Warning)
		}
	})

	t.Run("failed retry after stop restarts running service on reconcile and enable without deleting SCM entry", func(t *testing.T) {
		f := newWinFixture(t)
		newService = func() daemonService { return registeredService{f.svc} }
		f.enable(t)
		f.portReserved = false
		f.svc.calls = nil
		f.failReserve = fmt.Errorf("reserving TCP port %d persistently: %w", Port, errPortReservationBusy)

		res, err := Reconcile(ReconcileOptions{LogPath: f.log})
		if err != nil || !f.svc.running || f.svc.unit == "" {
			t.Fatalf("Reconcile = %+v, %v; running=%v unit=%q calls=%v", res, err, f.svc.running, f.svc.unit, f.svc.calls)
		}
		if !slices.Equal(f.svc.calls, []string{"stop", "load"}) || !strings.Contains(res.Warning, "could not reserve port") {
			t.Fatalf("Reconcile did not stop, restart, and warn: calls=%v warning=%q", f.svc.calls, res.Warning)
		}

		f.svc.calls = nil
		if _, err := Enable(EnableOptions{LogPath: f.log}); err == nil {
			t.Fatal("Enable succeeded despite reservation failure")
		}
		if !f.svc.running || f.svc.unit == "" || !slices.Equal(f.svc.calls, []string{"stop", "load"}) {
			t.Fatalf("Enable left previously running service deleted/stopped: running=%v unit=%q calls=%v", f.svc.running, f.svc.unit, f.svc.calls)
		}
	})

	t.Run("foreign listener on another address does not stop running service", func(t *testing.T) {
		f := newWinFixture(t)
		f.enable(t)
		f.portReserved = false
		f.svc.calls = nil
		onlyServiceHoldsPort = func() bool { return false }
		f.failReserve = fmt.Errorf("reserving TCP port %d persistently: %w", Port, errPortReservationBusy)

		res, err := Reconcile(ReconcileOptions{LogPath: f.log})
		if err != nil || !f.svc.running || slices.Contains(f.svc.calls, "stop") || slices.Contains(f.svc.calls, "unload") {
			t.Fatalf("Reconcile stopped healthy service despite foreign listener: res=%+v err=%v running=%v calls=%v", res, err, f.svc.running, f.svc.calls)
		}
		if !strings.Contains(res.Warning, "could not reserve port") {
			t.Fatalf("expected reservation warning, got %q", res.Warning)
		}
	})

	t.Run("reconcile with NoStart does not stop running pre-reservation service", func(t *testing.T) {
		f := newWinFixture(t)
		f.enable(t)
		f.portReserved = false
		f.svc.calls = nil
		f.failReserve = fmt.Errorf("reserving TCP port %d persistently: %w", Port, errPortReservationBusy)

		res, err := Reconcile(ReconcileOptions{LogPath: f.log, NoStart: true})
		if err != nil || !res.NotStarted || !f.svc.running || slices.Contains(f.svc.calls, "stop") || slices.Contains(f.svc.calls, "unload") {
			t.Fatalf("Reconcile(NoStart) stopped running service: res=%+v err=%v running=%v calls=%v", res, err, f.svc.running, f.svc.calls)
		}
	})

	t.Run("disable never deletes a reservation Beacon did not create", func(t *testing.T) {
		// Case 1: never enabled (system uninstall).
		f := newWinFixture(t)
		f.portReserved = true
		if err := Disable(); !errors.Is(err, ErrNotEnabled) {
			t.Fatalf("Disable = %v", err)
		}
		if !f.portReserved || f.releaseCalls != 0 {
			t.Fatalf("Disable deleted an unowned reservation when never enabled: reserved=%v releases=%d", f.portReserved, f.releaseCalls)
		}

		// Case 2: pre-existing administrator reservation before Enable (created=false).
		f2 := newWinFixture(t)
		f2.portReserved = true
		f2.enable(t)
		if err := Disable(); err != nil {
			t.Fatalf("Disable = %v", err)
		}
		if !f2.portReserved || f2.releaseCalls != 0 {
			t.Fatalf("Disable deleted a pre-existing administrator reservation: reserved=%v releases=%d", f2.portReserved, f2.releaseCalls)
		}
	})
}
