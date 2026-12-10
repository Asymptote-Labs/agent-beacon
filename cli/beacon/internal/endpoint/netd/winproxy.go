package netd

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"os"
	"slices"
	"strings"
	"unicode/utf16"
)

// windowsPlatform is the platform on Windows. It has one proxy target, machineTarget: the
// machine-wide WinINet proxy configuration, which it points at the PAC file for every account on
// the PC (ProxySettingsPerUser = 0). It trusts the CA in the LocalMachine Root store. It builds on
// every OS, so tests run it against an in-memory registry and certificate store anywhere;
// platformFor chooses it only on Windows.
//
// beacon-netd records more than Claude (ChatGPT, Granola), so it uses the proxy configuration
// every WinINet app reads rather than an app's own policy (Claude's egressProxyPacUrl).
type windowsPlatform struct {
	reg   winRegistry
	certs winCertStore
	// notify tells WinINet its settings changed. It is advisory: an app that does not listen
	// rereads them when it restarts.
	notify func() error
}

// machineTarget is the one proxy target on Windows, as State.Services records it.
const machineTarget = "machine"

// The registry values Enable changes on Windows, which State records as they were.
const (
	internetSettingsKey = `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings`
	connectionsKey      = internetSettingsKey + `\Connections`
	// policyKey holds ProxySettingsPerUser: 0 makes WinINet use the machine's settings for every
	// account, as group policy sets it.
	policyKey = `HKLM\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings`
	// userInternetSettings is an account's own settings, under its hive in HKEY_USERS.
	userInternetSettings = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`

	perUserValue      = "ProxySettingsPerUser"
	defaultConnection = "DefaultConnectionSettings"
	savedLegacy       = "SavedLegacySettings"
	autoConfigURL     = "AutoConfigURL"
	// winHTTPSettings is WinHTTP's own proxy setting (netsh winhttp), kept in the Connections key
	// in a layout of its own. WinINet does not read it, and Enable leaves it alone.
	winHTTPSettings = "WinHttpSettings"
)

// regName names one registry value.
type regName struct{ key, name string }

// values lists the values Enable writes, in the order it writes them: every connection's settings
// first (the LAN's, its copy, and each dial-up or VPN connection's, which WinINet reads instead of
// the LAN's while that connection is up), then AutoConfigURL, then the policy that makes every
// account use them, so no account is ever sent to a half-written one.
func (w windowsPlatform) values() ([]regName, error) {
	names, err := w.reg.valueNames(connectionsKey)
	if err != nil {
		return nil, fmt.Errorf(`listing %s: %w`, connectionsKey, err)
	}
	out := []regName{{connectionsKey, defaultConnection}, {connectionsKey, savedLegacy}}
	slices.Sort(names)
	for _, name := range names {
		if otherConnection(name) {
			out = append(out, regName{connectionsKey, name})
		}
	}
	return append(out, regName{internetSettingsKey, autoConfigURL}, regName{policyKey, perUserValue}), nil
}

// otherConnection reports whether a value of the Connections key is a dial-up or VPN connection's
// settings: anything but the LAN's, its copy and WinHTTP's. Value names are case-insensitive.
func otherConnection(name string) bool {
	for _, known := range []string{defaultConnection, savedLegacy, winHTTPSettings} {
		if strings.EqualFold(name, known) {
			return false
		}
	}
	return true
}

// Registry value types, as the Windows API numbers them.
const (
	regSZ     = 1
	regBinary = 3
	regDWORD  = 4
)

// regValue is a registry value as stored: its type and its bytes, so it can be put back exactly.
type regValue struct {
	Type uint32
	Data []byte
}

// winRegistry is the registry, keyed by paths that start with HKLM\ or HKU\. Tests use a map.
type winRegistry interface {
	// value reads one value; ok is false when the value or its key does not exist.
	value(key, name string) (v regValue, ok bool, err error)
	// setValue writes one value, creating its key.
	setValue(key, name string, v regValue) error
	// deleteValue removes one value; one that does not exist is not an error.
	deleteValue(key, name string) error
	// subkeys lists the names of a key's subkeys; a key that does not exist has none.
	subkeys(key string) ([]string, error)
	// valueNames lists the names of a key's values; a key that does not exist has none.
	valueNames(key string) ([]string, error)
}

// winCertStore is the LocalMachine Root certificate store. Tests use a map.
type winCertStore interface {
	// add adds a DER certificate, replacing one with the same hash.
	add(der []byte) error
	// remove deletes the certificate with this SHA-1; one that is not there is not an error.
	remove(sha1 []byte) error
	// contains reports whether the certificate with this SHA-1 is in the store. It opens the store
	// read-only, so it works without privileges.
	contains(sha1 []byte) (bool, error)
}

// WindowsPrior is what the machine's proxy configuration was before Enable changed it on Windows:
// every registry value it writes, including whether each existed.
type WindowsPrior struct {
	Values []PriorValue `json:"values"`
}

// PriorValue is one registry value as it was. Absent values stay absent when Disable puts it back.
type PriorValue struct {
	Key     string `json:"key"`
	Name    string `json:"name"`
	Present bool   `json:"present"`
	Type    uint32 `json:"type,omitempty"`
	// Data is the value's bytes exactly as stored (base64 in JSON).
	Data []byte `json:"data,omitempty"`
}

// windowsProxy is what readProxy found on Windows, beyond what proxySettings holds for both.
type windowsProxy struct {
	// prior is every value Enable would change, as it is now.
	prior *WindowsPrior
	// ours says the machine-wide configuration points at beacon-netd for every account, on every
	// connection.
	ours bool
	// pointed says the policy and LAN settings are Enable's, whatever the other connections hold.
	pointed bool
	// conflict names the other proxy configurations found, or is "".
	conflict string
}

func (w windowsPlatform) text() platformText {
	return platformText{
		noTargets:  "this PC has no proxy configuration to point at beacon-netd",
		conflicts:  "beacon-netd cannot share this PC's proxy settings with another proxy, so nothing was changed: ",
		conflict:   func(_, why string) string { return why },
		noneTook:   "the machine-wide proxy configuration could not be set: ",
		lost:       "the machine-wide proxy configuration no longer uses it",
		enableHint: "run `beacon endpoint proxy enable --system` from an elevated shell to restore",
	}
}

func checkTarget(target string) error {
	if target != machineTarget {
		return fmt.Errorf("no proxy target %q on Windows", target)
	}
	return nil
}

func (windowsPlatform) proxyTargets() ([]string, error) { return []string{machineTarget}, nil }

// snapshot reads every value Enable changes. A dial-up or VPN connection's value is included only
// when it holds connection settings, since only then does Enable write it.
func (w windowsPlatform) snapshot() (*WindowsPrior, error) {
	values, err := w.values()
	if err != nil {
		return nil, err
	}
	prior := &WindowsPrior{}
	for _, v := range values {
		got, ok, err := w.reg.value(v.key, v.name)
		if err != nil {
			return nil, fmt.Errorf(`reading %s\%s: %w`, v.key, v.name, err)
		}
		if v.key == connectionsKey && otherConnection(v.name) {
			if !ok || got.Type != regBinary {
				continue
			}
			if _, err := decodeConnectionSettings(got.Data); err != nil {
				continue
			}
		}
		pv := PriorValue{Key: v.key, Name: v.name, Present: ok}
		if ok {
			pv.Type, pv.Data = got.Type, got.Data
		}
		prior.Values = append(prior.Values, pv)
	}
	return prior, nil
}

// lookup returns one value of a snapshot.
func (p *WindowsPrior) lookup(key, name string) PriorValue {
	for _, v := range p.Values {
		if v.Key == key && v.Name == name {
			return v
		}
	}
	return PriorValue{Key: key, Name: name}
}

// machineConfig is the machine-wide configuration a snapshot holds, decoded.
type machineConfig struct {
	perUser    bool // ProxySettingsPerUser is not 0: each account uses its own settings
	perUserSet bool // ProxySettingsPerUser exists
	conn       connectionSettings
	connOK     bool // DefaultConnectionSettings exists and decodes
	autoConfig string
	// others are the dial-up and VPN connections' settings, by value name.
	others map[string]connectionSettings
}

func decodeMachine(s *WindowsPrior) machineConfig {
	m := machineConfig{perUser: true}
	if v := s.lookup(policyKey, perUserValue); v.Present {
		m.perUserSet = true
		n, ok := dwordOf(v.Type, v.Data)
		m.perUser = !ok || n != 0
	}
	if v := s.lookup(connectionsKey, defaultConnection); v.Present && v.Type == regBinary {
		if c, err := decodeConnectionSettings(v.Data); err == nil {
			m.conn, m.connOK = c, true
		}
	}
	if v := s.lookup(internetSettingsKey, autoConfigURL); v.Present {
		m.autoConfig = stringOf(v.Type, v.Data)
	}
	for _, v := range s.Values {
		if v.Key != connectionsKey || !otherConnection(v.Name) || !v.Present || v.Type != regBinary {
			continue
		}
		if c, err := decodeConnectionSettings(v.Data); err == nil {
			if m.others == nil {
				m.others = map[string]connectionSettings{}
			}
			m.others[v.Name] = c
		}
	}
	return m
}

// pointed reports whether every account uses the machine's configuration and its LAN settings
// point at the PAC file: what Enable set, whatever has happened to the other connections since.
func (m machineConfig) pointed() bool { return !m.perUser && m.connOK && m.conn.ours() }

// ours reports whether every account uses the machine's configuration and every connection's
// settings point at the PAC file. A dial-up or VPN connection added since Enable makes it false, so
// status reports it and enabling again sets it up.
func (m machineConfig) ours() bool {
	if !m.pointed() {
		return false
	}
	for _, c := range m.others {
		if !c.ours() {
			return false
		}
	}
	return true
}

// readProxy reads the machine-wide configuration, and looks for every other proxy configuration
// Enable's would override: the machine's own, and each loaded account's.
func (w windowsPlatform) readProxy(target string) (proxySettings, error) {
	if err := checkTarget(target); err != nil {
		return proxySettings{}, err
	}
	snap, err := w.snapshot()
	if err != nil {
		return proxySettings{}, err
	}
	m := decodeMachine(snap)
	p := proxySettings{win: &windowsProxy{prior: snap, ours: m.ours(), pointed: m.pointed()}}
	if m.connOK {
		p.autoURL, p.autoEnabled = m.conn.AutoURL, m.conn.Flags&proxyTypeAutoURL != 0
	}
	found := w.machineConflicts(m)
	if !m.pointed() {
		// Once the machine's configuration is beacon-netd's for every account, the accounts' own
		// settings are already overridden, as the consent said; enabling again (for other apps, a
		// new CA) is not refused for them.
		found = append(found, w.accountConflicts()...)
	}
	p.win.conflict = summarize(found)
	return p, nil
}

// machineConflicts names the machine-wide proxy settings that are not beacon-netd's.
func (w windowsPlatform) machineConflicts(m machineConfig) []string {
	if m.ours() {
		return nil
	}
	var out []string
	describe := func(where string, c connectionSettings) {
		if c.Flags&proxyTypeProxy != 0 && c.Proxy != "" {
			out = append(out, where+" use the proxy server "+short(c.Proxy, 80))
		}
		if c.Flags&proxyTypeAutoURL != 0 && c.AutoURL != "" && c.AutoURL != PACURL() {
			out = append(out, where+" use the proxy configuration at "+shortURL(c.AutoURL))
		}
	}
	if m.connOK {
		describe("the machine-wide connection settings (HKLM)", m.conn)
	}
	for _, name := range slices.Sorted(maps.Keys(m.others)) {
		describe("the machine-wide settings of the connection "+short(name, 80)+" (HKLM)", m.others[name])
	}
	if m.autoConfig != "" && m.autoConfig != PACURL() {
		out = append(out, "HKLM's AutoConfigURL names the proxy configuration at "+shortURL(m.autoConfig))
	}
	if v, ok, err := w.reg.value(internetSettingsKey, "ProxyEnable"); err == nil && ok {
		if n, isDWORD := dwordOf(v.Type, v.Data); isDWORD && n != 0 {
			out = append(out, "HKLM's ProxyEnable turns on a proxy server")
		}
	}
	if m.perUserSet && m.perUser {
		// Group policy ("Make proxy settings per-machine" set to Disabled) keeps each account on its
		// own settings. Enable would overwrite the policy, and the next policy refresh would put it
		// back and silently stop recording.
		out = append(out, "group policy keeps each account's own proxy settings (ProxySettingsPerUser is not 0 in HKLM's policies)")
	}
	if m.perUserSet && !m.perUser && len(out) == 0 && !m.pointed() {
		// Policy already makes every account use the machine's settings, which are not beacon-netd's:
		// an administrator chose them, and Enable would replace them.
		out = append(out, "group policy already sets a machine-wide proxy configuration (ProxySettingsPerUser is 0 in HKLM)")
	}
	return out
}

// accountHive reports whether a hive in HKEY_USERS is an account's own: every one but .DEFAULT, the
// service accounts' (S-1-5-18, -19, -20) and each account's _Classes hive. A local or domain
// account's (S-1-5-21-...) and an Entra ID account's (S-1-12-1-...) are both read.
func accountHive(name string) bool {
	switch {
	case !strings.HasPrefix(name, "S-1-"), strings.HasSuffix(strings.ToLower(name), "_classes"):
		return false
	case name == "S-1-5-18", name == "S-1-5-19", name == "S-1-5-20":
		return false
	}
	return true
}

// accountConflicts names the loaded accounts whose own proxy settings Enable's machine-wide
// configuration would silently override. Accounts not signed in have no hive loaded to read; the
// consent says their settings are overridden too.
func (w windowsPlatform) accountConflicts() []string {
	sids, err := w.reg.subkeys("HKU")
	if err != nil {
		return []string{"the accounts' proxy settings in HKEY_USERS could not be listed: " + err.Error()}
	}
	slices.Sort(sids)
	var out []string
	for _, sid := range sids {
		if !accountHive(sid) {
			continue
		}
		key := `HKU\` + sid + `\` + userInternetSettings
		var uses []string
		if v, ok, err := w.reg.value(key, "ProxyEnable"); err != nil {
			out = append(out, "account "+sid+": its proxy settings could not be read: "+err.Error())
			continue
		} else if n, isDWORD := dwordOf(v.Type, v.Data); ok && isDWORD && n != 0 {
			server := ""
			if s, ok, _ := w.reg.value(key, "ProxyServer"); ok {
				server = stringOf(s.Type, s.Data)
			}
			if server != "" {
				uses = append(uses, "the proxy server "+short(server, 80))
			} else {
				uses = append(uses, "a proxy server")
			}
		}
		if v, ok, _ := w.reg.value(key, autoConfigURL); ok {
			if u := stringOf(v.Type, v.Data); u != "" && u != PACURL() {
				uses = append(uses, "the proxy configuration at "+shortURL(u))
			}
		}
		if v, ok, _ := w.reg.value(key+`\Connections`, defaultConnection); ok && v.Type == regBinary {
			if c, err := decodeConnectionSettings(v.Data); err == nil {
				if c.Flags&proxyTypeProxy != 0 && c.Proxy != "" && !slices.Contains(uses, "the proxy server "+short(c.Proxy, 80)) {
					uses = append(uses, "the proxy server "+short(c.Proxy, 80)+" (connection settings)")
				}
				if c.Flags&proxyTypeAutoURL != 0 && c.AutoURL != "" && c.AutoURL != PACURL() && !slices.Contains(uses, "the proxy configuration at "+shortURL(c.AutoURL)) {
					uses = append(uses, "the proxy configuration at "+shortURL(c.AutoURL)+" (connection settings)")
				}
			}
		}
		if len(uses) > 0 {
			out = append(out, "account "+sid+" uses "+strings.Join(uses, " and "))
		}
	}
	return out
}

// summarize joins what was found, keeping the message short.
func summarize(found []string) string {
	const most = 4
	if len(found) > most {
		found = append(found[:most:most], fmt.Sprintf("and %d more", len(found)-most))
	}
	return strings.Join(found, "; ")
}

// short cuts s to n bytes.
func short(s string, n int) string {
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

// shortURL names a PAC URL without what could carry a secret (user information, a query) and cut
// short.
func shortURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return short(raw, 80)
	}
	u.User, u.RawQuery, u.Fragment = nil, "", ""
	return short(u.String(), 120)
}

// setPAC points the machine-wide configuration at the PAC file and has every account use it. A
// failure partway puts back what it wrote, so the machine is left as it was.
func (w windowsPlatform) setPAC(target string) error {
	if err := checkTarget(target); err != nil {
		return err
	}
	before, err := w.snapshot()
	if err != nil {
		return err
	}
	err = w.writePAC(before)
	if err != nil {
		if rerr := w.writeValues(before); rerr != nil {
			err = errors.Join(err, fmt.Errorf("putting the proxy settings back: %w", rerr))
		}
	}
	_ = w.notify()
	return err
}

// pacConnection is the connection settings Enable writes in place of the recorded value v: v
// pointed at the PAC file, or a new value pointed at it when there was none.
func pacConnection(v PriorValue) connectionSettings {
	c := newConnectionSettings()
	if v.Present && v.Type == regBinary {
		if got, err := decodeConnectionSettings(v.Data); err == nil {
			c = got
		}
	}
	return c.withPAC()
}

func (w windowsPlatform) writePAC(before *WindowsPrior) error {
	for _, v := range before.Values {
		if v.Key != connectionsKey {
			continue
		}
		if err := w.reg.setValue(connectionsKey, v.Name, regValue{Type: regBinary, Data: pacConnection(v).encode()}); err != nil {
			return fmt.Errorf(`writing %s\%s: %w`, connectionsKey, v.Name, err)
		}
	}
	if err := w.reg.setValue(internetSettingsKey, autoConfigURL, regValue{Type: regSZ, Data: szData(PACURL())}); err != nil {
		return fmt.Errorf(`writing %s\%s: %w`, internetSettingsKey, autoConfigURL, err)
	}
	if err := w.reg.setValue(policyKey, perUserValue, regValue{Type: regDWORD, Data: dwordData(0)}); err != nil {
		return fmt.Errorf(`writing %s\%s: %w`, policyKey, perUserValue, err)
	}
	return nil
}

// writeValues puts every value back as recorded: a present value with its exact type and bytes, an
// absent one deleted. It carries on past a value that fails and reports them all.
func (w windowsPlatform) writeValues(prior *WindowsPrior) error {
	var errs []error
	// The policy first, so no account is sent to settings while they are put back.
	values := slices.Clone(prior.Values)
	slices.Reverse(values)
	for _, v := range values {
		var err error
		if v.Present {
			err = w.reg.setValue(v.Key, v.Name, regValue{Type: v.Type, Data: v.Data})
		} else {
			err = w.reg.deleteValue(v.Key, v.Name)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf(`%s\%s: %w`, v.Key, v.Name, err))
		}
	}
	return errors.Join(errs...)
}

// restorePAC puts the machine-wide configuration back as Enable recorded it: each recorded value
// that still holds what Enable wrote (writtenValues), so a dial-up or VPN connection an
// administrator changed since keeps its change. With nothing recorded (Enable found it already
// pointed at beacon-netd, its state lost), it takes beacon-netd's configuration out instead. A
// failure partway puts back what was there, so the next disable finds it still pointed at
// beacon-netd and tries again.
func (w windowsPlatform) restorePAC(target string, prior PriorProxy) error {
	if err := checkTarget(target); err != nil {
		return err
	}
	before, err := w.snapshot()
	if err != nil {
		return err
	}
	if prior.Windows != nil {
		var values *WindowsPrior
		if values, err = w.writtenValues(prior.Windows); err == nil {
			err = w.writeValues(values)
		}
	} else {
		err = w.removePAC(true)
	}
	if err != nil {
		if rerr := w.writeValues(before); rerr != nil {
			err = errors.Join(err, fmt.Errorf("putting beacon-netd's proxy settings back: %w", rerr))
		}
		err = fmt.Errorf("restoring the machine-wide proxy settings: %w", err)
	}
	_ = w.notify()
	return err
}

// removePAC takes beacon-netd's PAC URL out of every value that names it, and with policy the
// machine-wide policy Enable set.
func (w windowsPlatform) removePAC(policy bool) error {
	var errs []error
	if policy {
		if err := w.reg.deleteValue(policyKey, perUserValue); err != nil {
			errs = append(errs, err)
		}
	}
	if v, ok, err := w.reg.value(internetSettingsKey, autoConfigURL); err != nil {
		errs = append(errs, err)
	} else if ok && stringOf(v.Type, v.Data) == PACURL() {
		if err := w.reg.deleteValue(internetSettingsKey, autoConfigURL); err != nil {
			errs = append(errs, err)
		}
	}
	names, err := w.reg.valueNames(connectionsKey)
	if err != nil {
		errs = append(errs, err)
	}
	for _, name := range names {
		if strings.EqualFold(name, winHTTPSettings) {
			continue
		}
		v, ok, err := w.reg.value(connectionsKey, name)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if !ok || v.Type != regBinary {
			continue
		}
		c, err := decodeConnectionSettings(v.Data)
		if err != nil || c.AutoURL != PACURL() {
			continue
		}
		if err := w.reg.setValue(connectionsKey, name, regValue{Type: regBinary, Data: c.withoutPAC().encode()}); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// restoreLeftover puts back, on a machine whose configuration no longer points at beacon-netd as a
// whole, each value Enable wrote that still holds what it wrote: a connection's settings that still
// name the PAC file, AutoConfigURL naming it, and the ProxySettingsPerUser policy at 0 where it was
// not. Without it, the policy Enable set would keep every account on the machine's settings once
// the state recording what it was is gone. A value changed since Enable is someone else's and
// stays; one still naming the PAC file with nothing recorded is left to clearPACURLs.
func (w windowsPlatform) restoreLeftover(target string, prior PriorProxy) error {
	if err := checkTarget(target); err != nil {
		return err
	}
	if prior.Windows == nil {
		return nil
	}
	values, err := w.writtenValues(prior.Windows)
	err = errors.Join(err, w.writeValues(values))
	if len(values.Values) > 0 {
		_ = w.notify()
	}
	if err != nil {
		return fmt.Errorf("restoring the machine-wide proxy settings: %w", err)
	}
	return nil
}

// writtenValues is the recorded values whose registry value still holds what Enable wrote in their
// place: what Disable puts back. A value changed or deleted since Enable is someone else's and is
// left out. The error names the values that could not be read; the others are still returned.
func (w windowsPlatform) writtenValues(prior *WindowsPrior) (*WindowsPrior, error) {
	out := &WindowsPrior{}
	var errs []error
	for _, v := range prior.Values {
		cur, ok, err := w.reg.value(v.Key, v.Name)
		if err != nil {
			errs = append(errs, fmt.Errorf(`reading %s\%s: %w`, v.Key, v.Name, err))
			continue
		}
		if ok && writtenByEnable(v, cur) {
			out.Values = append(out.Values, v)
		}
	}
	return out, errors.Join(errs...)
}

// writtenByEnable reports whether a value holds what Enable wrote in place of the recorded one.
func writtenByEnable(prior PriorValue, cur regValue) bool {
	if prior.Present && prior.Type == cur.Type && bytes.Equal(prior.Data, cur.Data) {
		return false
	}
	switch {
	case prior.Key == connectionsKey:
		// Every field Enable wrote, not just the PAC URL: Internet Options keeps the script URL
		// when its box is cleared, so a proxy server set since still names the PAC file. Windows
		// sets automatic detection again on its own when it rewrites the value (the counter moves
		// on too), so that flag is not a sign anyone changed it.
		c, err := decodeConnectionSettings(cur.Data)
		if cur.Type != regBinary || err != nil {
			return false
		}
		wrote := pacConnection(prior)
		return c.Flags&^proxyTypeAutoDetect == wrote.Flags&^proxyTypeAutoDetect &&
			c.Proxy == wrote.Proxy && c.Bypass == wrote.Bypass && c.AutoURL == wrote.AutoURL
	case prior.Name == autoConfigURL:
		return stringOf(cur.Type, cur.Data) == PACURL()
	case prior.Name == perUserValue:
		n, ok := dwordOf(cur.Type, cur.Data)
		return ok && n == 0
	}
	return false
}

// adding is a recorded prior with the values of cur it lacks, as enabling again records a dial-up
// or VPN connection added since the first Enable without forgetting what the rest were before it.
// New connections go before the values that are not connections, keeping the order Enable writes.
func (p PriorProxy) adding(cur PriorProxy) PriorProxy {
	if p.Windows == nil || cur.Windows == nil {
		return p
	}
	values := slices.Clone(p.Windows.Values)
	for _, v := range cur.Windows.Values {
		if slices.ContainsFunc(values, func(r PriorValue) bool { return r.Key == v.Key && r.Name == v.Name }) {
			continue
		}
		at := slices.IndexFunc(values, func(r PriorValue) bool { return r.Key != connectionsKey })
		if at < 0 || v.Key != connectionsKey {
			at = len(values)
		}
		values = slices.Insert(values, at, v)
	}
	p.Windows = &WindowsPrior{Values: values}
	return p
}

// clearPACURLs removes beacon-netd's PAC URL wherever it remains while the machine-wide
// configuration is not in use for beacon-netd, as macOS removes an address left on a service
// whose automatic proxy is off.
func (w windowsPlatform) clearPACURLs() error {
	snap, err := w.snapshot()
	if err != nil {
		return err
	}
	if decodeMachine(snap).pointed() {
		return nil
	}
	err = w.removePAC(false)
	after, serr := w.snapshot()
	if serr == nil && !slices.EqualFunc(snap.Values, after.Values, func(a, b PriorValue) bool {
		return a.Present == b.Present && a.Type == b.Type && bytes.Equal(a.Data, b.Data)
	}) {
		_ = w.notify()
	}
	if err != nil {
		return fmt.Errorf("removing beacon-netd's proxy address: %w", err)
	}
	return nil
}

// trustCA adds the CA to the LocalMachine Root store, which every account's TLS trusts.
func (w windowsPlatform) trustCA(cert string) error {
	data, err := os.ReadFile(cert)
	if err != nil {
		return fmt.Errorf("trusting beacon-netd's CA: %w", err)
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return fmt.Errorf("trusting beacon-netd's CA: %s holds no certificate", cert)
	}
	if err := w.certs.add(block.Bytes); err != nil {
		return fmt.Errorf("trusting beacon-netd's CA: adding it to the LocalMachine Root store: %w", err)
	}
	return nil
}

// untrustCA removes the CA from the Root store, by its SHA-1, or by the SHA-1 of its certificate
// file when the state does not record one. A CA that is not there is already untrusted.
func (w windowsPlatform) untrustCA(ca CA) error {
	sha := ca.SHA1
	if sha == "" && ca.Cert != "" {
		sha = certSHA1(ca.Cert)
	}
	if sha == "" {
		return nil
	}
	raw, err := hex.DecodeString(sha)
	if err != nil {
		return fmt.Errorf("removing beacon-netd's CA: SHA-1 %q: %w", sha, err)
	}
	if err := w.certs.remove(raw); err != nil {
		return fmt.Errorf("removing beacon-netd's CA from the LocalMachine Root store: %w", err)
	}
	return nil
}

func (w windowsPlatform) caTrusted(sha string) (bool, error) {
	if sha == "" {
		return false, nil
	}
	raw, err := hex.DecodeString(sha)
	if err != nil {
		return false, err
	}
	return w.certs.contains(raw)
}

// dwordOf reads a REG_DWORD.
func dwordOf(typ uint32, data []byte) (uint32, bool) {
	if typ != regDWORD || len(data) < 4 {
		return 0, false
	}
	return binary.LittleEndian.Uint32(data), true
}

func dwordData(n uint32) []byte { return binary.LittleEndian.AppendUint32(nil, n) }

// stringOf reads a REG_SZ or REG_EXPAND_SZ: UTF-16LE, up to its terminator.
func stringOf(typ uint32, data []byte) string {
	if typ != regSZ && typ != 2 {
		return ""
	}
	u := make([]uint16, 0, len(data)/2)
	for i := 0; i+1 < len(data); i += 2 {
		c := binary.LittleEndian.Uint16(data[i:])
		if c == 0 {
			break
		}
		u = append(u, c)
	}
	return string(utf16.Decode(u))
}

// szData is a REG_SZ's bytes: UTF-16LE with its terminator.
func szData(s string) []byte {
	var out []byte
	for _, c := range utf16.Encode([]rune(s)) {
		out = binary.LittleEndian.AppendUint16(out, c)
	}
	return append(out, 0, 0)
}
