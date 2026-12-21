// Package netd installs and manages beacon-netd on a system endpoint: the proxy that reads
// AI chats from the traffic of desktop apps and of browsers (netproxy/).
//
// Enable does four things, which Disable undoes in reverse:
//
//  1. It writes the daemon's settings into its state directory and has `beacon-netd init` create a
//     CA that can sign only for the listed hosts.
//  2. It trusts that CA in the System keychain, for TLS servers only.
//  3. It installs a root launchd daemon. launchd holds the daemon's port, so no other account can
//     take it while the daemon restarts.
//  4. It points every enabled network service's automatic proxy configuration at the daemon's PAC
//     file, recording what each service had so Disable can put it back. It refuses to change a
//     service that already uses a proxy.
//
// Reconcile, which install, repair and package upgrades run, keeps the settings and the launchd
// job current and restarts the daemon in place. It never touches the keychain or proxy settings:
// changing trust needs a person at the Mac, and Enable is where they consent to both.
//
// A fleet of Macs runs it from an MDM kit instead (mdmkit.go, managed.go): one CA for the
// organization, which an MDM configuration profile trusts and whose profile sets the proxy, since no
// program can trust a CA on a Mac without a person at it. `enable --managed`, which the kit's script
// runs, and Reconcile, when the script ran before the package, do steps 1 and 3 with the kit's CA.
//
// On Windows the same steps trust the CA in the LocalMachine Root store, run the daemon as the
// BeaconNetd service (which binds its own port), and point the machine-wide WinINet proxy
// configuration at the PAC file for every account (winproxy.go).
package netd

import (
	"bytes"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/atomicfile"
	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/service"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/writer"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/textscan"
)

const (
	// Label is the launchd label of the daemon.
	Label = "com.beacon.endpoint.netd"
	// PackagedBinaryPath is where a macOS or Linux package installs beacon-netd.
	PackagedBinaryPath = "/opt/beacon/bin/beacon-netd"
	// windowsBinaryName is beacon-netd's file name in the MSI's bin directory, beside beacon.exe.
	windowsBinaryName = "beacon-netd.exe"
	// Port is the loopback port the daemon serves the proxy and its PAC file on.
	Port = 8899
	// socketName is the launchd socket entry the daemon takes over.
	socketName = "Listener"
	// healthTimeout bounds the wait for a started daemon to answer.
	healthTimeout = 15 * time.Second
)

// PACURL is the address every network service's automatic proxy configuration points at.
func PACURL() string { return fmt.Sprintf("http://127.0.0.1:%d/proxy.pac", Port) }

// ErrNotEnabled is returned when beacon-netd is not enabled.
var ErrNotEnabled error = notEnabledError{}

// errPortReservationBusy reports that a Windows persistent TCP port reservation could not be
// created because the port is currently held open or overlaps another reservation.
var errPortReservationBusy = errors.New("port is in use or overlaps another reservation")

// notEnabledError words itself for the platform when printed (goos, which tests set), so one
// sentinel serves errors.Is on every platform.
type notEnabledError struct{}

func (notEnabledError) Error() string { return notEnabledMessage(goos) }

// notEnabledMessage is ErrNotEnabled's text: the command is run with sudo on macOS and from an
// elevated shell on Windows.
func notEnabledMessage(goos string) string {
	if goos == "windows" {
		return "beacon-netd is not enabled; enable it with `beacon endpoint proxy enable --system` from an elevated shell"
	}
	return "beacon-netd is not enabled; enable it with `sudo beacon endpoint proxy enable --system`"
}

// WindowsService is the daemon's Service Control Manager name.
const WindowsService = "BeaconNetd"

// launchd and systemd hold the loopback socket across service restarts.
const SystemdUnit = "beacon-netd.service"

func Spec() service.ForwarderSpec {
	return service.ForwarderSpec{
		Label:          Label,
		SystemdUnit:    SystemdUnit,
		SystemdSocket:  "beacon-netd.socket",
		WindowsService: WindowsService,
		Description:    "Beacon network proxy (beacon-netd)",
		Sockets:        []service.LaunchdSocket{{Name: socketName, Address: "127.0.0.1", Port: Port}},
		// The machine's proxy settings point at the daemon, and until it starts apps connect
		// directly, unrecorded: no delay after boot.
		NoDelayedStart: true,
	}
}

// daemonService is what this package needs from service.ForwarderManager.
type daemonService interface {
	Supported() bool
	UnsupportedReason() string
	WriteUnit(bin, configPath string) (string, error)
	UnitCurrent(bin, configPath string) (bool, error)
	Load() error
	Restart() error
	Unload() error
	RemoveUnits()
	Status() service.Status
}

// Seams for tests: no launchd, no keychain, no network settings, no system directory.
var (
	// Dir is the daemon's state directory.
	Dir = func() string { return filepath.Join(endpointconfig.SystemBaseDir(), "netd") }
	// RulesDir is the system rule store, whose excerpt plan the daemon reads.
	RulesDir   = func() string { return filepath.Join(endpointconfig.SystemBaseDir(), "rules") }
	newService = func() daemonService { return service.ForwarderManager{Spec: Spec()} }
	goos       = runtime.GOOS
	// run runs a command and returns its combined output.
	run = func(name string, args ...string) (string, error) {
		out, err := exec.Command(name, args...).CombinedOutput()
		return string(out), err
	}
	// runInput runs a command with input on its standard input and returns its combined output.
	runInput = func(input, name string, args ...string) (string, error) {
		cmd := exec.Command(name, args...)
		cmd.Stdin = strings.NewReader(input)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	// readNetworkPrefs reads the network configuration networksetup and System Settings write.
	readNetworkPrefs = func() ([]byte, error) {
		return os.ReadFile("/Library/Preferences/SystemConfiguration/preferences.plist")
	}
	findBinary = func() (string, error) {
		packaged, name, pkg := PackagedBinaryPath, "beacon-netd", "the Beacon package for macOS"
		if goos == "linux" {
			pkg = "the Beacon Linux package"
		}
		if goos == "windows" {
			packaged, name, pkg = windowsPackagedBinary(), windowsBinaryName, "the Beacon MSI"
		}
		if _, err := os.Stat(packaged); err == nil {
			return packaged, nil
		}
		// A development build keeps beacon-netd beside beacon, as the MSI does.
		if exe, err := os.Executable(); err == nil {
			path := filepath.Join(filepath.Dir(exe), name)
			if _, err := os.Stat(path); err == nil {
				return path, nil
			}
		}
		return "", fmt.Errorf("beacon-netd is not installed at %s; install %s", packaged, pkg)
	}
	// healthy waits for the daemon to answer on its port.
	// portFree reports whether the daemon's port can be bound.
	portFree = func() error {
		// On Windows a listener on the port may not stop a bind (another socket can still take a
		// more specific address), so the table of listeners is asked first.
		if pid, who, err := portListener(); err == nil && pid != 0 {
			return fmt.Errorf("%s listens on it", who)
		}
		return probePortFree(Port)
	}
	healthy = func(timeout time.Duration) error {
		client := &http.Client{Timeout: time.Second}
		url := fmt.Sprintf("http://127.0.0.1:%d/healthz", Port)
		var err error
		for deadline := time.Now().Add(timeout); time.Now().Before(deadline); time.Sleep(250 * time.Millisecond) {
			var resp *http.Response
			if resp, err = client.Get(url); err == nil {
				resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					return nil
				}
				err = fmt.Errorf("status %s", resp.Status)
			}
		}
		return fmt.Errorf("beacon-netd did not answer on port %d: %w", Port, err)
	}
	now = time.Now
)

// settings is the daemon's settings file. Its fields are beacon-netd's Config (netproxy).
type settings struct {
	Hosts         []string `json:"hosts"`
	CADir         string   `json:"ca_dir"`
	LogPath       string   `json:"log_path"`
	RotateBytes   int64    `json:"rotate_bytes,omitempty"`
	ExcerptPlan   string   `json:"excerpt_plan,omitempty"`
	SystemdSocket bool     `json:"systemd_socket,omitempty"`
	LaunchdSocket string   `json:"launchd_socket,omitempty"`
	// Listen is the address the daemon binds itself, on Windows, where no launchd holds it.
	Listen string `json:"listen,omitempty"`
}

// CA is what `beacon-netd init` reports about the CA it created or loaded.
type CA struct {
	Cert     string    `json:"cert"`
	SHA1     string    `json:"sha1"`
	SHA256   string    `json:"sha256"`
	NotAfter time.Time `json:"not_after"`
}

// State records what Enable changed, so Disable can undo it.
type State struct {
	EnabledAt time.Time `json:"enabled_at"`
	CA        CA        `json:"ca"`
	// Apps are the apps beacon-netd records (App.Name). Empty in state written before it recorded
	// more than Claude.
	Apps []string `json:"apps,omitempty"`
	// Services maps each network service Enable pointed at the PAC file to what it had before.
	Services map[string]PriorProxy `json:"services"`
	// Skipped are the services that would not take a proxy configuration when Enable last ran.
	// They are reported, not treated as having lost what Enable set: Enable cannot set them.
	Skipped []string `json:"skipped,omitempty"`
	// Disabling marks state a disable kept because it could not undo everything. beacon-netd is
	// off; the state only says what is left to undo, for the next disable.
	Disabling bool `json:"disabling,omitempty"`
	// Managed marks beacon-netd turned on from an MDM kit (`enable --managed`): the kit's CA, whose
	// trust and the proxy settings come from the MDM's configuration profile, not from Enable.
	// Services is empty and CA.Cert is the public copy of the kit's certificate.
	Managed bool `json:"managed,omitempty"`
	// PortReserved records that Beacon itself created the Windows persistent TCP port reservation
	// for Port, so Disable deletes only a reservation Beacon owns.
	PortReserved bool `json:"port_reserved,omitempty"`
}

// PriorProxy is a network service's automatic proxy configuration before Enable changed it.
type PriorProxy struct {
	URL     string `json:"url,omitempty"`
	Enabled bool   `json:"enabled"`
	// Windows is every registry value Enable changed on Windows, as it was; nil on macOS.
	Windows *WindowsPrior `json:"windows,omitempty"`
}

func paths(dir string) (config, state, caDir string) {
	return filepath.Join(dir, "netd.json"), filepath.Join(dir, "state.json"), filepath.Join(dir, "ca")
}

func renderSettings(dir, logPath string, apps []string) ([]byte, error) {
	_, _, caDir := paths(dir)
	s := settings{
		Hosts:         HostsFor(apps),
		CADir:         caDir,
		LogPath:       logPath,
		RotateBytes:   writer.DefaultRotateBytes,
		ExcerptPlan:   textscan.PlanPath(RulesDir()),
		LaunchdSocket: socketName,
	}
	if goos == "linux" {
		s.LaunchdSocket, s.SystemdSocket = "", true
	}
	if goos == "windows" {
		// The Windows service binds its own port, exclusively.
		s.LaunchdSocket, s.Listen = "", fmt.Sprintf("127.0.0.1:%d", Port)
	}
	data, err := json.MarshalIndent(s, "", "  ")
	return append(data, '\n'), err
}

// ReadState returns what Enable recorded, or ErrNotEnabled.
func ReadState() (State, error) {
	_, statePath, _ := paths(Dir())
	data, err := os.ReadFile(statePath)
	if errors.Is(err, fs.ErrNotExist) {
		return State{}, ErrNotEnabled
	}
	if err != nil {
		return State{}, err
	}
	var s State
	if err := json.Unmarshal(data, &s); err != nil {
		return State{}, fmt.Errorf("%s: %w", statePath, err)
	}
	return s, nil
}

// writeState records what Enable changed. Like the settings it holds nothing secret (the CA's key
// is in its own root-only directory), so any account can read it, and `beacon endpoint proxy
// status` and `beacon endpoint status` work without sudo.
func writeState(dir string, s State) error {
	_, statePath, _ := paths(dir)
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return atomicfile.Write(statePath, append(data, '\n'), 0o644)
}

// EnableOptions configures Enable.
type EnableOptions struct {
	// LogPath is the runtime log the daemon appends to.
	LogPath string
	// Apps are the apps to record (App.Name). Nil keeps the apps an earlier enable recorded, or is
	// DefaultApps on a first enable.
	Apps []string
	// Managed turns beacon-netd on from the MDM kit staged on this Mac (macOS only): the kit names
	// the apps, and the MDM's profile trusts the CA and sets the proxy.
	Managed bool
}

// EnableResult says what Enable did.
type EnableResult struct {
	CA CA
	// Apps are the apps beacon-netd records.
	Apps []string
	// Services are the network services now pointed at the PAC file.
	Services []string
	// Skipped are the services that would not take a proxy configuration, with why. Traffic that
	// leaves through one of them is not read.
	Skipped []string
	// Managed says beacon-netd runs from an MDM kit.
	Managed bool `json:",omitempty"`
}

// CARenewal is how long before its CA expires that enable replaces it, and doctor says so.
const CARenewal = 30 * 24 * time.Hour

// CAExpiring reports whether ca expires within CARenewal. A CA with no recorded expiry is not.
func CAExpiring(ca CA) bool {
	return !ca.NotAfter.IsZero() && ca.NotAfter.Sub(now()) < CARenewal
}

// Enable installs and starts beacon-netd and points the Mac's network services at it. A failure
// undoes what was done, so the Mac is left as it was. Enabling again keeps what the first Enable
// recorded about each service.
func Enable(opts EnableOptions) (EnableResult, error) {
	if opts.Managed {
		return enableManaged(opts)
	}
	plat, ok := platformFor(goos)
	if !ok {
		return EnableResult{}, errUnsupported
	}
	if !filepath.IsAbs(opts.LogPath) {
		return EnableResult{}, fmt.Errorf("the runtime log path %q is not absolute", opts.LogPath)
	}
	bin, err := findBinary()
	if err != nil {
		return EnableResult{}, err
	}
	svc := newService()
	if !svc.Supported() {
		return EnableResult{}, errors.New(svc.UnsupportedReason())
	}
	if linux, ok := plat.(*linuxPlatform); ok {
		if err := linux.preflight(); err != nil {
			return EnableResult{}, err
		}
		if _, err := linux.checkOwned(); err != nil {
			return EnableResult{}, err
		}
	}
	services, err := plat.proxyTargets()
	if err != nil {
		return EnableResult{}, err
	}
	if len(services) == 0 {
		return EnableResult{}, errors.New(plat.text().noTargets)
	}
	prior, err := ReadState()
	if err != nil && !errors.Is(err, ErrNotEnabled) {
		return EnableResult{}, err
	}
	// Enabling again must not take down a daemon that was working when it fails: only what this
	// call added is undone. After a disable that did not finish, the daemon is already gone, but
	// what each service had before is still the record to keep.
	wasEnabled := err == nil && !prior.Disabling
	if wasEnabled && prior.Managed {
		return EnableResult{}, errors.New("beacon-netd runs from your MDM's kit on this Mac; to change its apps, make a new kit with `beacon endpoint proxy mdm-kit`, or run `sudo beacon endpoint proxy disable --system` first to manage it here")
	}
	apps := DefaultApps()
	if wasEnabled {
		apps = recordedApps(prior)
	}
	if opts.Apps != nil {
		if apps, err = ParseApps(opts.Apps); err != nil {
			return EnableResult{}, err
		}
	}
	if goos == "linux" && slices.Contains(apps, "granola") {
		return EnableResult{}, errors.New("Granola desktop is not supported by the Linux browser proxy")
	}
	recorded := prior.Services
	if recorded == nil {
		recorded = map[string]PriorProxy{}
	}
	// Read every service before changing anything, and refuse if any already uses a proxy.
	current := map[string]proxySettings{}
	var conflicts []string
	for _, name := range services {
		p, err := plat.readProxy(name)
		if err != nil {
			return EnableResult{}, err
		}
		current[name] = p
		if why := p.conflict(); why != "" {
			conflicts = append(conflicts, plat.text().conflict(name, why))
		}
	}
	if len(conflicts) > 0 {
		return EnableResult{}, errors.New(plat.text().conflicts + strings.Join(conflicts, "; "))
	}
	// launchd binds the port when it loads the job. Taken by another program, the job would never
	// start; say so before anything changes.
	if !wasEnabled {
		if err := portFree(); err != nil {
			return EnableResult{}, fmt.Errorf("port %d on 127.0.0.1, which beacon-netd listens on, is in use by another program, so nothing was changed: %w", Port, err)
		}
	}

	dir := Dir()
	_, statErr := os.Stat(dir)
	newDir := errors.Is(statErr, fs.ErrNotExist)
	var undo []func() error
	fail := func(err error) (EnableResult, error) {
		for i := len(undo) - 1; i >= 0; i-- {
			_ = undo[i]()
		}
		if newDir {
			_ = os.RemoveAll(dir)
		}
		return EnableResult{}, err
	}
	if err := ensureDir(dir); err != nil {
		return fail(err)
	}
	configPath, _, caDir := paths(dir)
	reloadMarker := filepath.Join(dir, "reload-pending")
	reload := svc.Load
	if wasEnabled {
		// A daemon already running restarts in place, so launchd keeps its port held and apps never
		// see it refuse a connection; unless the package rewrote the job without loading it, when
		// launchd still has the old one and only a load picks the new one up.
		_, pending := os.Stat(reloadMarker)
		if current, err := svc.UnitCurrent(bin, configPath); err == nil && current && pending != nil {
			reload = svc.Restart
		}
	}
	// The CA can sign for exactly its apps' hosts, so a CA on disk for other hosts is replaced: one
	// an enable made for other apps, one a disable that did not finish left, or one whose state is
	// gone, whose hosts are unknown. One that expires within CARenewal is replaced too, so enabling
	// again renews it and keeps the recorded apps, which a disable would forget.
	_, caErr := os.Stat(caDir)
	rotate := caErr == nil && (prior.CA.SHA1 == "" || !slices.Equal(HostsFor(apps), HostsFor(recordedApps(prior))) || CAExpiring(prior.CA))
	oldSHA1 := prior.CA.SHA1
	if rotate {
		// Keep the running daemon's CA and settings until the new ones work: a failure puts them
		// back and restarts it on them, and the old CA's trust goes only once the new one serves.
		aside := caDir + ".previous"
		oldSettings, settingsErr := os.ReadFile(configPath)
		_ = os.RemoveAll(aside)
		if err := os.Rename(caDir, aside); err != nil {
			return fail(err)
		}
		if oldSHA1 == "" {
			oldSHA1 = certSHA1(filepath.Join(aside, "ca.pem"))
		}
		undo = append(undo, func() error {
			_ = os.RemoveAll(caDir)
			_ = os.Rename(aside, caDir)
			if settingsErr == nil {
				_ = atomicfile.Write(configPath, oldSettings, 0o644)
			}
			if wasEnabled {
				return reload()
			}
			return nil
		})
	}
	rendered, err := renderSettings(dir, opts.LogPath, apps)
	if err != nil {
		return fail(err)
	}
	if err := atomicfile.Write(configPath, rendered, 0o644); err != nil {
		return fail(err)
	}
	ca, err := initCA(bin, configPath)
	if err != nil {
		return fail(err)
	}
	if replaced := wasEnabled && prior.CA.SHA1 != "" && prior.CA.SHA1 != ca.SHA1; replaced && !rotate {
		// beacon-netd made a new CA because the old one's files were gone. The old certificate
		// must not stay trusted. Only its SHA-1 still names it: the certificate path now holds the
		// new CA, whose trust removing by that path would take away.
		_ = plat.untrustCA(CA{SHA1: prior.CA.SHA1})
	}
	if err := plat.trustCA(ca.Cert); err != nil {
		return fail(err)
	}
	if !wasEnabled || rotate {
		// Undone while the new certificate is still in place, so its trust can be named by it.
		undo = append(undo, func() error { return plat.untrustCA(ca) })
	}
	// On Windows, persistently reserve the proxy/PAC port before writing/starting the service and
	// pointing WinINet at it so no unprivileged process can claim the port during restarts,
	// crashes, or upgrades. Added to undo before setPAC so a rollback restores WinINet before
	// releasing the port.
	portReserved := prior.PortReserved
	if goos == "windows" {
		created, unloaded, err := ensureWindowsPortReservation(svc, bin, configPath, true)
		if err != nil {
			return fail(err)
		}
		if unloaded {
			reload = svc.Load
			if wasEnabled {
				undo = append(undo, func() error {
					if _, werr := svc.WriteUnit(bin, configPath); werr != nil {
						return werr
					}
					return svc.Load()
				})
			}
		}
		if created {
			portReserved = true
			undo = append(undo, func() error { return winReleasePort(uint16(Port)) })
		}
	}
	if _, err := svc.WriteUnit(bin, configPath); err != nil {
		return fail(err)
	}
	if !wasEnabled {
		undo = append(undo, func() error { _ = svc.Unload(); svc.RemoveUnits(); return nil })
	}
	if err := reload(); err != nil {
		return fail(err)
	}
	if err := healthy(healthTimeout); err != nil {
		return fail(err)
	}
	_ = os.Remove(reloadMarker)
	result := EnableResult{CA: ca, Apps: apps}
	// Undone last, after every service is put back.
	undo = append(undo, plat.clearPACURLs)
	for _, name := range services {
		p := current[name]
		if _, ok := recorded[name]; !ok && p.pointed() {
			// Already pointed at beacon-netd with nothing recorded about it, as after the state was
			// lost: what it had before is unknown, so Disable turns its proxy configuration off.
			recorded[name] = PriorProxy{}
		}
		// Linux installs the new trust anchor with the PAC, even when its URL is unchanged.
		if !p.ours() || goos == "linux" {
			prev, ok := recorded[name]
			if !ok {
				prev = p.prior()
			} else {
				// What the first Enable recorded stays; only what it did not see (on Windows, a VPN
				// connection added since) is recorded now.
				prev = prev.adding(p.prior())
			}
			// Some services (a VPN app's, for one) refuse a proxy configuration. That service's
			// traffic goes unread, which is reported, but the others are still worth setting.
			if err := plat.setPAC(name); err != nil {
				result.Skipped = append(result.Skipped, name+": "+err.Error())
				continue
			}
			recorded[name] = prev
			undo = append(undo, func() error { return plat.restorePAC(name, prev) })
		}
		result.Services = append(result.Services, name)
	}
	if len(result.Services) == 0 {
		return fail(errors.New(plat.text().noneTook + strings.Join(result.Skipped, "; ")))
	}
	enabledAt := prior.EnabledAt
	if enabledAt.IsZero() {
		enabledAt = now().UTC()
	}
	var skipped []string
	for _, s := range result.Skipped {
		name, _, _ := strings.Cut(s, ": ")
		skipped = append(skipped, name)
	}
	if err := writeState(dir, State{EnabledAt: enabledAt, CA: ca, Apps: apps, Services: recorded, Skipped: skipped, PortReserved: portReserved}); err != nil {
		return fail(err)
	}
	if rotate {
		// The old certificate, set aside, still names its trust setting.
		aside := caDir + ".previous"
		if oldSHA1 != "" && oldSHA1 != ca.SHA1 {
			_ = plat.untrustCA(CA{Cert: filepath.Join(aside, "ca.pem"), SHA1: oldSHA1})
		}
		_ = os.RemoveAll(aside)
	}
	return result, nil
}

// Disable puts back every service's proxy configuration that still points at beacon-netd (and
// removes beacon-netd's address from any service whose automatic proxy is off), stops and removes
// the daemon, removes the CA's trust and the CA, and deletes the state directory. It
// carries on past a step that fails and reports every failure. While a service or the CA's trust
// could not be put back, it keeps the state directory, which records what is left to undo, so
// running it again finishes the job. It does nothing on unsupported systems.
func Disable() error {
	plat, ok := platformFor(goos)
	if !ok {
		return ErrNotEnabled
	}
	state, err := ReadState()
	if err != nil && !errors.Is(err, ErrNotEnabled) {
		return err
	}
	// Without state what each service had before is unknown, but what is plainly beacon-netd's is
	// still removed (clearPACURLs), and the daemon stopped and its units removed: an Enable
	// interrupted between starting it and writing the state leaves it running.
	enabled := err == nil
	svc := newService()
	var errs []error
	unfinished := false
	if enabled {
		names := make([]string, 0, len(state.Services))
		for name := range state.Services {
			names = append(names, name)
		}
		slices.Sort(names)
		for _, name := range names {
			p, err := plat.readProxy(name)
			if err != nil {
				// A service removed since Enable has nothing to put back. One still there that
				// cannot be read may still hold what Enable set, so its record is kept.
				if targets, terr := plat.proxyTargets(); terr != nil || slices.Contains(targets, name) {
					errs = append(errs, err)
					unfinished = true
				}
				continue
			}
			if p.pointed() {
				err = plat.restorePAC(name, state.Services[name])
			} else {
				err = plat.restoreLeftover(name, state.Services[name])
			}
			if err != nil {
				errs = append(errs, err)
				unfinished = true
			}
		}
	}
	// What is left of beacon-netd on a service is its address, switched off: harmless, so a failure
	// here is reported without keeping the state, and the next disable looks again. A managed Mac's
	// proxy settings are its MDM profile's, which only the MDM removes.
	managed := enabled && state.Managed
	if !managed {
		if err := plat.clearPACURLs(); err != nil {
			errs = append(errs, err)
		}
	}
	if svc.Supported() {
		if err := svc.Unload(); err != nil {
			errs = append(errs, err)
		}
		svc.RemoveUnits()
	}
	// Release the Windows persistent port reservation only when Beacon created it and proxy
	// settings have been restored so an unprivileged process cannot claim port 8899 while WinINet
	// still points at it, and uninstalling never deletes an administrator's own reservation.
	if goos == "windows" && enabled && state.PortReserved && !unfinished {
		if err := winReleasePort(uint16(Port)); err != nil {
			errs = append(errs, err)
		}
	}
	// A staged MDM kit goes too, so the next package upgrade does not turn beacon-netd back on, and
	// the job waiting to apply one.
	kitRemoved := false
	if goos == "darwin" {
		kitRemoved = stopKitWatch()
		if _, err := os.Lstat(KitDir()); err == nil {
			if err := os.RemoveAll(KitDir()); err != nil {
				errs = append(errs, err)
			}
			kitRemoved = true
		}
	}
	// The kit's CA is trusted by the MDM profile, which also put it in the System keychain:
	// removing it here would break the profile, and the MDM would not know.
	if enabled && !managed {
		if err := plat.untrustCA(state.CA); err != nil {
			errs = append(errs, err)
			unfinished = true
		}
	}
	if unfinished {
		state.Disabling = true
		if err := writeState(Dir(), state); err != nil {
			errs = append(errs, err)
		}
		errs = append(errs, errors.New("beacon-netd is off, and its state is kept so that running disable again finishes undoing it"))
	} else if err := os.RemoveAll(Dir()); err != nil {
		errs = append(errs, err)
	}
	if !enabled && !kitRemoved && len(errs) == 0 {
		return ErrNotEnabled
	}
	return errors.Join(errs...)
}

// Suspend stops beacon-netd and removes its service, keeping its state, its CA's trust and the proxy
// settings, for the uninstall that starts a Windows package upgrade: the MSI must replace
// beacon-netd.exe, and the install that follows registers the service again (Reconcile) where
// Disable would have left beacon-netd off with nothing to turn it back on. While it is stopped,
// apps find no proxy at the PAC address and connect directly.
func Suspend() error {
	svc := newService()
	if !svc.Supported() {
		return nil
	}
	err := svc.Unload()
	svc.RemoveUnits()
	return err
}

// ReconcileOptions configures Reconcile.
type ReconcileOptions struct {
	// LogPath is the runtime log the daemon appends to.
	LogPath string
	// Restart restarts a running daemon even when nothing changed: an upgrade may have installed a
	// new beacon-netd.
	Restart bool
	// NoStart writes what changed and starts nothing.
	NoStart bool
}

// ReconcileResult says what Reconcile did.
type ReconcileResult struct {
	Skipped    bool
	Unchanged  bool
	Restarted  bool
	NotStarted bool
	// FromKit says Reconcile turned beacon-netd on, or onto a new CA, from the MDM kit staged on
	// this Mac.
	FromKit bool
	// Warning names what Reconcile cannot fix itself: trust or proxy settings that are gone.
	Warning string
}

// Message is a one-line summary for install, repair and the reconcile command.
func (r ReconcileResult) Message() string {
	var msg string
	switch {
	case r.Skipped:
		return ""
	case r.FromKit:
		msg = "beacon-netd: turned on from the MDM kit"
	case r.NotStarted:
		msg = "beacon-netd: settings updated; it starts with the endpoint's services"
	case r.Restarted:
		msg = "beacon-netd: restarted"
	default:
		msg = "beacon-netd: running, nothing to change"
	}
	if r.Warning != "" {
		msg += "; " + r.Warning
	}
	return msg
}

// registered reports whether the daemon's service is there to compare. Only a Windows service can be
// missing while beacon-netd is enabled, after the package upgrade's Suspend; Reconcile registers it
// again. A launchd job is removed only by Disable, so it counts as there and a missing one is an
// error, as before.
func registered(svc daemonService) bool {
	r, ok := svc.(interface {
		Installed() bool
		RestoresRegistration() bool
	})
	return !ok || !r.RestoresRegistration() || r.Installed()
}

// Reconcile keeps an enabled daemon's settings and launchd job current and restarts it in place. It
// does nothing when beacon-netd is not enabled. It never changes the keychain or proxy settings,
// and only warns when either has lost what Enable set.
func Reconcile(opts ReconcileOptions) (ReconcileResult, error) {
	state, err := ReadState()
	if errors.Is(err, ErrNotEnabled) {
		return reconcileKit(opts, state, false)
	}
	if err != nil {
		return ReconcileResult{}, err
	}
	if state.Managed && !state.Disabling {
		if r, err := reconcileKit(opts, state, true); err != nil || !r.Skipped {
			return r, err
		}
	}
	svc := newService()
	plat, ok := platformFor(goos)
	if state.Disabling || !ok || !svc.Supported() {
		return ReconcileResult{Skipped: true}, nil
	}
	bin, err := findBinary()
	if err != nil {
		return ReconcileResult{}, err
	}
	dir := Dir()
	configPath, _, _ := paths(dir)
	rendered, err := renderSettings(dir, opts.LogPath, recordedApps(state))
	if err != nil {
		return ReconcileResult{}, err
	}
	old, _ := os.ReadFile(configPath)
	settingsChanged := !bytes.Equal(old, rendered)
	if settingsChanged {
		if err := atomicfile.Write(configPath, rendered, 0o644); err != nil {
			return ReconcileResult{}, err
		}
	}
	current := false
	if registered(svc) {
		if current, err = svc.UnitCurrent(bin, configPath); err != nil {
			return ReconcileResult{}, err
		}
	}
	// A job rewritten without being loaded (a reconcile that starts nothing, as the package's
	// install step runs) leaves launchd on the old one. The marker says the next reconcile must
	// load it, since by then the file on disk is current.
	reloadMarker := filepath.Join(dir, "reload-pending")
	_, markerErr := os.Stat(reloadMarker)
	reload := !current || markerErr == nil
	var reserveWarn string
	if goos == "windows" {
		created, unloaded, rerr := ensureWindowsPortReservation(svc, bin, configPath, !opts.NoStart)
		if rerr != nil {
			// A port-reservation error during Reconcile (for example transient TIME_WAIT right
			// after Suspend) must never stop the unit from being written and the service started.
			if !(opts.NoStart && errors.Is(rerr, errPortReservationBusy) && svc.Status().Running) {
				reserveWarn = fmt.Sprintf("could not reserve port %d persistently: %v", Port, rerr)
			}
		} else if created && !state.PortReserved {
			state.PortReserved = true
			_ = writeState(dir, state)
		}
		if unloaded {
			current = rerr == nil
			reload = true
		} else if rerr == nil && created && !opts.NoStart {
			reload = true
		}
	}
	if !current {
		if _, err := svc.WriteUnit(bin, configPath); err != nil {
			return ReconcileResult{}, err
		}
	}
	warn := problems(plat, state)
	if reserveWarn != "" {
		if warn != "" {
			warn += "; " + reserveWarn
		} else {
			warn = reserveWarn
		}
	}
	result := ReconcileResult{Warning: warn}
	switch {
	case opts.NoStart:
		if !current {
			if err := os.WriteFile(reloadMarker, nil, 0o644); err != nil {
				return ReconcileResult{}, err
			}
		}
		result.NotStarted = true
	case reload:
		// A changed job has to be loaded again, which releases launchd's socket for a moment.
		if err = svc.Load(); err == nil {
			_ = os.Remove(reloadMarker)
		}
		result.Restarted = true
	case opts.Restart || settingsChanged || !svc.Status().Running:
		// The same job restarted in place: launchd keeps holding the port.
		err = svc.Restart()
		result.Restarted = true
	default:
		result.Unchanged = true
	}
	return result, err
}

// reconcileKit turns beacon-netd on from an MDM kit staged on this Mac, when the kit's script ran
// before the Beacon package was installed, or moves it to a newly staged kit whose script could not
// turn it on. It is Skipped otherwise. It starts nothing when told not to: the package's install
// step does not, and its postinstall's reconcile then does.
func reconcileKit(opts ReconcileOptions, state State, enabled bool) (ReconcileResult, error) {
	if goos != "darwin" || opts.NoStart || !KitStaged() {
		return ReconcileResult{Skipped: true}, nil
	}
	if enabled {
		kit, err := readStagedKit()
		if err != nil || strings.EqualFold(kit.sha256, state.CA.SHA256) || kitOlder(kit, state) {
			return ReconcileResult{Skipped: true}, nil
		}
	}
	if _, err := enableManaged(EnableOptions{LogPath: opts.LogPath}); err != nil {
		if errors.Is(err, ErrKitAwaitsProfile) {
			// The kit job applies it once the new profile is in.
			return ReconcileResult{Skipped: true}, nil
		}
		return ReconcileResult{}, fmt.Errorf("turning beacon-netd on from the MDM kit: %w", err)
	}
	st, _ := ReadState()
	return ReconcileResult{FromKit: true, Restarted: true, Warning: managedProblems(st)}, nil
}

// problems names what an enabled daemon has lost that only Enable can put back.
func problems(plat platform, state State) string {
	if state.Managed {
		return managedProblems(state)
	}
	var out []string
	if trusted, err := plat.caTrusted(state.CA.SHA1); err == nil && !trusted {
		out = append(out, "its CA is no longer trusted")
	}
	if missing := pacMissing(plat, state); len(missing) > 0 {
		lost := plat.text().lost
		if strings.HasSuffix(lost, ": ") {
			lost += strings.Join(missing, ", ")
		}
		out = append(out, lost)
	}
	if len(out) == 0 {
		return ""
	}
	return strings.Join(out, "; ") + "; " + plat.text().enableHint
}

// pacMissing lists the enabled network services that do not point at the PAC file: ones that lost
// it, and ones added since Enable ran, which enabling again sets up. One that refused the
// configuration is left out: Enable cannot set it.
func pacMissing(plat platform, state State) []string {
	var missing []string
	for _, s := range serviceStatuses(plat, state) {
		if !s.Proxy {
			missing = append(missing, s.Name)
		}
	}
	return missing
}

// serviceStatuses is each enabled network service but those that refused the configuration, and
// whether it points at the PAC file.
func serviceStatuses(plat platform, state State) []ServiceStatus {
	enabled, err := plat.proxyTargets()
	if err != nil {
		return nil
	}
	var out []ServiceStatus
	for _, name := range enabled {
		if slices.Contains(state.Skipped, name) {
			continue
		}
		p, err := plat.readProxy(name)
		out = append(out, ServiceStatus{Name: name, Proxy: err == nil && p.ours()})
	}
	return out
}

// Status is what `beacon endpoint proxy status`, `endpoint status` and doctor report.
type Status struct {
	Enabled bool           `json:"enabled"`
	State   *State         `json:"state,omitempty"`
	Service service.Status `json:"service"`
	// Answering says the daemon answered on its port.
	Answering bool `json:"answering"`
	// CATrusted says the CA is in the System keychain and trusted for TLS servers.
	CATrusted bool `json:"ca_trusted"`
	// Services are the enabled network services, but those that refused the configuration, and
	// whether each uses beacon-netd.
	Services []ServiceStatus `json:"services,omitempty"`
	// ProxyInEffect says the Mac's proxy configuration in effect is beacon-netd's PAC file. Read only
	// for a managed Mac, whose MDM profile sets it.
	ProxyInEffect bool `json:"proxy_in_effect,omitempty"`
	// Unfinished says a disable could not undo everything: beacon-netd is off, and running
	// disable again finishes.
	Unfinished bool `json:"disable_unfinished,omitempty"`
	// PortHolder names the process that listens on the daemon's port when it is not the daemon's
	// service (Windows only, where no launchd holds the port for it).
	PortHolder string `json:"port_holder,omitempty"`
	// KitSwitchFailure says why the kit job has not switched a managed Mac to the kit staged on it,
	// when this account can read the staged kit (root).
	KitSwitchFailure string `json:"kit_switch_failure,omitempty"`
}

// ServiceStatus is one network service.
type ServiceStatus struct {
	Name  string `json:"name"`
	Proxy bool   `json:"proxy"`
}

// ReadStatus reports beacon-netd's state. It changes nothing.
func ReadStatus() Status {
	state, err := ReadState()
	if err != nil {
		return Status{}
	}
	if state.Disabling {
		return Status{State: &state, Unfinished: true}
	}
	st := Status{Enabled: true, State: &state, Service: newService().Status()}
	// Probing an inactive socket-activated service would start it.
	if goos != "linux" || st.Service.Running {
		st.Answering = healthy(time.Second) == nil
	}
	if state.Managed {
		st.CATrusted, _ = caTrustedBySystem(state.CA.Cert)
		st.ProxyInEffect, _ = proxyInEffect()
		st.KitSwitchFailure = kitProblem()
	} else if plat, ok := platformFor(goos); ok {
		st.CATrusted, _ = plat.caTrusted(state.CA.SHA1)
		st.Services = serviceStatuses(plat, state)
	}
	if goos == "windows" {
		st.PortHolder = portHolder()
	}
	return st
}

var (
	// reserveRetryFor and reserveRetryEvery bound how long ensureWindowsPortReservation retries
	// ERROR_SHARING_VIOLATION while a stopped service's socket or TIME_WAIT entries drain
	// (matching listen_windows.go's bindRetryFor for Windows TcpTimedWaitDelay, 120s-240s).
	reserveRetryFor   = 4*time.Minute + 10*time.Second
	reserveRetryEvery = time.Second
)

func reservePortWithRetry(port uint16) (bool, error) {
	deadline := time.Now().Add(reserveRetryFor)
	for {
		created, err := winReservePort(port)
		if err == nil || !errors.Is(err, errPortReservationBusy) || !time.Now().Before(deadline) {
			return created, err
		}
		// Only wait out TIME_WAIT when zero live listeners hold Port across all addresses; if a
		// foreign process listens on Port (or lookup fails), return at once rather than waiting
		// minutes for a live listener that will not drain.
		if !noPortListeners() {
			return false, err
		}
		time.Sleep(reserveRetryEvery)
	}
}

// ensureWindowsPortReservation makes sure the Windows persistent TCP port reservation for Port
// exists. When upgrading an already-running pre-reservation BeaconNetd service (and allowUnload is
// true), the live listener holds Port and causes ERROR_SHARING_VIOLATION; if every TCP listener on
// Port across all addresses belongs solely to BeaconNetd, we unload our own service, immediately
// re-register the SCM unit via WriteUnit (so the service stays registered and startable even if
// the wait is interrupted or the machine reboots), and then retry creating the persistent
// reservation while TIME_WAIT drains. If creating the reservation still fails, we start the
// already-registered service again before returning the error.
func ensureWindowsPortReservation(svc daemonService, bin, configPath string, allowUnload bool) (created, unloaded bool, err error) {
	created, err = winReservePort(uint16(Port))
	if err == nil {
		return created, false, nil
	}
	if !errors.Is(err, errPortReservationBusy) {
		return false, false, err
	}
	if !allowUnload {
		return false, false, err
	}
	if !svc.Status().Running {
		if !noPortListeners() {
			return false, false, err
		}
		created, err = reservePortWithRetry(uint16(Port))
		return created, false, err
	}
	if !onlyServiceHoldsPort() {
		return false, false, err
	}
	if uerr := svc.Unload(); uerr != nil {
		return false, false, uerr
	}
	// Re-register the Windows service before waiting on TIME_WAIT so a cancelled install,
	// interrupted CLI, or reboot never leaves BeaconNetd deleted from SCM.
	if _, werr := svc.WriteUnit(bin, configPath); werr != nil {
		return false, true, fmt.Errorf("re-registering service after unload: %w", werr)
	}
	created, err = reservePortWithRetry(uint16(Port))
	if err == nil {
		return created, true, nil
	}
	if lerr := svc.Load(); lerr != nil {
		return false, true, errors.Join(err, fmt.Errorf("reloading service after port reservation failed: %w", lerr))
	}
	return false, false, err
}

// initCA runs `beacon-netd init`, which creates the CA for the settings or loads it.
func initCA(bin, configPath string) (CA, error) {
	out, err := run(bin, "init", "--config", configPath)
	if err != nil {
		return CA{}, fmt.Errorf("beacon-netd init: %v: %s", err, strings.TrimSpace(out))
	}
	var ca CA
	if err := json.Unmarshal([]byte(out), &ca); err != nil || ca.Cert == "" || len(ca.SHA1) != 40 {
		return CA{}, fmt.Errorf("beacon-netd init printed %q", strings.TrimSpace(out))
	}
	return ca, nil
}

// ensureDir creates the state directory, writable only by root. The CA's key lives in a
// subdirectory beacon-netd creates readable only by root, and refuses to use otherwise.
func ensureDir(dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	return os.Chmod(dir, 0o755)
}

// certSHA1 is the SHA-1 of the certificate in a PEM file, as the keychain names it, or empty.
func certSHA1(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return ""
	}
	sum := sha1.Sum(block.Bytes)
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}
