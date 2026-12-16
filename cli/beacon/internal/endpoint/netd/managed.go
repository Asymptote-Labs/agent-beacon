package netd

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/atomicfile"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/service"
)

// managedCertFile is a copy of the kit's certificate beside the state, readable by every account:
// status and doctor run without root and cannot read ca/, and ask macOS whether it trusts the CA.
const managedCertFile = "managed-ca.pem"

// ErrKitAwaitsProfile is what a managed enable returns when the Mac's proxy already sends the apps
// to beacon-netd (an earlier kit's profile) but macOS does not trust the staged kit's CA yet: leaves
// from a CA the apps refuse would break them until the new profile arrives. Nothing beacon-netd
// serves is changed; the kit stays staged, and the kit job (kitWatcher) applies it a minute after
// macOS trusts its CA.
var ErrKitAwaitsProfile = errors.New("this Mac's proxy sends the apps to beacon-netd, but the Mac does not trust the new MDM kit's CA yet, so beacon-netd does not use it yet; it switches within a minute of your MDM installing the new kit's " + KitProfileFile + ". Keep the earlier kit's profile on this Mac until then")

// kitWatcher is the job that applies a staged kit once it is safe to (service.NetdKitManager).
type kitWatcher interface {
	UnitPath() (string, error)
	WriteUnit(program string) (string, error)
	Load() error
	Unload() error
	RemoveUnits()
}

var (
	newKitWatcher = func() kitWatcher { return service.NetdKitManager{} }
	// kitJobProgram is the beacon the kit job runs: this one, the package's when the kit's script or
	// the package ran it.
	kitJobProgram = os.Executable
)

// enableManaged turns beacon-netd on with the MDM kit staged on this Mac (`enable --managed`). The
// admin's deployment of the kit is the consent. It differs from Enable in what it leaves to the
// MDM's configuration profile: it trusts no CA and changes no network service's proxy settings.
// beacon-netd itself is unchanged: the kit's CA is put where `beacon-netd init` loads its CA.
func enableManaged(opts EnableOptions) (EnableResult, error) {
	if goos != "darwin" {
		return EnableResult{}, errors.New("--managed is for macOS, where only an MDM profile can trust beacon-netd's CA without a person at the Mac; on Windows your MDM runs `beacon endpoint proxy enable --system --yes` as an administrator")
	}
	if opts.Apps != nil {
		return EnableResult{}, errors.New("the MDM kit names the apps; make a new kit with `beacon endpoint proxy mdm-kit --apps ...` to change them")
	}
	if !filepath.IsAbs(opts.LogPath) {
		return EnableResult{}, fmt.Errorf("the runtime log path %q is not absolute", opts.LogPath)
	}
	kit, err := readStagedKit()
	if err != nil {
		return EnableResult{}, err
	}
	bin, err := findBinary()
	if err != nil {
		return EnableResult{}, err
	}
	svc := newService()
	if !svc.Supported() {
		return EnableResult{}, errors.New(svc.UnsupportedReason())
	}
	prior, err := ReadState()
	if err != nil && !errors.Is(err, ErrNotEnabled) {
		return EnableResult{}, err
	}
	enabled := err == nil
	switch {
	case enabled && prior.Disabling:
		return EnableResult{}, errors.New("beacon-netd's last disable did not finish; run `sudo beacon endpoint proxy disable --system` again, then run the kit's script again")
	case enabled && !prior.Managed:
		return EnableResult{}, errors.New("beacon-netd was turned on with `enable` on this Mac, with a CA of its own; run `sudo beacon endpoint proxy disable --system`, then run the kit's script again")
	}
	// Never serve leaves from a CA macOS does not trust while the Mac's proxy sends the apps here:
	// an earlier kit's profile can do that whether or not beacon-netd runs (a new enrollment, a
	// reinstall). With no proxy pointing here (the first rollout) nothing reaches beacon-netd until
	// the profile brings the CA and the proxy together.
	if !enabled || !strings.EqualFold(kit.sha256, prior.CA.SHA256) {
		if trusted, _ := caTrustedBySystem(filepath.Join(KitDir(), stagedCert)); !trusted && proxyPointsHere() {
			if err := watchKit(); err != nil {
				return EnableResult{}, fmt.Errorf("%v; and the job that switches then could not be set up: %w", ErrKitAwaitsProfile, err)
			}
			return EnableResult{}, ErrKitAwaitsProfile
		}
	}
	if !enabled {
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
	if enabled {
		_, pending := os.Stat(reloadMarker)
		if current, err := svc.UnitCurrent(bin, configPath); err == nil && current && pending != nil {
			reload = svc.Restart
		}
	}
	// The running daemon keeps its CA and settings until the kit's serve: a failure puts them back.
	aside := caDir + ".previous"
	_ = os.RemoveAll(aside)
	oldSettings, settingsErr := os.ReadFile(configPath)
	if _, err := os.Lstat(caDir); err == nil {
		if err := os.Rename(caDir, aside); err != nil {
			return fail(err)
		}
	}
	undo = append(undo, func() error {
		_ = os.RemoveAll(caDir)
		_ = os.Rename(aside, caDir)
		if settingsErr == nil {
			_ = atomicfile.Write(configPath, oldSettings, 0o644)
		}
		if enabled {
			return reload()
		}
		return nil
	})
	if err := writeKitCA(caDir, kit); err != nil {
		return fail(err)
	}
	rendered, err := renderSettings(dir, opts.LogPath, kit.apps)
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
	if !strings.EqualFold(ca.SHA256, kit.sha256) {
		return fail(fmt.Errorf("beacon-netd loaded the CA %s, not the kit's %s", ca.SHA256, kit.sha256))
	}
	// The public copy names the CA status asks macOS about, so a failure puts back the running one's.
	public := filepath.Join(dir, managedCertFile)
	oldPublic, publicErr := os.ReadFile(public)
	undo = append(undo, func() error {
		if publicErr == nil {
			return atomicfile.Write(public, oldPublic, 0o644)
		}
		return os.Remove(public)
	})
	if err := atomicfile.Write(public, kit.certPEM, 0o644); err != nil {
		return fail(err)
	}
	ca.Cert = public
	if _, err := svc.WriteUnit(bin, configPath); err != nil {
		return fail(err)
	}
	if !enabled {
		undo = append(undo, func() error { _ = svc.Unload(); svc.RemoveUnits(); return nil })
	}
	if err := reload(); err != nil {
		return fail(err)
	}
	if err := healthy(healthTimeout); err != nil {
		return fail(err)
	}
	_ = os.Remove(reloadMarker)
	enabledAt := prior.EnabledAt
	if !enabled || enabledAt.IsZero() {
		enabledAt = now().UTC()
	}
	if err := writeState(dir, State{EnabledAt: enabledAt, CA: ca, Apps: kit.apps, Managed: true}); err != nil {
		return fail(err)
	}
	_ = os.RemoveAll(aside)
	// Last: when the kit job is what ran this, stopping it ends this process.
	stopKitWatch()
	return EnableResult{CA: ca, Apps: kit.apps, Managed: true}, nil
}

// proxyPointsHere reports whether the Mac's proxy configuration in effect sends the apps to
// beacon-netd. Not knowing counts as yes, the side that never breaks the apps.
func proxyPointsHere() bool {
	on, err := proxyInEffect()
	return err != nil || on
}

// watchKit installs and loads the kit job, unless it is already there.
func watchKit() error {
	w := newKitWatcher()
	path, err := w.UnitPath()
	if err != nil {
		return err
	}
	if _, err := os.Stat(path); err == nil {
		return nil
	}
	program, err := kitJobProgram()
	if err != nil {
		return err
	}
	if _, err := w.WriteUnit(program); err != nil {
		return err
	}
	if err := w.Load(); err != nil {
		w.RemoveUnits()
		return err
	}
	return nil
}

// stopKitWatch removes the kit job if it is there, reporting whether it was. The job is unloaded
// last, since unloading it ends the job's own run.
func stopKitWatch() bool {
	w := newKitWatcher()
	path, err := w.UnitPath()
	if err != nil {
		return false
	}
	if _, err := os.Stat(path); err != nil {
		return false
	}
	w.RemoveUnits()
	_ = w.Unload()
	return true
}

// writeKitCA puts the kit's CA in a new directory as beacon-netd keeps its own: the directory and
// key readable only by root, the key written last.
func writeKitCA(caDir string, kit stagedKit) error {
	if err := os.Mkdir(caDir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(caDir, 0o700); err != nil {
		return err
	}
	if err := atomicfile.Write(filepath.Join(caDir, "ca.pem"), kit.certPEM, 0o644); err != nil {
		return err
	}
	return atomicfile.Write(filepath.Join(caDir, "ca.key"), kit.keyPEM, 0o600)
}

// caTrustedBySystem asks macOS whether it trusts the certificate as a root for TLS servers,
// wherever the trust comes from: an MDM profile's root is trusted with no admin trust setting.
// It works without root.
func caTrustedBySystem(cert string) (bool, error) {
	if cert == "" {
		return false, nil
	}
	if _, err := os.Stat(cert); err != nil {
		return false, err
	}
	_, err := run("security", "verify-cert", "-c", cert, "-l", "-L", "-p", "ssl", "-q")
	return err == nil, nil
}

// proxyInEffect reports whether the Mac's proxy configuration in effect, which an MDM profile sets,
// is beacon-netd's PAC file.
func proxyInEffect() (bool, error) {
	out, err := run("scutil", "--proxy")
	if err != nil {
		return false, fmt.Errorf("scutil --proxy: %v", err)
	}
	return pacInEffect(out), nil
}

// pacInEffect reads `scutil --proxy`: the configuration in effect is its top-level dictionary. The
// per-interface dictionaries under __SCOPED__ print the same keys and are not read.
func pacInEffect(out string) bool {
	var enabled, ours bool
	depth := 0
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "}" {
			depth--
			continue
		}
		key, value, ok := strings.Cut(line, " : ")
		if ok && depth == 1 {
			switch key {
			case "ProxyAutoConfigEnable":
				enabled = value == "1"
			case "ProxyAutoConfigURLString":
				ours = value == PACURL()
			}
		}
		if strings.HasSuffix(line, "{") {
			depth++
		}
	}
	return enabled && ours
}

// ApplyStagedKit is what the kit job runs every minute while a staged kit waits for its profile:
// it applies the kit once that is safe (enableManaged decides), and removes the job when nothing is
// left to wait for, or when applying fails for another reason, which retrying each minute would
// only repeat, restarting beacon-netd each time; running the kit's script again sets it up again.
func ApplyStagedKit(logPath string) (bool, error) {
	if goos != "darwin" {
		return false, nil
	}
	if !kitPending() {
		stopKitWatch()
		return false, nil
	}
	if _, err := enableManaged(EnableOptions{LogPath: logPath}); err != nil {
		if errors.Is(err, ErrKitAwaitsProfile) {
			return false, nil
		}
		stopKitWatch()
		return false, err
	}
	return true, nil
}

// kitPending reports whether a staged kit is not yet what beacon-netd runs: beacon-netd is off, or
// managed and running another kit.
func kitPending() bool {
	if !KitStaged() {
		return false
	}
	state, err := ReadState()
	if errors.Is(err, ErrNotEnabled) {
		return true
	}
	if err != nil || !state.Managed || state.Disabling {
		return false
	}
	kit, err := readStagedKit()
	return err == nil && !strings.EqualFold(kit.sha256, state.CA.SHA256)
}

// managedProblems names what a managed beacon-netd lacks that only the MDM's profile can give it.
func managedProblems(state State) string {
	var out []string
	if trusted, err := caTrustedBySystem(state.CA.Cert); err == nil && !trusted {
		out = append(out, "its CA is not trusted")
	}
	if on, err := proxyInEffect(); err == nil && !on {
		out = append(out, "this Mac's proxy configuration does not use it")
	}
	if len(out) == 0 {
		return ""
	}
	return strings.Join(out, "; ") + "; install " + KitProfileFile + " on this Mac through your MDM"
}
