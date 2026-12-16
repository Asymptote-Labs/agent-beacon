package netd

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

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
// beacon-netd itself is unchanged: the kit's CA is put where `beacon-netd init` loads its CA. Once
// the kit is applied, nothing is left for the kit job to wait for, so it goes.
func enableManaged(opts EnableOptions) (EnableResult, error) {
	result, err := applyKit(opts)
	if err == nil {
		stopKitWatch()
	}
	return result, err
}

// applyKit is enableManaged without removing the kit job, for the job itself, which must report
// what it did before removing itself ends its run.
func applyKit(opts EnableOptions) (EnableResult, error) {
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
	case enabled && kitOlder(kit, prior):
		return EnableResult{}, fmt.Errorf("the staged MDM kit's CA is valid until %s, before the CA beacon-netd runs with (until %s), so beacon-netd keeps the newer kit; deploy the newest kit's %s and %s", kit.cert.NotAfter.UTC().Format(time.DateOnly), prior.CA.NotAfter.UTC().Format(time.DateOnly), KitScriptFile, KitProfileFile)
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
	_ = os.Remove(filepath.Join(KitDir(), kitAttemptsFile))
	return EnableResult{CA: ca, Apps: kit.apps, Managed: true}, nil
}

// kitOlder reports whether a staged kit's CA expires before the one a managed beacon-netd runs
// with: an older kit's script can run after a newer one's (a Mac enrolled while both are deployed,
// an MDM that runs scripts again), and switching back to it would leave beacon-netd on a CA whose
// profile the admin is about to remove.
func kitOlder(kit stagedKit, state State) bool {
	return state.Managed && !state.CA.NotAfter.IsZero() && kit.cert.NotAfter.Before(state.CA.NotAfter)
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

// caTrustedBySystem asks macOS whether it trusts the certificate as a root, wherever the trust
// comes from. It works without root. A root is evaluated as the leaf here, so each policy alone
// misses one kind of trust: the TLS server policy holds the certificate to the rules for a server's
// own certificate and refuses a root valid for longer than 825 days (an MDM kit's CA is valid for
// three years), and the basic policy refuses a root trusted for TLS only (an admin trust setting
// like the one `enable` writes). Trusted under either is trusted.
func caTrustedBySystem(cert string) (bool, error) {
	if cert == "" {
		return false, nil
	}
	if _, err := os.Stat(cert); err != nil {
		return false, err
	}
	for _, policy := range []string{"basic", "ssl"} {
		if _, err := run("security", "verify-cert", "-c", cert, "-l", "-L", "-p", policy, "-q"); err == nil {
			return true, nil
		}
	}
	return false, nil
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

// kitAttemptsFile records, beside the staged kit, the kit job's failed attempts to apply it.
const kitAttemptsFile = "attempts.json"

type kitAttempts struct {
	SHA256   string    `json:"sha256"`
	Failures int       `json:"failures"`
	Last     time.Time `json:"last"`
	Error    string    `json:"error"`
}

// kitRetryAfter is how long the kit job waits after a failed attempt before the next: a failed
// switch restarts beacon-netd twice, so the waits double, up to an hour.
func kitRetryAfter(failures int) time.Duration {
	if failures >= 6 {
		return time.Hour
	}
	return time.Minute << failures
}

func readKitAttempts(sha256 string) kitAttempts {
	var a kitAttempts
	data, err := os.ReadFile(filepath.Join(KitDir(), kitAttemptsFile))
	if err != nil || json.Unmarshal(data, &a) != nil || !strings.EqualFold(a.SHA256, sha256) {
		return kitAttempts{SHA256: sha256}
	}
	return a
}

// ApplyStagedKit is what the kit job runs every minute while a staged kit waits: it applies the kit
// once that is safe (applyKit decides) and removes the job once nothing is left to wait for. A
// failure keeps the job: it is reported to the job's log and recorded for status, and the job tries
// again after a wait that doubles each time. It writes what it did to w before removing the job,
// since removing it ends this process.
func ApplyStagedKit(logPath string, w io.Writer) (bool, error) {
	if goos != "darwin" {
		return false, nil
	}
	sha256, pending := kitPending()
	if !pending {
		stopKitWatch()
		return false, nil
	}
	attempts := readKitAttempts(sha256)
	if attempts.Failures > 0 && now().Before(attempts.Last.Add(kitRetryAfter(attempts.Failures))) {
		return false, nil
	}
	if _, err := applyKit(EnableOptions{LogPath: logPath}); err != nil {
		if errors.Is(err, ErrKitAwaitsProfile) {
			return false, nil
		}
		attempts.Failures++
		attempts.Last, attempts.Error = now().UTC(), err.Error()
		if data, merr := json.Marshal(attempts); merr == nil {
			_ = atomicfile.Write(filepath.Join(KitDir(), kitAttemptsFile), data, 0o600)
		}
		return false, fmt.Errorf("applying the staged MDM kit failed (attempt %d; the next in %s): %w", attempts.Failures, kitRetryAfter(attempts.Failures), err)
	}
	fmt.Fprintln(w, "beacon-netd is running from the new MDM kit.")
	stopKitWatch()
	return true, nil
}

// kitPending reports whether a staged kit is not yet what beacon-netd runs, and names it by its
// CA's SHA-256: beacon-netd is off, or managed and running an older kit. A staged kit that cannot
// be read is pending, so the job reports why.
func kitPending() (string, bool) {
	if !KitStaged() {
		return "", false
	}
	state, err := ReadState()
	enabled := err == nil
	if err != nil && !errors.Is(err, ErrNotEnabled) {
		return "", false
	}
	if enabled && (!state.Managed || state.Disabling) {
		return "", false
	}
	kit, err := readStagedKit()
	if err != nil {
		return "", true
	}
	if enabled && (strings.EqualFold(kit.sha256, state.CA.SHA256) || kitOlder(kit, state)) {
		return "", false
	}
	return kit.sha256, true
}

// KitJobLog is where the kit job writes what each attempt did.
func KitJobLog() string {
	dir, err := service.LaunchdLogDir(false)
	if err != nil {
		return service.NetdKitLabel + ".err"
	}
	return filepath.Join(dir, service.NetdKitLabel+".err")
}

// kitProblem names the kit job's failures to apply the staged kit, when this account can read them.
func kitProblem() string {
	sha256, pending := kitPending()
	if !pending {
		return ""
	}
	if a := readKitAttempts(sha256); a.Failures > 0 {
		return fmt.Sprintf("switching to the MDM kit staged on this Mac failed %d times, last at %s: %s", a.Failures, a.Last.Local().Format(time.DateTime), a.Error)
	}
	return ""
}

// managedProblems names what a managed beacon-netd lacks that only the MDM's profile can give it.
// It also names the kit job's failures to switch to a newer kit.
func managedProblems(state State) string {
	var missing, out []string
	if trusted, err := caTrustedBySystem(state.CA.Cert); err == nil && !trusted {
		missing = append(missing, "its CA is not trusted")
	}
	if on, err := proxyInEffect(); err == nil && !on {
		missing = append(missing, "this Mac's proxy configuration does not use it")
	}
	if len(missing) > 0 {
		out = append(out, strings.Join(missing, "; ")+"; install "+KitProfileFile+" on this Mac through your MDM")
	}
	if p := kitProblem(); p != "" {
		out = append(out, p)
	}
	return strings.Join(out, "; ")
}
