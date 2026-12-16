package netd

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/atomicfile"
)

// managedCertFile is a copy of the kit's certificate beside the state, readable by every account:
// status and doctor run without root and cannot read ca/, and ask macOS whether it trusts the CA.
const managedCertFile = "managed-ca.pem"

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
	public := filepath.Join(dir, managedCertFile)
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
	return EnableResult{CA: ca, Apps: kit.apps, Managed: true}, nil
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
	var enabled, ours bool
	for _, line := range strings.Split(out, "\n") {
		key, value, ok := strings.Cut(line, " : ")
		if !ok {
			continue
		}
		switch strings.TrimSpace(key) {
		case "ProxyAutoConfigEnable":
			enabled = strings.TrimSpace(value) == "1"
		case "ProxyAutoConfigURLString":
			ours = strings.TrimSpace(value) == PACURL()
		}
	}
	return enabled && ours, nil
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
