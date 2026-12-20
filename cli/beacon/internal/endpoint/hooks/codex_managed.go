package hooks

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/embedded"
	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/systemfile"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/hookcmd"
)

// Managed Codex hooks.
//
// Codex asks a person to review every hook in their own ~/.codex/hooks.json before it runs it, and
// skips it until they do; with Beacon's hooks unreviewed, Codex sessions are recorded without the
// person's OS account and without any assistant reply. Hooks in Codex's system configuration layer
// are managed instead: Codex runs them for every account with no review, and a person cannot turn
// them off. So a system endpoint writes Beacon's Codex hooks into the hooks.json beside
// /etc/codex/config.toml, pointing at a root-owned copy of the hooks binary in the system base
// directory, and each person's own copy is taken out (InstallCodex), because Codex runs both files
// and dedupes neither.

// ErrCodexManagedUnsupported is returned where Codex has no managed hooks file Beacon writes.
var ErrCodexManagedUnsupported = errors.New("managed Codex hooks are not supported on this platform")

// codexManagedHooksPath is Codex's system hooks file, and managedHookBinaryPath the root-owned hooks
// binary its entries run. Tests point both into a temp directory (ReplaceCodexManagedForTests).
var (
	codexManagedHooksPath = hookcmd.CodexManagedHooksPath
	managedHookBinaryPath = func() (string, error) { return endpointHookBinaryPath(false) }
	secureManagedCodex    = secureManagedCodexPaths
)

// ReplaceCodexManagedForTests points the managed Codex hooks file and binary at hooksPath and
// binaryPath until the returned function runs. An empty hooksPath turns managed hooks off, which is
// what a test that does not exercise them wants, so the machine's own /etc/codex cannot change it.
func ReplaceCodexManagedForTests(hooksPath, binaryPath string) (restore func()) {
	prevHooks, prevBinary, prevSecure := codexManagedHooksPath, managedHookBinaryPath, secureManagedCodex
	codexManagedHooksPath = func() string { return hooksPath }
	managedHookBinaryPath = func() (string, error) { return binaryPath, nil }
	// The real one secures %ProgramData% folders, which belong to the machine, not the test.
	secureManagedCodex = func(string, string) error { return nil }
	return func() {
		codexManagedHooksPath, managedHookBinaryPath, secureManagedCodex = prevHooks, prevBinary, prevSecure
	}
}

// CodexManagedSupported reports whether Beacon writes managed Codex hooks on this platform.
func CodexManagedSupported() bool { return codexManagedHooksPath() != "" }

// InstallCodexManaged writes Beacon's Codex hooks into Codex's system hooks file, for a system
// endpoint whose log is logPath. It runs as root: the file and the hooks binary it names are
// root-owned and readable by every account, the way Codex, run as each person, reads them.
// Everything else in the file is kept, and an existing file keeps its owner, group and mode.
func InstallCodexManaged(logPath string) (CodexStatus, error) {
	path := codexManagedHooksPath()
	if path == "" {
		return CodexStatus{}, ErrCodexManagedUnsupported
	}
	if !embedded.HasEmbeddedBinary() {
		return CodexStatus{}, fmt.Errorf("no hooks binary embedded; run make build-hooks-current")
	}
	if err := embedded.ValidateArchitecture(); err != nil {
		return CodexStatus{}, fmt.Errorf("embedded hooks binary is not usable on this host: %w", err)
	}
	if logPath == "" {
		logPath = defaultLogPath(false)
	}
	if err := secureManagedCodex(filepath.Dir(path), logPath); err != nil {
		return CodexStatus{}, err
	}
	text, _, err := systemfile.Read(path)
	if err != nil {
		return CodexStatus{}, err
	}
	settings, err := parseSettingsHooks([]byte(text))
	if err != nil {
		return CodexStatus{}, fmt.Errorf("read %s: %w", path, err)
	}
	binaryPath, err := writeManagedHookBinary()
	if err != nil {
		return CodexStatus{}, err
	}
	data, err := settings.withEndpointHookGroups("codex", codexHookGroups(binaryPath, logPath, endpointconfig.ConfigPath(false)))
	if err != nil {
		return CodexStatus{}, err
	}
	if err := systemfile.Write(path, string(data)+"\n"); err != nil {
		return CodexStatus{}, err
	}
	if codexHooksChanged != nil {
		if err := codexHooksChanged(path, true); err != nil {
			return CodexStatus{}, err
		}
	}
	return CodexStatus{
		Installed:  true,
		Managed:    true,
		BinaryPath: binaryPath,
		HooksPath:  path,
		LogPath:    logPath,
		Message:    "Codex CLI managed hooks installed for every account",
	}, nil
}

// UninstallCodexManaged takes Beacon's hooks out of Codex's system hooks file, keeping everything
// else in it. A file left with nothing in it is removed.
func UninstallCodexManaged() (CodexStatus, error) {
	path := codexManagedHooksPath()
	if path == "" {
		return CodexStatus{}, nil
	}
	status := CodexStatus{Managed: true, HooksPath: path, Message: "Codex CLI managed hooks were not present"}
	text, exists, err := systemfile.Read(path)
	if err != nil || !exists {
		return status, err
	}
	settings, err := parseSettingsHooks([]byte(text))
	if err != nil {
		return status, fmt.Errorf("read %s: %w", path, err)
	}
	if !removeSettingsEndpointHooksFromLoaded(&settings, "codex") {
		return status, nil
	}
	if settings.empty() {
		if err := os.Remove(path); err != nil {
			return status, err
		}
	} else {
		data, err := settings.marshal()
		if err != nil {
			return status, err
		}
		if err := systemfile.Write(path, string(data)+"\n"); err != nil {
			return status, err
		}
	}
	if codexHooksChanged != nil {
		if err := codexHooksChanged(path, false); err != nil {
			return status, err
		}
	}
	status.Message = "Codex CLI managed hooks removed"
	return status, nil
}

// CodexManagedHookStatus reports whether Codex's system hooks file runs Beacon's hooks.
func CodexManagedHookStatus() CodexStatus {
	if status, ok := activeCodexManagedHooks(); ok {
		return status
	}
	path := codexManagedHooksPath()
	status := CodexStatus{Managed: true, HooksPath: path, Message: "Codex CLI managed hooks are not installed"}
	if path == "" {
		status.Message = ErrCodexManagedUnsupported.Error()
	}
	return status
}

// activeCodexManagedHooks reports whether Codex's system hooks file runs every Beacon Codex hook
// with a hooks binary that is there to run. An entry naming a binary that is gone (an uninstall
// that could not edit the file) records nothing, so it does not stand in for a person's own copy.
func activeCodexManagedHooks() (CodexStatus, bool) {
	path := codexManagedHooksPath()
	if path == "" {
		return CodexStatus{}, false
	}
	settings, err := readSettingsHooks(path)
	if err != nil {
		return CodexStatus{}, false
	}
	binary, logPath := "", ""
	for _, commands := range beaconCodexHookCommands(settings) {
		found := false
		for _, command := range commands {
			program := hookcmd.Executable(command)
			if info, err := os.Stat(program); err == nil && info.Mode().IsRegular() {
				found, binary, logPath = true, program, hookcmd.FlagValue(command, "--log")
			}
		}
		if !found {
			return CodexStatus{}, false
		}
	}
	return CodexStatus{
		Installed:  true,
		Managed:    true,
		BinaryPath: binary,
		HooksPath:  path,
		LogPath:    logPath,
		Message:    "Codex CLI managed hooks are installed for every account",
	}, true
}

// beaconCodexHookCommands are the commands of Beacon's entries in a Codex hooks file, by Beacon Codex
// subcommand; a subcommand with no entry has an empty list.
func beaconCodexHookCommands(settings settingsHooksFile) map[string][]string {
	commands := map[string][]string{}
	for subcommand, event := range hookcmd.CodexEvents {
		commands[subcommand] = nil
		for _, group := range settings.hooks[event] {
			for _, hook := range group.Hooks {
				if hookcmd.Runs(hook.Command, "codex", subcommand) {
					commands[subcommand] = append(commands[subcommand], hook.Command)
				}
			}
		}
	}
	return commands
}

// CodexManagedHookBinaries names the hooks binaries Beacon's entries in Codex's system hooks file
// run, whether or not this account can see them, which is what doctor needs to check every account
// can reach them (CodexManagedHookStatus counts only a binary it can stat). hooksPath is "" where
// Codex has no system hooks file on this platform; err says the file could not be read, which is not
// its absence (an absent file names none).
func CodexManagedHookBinaries() (hooksPath string, binaries []string, err error) {
	hooksPath = codexManagedHooksPath()
	if hooksPath == "" {
		return "", nil, nil
	}
	settings, err := readSettingsHooks(hooksPath)
	if err != nil {
		return hooksPath, nil, err
	}
	seen := map[string]bool{}
	for _, commands := range beaconCodexHookCommands(settings) {
		for _, command := range commands {
			if program := hookcmd.Executable(command); program != "" && !seen[program] {
				seen[program] = true
				binaries = append(binaries, program)
			}
		}
	}
	sort.Strings(binaries)
	return hooksPath, binaries, nil
}

// writeManagedHookBinary writes the hooks binary the managed hooks run into the system base
// directory, readable and executable by every account whatever root's umask, since Codex runs it as
// each person.
func writeManagedHookBinary() (string, error) {
	path, err := managedHookBinaryPath()
	if err != nil {
		return "", err
	}
	dir := filepath.Dir(path)
	if err := systemfile.MkdirReadable(dir); err != nil {
		return "", err
	}
	// Beacon's own directory, so one an earlier install made under a strict umask is opened up too.
	if err := os.Chmod(dir, 0o755); err != nil {
		return "", err
	}
	if err := replaceHookBinary(path); err != nil {
		return "", err
	}
	return path, os.Chmod(path, 0o755)
}
