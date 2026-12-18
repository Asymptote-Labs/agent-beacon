package hooks

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/embedded"
	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/systemfile"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/userfile"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/hookcmd"
)

// Managed GitHub Copilot CLI policy hooks.
//
// GitHub Copilot CLI loads machine-wide policy hook drop-ins from /etc/github-copilot/policy.d/*.json
// on macOS and Linux (root-owned, not group- or world-writable) and
// %ProgramData%\GitHub\Copilot\policy.d\*.json on Windows. Policy hooks run for every local account
// before user, repository and plugin hooks, and Copilot CLI ignores disableAllHooks and
// disabledHooks for them — so a monitored person cannot delete or disable them.
//
// A system endpoint writes Beacon's Copilot CLI hooks into its own drop-in file
// (beacon-copilot.json), pointing at the administrator-owned hooks binary in the system base
// directory, and removes redundant per-person ~/.copilot/hooks/beacon-copilot.json copies that feed
// the same log.

// ErrCopilotManagedUnsupported is returned where Copilot CLI has no managed policy hooks path.
var ErrCopilotManagedUnsupported = errors.New("managed GitHub Copilot CLI hooks are not supported on this platform")

// copilotManagedHooksPath is Beacon's drop-in under Copilot CLI's policy.d directory. Tests point
// it into a temp directory via ReplaceCopilotManagedForTests.
var (
	copilotManagedHooksPath = hookcmd.CopilotManagedHooksPath
	secureManagedCopilot    = secureManagedCopilotPaths
)

// ReplaceCopilotManagedForTests points the managed Copilot policy hooks file (and, when binaryPath
// is non-empty, the managed hooks binary) at test paths until the returned function runs. Passing
// empty strings turns managed Copilot hooks off so the host machine's /etc/github-copilot cannot
// affect tests.
func ReplaceCopilotManagedForTests(hooksPath, binaryPath string) (restore func()) {
	prevHooks, prevSecure := copilotManagedHooksPath, secureManagedCopilot
	prevBinary := managedHookBinaryPath
	copilotManagedHooksPath = func() string { return hooksPath }
	if binaryPath != "" || hooksPath == "" {
		if binaryPath != "" {
			managedHookBinaryPath = func() (string, error) { return binaryPath, nil }
		}
	}
	secureManagedCopilot = func(string, string) error { return nil }
	return func() {
		copilotManagedHooksPath, secureManagedCopilot, managedHookBinaryPath = prevHooks, prevSecure, prevBinary
	}
}

// CopilotManagedSupported reports whether Beacon writes managed Copilot CLI policy hooks on this platform.
func CopilotManagedSupported() bool { return copilotManagedHooksPath() != "" }

// InstallCopilotManaged writes Beacon's Copilot CLI hooks into Beacon's policy.d drop-in for a
// system endpoint whose log is logPath. It runs privileged: the drop-in and the hooks binary it
// names are administrator-owned and readable/executable by every account. Any non-Beacon entries in
// the file are preserved.
func InstallCopilotManaged(logPath string) (CopilotStatus, error) {
	path := copilotManagedHooksPath()
	if path == "" {
		return CopilotStatus{}, ErrCopilotManagedUnsupported
	}
	if !embedded.HasEmbeddedBinary() {
		return CopilotStatus{}, fmt.Errorf("no hooks binary embedded; run make build-hooks-current")
	}
	if err := embedded.ValidateArchitecture(); err != nil {
		return CopilotStatus{}, fmt.Errorf("embedded hooks binary is not usable on this host: %w", err)
	}
	if logPath == "" {
		logPath = defaultLogPath(false)
	}
	if err := secureManagedCopilot(filepath.Dir(path), logPath); err != nil {
		return CopilotStatus{}, err
	}
	text, _, err := systemfile.Read(path)
	if err != nil {
		return CopilotStatus{}, err
	}
	hooksFile, err := parseCopilotHooks([]byte(text))
	if err != nil {
		return CopilotStatus{}, fmt.Errorf("read %s: %w", path, err)
	}
	binaryPath, err := writeManagedHookBinary()
	if err != nil {
		return CopilotStatus{}, err
	}
	applyCopilotManagedEndpointHooks(&hooksFile, binaryPath, logPath, endpointconfig.ConfigPath(false))
	data, err := json.MarshalIndent(hooksFile, "", "  ")
	if err != nil {
		return CopilotStatus{}, err
	}
	if err := systemfile.Write(path, string(data)+"\n"); err != nil {
		return CopilotStatus{}, err
	}
	if copilotHooksChanged != nil {
		if err := copilotHooksChanged(path, true); err != nil {
			return CopilotStatus{}, err
		}
	}
	return CopilotStatus{
		Installed:  true,
		Managed:    true,
		BinaryPath: binaryPath,
		HooksPath:  path,
		LogPath:    logPath,
		Message:    "GitHub Copilot CLI managed policy hooks installed for every account",
	}, nil
}

// UninstallCopilotManaged removes Beacon's hooks from Copilot CLI's policy.d drop-in, keeping any
// non-Beacon entries and removing the file when nothing remains.
func UninstallCopilotManaged() (CopilotStatus, error) {
	path := copilotManagedHooksPath()
	if path == "" {
		return CopilotStatus{}, nil
	}
	status := CopilotStatus{Managed: true, HooksPath: path, Message: "GitHub Copilot CLI managed policy hooks were not present"}
	text, exists, err := systemfile.Read(path)
	if err != nil || !exists {
		return status, err
	}
	hooksFile, err := parseCopilotHooks([]byte(text))
	if err != nil {
		return status, fmt.Errorf("read %s: %w", path, err)
	}
	changed := false
	for eventName, refs := range hooksFile.Hooks {
		filtered := refs[:0]
		for _, ref := range refs {
			if isCopilotEndpointHookRef(ref) {
				changed = true
				continue
			}
			filtered = append(filtered, ref)
		}
		if len(filtered) == 0 {
			delete(hooksFile.Hooks, eventName)
		} else {
			hooksFile.Hooks[eventName] = filtered
		}
	}
	if !changed {
		return status, nil
	}
	if len(hooksFile.Hooks) == 0 {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return status, err
		}
	} else {
		data, err := json.MarshalIndent(hooksFile, "", "  ")
		if err != nil {
			return status, err
		}
		if err := systemfile.Write(path, string(data)+"\n"); err != nil {
			return status, err
		}
	}
	if copilotHooksChanged != nil {
		if err := copilotHooksChanged(path, false); err != nil {
			return status, err
		}
	}
	status.Message = "GitHub Copilot CLI managed policy hooks removed"
	return status, nil
}

// CopilotManagedHookStatus reports whether Copilot CLI's policy.d drop-in runs Beacon's hooks.
func CopilotManagedHookStatus() CopilotStatus {
	if status, ok := activeCopilotManagedHooks(); ok {
		return status
	}
	path := copilotManagedHooksPath()
	status := CopilotStatus{Managed: true, HooksPath: path, Message: "GitHub Copilot CLI managed policy hooks are not installed"}
	if path == "" {
		status.Message = ErrCopilotManagedUnsupported.Error()
	}
	return status
}

// activeCopilotManagedHooks reports whether Copilot CLI's policy.d drop-in runs every Beacon
// Copilot CLI hook subcommand with a hooks binary that exists on disk.
func activeCopilotManagedHooks() (CopilotStatus, bool) {
	path := copilotManagedHooksPath()
	if path == "" {
		return CopilotStatus{}, false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return CopilotStatus{}, false
	}
	hooksFile, err := parseCopilotHooks(data)
	if err != nil {
		return CopilotStatus{}, false
	}
	binary, logPath := "", ""
	for _, commands := range beaconCopilotHookCommands(hooksFile) {
		found := false
		for _, command := range commands {
			program := hookcmd.Executable(command)
			if info, err := os.Stat(program); err == nil && info.Mode().IsRegular() {
				found, binary, logPath = true, program, hookcmd.FlagValue(command, "--log")
			}
		}
		if !found {
			return CopilotStatus{}, false
		}
	}
	return CopilotStatus{
		Installed:  true,
		Managed:    true,
		BinaryPath: binary,
		HooksPath:  path,
		LogPath:    logPath,
		Message:    "GitHub Copilot CLI managed policy hooks are installed for every account",
	}, true
}

func beaconCopilotHookCommands(hooksFile copilotHooksFile) map[string][]string {
	commands := map[string][]string{}
	for subcommand, events := range hookcmd.CopilotEvents {
		commands[subcommand] = nil
		for _, event := range events {
			for _, ref := range hooksFile.Hooks[event] {
				for _, cmd := range []string{ref.Command, ref.Bash, ref.PowerShell, ref.Windows} {
					if cmd != "" && hookcmd.Runs(cmd, "copilot", subcommand) {
						commands[subcommand] = append(commands[subcommand], cmd)
					}
				}
			}
		}
	}
	return commands
}

// CopilotManagedHookBinaries names the hooks binaries Beacon's entries in Copilot CLI's policy.d
// drop-in run, whether or not this account can stat them, for doctor's per-person accessibility
// check.
func CopilotManagedHookBinaries() (hooksPath string, binaries []string, err error) {
	hooksPath = copilotManagedHooksPath()
	if hooksPath == "" {
		return "", nil, nil
	}
	data, err := os.ReadFile(hooksPath)
	if errors.Is(err, os.ErrNotExist) {
		return hooksPath, nil, nil
	}
	if err != nil {
		return hooksPath, nil, err
	}
	hooksFile, err := parseCopilotHooks(data)
	if err != nil {
		return hooksPath, nil, err
	}
	seen := map[string]bool{}
	for _, commands := range beaconCopilotHookCommands(hooksFile) {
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

// CopilotUserHooksWriteTo reports whether path (an account's ~/.copilot/hooks/beacon-copilot.json)
// holds Beacon Copilot hooks writing to logPath. Reads through userfile so root may safely ask of
// any account's home.
func CopilotUserHooksWriteTo(path, logPath string) bool {
	if info, err := userfile.Lstat(path); err != nil || !info.Mode().IsRegular() {
		return false
	}
	data, err := userfile.ReadFileLimit(path, maxHookConfigBytes)
	if err != nil {
		return false
	}
	hooksFile, err := parseCopilotHooks(data)
	if err != nil {
		return false
	}
	for _, commands := range beaconCopilotHookCommands(hooksFile) {
		for _, command := range commands {
			if sameHookPath(hookcmd.FlagValue(command, "--log"), logPath) {
				return true
			}
		}
	}
	return false
}

func parseCopilotHooks(data []byte) (copilotHooksFile, error) {
	hooksFile := copilotHooksFile{Version: 1, Hooks: map[string][]copilotHookRef{}}
	if len(data) > 0 {
		if err := json.Unmarshal(data, &hooksFile); err != nil {
			return copilotHooksFile{}, err
		}
	}
	if hooksFile.Version == 0 {
		hooksFile.Version = 1
	}
	if hooksFile.Hooks == nil {
		hooksFile.Hooks = map[string][]copilotHookRef{}
	}
	return hooksFile, nil
}
