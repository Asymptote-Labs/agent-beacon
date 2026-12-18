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

// Managed Cursor / Grok Build Desktop enterprise hooks.
//
// Cursor (and Grok Build Desktop) unconditionally loads enterprise hooks from
// /Library/Application Support/Cursor/hooks.json on macOS, /etc/cursor/hooks.json on Linux, and
// %ProgramData%\Cursor\hooks.json on Windows at highest priority above team, project and user
// hooks. Because the file is administrator-owned, standard users cannot delete or disable it.
//
// Cursor executes enterpriseHooks and userHooks without deduplicating them, so a system install
// removes Beacon's redundant entries from each person's ~/.cursor/hooks.json (keeping non-Beacon
// hooks intact), and beacon-hooks deduplicates any un-refreshed user copy at runtime.

// ErrCursorManagedUnsupported is returned where Cursor has no managed hooks file Beacon writes.
var ErrCursorManagedUnsupported = errors.New("managed Cursor hooks are not supported on this platform")

var (
	cursorManagedHooksPath = hookcmd.CursorManagedHooksPath
	secureManagedCursor    = secureManagedCursorPaths
)

// ReplaceCursorManagedForTests points the managed Cursor hooks file (and, when binaryPath is
// non-empty, the managed hooks binary) at test paths until the returned function runs. Passing
// empty strings turns managed Cursor hooks off in tests.
func ReplaceCursorManagedForTests(hooksPath, binaryPath string) (restore func()) {
	prevHooks, prevSecure := cursorManagedHooksPath, secureManagedCursor
	prevBinary := managedHookBinaryPath
	cursorManagedHooksPath = func() string { return hooksPath }
	if binaryPath != "" {
		managedHookBinaryPath = func() (string, error) { return binaryPath, nil }
	}
	secureManagedCursor = func(string, string) error { return nil }
	return func() {
		cursorManagedHooksPath, secureManagedCursor, managedHookBinaryPath = prevHooks, prevSecure, prevBinary
	}
}

// CursorManagedSupported reports whether Beacon writes managed Cursor hooks on this platform.
func CursorManagedSupported() bool { return cursorManagedHooksPath() != "" }

// InstallCursorManaged writes Beacon's Cursor hooks into Cursor's enterprise hooks.json for a
// system endpoint whose log is logPath. All non-Beacon entries and top-level keys are preserved
// byte-for-byte.
func InstallCursorManaged(logPath string) (CursorStatus, error) {
	path := cursorManagedHooksPath()
	if path == "" {
		return CursorStatus{}, ErrCursorManagedUnsupported
	}
	if !embedded.HasEmbeddedBinary() {
		return CursorStatus{}, fmt.Errorf("no hooks binary embedded; run make build-hooks-current")
	}
	if err := embedded.ValidateArchitecture(); err != nil {
		return CursorStatus{}, fmt.Errorf("embedded hooks binary is not usable on this host: %w", err)
	}
	if logPath == "" {
		logPath = defaultLogPath(false)
	}
	if err := secureManagedCursor(filepath.Dir(path), logPath); err != nil {
		return CursorStatus{}, err
	}
	text, _, err := systemfile.Read(path)
	if err != nil {
		return CursorStatus{}, err
	}
	hooksFile, err := parseCursorHooksBytes([]byte(text))
	if err != nil {
		return CursorStatus{}, fmt.Errorf("read %s: %w", path, err)
	}
	binaryPath, err := writeManagedHookBinary()
	if err != nil {
		return CursorStatus{}, err
	}
	if err := applyCursorManagedEndpointHooks(&hooksFile, binaryPath, logPath, endpointconfig.ConfigPath(false)); err != nil {
		return CursorStatus{}, err
	}
	data, err := hooksFile.marshal()
	if err != nil {
		return CursorStatus{}, err
	}
	if err := systemfile.Write(path, string(data)+"\n"); err != nil {
		return CursorStatus{}, err
	}
	if cursorHooksChanged != nil {
		if err := cursorHooksChanged(path, true); err != nil {
			return CursorStatus{}, err
		}
	}
	return CursorStatus{
		Installed:     true,
		Managed:       true,
		BinaryPath:    binaryPath,
		HooksJSONPath: path,
		LogPath:       logPath,
		Message:       "Cursor managed enterprise hooks installed for every account",
	}, nil
}

// UninstallCursorManaged removes Beacon's hooks from Cursor's enterprise hooks.json, preserving
// non-Beacon entries and removing the file if nothing remains.
func UninstallCursorManaged() (CursorStatus, error) {
	path := cursorManagedHooksPath()
	if path == "" {
		return CursorStatus{}, nil
	}
	status := CursorStatus{Managed: true, HooksJSONPath: path, Message: "Cursor managed enterprise hooks were not present"}
	text, exists, err := systemfile.Read(path)
	if err != nil || !exists {
		return status, err
	}
	hooksFile, err := parseCursorHooksBytes([]byte(text))
	if err != nil {
		return status, fmt.Errorf("read %s: %w", path, err)
	}
	changed := stripCursorEndpointHooks(&hooksFile)
	if !changed {
		return status, nil
	}
	if hooksFile.onlyHooks() {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return status, err
		}
	} else {
		data, err := hooksFile.marshal()
		if err != nil {
			return status, err
		}
		if err := systemfile.Write(path, string(data)+"\n"); err != nil {
			return status, err
		}
	}
	if cursorHooksChanged != nil {
		if err := cursorHooksChanged(path, false); err != nil {
			return status, err
		}
	}
	status.Message = "Cursor managed enterprise hooks removed"
	return status, nil
}

// CursorManagedHookStatus reports whether Cursor's enterprise hooks.json runs Beacon's hooks.
func CursorManagedHookStatus() CursorStatus {
	if status, ok := activeCursorManagedHooks(); ok {
		return status
	}
	path := cursorManagedHooksPath()
	status := CursorStatus{Managed: true, HooksJSONPath: path, Message: "Cursor managed enterprise hooks are not installed"}
	if path == "" {
		status.Message = ErrCursorManagedUnsupported.Error()
	}
	return status
}

func activeCursorManagedHooks() (CursorStatus, bool) {
	path := cursorManagedHooksPath()
	if path == "" {
		return CursorStatus{}, false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return CursorStatus{}, false
	}
	hooksFile, err := parseCursorHooksBytes(data)
	if err != nil {
		return CursorStatus{}, false
	}
	binary, logPath := "", ""
	for _, commands := range beaconCursorHookCommands(hooksFile) {
		found := false
		for _, command := range commands {
			program := hookcmd.Executable(command)
			if info, err := os.Stat(program); err == nil && info.Mode().IsRegular() {
				found, binary, logPath = true, program, hookcmd.FlagValue(command, "--log")
			}
		}
		if !found {
			return CursorStatus{}, false
		}
	}
	return CursorStatus{
		Installed:     true,
		Managed:       true,
		BinaryPath:    binary,
		HooksJSONPath: path,
		LogPath:       logPath,
		Message:       "Cursor managed enterprise hooks are installed for every account",
	}, true
}

func beaconCursorHookCommands(hooksFile cursorHooksFile) map[string][]string {
	commands := map[string][]string{}
	for subcommand, events := range hookcmd.CursorEvents {
		commands[subcommand] = nil
		for _, event := range events {
			for _, entry := range hooksFile.hooks[event] {
				if cmd := cursorHookCommand(entry); cmd != "" && hookcmd.Runs(cmd, "cursor", subcommand) {
					commands[subcommand] = append(commands[subcommand], cmd)
				}
			}
		}
	}
	return commands
}

// CursorManagedHookBinaries names the hooks binaries Beacon's entries in Cursor's enterprise
// hooks.json run, for doctor's per-person accessibility check.
func CursorManagedHookBinaries() (hooksPath string, binaries []string, err error) {
	hooksPath = cursorManagedHooksPath()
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
	hooksFile, err := parseCursorHooksBytes(data)
	if err != nil {
		return hooksPath, nil, err
	}
	seen := map[string]bool{}
	for _, commands := range beaconCursorHookCommands(hooksFile) {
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

// CursorUserHooksWriteTo reports whether path (~/.cursor/hooks.json) has Beacon Cursor hooks
// writing to logPath. Reads safely through userfile so root may inspect any account's home.
func CursorUserHooksWriteTo(path, logPath string) bool {
	if info, err := userfile.Lstat(path); err != nil || !info.Mode().IsRegular() {
		return false
	}
	data, err := userfile.ReadFileLimit(path, maxHookConfigBytes)
	if err != nil {
		return false
	}
	hooksFile, err := parseCursorHooksBytes(data)
	if err != nil {
		return false
	}
	for _, commands := range beaconCursorHookCommands(hooksFile) {
		for _, command := range commands {
			if sameHookPath(hookcmd.FlagValue(command, "--log"), logPath) {
				return true
			}
		}
	}
	return false
}

func parseCursorHooksBytes(data []byte) (cursorHooksFile, error) {
	file := cursorHooksFile{
		values: map[string]json.RawMessage{},
		hooks:  map[string][]json.RawMessage{},
	}
	if len(data) > 0 {
		if err := json.Unmarshal(data, &file.values); err != nil {
			return cursorHooksFile{}, err
		}
		if file.values == nil {
			file.values = map[string]json.RawMessage{}
		}
		if rawHooks, ok := file.values["hooks"]; ok {
			if err := json.Unmarshal(rawHooks, &file.hooks); err != nil {
				return cursorHooksFile{}, err
			}
		}
	}
	if file.hooks == nil {
		file.hooks = map[string][]json.RawMessage{}
	}
	return file, nil
}
