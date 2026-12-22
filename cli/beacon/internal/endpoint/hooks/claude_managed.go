package hooks

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/embedded"
	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/hookcmd"
)

// Managed Claude Code hooks.
//
// A person's ~/.claude/settings.json gets Beacon's hooks only when the per-person setup reaches
// them: at install, at a package upgrade, or at the next scheduled inventory run, so a home made
// after those runs records no hooks for up to six hours. Claude Code also reads hooks from its
// managed settings, runs them for every account, and lets no other settings file remove them. A
// system endpoint that pins Claude Code's telemetry (runtime_telemetry managed) therefore puts its
// hooks in the same managed drop-in (managedtelemetry).
//
// They run the root-owned hooks binary in the system base directory with the system log and config.
// When the managed drop-in is active for the same log, a user-level InstallClaude writes the exact
// same command strings (same root-owned binary, log, and config) into ~/.claude/settings.json so
// Claude Code deduplicates identical handlers natively while older releases, server-managed
// settings, or MDM profiles without `merge` still execute the per-person copy. For any un-refreshed
// legacy per-person copy pointing at a home binary, the managed run never stands down and the
// legacy user copy yields once the managed run is proven active for the session
// (duplicateOfManagedClaudeHook in cli/beacon-hooks).

// claudeManagedSettingsDir is Claude Code's managed settings directory. Tests point it elsewhere.
var claudeManagedSettingsDir = hookcmd.ClaudeManagedSettingsDir

// secureManagedSettings secures a runtime's administrator settings folder before pinned runtime
// telemetry writes it. Tests turn it off (ReplaceClaudeManagedForTests).
var secureManagedSettings = secureManagedFolder

// ReplaceClaudeManagedForTests points the managed Claude settings directory at dir until the
// returned function runs. An empty dir turns managed Claude detection off in tests so the host
// machine's managed settings cannot interfere. It also turns off the securing of the runtimes'
// administrator folders, which belong to the machine, not the test.
func ReplaceClaudeManagedForTests(dir string) (restore func()) {
	prev, prevSecure := claudeManagedSettingsDir, secureManagedSettings
	claudeManagedSettingsDir = func() string { return dir }
	secureManagedSettings = func(string, string, string, []string) error { return nil }
	return func() { claudeManagedSettingsDir, secureManagedSettings = prev, prevSecure }
}

// SecureManagedSettingsFolder prepares dir, the folder of a runtime's administrator settings that
// pinned runtime telemetry writes (managedtelemetry: runtime is "claude" or "codex"), for a system
// endpoint whose log is logPath. On Windows every account may create folders under %ProgramData%,
// and every account's runtime reads and runs what that folder holds, so it gets the protected DACL
// of Beacon's system tree and a parent no other account can replace it in is required. Elsewhere it
// does nothing: root owns the folders and other accounts cannot write them.
func SecureManagedSettingsFolder(runtime, dir, logPath string) error {
	if logPath == "" {
		logPath = defaultLogPath(false)
	}
	if runtime == "codex" {
		return secureManagedSettings("the requirements Codex enforces", dir, logPath, nil)
	}
	// managed-settings.d holds an administrator's own drop-ins beside Beacon's: only the folder's
	// access list and Beacon's file are changed, and a link is refused, never removed.
	return secureManagedSettings("the settings and hooks Claude Code reads", dir, logPath, []string{hookcmd.ClaudeManagedDropInName})
}

// ClaudeManagedHooks is the `hooks` object of Claude Code's managed settings for a system endpoint
// whose log is logPath. It writes nothing; WriteManagedHookBinary puts the binary it names in place.
// Nil when managed hooks are turned off (tests).
func ClaudeManagedHooks(logPath string) (json.RawMessage, error) {
	binaryPath, err := managedHookBinaryPath()
	if err != nil || binaryPath == "" {
		return nil, err
	}
	if logPath == "" {
		logPath = defaultLogPath(false)
	}
	return json.Marshal(claudeHookGroups(claudeHookShellFor(binaryPath, logPath, endpointconfig.ConfigPath(false))))
}

// WriteManagedHookBinary installs the root-owned hooks binary that managed hooks run, readable and
// runnable by every account.
func WriteManagedHookBinary() error {
	if path, err := managedHookBinaryPath(); err != nil || path == "" {
		return err
	}
	if !embedded.HasEmbeddedBinary() {
		return fmt.Errorf("no hooks binary embedded; run make build-hooks-current")
	}
	if err := embedded.ValidateArchitecture(); err != nil {
		return fmt.Errorf("embedded hooks binary is not usable on this host: %w", err)
	}
	_, err := writeManagedHookBinary()
	return err
}

// activeClaudeManagedDropIn reports whether Claude Code's managed drop-in carries Beacon hooks
// writing to logPath through the system hooks binary (which exists on disk), returning that binary
// and config path so a user-level InstallClaude can emit byte-for-byte identical commands that
// Claude Code deduplicates natively.
func activeClaudeManagedDropIn(logPath string) (binaryPath, configPath string, ok bool) {
	dir := claudeManagedSettingsDir()
	if dir == "" || logPath == "" {
		return "", "", false
	}
	expectedBinary, err := managedHookBinaryPath()
	if err != nil || expectedBinary == "" {
		return "", "", false
	}
	dropIn := filepath.Join(dir, "managed-settings.d", hookcmd.ClaudeManagedDropInName)
	settings, err := readSettingsHooks(dropIn)
	if err != nil {
		return "", "", false
	}
	for _, group := range settings.hooks["SessionStart"] {
		for _, hook := range group.Hooks {
			if !hookcmd.Runs(hook.Command, "claude", "session-start") {
				continue
			}
			program := hookcmd.Executable(hook.Command)
			if !sameHookPath(program, expectedBinary) {
				continue
			}
			if !sameHookPath(hookcmd.FlagValue(hook.Command, "--log"), logPath) {
				continue
			}
			info, err := os.Stat(program)
			if err != nil || !info.Mode().IsRegular() {
				continue
			}
			cfg := hookcmd.FlagValue(hook.Command, "--config")
			if cfg == "" {
				cfg = endpointconfig.ConfigPath(false)
			}
			// On Windows the command may name the program with forward slashes.
			return filepath.FromSlash(program), cfg, true
		}
	}
	return "", "", false
}

// claudeManagedAlignmentNeedsReinstall reports whether a user-level Claude settings file has Beacon
// hooks writing to logPath through a different binary or config than the active managed drop-in.
func claudeManagedAlignmentNeedsReinstall(path, logPath string) bool {
	wantBinary, wantConfig, ok := activeClaudeManagedDropIn(logPath)
	if !ok {
		return false
	}
	settings, err := readSettingsHooks(path)
	if err != nil {
		return false
	}
	for _, groups := range settings.hooks {
		for _, group := range groups {
			for _, hook := range group.Hooks {
				if !isSettingsEndpointHookCommand(hook.Command, "claude") {
					continue
				}
				if !sameHookPath(hookcmd.FlagValue(hook.Command, "--log"), logPath) {
					continue
				}
				if !sameHookPath(hookcmd.Executable(hook.Command), wantBinary) ||
					!sameHookPath(hookcmd.FlagValue(hook.Command, "--config"), wantConfig) {
					return true
				}
			}
		}
	}
	return false
}
