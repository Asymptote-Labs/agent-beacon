package hooks

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/embedded"
	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/managedtelemetry"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/systemfile"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/userfile"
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
// A person's own copy runs the hooks binary in their home instead, which Claude Code counts as a
// different handler and would run too, so while the managed hooks are active and write to the same
// log, a user-level install takes Beacon's entries out of the person's settings rather than writing
// them (InstallClaude), as a managed Codex install does.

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
	return json.Marshal(claudeHookGroups(endpointCommandPrefix("claude", binaryPath, logPath, endpointconfig.ConfigPath(false))))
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

// claudeManagedDropInPath is the managed drop-in that carries Beacon's Claude Code hooks; "" where
// Beacon writes none. Tests turn it off or point it into a temp directory.
var claudeManagedDropInPath = func() string {
	paths, ok := managedtelemetry.DefaultPaths()
	if !ok {
		return ""
	}
	return paths.ClaudeDropIn()
}

// ReplaceClaudeManagedForTests points the managed Claude Code drop-in at path until the returned
// function runs; "" turns managed Claude hooks off.
func ReplaceClaudeManagedForTests(path string) (restore func()) {
	previous := claudeManagedDropInPath
	claudeManagedDropInPath = func() string { return path }
	return func() { claudeManagedDropInPath = previous }
}

// claudeSubcommands are the hook subcommands Beacon's Claude Code hooks run.
func claudeSubcommands() []string {
	const prefix = "beacon-hooks"
	seen := map[string]bool{}
	var subcommands []string
	for _, groups := range claudeHookGroups(prefix) {
		for _, group := range groups {
			for _, hook := range group.Hooks {
				sub := strings.TrimSpace(strings.TrimPrefix(hook.Command, prefix))
				if !seen[sub] {
					seen[sub] = true
					subcommands = append(subcommands, sub)
				}
			}
		}
	}
	return subcommands
}

// activeClaudeManagedHooks reports whether Claude Code's managed drop-in runs every Beacon Claude
// Code hook with a hooks binary that is there to run. Entries naming a binary that is gone record
// nothing, so they do not stand in for a person's own copy.
func activeClaudeManagedHooks() (ClaudeStatus, bool) {
	path := claudeManagedDropInPath()
	if path == "" {
		return ClaudeStatus{}, false
	}
	text, exists, err := systemfile.Read(path)
	if err != nil || !exists {
		return ClaudeStatus{}, false
	}
	settings, err := parseSettingsHooks([]byte(text))
	if err != nil {
		return ClaudeStatus{}, false
	}
	binary, logPath := "", ""
	for _, sub := range claudeSubcommands() {
		found := false
		for _, groups := range settings.hooks {
			for _, group := range groups {
				for _, hook := range group.Hooks {
					if !hookcmd.Runs(hook.Command, "claude", sub) {
						continue
					}
					program := hookcmd.Executable(hook.Command)
					if info, err := os.Stat(program); err == nil && info.Mode().IsRegular() {
						found, binary, logPath = true, program, hookcmd.FlagValue(hook.Command, "--log")
					}
				}
			}
		}
		if !found {
			return ClaudeStatus{}, false
		}
	}
	return ClaudeStatus{
		Installed:    true,
		Managed:      true,
		BinaryPath:   binary,
		SettingsPath: path,
		LogPath:      logPath,
		Message:      "Claude Code managed hooks are installed for every account",
	}, true
}

// managedClaudeHooksCover reports whether the machine's managed Claude Code hooks stand in for a
// user-level install with these options: they are active and write to the log this install's hooks
// would write to. A user-mode endpoint beside a system one keeps its own hooks, writing to its own log.
func managedClaudeHooksCover(opts ClaudeOptions) (ClaudeStatus, bool) {
	if opts.Level == LevelProject {
		return ClaudeStatus{}, false
	}
	logPath := opts.LogPath
	if logPath == "" {
		logPath = defaultLogPath(opts.UserMode)
	}
	managed, ok := activeClaudeManagedHooks()
	if !ok || !sameHookPath(managed.LogPath, logPath) {
		return ClaudeStatus{}, false
	}
	return managed, true
}

// ClaudeManagedHooksCover reports whether the machine's managed Claude Code hooks are active and write
// to logPath, so a person's own copy writing there is recorded twice and should go.
func ClaudeManagedHooksCover(logPath string) bool {
	_, ok := managedClaudeHooksCover(ClaudeOptions{Level: LevelUser, LogPath: logPath})
	return ok
}

func removeUserClaudeHooksUnderManaged(opts ClaudeOptions, managed ClaudeStatus) (ClaudeStatus, error) {
	userPath, err := claudeSettingsPath(opts.Level)
	if err != nil {
		return ClaudeStatus{}, err
	}
	removed, err := removeClaudeEndpointHooks(userPath)
	if err != nil {
		return ClaudeStatus{}, fmt.Errorf("remove Beacon's Claude Code hooks from %s, which %s already runs: %w", userPath, managed.SettingsPath, err)
	}
	managed.Message = fmt.Sprintf("Claude Code runs Beacon's hooks from the machine's managed %s, for every account", managed.SettingsPath)
	if removed {
		managed.Message += fmt.Sprintf("; removed Beacon's copy from %s", userPath)
	}
	return managed, nil
}

// ClaudeUserHooksWriteTo reports whether the Claude Code settings file at path has Beacon hooks that
// write to logPath: a person's own copy that the managed one, writing there too, replaces. It only
// reads the file, through userfile, so root may ask it of any account's home: a link out of the
// home, a FIFO or a file another account owns reads as no hooks.
func ClaudeUserHooksWriteTo(path, logPath string) bool {
	if info, err := userfile.Lstat(path); err != nil || !info.Mode().IsRegular() {
		return false
	}
	data, err := userfile.ReadFileLimit(path, maxHookConfigBytes)
	if err != nil {
		return false
	}
	settings, err := parseSettingsHooks(data)
	if err != nil {
		return false
	}
	for _, groups := range settings.hooks {
		for _, group := range groups {
			for _, hook := range group.Hooks {
				if isSettingsEndpointHookCommand(hook.Command, "claude") && sameHookPath(hookcmd.FlagValue(hook.Command, "--log"), logPath) {
					return true
				}
			}
		}
	}
	return false
}
