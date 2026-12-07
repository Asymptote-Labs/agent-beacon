package hooks

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/homepath"
)

// Augment Auggie CLI hook installer.
//
// Auggie (@augmentcode/auggie 1.x) reads hooks from the `hooks` object of its settings files, in
// Claude Code's nested shape: event name -> list of `{matcher, hooks: [{type, command, timeout}]}`.
// The shared settings writer does the work, so every other key in the file and every hook entry
// that is not Beacon's is kept byte for byte. What the 1.2.3 package's loader shows, and what this
// installer relies on:
//
//   - The user file is `settings.json` in Auggie's agent directory: `$AUGGIE_CODING_AGENT_DIR`, else
//     `$AUGMENT_CACHE_DIR`, else `~/.augment`. A workspace's `.augment/settings.json` is merged in
//     beside it with no trust prompt, so project scope is supported and runs.
//   - The native events are SessionStart, PromptSubmit (not UserPromptSubmit), PreToolUse,
//     PostToolUse, Stop, SessionEnd and Notification. Notification is not registered: it carries
//     nothing Beacon records.
//   - In the nested shape a timeout is in milliseconds; only a flat `{command, timeout}` entry
//     counts seconds. A nested entry with `"timeout": 30` would be killed after 30 ms, so the
//     constants below are milliseconds. Auggie's default is 60 seconds.
//   - `includeMCPMetadata: true` on an entry adds `mcp_metadata` (the MCP server and tool names) to
//     its PreToolUse and PostToolUse payloads; without it an MCP tool arrives only as
//     `<tool>_<server>`, which cannot be split reliably. `includeConversationData`, which would add
//     the final reply and the whole conversation, is not set.
//   - The command is run with `shell: true`, so through `sh -c` on macOS and Linux and `cmd.exe` on
//     Windows, and is quoted for that shell as Kimi Code's and Junie's are.

const (
	auggieEnvAgentDir    = "AUGGIE_CODING_AGENT_DIR"
	auggieEnvCacheDir    = "AUGMENT_CACHE_DIR"
	auggieHomeDirName    = ".augment"
	auggieSettingsName   = "settings.json"
	auggieTimeoutMillis  = 30000
	auggieSessionEndMs   = 5000
	auggieHookPlatformID = "auggie"
)

type AuggieOptions struct {
	Level    Level
	LogPath  string
	UserMode bool
}

type AuggieStatus struct {
	Installed    bool   `json:"installed"`
	BinaryPath   string `json:"binary_path,omitempty"`
	SettingsPath string `json:"settings_path,omitempty"`
	Message      string `json:"message,omitempty"`
}

var auggieRuntime = hookRuntime{
	displayName: "Auggie CLI",
	configPath:  auggieSettingsPath,
	install:     installAuggieHooks,
	uninstall:   removeAuggieHooks,
	isInstalled: isAuggieInstalledAt,
}

func InstallAuggie(opts AuggieOptions) (AuggieStatus, error) {
	status, err := installRuntimeHooks(auggieRuntime, RuntimeOptions(opts))
	if err != nil {
		return AuggieStatus{}, err
	}
	return auggieStatusFromRuntime(status), nil
}

func UninstallAuggie(opts AuggieOptions) (AuggieStatus, error) {
	status, err := uninstallRuntimeHooks(auggieRuntime, RuntimeOptions(opts))
	if err != nil {
		return AuggieStatus{}, err
	}
	return auggieStatusFromRuntime(status), nil
}

func AuggieHookStatus(opts AuggieOptions) AuggieStatus {
	return auggieStatusFromRuntime(runtimeHookStatus(auggieRuntime, RuntimeOptions(opts)))
}

func IsAuggieInstalled(opts AuggieOptions) bool {
	return isRuntimeInstalled(auggieRuntime, RuntimeOptions(opts))
}

func auggieStatusFromRuntime(status runtimeStatus) AuggieStatus {
	return AuggieStatus{
		Installed:    status.Installed,
		BinaryPath:   status.BinaryPath,
		SettingsPath: status.ConfigPath,
		Message:      status.Message,
	}
}

// auggieEndpointHooks is the hooks object Beacon merges into Auggie's settings.
func auggieEndpointHooks(binaryPath, logPath, configPath string) map[string]settingsHookGroup {
	prefix := cmdExeCommandPrefix(auggieHookPlatformID, binaryPath, logPath, configPath)
	hook := func(subcommand string, timeoutMillis float64, mcpMetadata bool) settingsHookGroup {
		return settingsHookGroup{Hooks: []settingsHookRef{{
			Type:               "command",
			Command:            prefix + " " + subcommand,
			Timeout:            timeoutMillis,
			IncludeMCPMetadata: lenientBool(mcpMetadata),
		}}}
	}
	return map[string]settingsHookGroup{
		"SessionStart": hook("session-start", auggieTimeoutMillis, false),
		"PromptSubmit": hook("prompt-submit", auggieTimeoutMillis, false),
		"PreToolUse":   hook("pre-tool", auggieTimeoutMillis, true),
		"PostToolUse":  hook("post-tool", auggieTimeoutMillis, true),
		"Stop":         hook("stop", auggieTimeoutMillis, false),
		"SessionEnd":   hook("session-end", auggieSessionEndMs, false),
	}
}

func installAuggieHooks(path, binaryPath, logPath, configPath string) error {
	return unreadableConfigError("Auggie CLI", path, installSettingsEndpointHooks(path, auggieHookPlatformID, auggieEndpointHooks(binaryPath, logPath, configPath)))
}

func removeAuggieHooks(path string) (bool, error) {
	removed, err := removeSettingsEndpointHooks(path, auggieHookPlatformID)
	return removed, unreadableConfigError("Auggie CLI", path, err)
}

func isAuggieInstalledAt(path string) bool {
	return isSettingsEndpointInstalledAt(path, auggieHookPlatformID)
}

// AuggieSettingsPath is the settings file Beacon writes Auggie's hooks into. Exported so discovery
// and inventory report on the file the installer writes rather than rebuilding the path.
func AuggieSettingsPath(level Level) (string, error) {
	return auggieSettingsPath(level)
}

func auggieSettingsPath(level Level) (string, error) {
	switch level {
	case "", LevelUser:
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		return filepath.Join(AuggieAgentDirForHome(home), auggieSettingsName), nil
	case LevelProject:
		cwd, err := os.Getwd()
		if err != nil {
			return "", err
		}
		return filepath.Join(cwd, auggieHomeDirName, auggieSettingsName), nil
	default:
		return "", fmt.Errorf("unknown hook level %q", level)
	}
}

// AuggieAgentDirForHome resolves Auggie's agent directory for a given home the way Auggie does:
// AUGGIE_CODING_AGENT_DIR, then AUGMENT_CACHE_DIR, then ~/.augment, with a leading `~` expanded.
func AuggieAgentDirForHome(home string) string {
	for _, name := range []string{auggieEnvAgentDir, auggieEnvCacheDir} {
		if dir := strings.TrimSpace(os.Getenv(name)); dir != "" {
			return auggieExpandHome(dir, home)
		}
	}
	return filepath.Join(home, auggieHomeDirName)
}

// auggieExpandHome expands `~`, `~/` and `~\` through the shared homepath rule, so the installer,
// discovery and the inventory job resolve an override to the same directory on every OS. With no
// home to expand against, the path is kept as written.
func auggieExpandHome(path, home string) string {
	expanded, err := homepath.ExpandTilde(path, home)
	if err != nil {
		return path
	}
	return expanded
}
