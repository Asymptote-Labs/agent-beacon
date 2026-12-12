package hooks

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// JetBrains Junie CLI hook installer.
//
// Junie reads hooks from the `hooks` object of its user config, `$JUNIE_HOME/config.json`
// (`~/.junie/config.json` by default), in Claude Code's shape: event name -> list of
// `{matcher, hooks: [{type, command, timeout}]}`. So the shared settings writer does the work --
// it keeps every other key in the file and every hook entry that is not Beacon's, byte for byte,
// including the Junie-only `async`, `strictJsonOutput` and `blockOnError` fields it has no struct
// fields for. Junie reloads the file when it changes, so a running session picks the hooks up.
//
// User scope only. Junie ignores the `hooks` of a project's `.junie/config.json` as untrusted and
// reports them as a configuration warning, so a project-scoped install would write hooks that
// never run.
//
// What is registered, and what deliberately is not:
//
//   - SessionStart, UserPromptSubmit, PreToolUse, PostToolUse, Stop and SessionEnd, each bound to
//     the beacon-hooks subcommand of the same meaning, with no matcher so every tool is seen.
//   - Not PermissionRequest. On Junie a PermissionRequest hook that exits 0 without a decision
//     *approves* the action and skips the dialog, so registering one would switch off every
//     permission prompt on the machine. TestJunieNeverRegistersPermissionRequest pins this.
//   - Not ModelResolve, which selects a model and requires JSON on stdout, and not StopFailure,
//     which beacon-hooks has no subcommand for.
//
// The command runs through `sh -c` on macOS and Linux and `cmd /c` on Windows, so it is quoted for
// that shell, as Kimi Code's is.

const (
	junieEnvHome     = "JUNIE_HOME"
	junieHomeDirName = ".junie"
	junieConfigName  = "config.json"

	// Junie's own defaults are 10 seconds for the pre-tool and prompt hooks and 2 for SessionEnd.
	// Beacon's hooks append one line to a local log and normally finish in milliseconds, but the
	// pre-tool hook also consults the optional policy provider, and a session's last event is the
	// one most worth not losing to a cold start. SessionEnd's total budget is capped by Junie at
	// 10 seconds across every hook, so its timeout stays well inside that.
	junieTimeoutSeconds           = 30
	junieSessionEndTimeoutSeconds = 5
)

type JunieOptions struct {
	Level    Level
	LogPath  string
	UserMode bool
}

type JunieStatus struct {
	Installed  bool   `json:"installed"`
	BinaryPath string `json:"binary_path,omitempty"`
	ConfigPath string `json:"config_path,omitempty"`
	Message    string `json:"message,omitempty"`
}

var junieRuntime = hookRuntime{
	displayName: "Junie CLI",
	configPath:  junieConfigPath,
	install:     installJunieHooks,
	uninstall:   removeJunieHooks,
	isInstalled: isJunieInstalledAt,
}

func InstallJunie(opts JunieOptions) (JunieStatus, error) {
	status, err := installRuntimeHooks(junieRuntime, RuntimeOptions(opts))
	if err != nil {
		return JunieStatus{}, err
	}
	return junieStatusFromRuntime(status), nil
}

func UninstallJunie(opts JunieOptions) (JunieStatus, error) {
	status, err := uninstallRuntimeHooks(junieRuntime, RuntimeOptions(opts))
	if err != nil {
		return JunieStatus{}, err
	}
	return junieStatusFromRuntime(status), nil
}

func JunieHookStatus(opts JunieOptions) JunieStatus {
	return junieStatusFromRuntime(runtimeHookStatus(junieRuntime, RuntimeOptions(opts)))
}

func IsJunieInstalled(opts JunieOptions) bool {
	return isRuntimeInstalled(junieRuntime, RuntimeOptions(opts))
}

func junieStatusFromRuntime(status runtimeStatus) JunieStatus {
	return JunieStatus{
		Installed:  status.Installed,
		BinaryPath: status.BinaryPath,
		ConfigPath: status.ConfigPath,
		Message:    status.Message,
	}
}

// junieEndpointHooks is the hooks object Beacon merges into Junie's config.
func junieEndpointHooks(binaryPath, logPath, configPath string) map[string]settingsHookGroup {
	prefix := cmdExeCommandPrefix("junie", binaryPath, logPath, configPath)
	hook := func(subcommand string, timeout float64) settingsHookGroup {
		return settingsHookGroup{Hooks: []settingsHookRef{{Type: "command", Command: prefix + " " + subcommand, Timeout: timeout}}}
	}
	return map[string]settingsHookGroup{
		"SessionStart":     hook("session-start", junieTimeoutSeconds),
		"UserPromptSubmit": hook("prompt-submit", junieTimeoutSeconds),
		"PreToolUse":       hook("pre-tool", junieTimeoutSeconds),
		"PostToolUse":      hook("post-tool", junieTimeoutSeconds),
		"Stop":             hook("stop", junieTimeoutSeconds),
		"SessionEnd":       hook("session-end", junieSessionEndTimeoutSeconds),
	}
}

func installJunieHooks(path, binaryPath, logPath, configPath string) error {
	return unreadableConfigError("Junie CLI", path, installSettingsEndpointHooks(path, "junie", junieEndpointHooks(binaryPath, logPath, configPath)))
}

func removeJunieHooks(path string) (bool, error) {
	removed, err := removeSettingsEndpointHooks(path, "junie")
	return removed, unreadableConfigError("Junie CLI", path, err)
}

// UnreadableConfigError is returned when a runtime's own config file is not JSON Beacon can
// parse, so it was left untouched. Like DshBridgeUnavailableError it is a property of the machine
// rather than a failed write: named explicitly it is an error, and a --all sweep skips the runtime
// with a warning instead of aborting every target after it.
type UnreadableConfigError struct {
	Runtime string
	Path    string
	Err     error
}

func (e *UnreadableConfigError) Error() string {
	return fmt.Sprintf("%s config %s could not be parsed and was left unchanged: %v", e.Runtime, e.Path, e.Err)
}

func (e *UnreadableConfigError) Unwrap() error { return e.Err }

// unreadableConfigError marks a JSON decoding failure of a runtime's config as an
// UnreadableConfigError and passes every other error through.
func unreadableConfigError(runtime, path string, err error) error {
	var syntax *json.SyntaxError
	var typeErr *json.UnmarshalTypeError
	if errors.As(err, &syntax) || errors.As(err, &typeErr) {
		return &UnreadableConfigError{Runtime: runtime, Path: path, Err: err}
	}
	return err
}

func isJunieInstalledAt(path string) bool {
	return isSettingsEndpointInstalledAt(path, "junie")
}

// JunieConfigPath is the config file Beacon writes Junie's hooks into. Exported so discovery and
// inventory report on the file the installer writes rather than rebuilding the path.
func JunieConfigPath(level Level) (string, error) {
	return junieConfigPath(level)
}

func junieConfigPath(level Level) (string, error) {
	dir, err := junieHomeDir(level)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, junieConfigName), nil
}

// JunieHomeDirForHome resolves Junie's data directory for a given home, honoring JUNIE_HOME the
// way Junie does.
func JunieHomeDirForHome(home string) string {
	if base := strings.TrimSpace(os.Getenv(junieEnvHome)); base != "" {
		return base
	}
	return filepath.Join(home, junieHomeDirName)
}

// junieHomeDir resolves Junie's data directory for a scope. A project-scoped request is refused
// with its reason rather than quietly installed at user scope.
func junieHomeDir(level Level) (string, error) {
	switch level {
	case "", LevelUser:
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		return JunieHomeDirForHome(home), nil
	case LevelProject:
		return "", fmt.Errorf(
			"Junie ignores hooks in a project's .junie/config.json as untrusted, so a project-scoped " +
				"install would never run. Install at user scope, which covers every project on this machine")
	default:
		return "", fmt.Errorf("unknown hook level %q", level)
	}
}
