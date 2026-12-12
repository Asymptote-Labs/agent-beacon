package hooks

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/hookcmd"
)

// Snowflake Cortex Code hooks, as the 1.2.58 CLI loads them.
//
// Cortex Code reads hooks in Claude Code's shape from three places at user scope: its own
// `hooks.json` (in CORTEX_HOME, else `$SNOWFLAKE_HOME/cortex`, else `~/.snowflake/cortex`),
// `~/.cortex/settings.json` and `~/.claude/settings.json`. Beacon writes the first, which is the
// file Cortex Code documents for hooks and the one nothing else shares; the hooks binary reads the
// same file to tell whether Beacon's Claude Code hooks, which Cortex Code also runs, are recording
// an event a second time.
//
// At project scope Beacon writes `.cortex/settings.json` under the working directory, Cortex
// Code's own project file (`.claude/settings.json` there is Claude Code's). Cortex Code loads the
// project files only for a folder the person has trusted, and only when `settingSources` allows
// "project": an interactive session leaves it unset, which allows every source, while a
// `--input-format stream-json` (SDK) session defaults to ["user"]. So a project install reports
// that caveat rather than plain success; see cortexProjectTrustMessage.
const (
	cortexPlatform = "cortex"

	cortexHomeEnv      = "CORTEX_HOME"
	cortexSnowflakeEnv = "SNOWFLAKE_HOME"
	cortexHooksFile    = "hooks.json"
)

// Cortex Code hook timeouts are seconds, as in Claude Code; its own default is sixty.
const (
	cortexPromptSubmitTimeoutSeconds = 30
	cortexToolTimeoutSeconds         = 10
	cortexStopTimeoutSeconds         = 45
)

// cortexHookTimeouts gives each registered subcommand a timeout. Events with none inherit Cortex
// Code's sixty seconds, which is more than any of them needs.
var cortexHookTimeouts = map[string]float64{
	"prompt-submit": cortexPromptSubmitTimeoutSeconds,
	"pre-tool":      cortexToolTimeoutSeconds,
	"post-tool":     cortexToolTimeoutSeconds,
	"stop":          cortexStopTimeoutSeconds,
}

type CortexOptions struct {
	Level    Level
	LogPath  string
	UserMode bool
}

type CortexStatus struct {
	Installed  bool   `json:"installed"`
	BinaryPath string `json:"binary_path,omitempty"`
	HooksPath  string `json:"hooks_path,omitempty"`
	Message    string `json:"message,omitempty"`
}

var cortexRuntime = hookRuntime{
	displayName: "Cortex Code",
	configPath:  CortexHooksPath,
	install:     installCortexHooks,
	uninstall:   removeCortexHooks,
	isInstalled: isCortexInstalledAt,
}

func InstallCortex(opts CortexOptions) (CortexStatus, error) {
	status, err := installRuntimeHooks(cortexRuntime, RuntimeOptions(opts))
	if err != nil {
		return CortexStatus{}, err
	}
	return cortexProjectTrustMessage(cortexStatusFromRuntime(status), opts.Level), nil
}

func UninstallCortex(opts CortexOptions) (CortexStatus, error) {
	status, err := uninstallRuntimeHooks(cortexRuntime, RuntimeOptions(opts))
	if err != nil {
		return CortexStatus{}, err
	}
	return cortexStatusFromRuntime(status), nil
}

func CortexHookStatus(opts CortexOptions) CortexStatus {
	return cortexProjectTrustMessage(cortexStatusFromRuntime(runtimeHookStatus(cortexRuntime, RuntimeOptions(opts))), opts.Level)
}

func IsCortexInstalled(opts CortexOptions) bool {
	return isRuntimeInstalled(cortexRuntime, RuntimeOptions(opts))
}

func cortexStatusFromRuntime(status runtimeStatus) CortexStatus {
	return CortexStatus{
		Installed:  status.Installed,
		BinaryPath: status.BinaryPath,
		HooksPath:  status.ConfigPath,
		Message:    status.Message,
	}
}

// installCortexHooks merges Beacon's hooks into Cortex Code's hooks.json.
//
// The shared settings merge keeps every key and hook Beacon did not write, replaces Beacon's own
// entries on a re-install, and refuses a file that does not parse rather than overwrite it.
//
// One group per event in hookcmd.CortexEvents, with no matcher, so every tool is selected (Cortex
// Code reads an empty matcher as "all"). The hooks binary relies on both: it trusts a Beacon entry
// for a subcommand only under that subcommand's event and with no narrowing matcher.
//
// Not registered, on purpose:
//   - PermissionRequest. It fires before the user is asked and carries no decision, and
//     registering any hook for it turns off Cortex Code's automatic deny in headless runs, so
//     installing telemetry would loosen what a non-interactive session may do.
//   - Notification and Setup, which carry nothing Beacon records.
func installCortexHooks(path, binaryPath, logPath, configPath string) error {
	prefix := cortexCommandPrefix(binaryPath, logPath, configPath)
	endpointHooks := make(map[string]settingsHookGroup, len(hookcmd.CortexEvents))
	for subcommand, event := range hookcmd.CortexEvents {
		endpointHooks[event] = settingsHookGroup{Hooks: []settingsHookRef{{
			Type:    "command",
			Command: cortexHookCommand(prefix, subcommand),
			Timeout: cortexHookTimeouts[subcommand],
		}}}
	}
	return unreadableConfigError("Cortex Code", path, installSettingsEndpointHooks(path, cortexPlatform, endpointHooks))
}

// removeCortexHooks, like installCortexHooks, marks a hooks.json that does not parse as an
// UnreadableConfigError: named with --harness cortex it is still an error, but an --all sweep
// skips Cortex Code with a warning instead of leaving every runtime after it untouched.
func removeCortexHooks(path string) (bool, error) {
	removed, err := removeSettingsEndpointHooks(path, cortexPlatform)
	return removed, unreadableConfigError("Cortex Code", path, err)
}

// cortexHookCommand is the whole command for one subcommand. On Windows it ends by passing the
// hook's exit code on: `powershell.exe -Command` reports a native program's failure as exit code
// 1 whatever the program returned, and Cortex Code blocks only on 2, so without `exit
// $LASTEXITCODE` a policy deny would be logged as a hook failure and the tool call would run.
func cortexHookCommand(prefix, subcommand string) string {
	if runtime.GOOS == "windows" {
		return powershellHookCommand(prefix, subcommand)
	}
	return prefix + " " + subcommand
}

// powershellHookCommand is the Windows half of cortexHookCommand, separate so it can be tested on
// every platform. hookcmd.Fields stops at the `;`, so the subcommand is still the command's last
// field for repair, uninstall and the hooks binary's duplicate check.
func powershellHookCommand(prefix, subcommand string) string {
	return prefix + " " + subcommand + "; exit $LASTEXITCODE"
}

func isCortexInstalledAt(path string) bool {
	return isSettingsEndpointInstalledAt(path, cortexPlatform)
}

// cortexCommandPrefix builds the command Cortex Code will run, quoted for the shell it runs it
// with: `$SHELL -c` on macOS and Linux, and `powershell.exe -NoProfile -Command` on Windows.
//
// PowerShell reads a quoted string in command position as a value to print, not a program to run,
// and Cortex Code passes a command that starts with a quote to it unchanged. So the Windows form
// starts with the call operator, `& 'C:\...\beacon-hooks.exe' ...`, which runs the quoted path.
func cortexCommandPrefix(binaryPath, logPath, configPath string) string {
	if runtime.GOOS == "windows" {
		return powershellCommandPrefix(cortexPlatform, binaryPath, logPath, configPath)
	}
	return endpointCommandPrefix(cortexPlatform, binaryPath, logPath, configPath)
}

// powershellCommandPrefix is the PowerShell half of cortexCommandPrefix, separate so it can be
// tested on every platform.
func powershellCommandPrefix(platform, binaryPath, logPath, configPath string) string {
	args := []string{"&", powershellQuote(binaryPath), "--platform", platform}
	if logPath != "" {
		args = append(args, "--log", powershellQuote(logPath))
	}
	if configPath != "" {
		args = append(args, "--config", powershellQuote(configPath))
	}
	return strings.Join(args, " ")
}

// powershellQuote single-quotes a value for PowerShell. Single quotes are literal there -- no `$`
// expansion, no backtick escapes -- and a single quote inside one is written twice.
func powershellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "''") + "'"
}

// CortexHooksPath returns the file Beacon writes hooks into for an install level: hooks.json in
// Cortex Code's user directory, or `.cortex/settings.json` under the working directory.
//
// Exported because discovery and inventory report on the same file and must not rebuild the path.
func CortexHooksPath(level Level) (string, error) {
	switch level {
	case "", LevelUser:
		home, err := os.UserHomeDir()
		if err != nil && os.Getenv(cortexHomeEnv) == "" && os.Getenv(cortexSnowflakeEnv) == "" {
			return "", err
		}
		return filepath.Join(CortexHomeDirForHome(home), cortexHooksFile), nil
	case LevelProject:
		cwd, err := os.Getwd()
		if err != nil {
			return "", err
		}
		return filepath.Join(cwd, ".cortex", "settings.json"), nil
	default:
		return "", fmt.Errorf("unknown hook level %q", level)
	}
}

// cortexProjectTrustMessage says that a project-level install runs only in a trusted folder, so
// an install into one Cortex Code has not trusted does not read as collecting.
func cortexProjectTrustMessage(status CortexStatus, level Level) CortexStatus {
	if level == LevelProject && status.Message != "" && !strings.Contains(status.Message, "trusted") {
		status.Message += "; Cortex Code runs project hooks only in a folder you have trusted"
	}
	return status
}

// CortexHomeDirForHome resolves the directory that holds Cortex Code's hooks.json for a home
// directory: CORTEX_HOME, else `cortex` under SNOWFLAKE_HOME, else `~/.snowflake/cortex`. It
// matches cortexHooksPath in the hooks binary, which reads the same file.
func CortexHomeDirForHome(home string) string {
	if dir := strings.TrimSpace(os.Getenv(cortexHomeEnv)); dir != "" {
		if abs, err := filepath.Abs(dir); err == nil {
			return abs
		}
		return dir
	}
	base := strings.TrimSpace(os.Getenv(cortexSnowflakeEnv))
	if base == "" {
		base = filepath.Join(home, ".snowflake")
	}
	return filepath.Join(base, "cortex")
}
