package hooks

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/codexsession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/userfile"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/hookcmd"
)

type CodexOptions struct {
	Level    Level
	LogPath  string
	UserMode bool
}

type CodexStatus struct {
	Installed  bool   `json:"installed"`
	BinaryPath string `json:"binary_path,omitempty"`
	HooksPath  string `json:"hooks_path,omitempty"`
	Message    string `json:"message,omitempty"`
	// Managed is true when HooksPath is Codex's system hooks file (see InstallCodexManaged), which
	// Codex runs for every account without the review a person's own hooks.json gets.
	Managed bool `json:"managed,omitempty"`
	// LogPath is the log the managed hooks write to.
	LogPath string `json:"log_path,omitempty"`
}

var codexRuntime = hookRuntime{
	displayName: asymptoteobserve.HarnessDisplayName(asymptoteobserve.HarnessCodexCLI),
	configPath:  codexHooksPath,
	install:     installCodexHooks,
	uninstall:   removeCodexEndpointHooks,
	isInstalled: isCodexInstalledAt,
}

// InstallCodex writes Beacon's Codex hooks into a person's own or a project's hooks.json. When the
// machine's managed copy already runs them for the same endpoint (see InstallCodexManaged), a
// user-level install takes Beacon's entries out of the person's hooks.json instead: Codex runs both
// files and dedupes neither, and a copy there would ask the person to review it for nothing.
func InstallCodex(opts CodexOptions) (CodexStatus, error) {
	if managed, ok := managedCodexHooksCover(opts); ok {
		return removeUserCodexHooksUnderManaged(opts, managed)
	}
	status, err := installRuntimeHooks(codexRuntime, RuntimeOptions(opts))
	if err != nil {
		return CodexStatus{}, err
	}
	return codexStatusFromRuntime(status), nil
}

func removeUserCodexHooksUnderManaged(opts CodexOptions, managed CodexStatus) (CodexStatus, error) {
	userPath, err := codexHooksPath(opts.Level)
	if err != nil {
		return CodexStatus{}, err
	}
	removed, err := removeCodexEndpointHooks(userPath)
	if err != nil {
		return CodexStatus{}, fmt.Errorf("remove Beacon's Codex hooks from %s, which %s already runs: %w", userPath, managed.HooksPath, err)
	}
	managed.Message = fmt.Sprintf("Codex runs Beacon's hooks from the machine's managed %s, for every account", managed.HooksPath)
	if removed {
		managed.Message += fmt.Sprintf("; removed Beacon's copy from %s", userPath)
	}
	return managed, nil
}

func UninstallCodex(opts CodexOptions) (CodexStatus, error) {
	status, err := uninstallRuntimeHooks(codexRuntime, RuntimeOptions(opts))
	if err != nil {
		return CodexStatus{}, err
	}
	return codexStatusFromRuntime(status), nil
}

func CodexHookStatus(opts CodexOptions) CodexStatus {
	if managed, ok := managedCodexHooksCover(opts); ok {
		return managed
	}
	return codexStatusFromRuntime(runtimeHookStatus(codexRuntime, RuntimeOptions(opts)))
}

// IsCodexInstalled reports whether Beacon's Codex hooks run for this scope: from its hooks.json, or,
// at user level, from the machine's managed copy, which runs for every account.
func IsCodexInstalled(opts CodexOptions) bool {
	if opts.Level != LevelProject {
		if _, ok := activeCodexManagedHooks(); ok {
			return true
		}
	}
	return isRuntimeInstalled(codexRuntime, RuntimeOptions(opts))
}

// managedCodexHooksCover reports whether the machine's managed Codex hooks stand in for a
// user-level install with these options: they are active and write to the log this install's hooks
// would write to. A person's user-mode endpoint beside a system one keeps its own hooks, writing to
// its own log, and a system install with a log of its own choosing (--log-path) is covered just the
// same as one under Beacon's system directory.
func managedCodexHooksCover(opts CodexOptions) (CodexStatus, bool) {
	if opts.Level == LevelProject {
		return CodexStatus{}, false
	}
	logPath := opts.LogPath
	if logPath == "" {
		logPath = defaultLogPath(opts.UserMode)
	}
	managed, ok := activeCodexManagedHooks()
	if !ok || !sameHookPath(managed.LogPath, logPath) {
		return CodexStatus{}, false
	}
	return managed, true
}

// CodexUserHooksWriteTo reports whether the hooks file at path has Beacon Codex hooks that write to
// logPath: a person's own copy that the managed one, writing there too, replaces. It only reads the
// file, through userfile, so root may ask it of any account's home: a link out of the home, a FIFO
// or a file another account owns reads as no hooks.
func CodexUserHooksWriteTo(path, logPath string) bool {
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
	for subcommand, event := range hookcmd.CodexEvents {
		for _, group := range settings.hooks[event] {
			for _, hook := range group.Hooks {
				if hookcmd.Runs(hook.Command, "codex", subcommand) && sameHookPath(hookcmd.FlagValue(hook.Command, "--log"), logPath) {
					return true
				}
			}
		}
	}
	return false
}

// sameHookPath reports whether two log paths name the same file: both given and equal once
// cleaned, ignoring case on Windows.
func sameHookPath(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	a, b = filepath.Clean(a), filepath.Clean(b)
	if runtime.GOOS == "windows" {
		return strings.EqualFold(a, b)
	}
	return a == b
}

func codexStatusFromRuntime(status runtimeStatus) CodexStatus {
	return CodexStatus{
		Installed:  status.Installed,
		BinaryPath: status.BinaryPath,
		HooksPath:  status.ConfigPath,
		Message:    status.Message,
	}
}

// Extension points for a build of Beacon that compiles in hook subcommands of its own (see
// version.Edition). Both are nil in this build, which installs exactly the hooks listed in
// installCodexHooks.
var (
	// codexExtraHookGroups returns further hook groups to install for Codex, keyed by event,
	// given the command prefix Beacon's own hooks use; a group can carry a matcher. Their
	// commands carry that prefix, so repair, status and uninstall treat them as Beacon's hooks:
	// a reinstall removes every group Beacon wrote before writing the current ones, and an
	// uninstall removes them all.
	codexExtraHookGroups func(prefix string) map[string][]settingsHookGroup

	// codexHooksChanged runs after Beacon has written its hooks into a Codex hooks.json
	// (installed true) or taken them out (installed false), as whoever ran the install.
	codexHooksChanged func(hooksPath string, installed bool) error
)

func installCodexHooks(path, binaryPath, logPath, configPath string) error {
	if err := installSettingsEndpointHookGroups(path, "codex", codexHookGroups(binaryPath, logPath, configPath)); err != nil {
		return err
	}
	if codexHooksChanged != nil {
		return codexHooksChanged(path, true)
	}
	return nil
}

// codexHookGroups is Beacon's Codex hooks, by event, for a person's hooks.json or the managed one.
//
// Hooks supply only what Codex's OTLP export lacks: the OS-user session context, the turn's final
// reply, which Codex's Stop payload carries as last_assistant_message and no span or log does, and
// which thread a subagent's thread belongs to, with its final reply (SubagentStart, SubagentStop).
// A subagent's own calls are in the OTLP export under its thread id. Codex releases that do not know
// the subagent events ignore them (read in 0.114 to 0.180). The first two are dedicated commands rather than the generic ones, because OTLP already reports
// the session, prompts, tools and turn. Inventory used to ride SessionStart and
// UserPromptSubmit here; it is written by the scheduled inventory job now.
func codexHookGroups(binaryPath, logPath, configPath string) map[string][]settingsHookGroup {
	prefix := codexCommandPrefix(binaryPath, logPath, configPath)
	groups := make(map[string][]settingsHookGroup, len(hookcmd.CodexEvents))
	for subcommand, event := range hookcmd.CodexEvents {
		groups[event] = []settingsHookGroup{{Hooks: []settingsHookRef{
			{Type: "command", Command: prefix + " " + subcommand, Timeout: 10},
		}}}
	}
	if codexExtraHookGroups != nil {
		for event, extra := range codexExtraHookGroups(prefix) {
			groups[event] = append(groups[event], extra...)
		}
	}
	return groups
}

// codexHooksRunInPowerShell is whether Codex runs a hook command through PowerShell, as it does on
// Windows. A test of the POSIX form turns it off.
var codexHooksRunInPowerShell = runtime.GOOS == "windows"

// codexCommandPrefix builds the command Codex will run, quoted for the shell it runs it with. Codex
// hands a hook command to the session's shell: `$SHELL -c` on macOS and Linux, and on Windows
// `powershell.exe -NoProfile -Command`, its default and only detected shell there. PowerShell reads
// a quoted path in command position as a string to print, not a program to run, so the single-quoted
// POSIX form never started the hook on Windows; the Windows form starts with the call operator,
// `& 'C:\...\beacon-hooks.exe' ...`. Codex's own PowerShell wrapper passes the program's exit
// code on, so nothing follows the subcommand.
func codexCommandPrefix(binaryPath, logPath, configPath string) string {
	if codexHooksRunInPowerShell {
		return powershellCommandPrefix("codex", binaryPath, logPath, configPath)
	}
	return endpointCommandPrefix("codex", binaryPath, logPath, configPath)
}

func removeCodexEndpointHooks(path string) (bool, error) {
	removed, err := removeSettingsEndpointHooks(path, "codex")
	if err != nil {
		return removed, err
	}
	if codexHooksChanged != nil {
		if err := codexHooksChanged(path, false); err != nil {
			return removed, err
		}
	}
	return removed, nil
}

func isCodexInstalledAt(path string) bool {
	return isSettingsEndpointInstalledAt(path, "codex")
}

func codexHooksPath(level Level) (string, error) {
	switch level {
	case "", LevelUser:
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		dir, _, err := codexsession.InstallHomeDir(home)
		if err != nil {
			return "", err
		}
		return filepath.Join(dir, "hooks.json"), nil
	case LevelProject:
		cwd, err := os.Getwd()
		if err != nil {
			return "", err
		}
		return filepath.Join(cwd, ".codex", "hooks.json"), nil
	default:
		return "", fmt.Errorf("unknown hook level %q", level)
	}
}
