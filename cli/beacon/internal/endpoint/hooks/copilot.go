package hooks

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/copilotsession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/embedded"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/userfile"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/hookcmd"
)

type CopilotOptions struct {
	Level    Level
	LogPath  string
	UserMode bool
}

type CopilotStatus struct {
	Installed bool `json:"installed"`
	// Managed is true when HooksPath is Copilot CLI's machine-wide policy.d drop-in
	// (InstallCopilotManaged), which Copilot CLI runs for every account and users cannot disable.
	Managed bool `json:"managed,omitempty"`
	// UserInstalled is true when the current account also has its own per-user
	// ~/.copilot/hooks/beacon-copilot.json file (distinguishing real Copilot users from accounts
	// covered only by the machine-wide policy.d drop-in during per-person repair sweeps).
	UserInstalled bool   `json:"user_installed,omitempty"`
	BinaryPath    string `json:"binary_path,omitempty"`
	HooksPath     string `json:"hooks_path,omitempty"`
	// LogPath is the log the managed policy hooks write to.
	LogPath string `json:"log_path,omitempty"`
	Message string `json:"message,omitempty"`
}

type copilotHookRef struct {
	Type       string `json:"type"`
	Command    string `json:"command,omitempty"`
	Bash       string `json:"bash,omitempty"`
	PowerShell string `json:"powershell,omitempty"`
	Windows    string `json:"windows,omitempty"`
	Matcher    string `json:"matcher,omitempty"`
	TimeoutSec int    `json:"timeoutSec,omitempty"`
}

type copilotHooksFile struct {
	Version int                         `json:"version"`
	Hooks   map[string][]copilotHookRef `json:"hooks"`
}

// Extension points for a build of Beacon that compiles in hook subcommands of its own (see
// version.Edition). Both are nil in this build, which installs exactly the hooks listed in
// copilotEndpointHooksWithPrefix.
var (
	// copilotExtraHooks returns further hook entries to install for GitHub Copilot CLI, keyed by
	// event, given the command prefix Beacon's own hooks use. Their commands carry that prefix,
	// so repair, status and uninstall treat them as Beacon's hooks. Every event the map names is
	// stripped of Beacon's entries like the events Beacon installs, then gets Beacon's own entry,
	// if it has one, followed by these. An event named with no entries is stripped and left with
	// only the user's.
	copilotExtraHooks func(prefix string) map[string][]copilotHookRef

	// copilotHooksChanged runs after Beacon has written its hooks into a Copilot hooks file
	// (installed true) or taken them out (installed false), as whoever ran the install.
	copilotHooksChanged func(hooksPath string, installed bool) error
)

var copilotRuntime = hookRuntime{
	displayName: "GitHub Copilot CLI",
	configPath:  copilotHooksPath,
	install:     installCopilotHooks,
	uninstall:   removeCopilotEndpointHooks,
	isInstalled: isCopilotInstalledAt,
}

func InstallCopilot(opts CopilotOptions) (CopilotStatus, error) {
	if managed, ok := managedCopilotHooksCover(opts); ok {
		// Only remove ~/.copilot/hooks/beacon-copilot.json when ~/.copilot/hooks/beacon.json
		// (VS Code target) already covers the same log. VS Code Copilot Chat also reads
		// beacon-copilot.json and does not load Copilot CLI's policy.d drop-in; falling through to
		// installRuntimeHooks keeps creating/refreshing beacon-copilot.json for VS Code while
		// beacon-hooks suppresses the duplicate under Copilot CLI (duplicateOfManagedCopilotHook).
		if vscodePath, err := vscodeHooksPath(opts.Level); err == nil && VSCodeUserHooksWriteTo(vscodePath, managed.LogPath) {
			return removeUserCopilotHooksUnderManaged(opts, managed)
		}
	}
	status, err := installRuntimeHooks(copilotRuntime, RuntimeOptions(opts))
	if err != nil {
		return CopilotStatus{}, err
	}
	return copilotStatusFromRuntime(status), nil
}

func removeUserCopilotHooksUnderManaged(opts CopilotOptions, managed CopilotStatus) (CopilotStatus, error) {
	userPath, err := copilotHooksPath(opts.Level)
	if err != nil {
		return CopilotStatus{}, err
	}
	managed.Message = fmt.Sprintf("GitHub Copilot CLI runs Beacon's hooks from the machine's managed %s, for every account", managed.HooksPath)
	removed, err := removeCopilotEndpointHooks(userPath)
	if err != nil {
		return CopilotStatus{}, fmt.Errorf("remove Beacon's Copilot CLI hooks from %s, which %s already runs: %w", userPath, managed.HooksPath, err)
	}
	if removed {
		managed.Message += fmt.Sprintf("; removed Beacon's copy from %s", userPath)
	}
	return managed, nil
}

// CopilotUserHookInstalled reports whether the current account has Beacon's per-user Copilot CLI
// hook file (~/.copilot/hooks/beacon-copilot.json), ignoring the machine-wide policy.d drop-in.
// Harness discovery uses this so a machine-wide managed policy file does not make accounts that
// never installed Copilot CLI appear to use it.
func CopilotUserHookInstalled() bool {
	return runtimeHookStatus(copilotRuntime, RuntimeOptions{Level: LevelUser}).Installed
}

// CopilotUserHooksBinaryStale reports whether the current account's ~/.copilot/hooks/beacon-copilot.json
// invokes a per-user hooks binary that is missing or does not match the current embedded binary
// (and is not already the managed system binary). OnlyMissing periodic refreshes use this so
// pre-upgrade per-user Copilot binaries that lack policy.d deduplication get updated.
func CopilotUserHooksBinaryStale(managedBinary string) bool {
	if !embedded.HasEmbeddedBinary() {
		return false
	}
	userPath, err := copilotHooksPath(LevelUser)
	if err != nil {
		return false
	}
	hooksFile, err := readCopilotHooks(userPath)
	if err != nil {
		return false
	}
	userBinary, err := endpointHookBinaryPath(true)
	if err != nil {
		return true
	}
	want := embedded.HooksBinary()
	checkedUserBin := false
	for _, refs := range hooksFile.Hooks {
		for _, ref := range refs {
			for _, cmd := range []string{ref.Command, ref.Bash, ref.PowerShell, ref.Windows} {
				if cmd == "" || !hookcmd.IsEndpointHook(cmd, "copilot") {
					continue
				}
				prog := hookcmd.Executable(cmd)
				if prog == "" {
					continue
				}
				if managedBinary != "" && sameHookPath(prog, managedBinary) {
					continue
				}
				// Never touch an arbitrary path taken from a user-writable hook file (e.g. a
				// Windows UNC share or named pipe): only inspect the exact per-user binary path
				// Beacon itself writes for this account, treating any other path as stale without
				// calling stat or open on it.
				if !sameHookPath(prog, userBinary) {
					return true
				}
				if checkedUserBin {
					continue
				}
				checkedUserBin = true
				if info, err := userfile.Lstat(userBinary); err != nil || !info.Mode().IsRegular() {
					return true
				}
				data, err := userfile.ReadFileLimit(userBinary, int64(len(want))+1)
				if err != nil || !bytes.Equal(data, want) {
					return true
				}
			}
		}
	}
	return false
}

func UninstallCopilot(opts CopilotOptions) (CopilotStatus, error) {
	status, err := uninstallRuntimeHooks(copilotRuntime, RuntimeOptions(opts))
	if err != nil {
		return CopilotStatus{}, err
	}
	return copilotStatusFromRuntime(status), nil
}

func CopilotHookStatus(opts CopilotOptions) CopilotStatus {
	userStatus := copilotStatusFromRuntime(runtimeHookStatus(copilotRuntime, RuntimeOptions(opts)))
	if managed, ok := managedCopilotHooksCover(opts); ok {
		managed.UserInstalled = userStatus.Installed
		return managed
	}
	userStatus.UserInstalled = userStatus.Installed
	return userStatus
}

func managedCopilotHooksCover(opts CopilotOptions) (CopilotStatus, bool) {
	if opts.Level == LevelProject {
		return CopilotStatus{}, false
	}
	logPath := opts.LogPath
	if logPath == "" {
		logPath = defaultLogPath(opts.UserMode)
	}
	managed, ok := activeCopilotManagedHooks()
	if !ok || !sameHookPath(managed.LogPath, logPath) {
		return CopilotStatus{}, false
	}
	return managed, true
}

func copilotStatusFromRuntime(status runtimeStatus) CopilotStatus {
	return CopilotStatus{
		Installed:  status.Installed,
		BinaryPath: status.BinaryPath,
		HooksPath:  status.ConfigPath,
		Message:    status.Message,
	}
}

// copilotHooksRunInPowerShell is whether GitHub Copilot CLI runs a hook command through
// PowerShell, as it does on Windows. A test may override it to exercise the Windows form on Unix
// or vice versa.
var copilotHooksRunInPowerShell = runtime.GOOS == "windows"

// copilotCommandPrefix builds the command GitHub Copilot CLI will run, quoted for the shell it
// runs it with: Bash on macOS and Linux, and PowerShell on Windows. PowerShell reads a quoted path
// in command position as a string to print rather than a program to run, so the Windows form starts
// with PowerShell's call operator: `& 'C:\...\beacon-hooks.exe' ...`.
func copilotCommandPrefix(binaryPath, logPath, configPath string) string {
	if copilotHooksRunInPowerShell {
		return powershellCommandPrefix("copilot", binaryPath, logPath, configPath)
	}
	return endpointCommandPrefix("copilot", binaryPath, logPath, configPath)
}

func isCopilotEndpointHookRef(ref copilotHookRef) bool {
	for _, cmd := range []string{ref.Command, ref.Bash, ref.PowerShell, ref.Windows} {
		if cmd != "" && hookcmd.IsEndpointHook(cmd, "copilot") {
			return true
		}
	}
	return false
}

func applyCopilotEndpointHooks(hooksFile *copilotHooksFile, binaryPath, logPath, configPath string) {
	applyCopilotEndpointHooksWithPrefix(hooksFile, copilotCommandPrefix(binaryPath, logPath, configPath))
}

func applyCopilotManagedEndpointHooks(hooksFile *copilotHooksFile, binaryPath, logPath, configPath string) {
	applyCopilotEndpointHooksWithPrefix(hooksFile, copilotCommandPrefix(binaryPath, logPath, configPath)+" --managed")
}

func applyCopilotEndpointHooksWithPrefix(hooksFile *copilotHooksFile, prefix string) {
	endpointHooks := copilotEndpointHooksWithPrefix(prefix)
	entries := make(map[string][]copilotHookRef, len(endpointHooks))
	for eventName, ref := range endpointHooks {
		entries[eventName] = []copilotHookRef{ref}
	}
	if copilotExtraHooks != nil {
		for eventName, refs := range copilotExtraHooks(prefix) {
			entries[eventName] = append(entries[eventName], refs...)
		}
	}
	for eventName, refs := range entries {
		for i := range refs {
			refs[i] = withCopilotShellCommand(refs[i])
		}
		existing := hooksFile.Hooks[eventName]
		merged := mergeCopilotEndpointHooks(existing, refs)
		if len(merged) == 0 {
			if len(existing) > 0 {
				delete(hooksFile.Hooks, eventName)
			}
			continue
		}
		hooksFile.Hooks[eventName] = merged
	}
}

// withCopilotShellCommand names the shell a hook's command runs in. GitHub Copilot CLI refuses a
// hook that names neither `bash` nor `powershell` ("Neither 'bash' nor 'powershell' specified in
// hook command configuration"; 1.0.129 does, and in the policy.d drop-in a refused hook blocks the
// call), so each entry carries the field for the shell Copilot runs it with on this platform. The
// command stays in `command` too, for VS Code, which reads the same hook files and runs `command`.
func withCopilotShellCommand(ref copilotHookRef) copilotHookRef {
	if ref.Command == "" || ref.Bash != "" || ref.PowerShell != "" {
		return ref
	}
	if copilotHooksRunInPowerShell {
		ref.PowerShell = ref.Command
	} else {
		ref.Bash = ref.Command
	}
	return ref
}

func copilotEndpointHooksWithPrefix(prefix string) map[string]copilotHookRef {
	return map[string]copilotHookRef{
		"SessionStart":       {Type: "command", Command: prefix + " session-start"},
		"SessionEnd":         {Type: "command", Command: prefix + " session-end"},
		"UserPromptSubmit":   {Type: "command", Command: prefix + " prompt-submit", TimeoutSec: 30},
		"PreToolUse":         {Type: "command", Command: prefix + " pre-tool"},
		"PostToolUse":        {Type: "command", Command: prefix + " post-tool"},
		"PostToolUseFailure": {Type: "command", Command: prefix + " post-tool"},
		"SubagentStart":      {Type: "command", Command: prefix + " subagent-start"},
		"SubagentStop":       {Type: "command", Command: prefix + " subagent-stop"},
		"Stop":               {Type: "command", Command: prefix + " stop", TimeoutSec: 45},
	}
}

func installCopilotHooks(path, binaryPath, logPath, configPath string) error {
	hooksFile, err := readCopilotHooks(path)
	if err != nil {
		return err
	}
	if hooksFile.Version == 0 {
		hooksFile.Version = 1
	}
	applyCopilotEndpointHooks(&hooksFile, binaryPath, logPath, configPath)
	data, err := json.MarshalIndent(hooksFile, "", "  ")
	if err != nil {
		return err
	}
	if err := userfile.WriteFile(path, data, 0600); err != nil {
		return err
	}
	if copilotHooksChanged != nil {
		return copilotHooksChanged(path, true)
	}
	return nil
}

func readCopilotHooks(path string) (copilotHooksFile, error) {
	hooksFile := copilotHooksFile{Version: 1, Hooks: map[string][]copilotHookRef{}}
	data, err := userfile.ReadFile(path)
	if err == nil {
		if err := json.Unmarshal(data, &hooksFile); err != nil {
			return copilotHooksFile{}, err
		}
	} else if !os.IsNotExist(err) {
		return copilotHooksFile{}, err
	}
	if hooksFile.Version == 0 {
		hooksFile.Version = 1
	}
	if hooksFile.Hooks == nil {
		hooksFile.Hooks = map[string][]copilotHookRef{}
	}
	return hooksFile, nil
}

func mergeCopilotEndpointHooks(existing []copilotHookRef, refs []copilotHookRef) []copilotHookRef {
	out := make([]copilotHookRef, 0, len(existing)+len(refs))
	for _, item := range existing {
		if !isCopilotEndpointHookRef(item) {
			out = append(out, item)
		}
	}
	return append(out, refs...)
}

func removeCopilotEndpointHooks(path string) (bool, error) {
	removed, err := removeCopilotEndpointHooksFile(path)
	if err != nil {
		return removed, err
	}
	if copilotHooksChanged != nil {
		if err := copilotHooksChanged(path, false); err != nil {
			return removed, err
		}
	}
	return removed, nil
}

func removeCopilotEndpointHooksFile(path string) (bool, error) {
	hooksFile, err := readCopilotHooks(path)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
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
		return false, nil
	}
	if len(hooksFile.Hooks) == 0 {
		return true, userfile.Remove(path)
	}
	data, err := json.MarshalIndent(hooksFile, "", "  ")
	if err != nil {
		return false, err
	}
	return true, userfile.WriteFile(path, data, 0600)
}

func isCopilotInstalledAt(path string) bool {
	hooksFile, err := readCopilotHooks(path)
	if err != nil {
		return false
	}
	for _, refs := range hooksFile.Hooks {
		for _, ref := range refs {
			if isCopilotEndpointHookRef(ref) {
				return true
			}
		}
	}
	return false
}

func copilotHooksPath(level Level) (string, error) {
	switch level {
	case "", LevelUser:
		dir, err := copilotsession.DefaultCopilotDir()
		if err != nil {
			return "", err
		}
		return filepath.Join(dir, "hooks", "beacon-copilot.json"), nil
	case LevelProject:
		cwd, err := os.Getwd()
		if err != nil {
			return "", err
		}
		return filepath.Join(cwd, ".github", "hooks", "beacon-copilot.json"), nil
	default:
		return "", fmt.Errorf("unknown hook level %q", level)
	}
}
