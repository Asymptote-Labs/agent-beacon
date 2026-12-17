package hooks

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/copilotsession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/userfile"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/hookcmd"
)

type CopilotOptions struct {
	Level    Level
	LogPath  string
	UserMode bool
}

type CopilotStatus struct {
	Installed  bool   `json:"installed"`
	BinaryPath string `json:"binary_path,omitempty"`
	HooksPath  string `json:"hooks_path,omitempty"`
	Message    string `json:"message,omitempty"`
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
// installCopilotHooks.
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
	status, err := installRuntimeHooks(copilotRuntime, RuntimeOptions(opts))
	if err != nil {
		return CopilotStatus{}, err
	}
	return copilotStatusFromRuntime(status), nil
}

func UninstallCopilot(opts CopilotOptions) (CopilotStatus, error) {
	status, err := uninstallRuntimeHooks(copilotRuntime, RuntimeOptions(opts))
	if err != nil {
		return CopilotStatus{}, err
	}
	return copilotStatusFromRuntime(status), nil
}

func CopilotHookStatus(opts CopilotOptions) CopilotStatus {
	return copilotStatusFromRuntime(runtimeHookStatus(copilotRuntime, RuntimeOptions(opts)))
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

func installCopilotHooks(path, binaryPath, logPath, configPath string) error {
	hooksFile, err := readCopilotHooks(path)
	if err != nil {
		return err
	}
	if hooksFile.Version == 0 {
		hooksFile.Version = 1
	}
	prefix := copilotCommandPrefix(binaryPath, logPath, configPath)
	endpointHooks := map[string]copilotHookRef{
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
