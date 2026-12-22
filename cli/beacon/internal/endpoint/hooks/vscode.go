package hooks

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/userfile"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/hookcmd"
)

type VSCodeOptions struct {
	Level    Level
	LogPath  string
	UserMode bool
}

type VSCodeStatus struct {
	Installed  bool   `json:"installed"`
	BinaryPath string `json:"binary_path,omitempty"`
	HooksPath  string `json:"hooks_path,omitempty"`
	Message    string `json:"message,omitempty"`
}

type vscodeHookRef struct {
	Type       string `json:"type"`
	Command    string `json:"command"`
	Matcher    string `json:"matcher,omitempty"`
	Timeout    int    `json:"timeout,omitempty"`
	TimeoutSec int    `json:"timeoutSec,omitempty"`
}

type vscodeHooksFile struct {
	Hooks map[string][]vscodeHookRef `json:"hooks"`
}

// Extension points for a build of Beacon that compiles in hook subcommands of its own (see
// version.Edition). Both are nil in this build, which installs exactly the hooks listed in
// installVSCodeHooks.
var (
	// vscodeExtraHooks returns further hook entries to install for VS Code Copilot, keyed by
	// event, given the command prefix Beacon's own hooks use. Their commands carry that prefix,
	// so repair, status and uninstall treat them as Beacon's hooks.
	vscodeExtraHooks func(prefix string) map[string][]vscodeHookRef

	// vscodeHooksChanged runs after Beacon has written its hooks into a VS Code hooks file
	// (installed true) or taken them out (installed false), as whoever ran the install.
	vscodeHooksChanged func(hooksPath string, installed bool) error
)

var vscodeRuntime = hookRuntime{
	displayName: "VS Code",
	configPath:  vscodeHooksPath,
	install:     installVSCodeHooks,
	uninstall:   removeVSCodeEndpointHooks,
	isInstalled: isVSCodeInstalledAt,
}

func InstallVSCode(opts VSCodeOptions) (VSCodeStatus, error) {
	status, err := installRuntimeHooks(vscodeRuntime, RuntimeOptions(opts))
	if err != nil {
		return VSCodeStatus{}, err
	}
	return vscodeStatusFromRuntime(status), nil
}

func UninstallVSCode(opts VSCodeOptions) (VSCodeStatus, error) {
	status, err := uninstallRuntimeHooks(vscodeRuntime, RuntimeOptions(opts))
	if err != nil {
		return VSCodeStatus{}, err
	}
	return vscodeStatusFromRuntime(status), nil
}

func VSCodeHookStatus(opts VSCodeOptions) VSCodeStatus {
	return vscodeStatusFromRuntime(runtimeHookStatus(vscodeRuntime, RuntimeOptions(opts)))
}

// VSCodeUserHooksWriteTo reports whether path (an account's ~/.copilot/hooks/beacon.json) holds
// Beacon VS Code hooks writing to logPath. Reads through userfile so root may safely ask of any
// account's home.
func VSCodeUserHooksWriteTo(path, logPath string) bool {
	if info, err := userfile.Lstat(path); err != nil || !info.Mode().IsRegular() {
		return false
	}
	data, err := userfile.ReadFileLimit(path, maxHookConfigBytes)
	if err != nil {
		return false
	}
	var hooksFile vscodeHooksFile
	if err := json.Unmarshal(data, &hooksFile); err != nil {
		return false
	}
	for _, refs := range hooksFile.Hooks {
		for _, ref := range refs {
			if hookcmd.IsEndpointHook(ref.Command, "vscode") &&
				sameHookPath(hookcmd.FlagValue(ref.Command, "--log"), logPath) {
				return true
			}
		}
	}
	return false
}

func vscodeStatusFromRuntime(status runtimeStatus) VSCodeStatus {
	return VSCodeStatus{
		Installed:  status.Installed,
		BinaryPath: status.BinaryPath,
		HooksPath:  status.ConfigPath,
		Message:    status.Message,
	}
}

func installVSCodeHooks(path, binaryPath, logPath, configPath string) error {
	hooksFile, err := readVSCodeHooks(path)
	if err != nil {
		return err
	}
	// VS Code runs hook commands through PowerShell on Windows.
	shell := powershellHookShell("vscode", binaryPath, logPath, configPath)
	endpointHooks := map[string]vscodeHookRef{
		"SessionStart":     {Type: "command", Command: shell.prefix + " session-start"},
		"UserPromptSubmit": {Type: "command", Command: shell.prefix + " prompt-submit", Timeout: 30},
		"PreToolUse":       {Type: "command", Command: shell.prefix + " pre-tool"},
		"PostToolUse":      {Type: "command", Command: shell.prefix + " post-tool"},
		"SubagentStart":    {Type: "command", Command: shell.prefix + " subagent-start"},
		"SubagentStop":     {Type: "command", Command: shell.prefix + " subagent-stop"},
		"Stop":             {Type: "command", Command: shell.prefix + " stop", Timeout: 45},
	}
	entries := make(map[string][]vscodeHookRef, len(endpointHooks))
	for eventName, ref := range endpointHooks {
		entries[eventName] = []vscodeHookRef{ref}
	}
	if vscodeExtraHooks != nil {
		for eventName, refs := range vscodeExtraHooks(shell.prefix) {
			entries[eventName] = append(entries[eventName], refs...)
		}
	}
	for eventName, refs := range entries {
		for i := range refs {
			refs[i].Command += shell.suffix
		}
		existing := hooksFile.Hooks[eventName]
		merged := mergeVSCodeEndpointHooks(existing, refs)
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
	if vscodeHooksChanged != nil {
		return vscodeHooksChanged(path, true)
	}
	return nil
}

func readVSCodeHooks(path string) (vscodeHooksFile, error) {
	hooksFile := vscodeHooksFile{Hooks: map[string][]vscodeHookRef{}}
	data, err := userfile.ReadFile(path)
	if err == nil {
		if err := json.Unmarshal(data, &hooksFile); err != nil {
			return vscodeHooksFile{}, err
		}
	} else if !os.IsNotExist(err) {
		return vscodeHooksFile{}, err
	}
	if hooksFile.Hooks == nil {
		hooksFile.Hooks = map[string][]vscodeHookRef{}
	}
	return hooksFile, nil
}

func mergeVSCodeEndpointHooks(existing []vscodeHookRef, refs []vscodeHookRef) []vscodeHookRef {
	out := make([]vscodeHookRef, 0, len(existing)+len(refs))
	for _, item := range existing {
		if !hookcmd.IsEndpointHook(item.Command, "vscode") {
			out = append(out, item)
		}
	}
	return append(out, refs...)
}

func removeVSCodeEndpointHooks(path string) (bool, error) {
	removed, err := removeVSCodeEndpointHooksFile(path)
	if err != nil {
		return removed, err
	}
	if vscodeHooksChanged != nil {
		if err := vscodeHooksChanged(path, false); err != nil {
			return removed, err
		}
	}
	return removed, nil
}

func removeVSCodeEndpointHooksFile(path string) (bool, error) {
	hooksFile, err := readVSCodeHooks(path)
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
			if hookcmd.IsEndpointHook(ref.Command, "vscode") {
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

func isVSCodeInstalledAt(path string) bool {
	hooksFile, err := readVSCodeHooks(path)
	if err != nil {
		return false
	}
	for _, refs := range hooksFile.Hooks {
		for _, ref := range refs {
			if hookcmd.IsEndpointHook(ref.Command, "vscode") {
				return true
			}
		}
	}
	return false
}

func vscodeHooksPath(level Level) (string, error) {
	switch level {
	case "", LevelUser:
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		return filepath.Join(home, ".copilot", "hooks", "beacon.json"), nil
	case LevelProject:
		cwd, err := os.Getwd()
		if err != nil {
			return "", err
		}
		return filepath.Join(cwd, ".github", "hooks", "beacon.json"), nil
	default:
		return "", fmt.Errorf("unknown hook level %q", level)
	}
}
