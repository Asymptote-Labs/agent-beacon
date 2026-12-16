package hooks

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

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
	Command    string `json:"command"`
	TimeoutSec int    `json:"timeoutSec,omitempty"`
}

type copilotHooksFile struct {
	Version int                         `json:"version"`
	Hooks   map[string][]copilotHookRef `json:"hooks"`
}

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

func installCopilotHooks(path, binaryPath, logPath, configPath string) error {
	hooksFile, err := readCopilotHooks(path)
	if err != nil {
		return err
	}
	if hooksFile.Version == 0 {
		hooksFile.Version = 1
	}
	prefix := endpointCommandPrefix("copilot", binaryPath, logPath, configPath)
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
	for eventName, ref := range endpointHooks {
		hooksFile.Hooks[eventName] = mergeCopilotEndpointHook(hooksFile.Hooks[eventName], ref)
	}
	data, err := json.MarshalIndent(hooksFile, "", "  ")
	if err != nil {
		return err
	}
	return userfile.WriteFile(path, data, 0600)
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

func mergeCopilotEndpointHook(existing []copilotHookRef, ref copilotHookRef) []copilotHookRef {
	out := make([]copilotHookRef, 0, len(existing)+1)
	for _, item := range existing {
		if !hookcmd.IsEndpointHook(item.Command, "copilot") {
			out = append(out, item)
		}
	}
	return append(out, ref)
}

func removeCopilotEndpointHooks(path string) (bool, error) {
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
			if hookcmd.IsEndpointHook(ref.Command, "copilot") {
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
			if hookcmd.IsEndpointHook(ref.Command, "copilot") {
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
