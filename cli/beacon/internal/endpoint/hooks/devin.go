package hooks

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/userfile"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/hookcmd"
)

type DevinOptions struct {
	Level    Level
	LogPath  string
	UserMode bool
}

type DevinDesktopOptions struct {
	Level    Level
	LogPath  string
	UserMode bool
}

type DevinStatus struct {
	Installed  bool   `json:"installed"`
	BinaryPath string `json:"binary_path,omitempty"`
	ConfigPath string `json:"config_path,omitempty"`
	Message    string `json:"message,omitempty"`
}

// Devin CLI's hooks are the Claude Code shape, in a file that also holds the user's own: a `prompt`
// hook carries `prompt` and no `command`, and any entry may carry keys Beacon has no fields for.
// Structs of Devin's own here decoded those entries and wrote them back without the prompt and with
// an empty `command` (#1369), which is what #618 was for Claude Code. So Devin reads and writes the
// settings hook types, which write an entry they read back from its original JSON.
type devinHookGroup = settingsHookGroup
type devinHookRef = settingsHookRef

type windsurfHookRef struct {
	Command string `json:"command"`
	// PowerShell is the command Devin Desktop runs on Windows in place of Command.
	PowerShell string `json:"powershell,omitempty"`
	ShowOutput *bool  `json:"show_output,omitempty"`

	raw json.RawMessage
}

// windsurfHookRefFields is windsurfHookRef without its JSON methods.
type windsurfHookRefFields windsurfHookRef

func (hook *windsurfHookRef) UnmarshalJSON(data []byte) error {
	var fields windsurfHookRefFields
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	*hook = windsurfHookRef(fields)
	hook.raw = bytes.Clone(data)
	return nil
}

// MarshalJSON writes an entry read from disk with the keys Beacon does not model
// (working_directory and others) still in it.
func (hook windsurfHookRef) MarshalJSON() ([]byte, error) {
	current := windsurfHookRefFields(hook)
	if hook.raw == nil {
		return json.Marshal(current)
	}
	var original windsurfHookRefFields
	if err := json.Unmarshal(hook.raw, &original); err != nil {
		return nil, err
	}
	return preserveUnmodelledJSON(hook.raw, original, current)
}

type windsurfHooksFile struct {
	values map[string]json.RawMessage
	hooks  map[string][]windsurfHookRef
}

type devinConfig struct {
	values     map[string]json.RawMessage
	hooks      map[string][]devinHookGroup
	standalone bool
}

var devinRuntime = hookRuntime{
	displayName: asymptoteobserve.HarnessDisplayName(asymptoteobserve.HarnessDevinCLI),
	configPath:  devinConfigPath,
	install:     installDevinCLIHooks,
	uninstall:   removeDevinCLIEndpointHooks,
	isInstalled: isDevinCLIInstalledAt,
}

// Extension points for a build of Beacon that compiles in hook subcommands of its own (see
// version.Edition). Both are nil in this build, which installs exactly the telemetry hooks in
// installDevinHooksForPlatform.
var (
	// devinExtraHookGroups returns further hook groups to install for Devin CLI / Devin Local,
	// keyed by event, given the command prefix Beacon's own hooks use. Their commands carry that
	// prefix, so repair, status and uninstall treat them as Beacon's hooks.
	devinExtraHookGroups func(prefix string) map[string][]settingsHookGroup

	// devinHooksChanged runs after Beacon has written its hooks into a Devin CLI config/hooks
	// file (installed true) or taken them out (installed false), as whoever ran the install.
	devinHooksChanged func(configPath string, installed bool) error
)

var devinDesktopRuntime = hookRuntime{
	displayName: "Devin Desktop via Cascade/Windsurf",
	configPath:  devinDesktopConfigPath,
	install:     installDevinDesktopHooks,
	uninstall:   removeDevinDesktopEndpointHooks,
	isInstalled: isDevinDesktopInstalledAt,
}

func InstallDevin(opts DevinOptions) (DevinStatus, error) {
	status, err := installRuntimeHooks(devinRuntime, RuntimeOptions(opts))
	if err != nil {
		return DevinStatus{}, err
	}
	return devinStatusFromRuntime(status), nil
}

func UninstallDevin(opts DevinOptions) (DevinStatus, error) {
	status, err := uninstallRuntimeHooks(devinRuntime, RuntimeOptions(opts))
	if err != nil {
		return DevinStatus{}, err
	}
	return devinStatusFromRuntime(status), nil
}

func DevinHookStatus(opts DevinOptions) DevinStatus {
	return devinStatusFromRuntime(runtimeHookStatus(devinRuntime, RuntimeOptions(opts)))
}

func IsDevinInstalled(opts DevinOptions) bool {
	return isRuntimeInstalled(devinRuntime, RuntimeOptions(opts))
}

func InstallDevinDesktop(opts DevinDesktopOptions) (DevinStatus, error) {
	status, err := installRuntimeHooks(devinDesktopRuntime, RuntimeOptions(opts))
	if err != nil {
		return DevinStatus{}, err
	}
	return devinStatusFromRuntime(status), nil
}

func UninstallDevinDesktop(opts DevinDesktopOptions) (DevinStatus, error) {
	status, err := uninstallRuntimeHooks(devinDesktopRuntime, RuntimeOptions(opts))
	if err != nil {
		return DevinStatus{}, err
	}
	return devinStatusFromRuntime(status), nil
}

func DevinDesktopHookStatus(opts DevinDesktopOptions) DevinStatus {
	return devinStatusFromRuntime(runtimeHookStatus(devinDesktopRuntime, RuntimeOptions(opts)))
}

func devinStatusFromRuntime(status runtimeStatus) DevinStatus {
	return DevinStatus{
		Installed:  status.Installed,
		BinaryPath: status.BinaryPath,
		ConfigPath: status.ConfigPath,
		Message:    status.Message,
	}
}

func installDevinCLIHooks(path, binaryPath, logPath, configPath string) error {
	return installDevinHooksForPlatform(path, binaryPath, logPath, configPath, "devin-cli", []string{"devin", "devin-cli"})
}

func installDevinDesktopHooks(path, binaryPath, logPath, configPath string) error {
	config, err := readWindsurfHooks(path)
	if err != nil {
		return err
	}
	shell := anyWindowsHookShell("devin-desktop", binaryPath, logPath, configPath)
	entry := func(subcommand string) windsurfHookRef {
		hideOutput := false
		hook := windsurfHookRef{Command: shell.command(subcommand), ShowOutput: &hideOutput}
		if shell.shell == "powershell" {
			// The entry has no `shell` field but a command of its own for PowerShell.
			hook.PowerShell = hook.Command
			hook.Command = endpointCommandPrefix("devin-desktop", binaryPath, logPath, configPath) + " " + subcommand
		}
		return hook
	}
	endpointHooks := map[string]windsurfHookRef{
		"pre_user_prompt":   entry("prompt-submit"),
		"post_write_code":   entry("post-tool"),
		"post_run_command":  entry("post-tool"),
		"post_mcp_tool_use": entry("post-tool"),
		"post_read_code":    entry("post-tool"),
		// The only Cascade hook that carries the agent's reply.
		"post_cascade_response": entry("cascade-response"),
	}
	for eventName, hook := range endpointHooks {
		config.hooks[eventName] = mergeWindsurfEndpointHook(config.hooks[eventName], hook, "devin-desktop")
	}
	data, err := config.marshal()
	if err != nil {
		return err
	}
	return userfile.WriteFile(path, data, 0600)
}

func installDevinHooks(path, binaryPath, logPath, configPath string) error {
	return installDevinHooksForPlatform(path, binaryPath, logPath, configPath, "devin", []string{"devin"})
}

func installDevinHooksForPlatform(path, binaryPath, logPath, configPath, platform string, replacePlatforms []string) error {
	config, err := readDevinConfig(path)
	if err != nil {
		return err
	}
	shell := anyWindowsHookShell(platform, binaryPath, logPath, configPath)
	// One matcher-less group per event in hookcmd.DevinEvents, so every tool is selected. The hooks
	// binary reads the same map to tell when Beacon's Claude Code hook, which Devin also runs, is a
	// second recording of an event these hooks record.
	timeouts := map[string]float64{"prompt-submit": 30, "stop": 45}
	groupsByEvent := make(map[string][]devinHookGroup, len(hookcmd.DevinEvents))
	for subcommand, eventName := range hookcmd.DevinEvents {
		group := devinHookGroup{Hooks: []devinHookRef{{Type: "command", Command: shell.prefix + " " + subcommand, Timeout: timeouts[subcommand]}}}
		groupsByEvent[eventName] = append(groupsByEvent[eventName], group)
	}
	if platform == "devin-cli" && devinExtraHookGroups != nil {
		for eventName, extra := range devinExtraHookGroups(shell.prefix) {
			groupsByEvent[eventName] = append(groupsByEvent[eventName], extra...)
		}
	}
	shell.finish(groupsByEvent)
	removeDevinEndpointHooksFromLoaded(&config, replacePlatforms...)
	for eventName, groups := range groupsByEvent {
		if len(groups) == 0 {
			continue
		}
		config.hooks[eventName] = append(config.hooks[eventName], groups...)
	}
	data, err := config.marshal()
	if err != nil {
		return err
	}
	if err := userfile.WriteFile(path, data, 0600); err != nil {
		return err
	}
	if platform == "devin-cli" && devinHooksChanged != nil {
		return devinHooksChanged(path, true)
	}
	return nil
}

func readDevinConfig(path string) (devinConfig, error) {
	config := devinConfig{
		values:     map[string]json.RawMessage{},
		hooks:      map[string][]devinHookGroup{},
		standalone: filepath.Base(path) == "hooks.v1.json",
	}
	data, err := userfile.ReadFile(path)
	if err == nil {
		if config.standalone {
			if err := json.Unmarshal(data, &config.hooks); err != nil {
				return devinConfig{}, err
			}
		} else {
			if err := json.Unmarshal(data, &config.values); err != nil {
				return devinConfig{}, err
			}
			if rawHooks, ok := config.values["hooks"]; ok {
				if err := json.Unmarshal(rawHooks, &config.hooks); err != nil {
					return devinConfig{}, err
				}
			}
		}
	} else if !os.IsNotExist(err) {
		return devinConfig{}, err
	}
	if config.hooks == nil {
		config.hooks = map[string][]devinHookGroup{}
	}
	return config, nil
}

func readWindsurfHooks(path string) (windsurfHooksFile, error) {
	config := windsurfHooksFile{
		values: map[string]json.RawMessage{},
		hooks:  map[string][]windsurfHookRef{},
	}
	data, err := userfile.ReadFile(path)
	if err == nil {
		if err := json.Unmarshal(data, &config.values); err != nil {
			return windsurfHooksFile{}, err
		}
		if rawHooks, ok := config.values["hooks"]; ok {
			if err := json.Unmarshal(rawHooks, &config.hooks); err != nil {
				return windsurfHooksFile{}, err
			}
		}
	} else if !os.IsNotExist(err) {
		return windsurfHooksFile{}, err
	}
	if config.hooks == nil {
		config.hooks = map[string][]windsurfHookRef{}
	}
	return config, nil
}

func (config windsurfHooksFile) marshal() ([]byte, error) {
	out := make(map[string]json.RawMessage, len(config.values)+1)
	for key, value := range config.values {
		if key != "hooks" {
			out[key] = value
		}
	}
	if len(config.hooks) > 0 {
		data, err := json.Marshal(config.hooks)
		if err != nil {
			return nil, err
		}
		out["hooks"] = data
	}
	return json.MarshalIndent(out, "", "  ")
}

func (config devinConfig) marshal() ([]byte, error) {
	if config.standalone {
		if len(config.hooks) == 0 {
			return []byte("{}"), nil
		}
		return json.MarshalIndent(config.hooks, "", "  ")
	}
	out := make(map[string]json.RawMessage, len(config.values)+1)
	for key, value := range config.values {
		if key != "hooks" {
			out[key] = value
		}
	}
	if len(config.hooks) > 0 {
		data, err := json.Marshal(config.hooks)
		if err != nil {
			return nil, err
		}
		out["hooks"] = data
	}
	return json.MarshalIndent(out, "", "  ")
}

func removeDevinEndpointHooksFromLoaded(config *devinConfig, platforms ...string) bool {
	if config == nil {
		return false
	}
	changed := false
	for eventName, groups := range config.hooks {
		eventChanged := false
		filtered := groups[:0]
		for _, group := range groups {
			withoutEndpointHooks, groupChanged := filterDevinEndpointHooks(group, platforms...)
			if groupChanged {
				eventChanged = true
			}
			// Drop a group only when removing Beacon's hooks emptied it. A group the user left
			// empty is theirs, and is kept like any other entry Beacon did not write.
			if groupChanged && len(withoutEndpointHooks.Hooks) == 0 {
				continue
			}
			filtered = append(filtered, withoutEndpointHooks)
		}
		if !eventChanged {
			continue
		}
		changed = true
		if len(filtered) == 0 {
			delete(config.hooks, eventName)
		} else {
			config.hooks[eventName] = filtered
		}
	}
	return changed
}

func mergeWindsurfEndpointHook(existing []windsurfHookRef, hook windsurfHookRef, platform string) []windsurfHookRef {
	out := make([]windsurfHookRef, 0, len(existing)+1)
	for _, item := range existing {
		if isWindsurfEndpointHookCommand(item.Command, platform) {
			continue
		}
		out = append(out, item)
	}
	return append(out, hook)
}

func removeDevinEndpointHooks(path string) (bool, error) {
	return removeDevinEndpointHooksForPlatforms(path, "devin")
}

func removeDevinCLIEndpointHooks(path string) (bool, error) {
	removed, err := removeDevinEndpointHooksForPlatforms(path, "devin", "devin-cli")
	if err != nil {
		return removed, err
	}
	if devinHooksChanged != nil {
		if err := devinHooksChanged(path, false); err != nil {
			return removed, err
		}
	}
	return removed, nil
}

func removeDevinDesktopEndpointHooks(path string) (bool, error) {
	config, err := readWindsurfHooks(path)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	changed := false
	for eventName, hooks := range config.hooks {
		filtered := hooks[:0]
		for _, hook := range hooks {
			if isWindsurfEndpointHookCommand(hook.Command, "devin-desktop") {
				changed = true
				continue
			}
			filtered = append(filtered, hook)
		}
		if len(filtered) == 0 {
			delete(config.hooks, eventName)
		} else {
			config.hooks[eventName] = filtered
		}
	}
	if !changed {
		return false, nil
	}
	out, err := config.marshal()
	if err != nil {
		return false, err
	}
	return true, userfile.WriteFile(path, out, 0600)
}

func removeDevinEndpointHooksForPlatforms(path string, platforms ...string) (bool, error) {
	config, err := readDevinConfig(path)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	if !removeDevinEndpointHooksFromLoaded(&config, platforms...) {
		return false, nil
	}
	if config.standalone && len(config.hooks) == 0 {
		return true, userfile.Remove(path)
	}
	out, err := config.marshal()
	if err != nil {
		return false, err
	}
	return true, userfile.WriteFile(path, out, 0600)
}

func isDevinEndpointHookGroup(group devinHookGroup, platforms ...string) bool {
	for _, hook := range group.Hooks {
		if isDevinEndpointHookCommand(hook.Command, platforms...) {
			return true
		}
	}
	return false
}

func filterDevinEndpointHooks(group devinHookGroup, platforms ...string) (devinHookGroup, bool) {
	filtered := group
	filtered.Hooks = group.Hooks[:0]
	changed := false
	for _, hook := range group.Hooks {
		if isDevinEndpointHookCommand(hook.Command, platforms...) {
			changed = true
			continue
		}
		filtered.Hooks = append(filtered.Hooks, hook)
	}
	return filtered, changed
}

func isDevinInstalledAt(path string) bool {
	return isDevinInstalledAtPlatforms(path, "devin")
}

func isDevinCLIInstalledAt(path string) bool {
	return isDevinInstalledAtPlatforms(path, "devin", "devin-cli")
}

func isDevinDesktopInstalledAt(path string) bool {
	config, err := readWindsurfHooks(path)
	if err != nil {
		return false
	}
	for _, hooks := range config.hooks {
		for _, hook := range hooks {
			if isWindsurfEndpointHookCommand(hook.Command, "devin-desktop") {
				return true
			}
		}
	}
	return false
}

func isDevinInstalledAtPlatforms(path string, platforms ...string) bool {
	config, err := readDevinConfig(path)
	if err != nil {
		return false
	}
	for _, groups := range config.hooks {
		for _, group := range groups {
			if isDevinEndpointHookGroup(group, platforms...) {
				return true
			}
		}
	}
	return false
}

func isDevinEndpointHookCommand(command string, platforms ...string) bool {
	if len(platforms) == 0 {
		platforms = []string{"devin"}
	}
	for _, platform := range platforms {
		if hookcmd.IsEndpointHook(command, platform) {
			return true
		}
	}
	return false
}

func isWindsurfEndpointHookCommand(command, platform string) bool {
	return hookcmd.IsEndpointHook(command, platform)
}

func devinConfigPath(level Level) (string, error) {
	switch level {
	case LevelProject:
		cwd, err := os.Getwd()
		if err != nil {
			return "", err
		}
		return filepath.Join(cwd, ".devin", "hooks.v1.json"), nil
	case "", LevelUser:
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		return filepath.Join(home, ".config", "devin", "config.json"), nil
	default:
		return "", fmt.Errorf("unknown hook level %q", level)
	}
}

func devinDesktopConfigPath(level Level) (string, error) {
	switch level {
	case LevelProject:
		cwd, err := os.Getwd()
		if err != nil {
			return "", err
		}
		return filepath.Join(cwd, ".windsurf", "hooks.json"), nil
	case "", LevelUser:
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		return filepath.Join(home, ".codeium", "windsurf", "hooks.json"), nil
	default:
		return "", fmt.Errorf("unknown hook level %q", level)
	}
}
