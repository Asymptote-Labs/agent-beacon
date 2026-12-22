package hooks

import (
	"fmt"
	"os"
	"path/filepath"
)

type FactoryOptions struct {
	Level    Level
	LogPath  string
	UserMode bool
}

type FactoryStatus struct {
	Installed    bool   `json:"installed"`
	BinaryPath   string `json:"binary_path,omitempty"`
	SettingsPath string `json:"settings_path,omitempty"`
	Message      string `json:"message,omitempty"`
}

type factoryHookGroup = settingsHookGroup
type factoryHookRef = settingsHookRef
type factorySettings = settingsHooksFile

var factoryRuntime = hookRuntime{
	displayName: "Factory",
	configPath:  factorySettingsPath,
	install:     installFactorySettings,
	uninstall:   removeFactoryEndpointHooks,
	isInstalled: isFactoryInstalledAt,
}

func InstallFactory(opts FactoryOptions) (FactoryStatus, error) {
	status, err := installRuntimeHooks(factoryRuntime, RuntimeOptions(opts))
	if err != nil {
		return FactoryStatus{}, err
	}
	return factoryStatusFromRuntime(status), nil
}

func UninstallFactory(opts FactoryOptions) (FactoryStatus, error) {
	status, err := uninstallRuntimeHooks(factoryRuntime, RuntimeOptions(opts))
	if err != nil {
		return FactoryStatus{}, err
	}
	return factoryStatusFromRuntime(status), nil
}

func FactoryHookStatus(opts FactoryOptions) FactoryStatus {
	return factoryStatusFromRuntime(runtimeHookStatus(factoryRuntime, RuntimeOptions(opts)))
}

func IsFactoryInstalled(opts FactoryOptions) bool {
	return isRuntimeInstalled(factoryRuntime, RuntimeOptions(opts))
}

func factoryStatusFromRuntime(status runtimeStatus) FactoryStatus {
	return FactoryStatus{
		Installed:    status.Installed,
		BinaryPath:   status.BinaryPath,
		SettingsPath: status.ConfigPath,
		Message:      status.Message,
	}
}

// Extension points for a build of Beacon that compiles in hook subcommands of its own (see
// version.Edition). Both are nil in this build, which installs exactly the hooks listed in
// installFactorySettings.
var (
	// factoryExtraHookGroups returns further hook groups to install for Factory (Droid CLI), keyed
	// by event, given the command prefix Beacon's own hooks use. Their commands carry that prefix,
	// so repair, status and uninstall treat them as Beacon's hooks: a reinstall replaces them and
	// an uninstall removes them.
	factoryExtraHookGroups func(prefix string) map[string][]settingsHookGroup

	// factorySettingsChanged runs after Beacon has written its hooks into a Factory settings file
	// (installed true) or taken them out (installed false), as whoever ran the install.
	factorySettingsChanged func(settingsPath string, installed bool) error
)

func installFactorySettings(path, binaryPath, logPath, configPath string) error {
	// Droid runs hook commands through cmd.exe on Windows.
	prefix := cmdExeCommandPrefix("factory", binaryPath, logPath, configPath)
	endpointHooks := map[string]factoryHookGroup{
		"SessionStart":     {Hooks: []factoryHookRef{{Type: "command", Command: prefix + " session-start"}}},
		"UserPromptSubmit": {Hooks: []factoryHookRef{{Type: "command", Command: prefix + " prompt-submit", Timeout: 30}}},
		"PostToolUse":      {Matcher: "Write|Edit|MultiEdit|Create", Hooks: []factoryHookRef{{Type: "command", Command: prefix + " post-tool"}}},
		"Stop":             {Hooks: []factoryHookRef{{Type: "command", Command: prefix + " stop", Timeout: 45}}},
		"SessionEnd":       {Hooks: []factoryHookRef{{Type: "command", Command: prefix + " session-end"}}},
	}
	groups := make(map[string][]settingsHookGroup, len(endpointHooks))
	for event, group := range endpointHooks {
		groups[event] = []settingsHookGroup{group}
	}
	if factoryExtraHookGroups != nil {
		for event, extra := range factoryExtraHookGroups(prefix) {
			groups[event] = append(groups[event], extra...)
		}
	}
	if err := installSettingsEndpointHookGroups(path, "factory", groups); err != nil {
		return err
	}
	if factorySettingsChanged != nil {
		return factorySettingsChanged(path, true)
	}
	return nil
}

func readFactorySettings(path string) (factorySettings, error) {
	return readSettingsHooks(path)
}

func removeFactoryEndpointHooks(path string) (bool, error) {
	removed, err := removeSettingsEndpointHooks(path, "factory")
	if err != nil {
		return removed, err
	}
	if factorySettingsChanged != nil {
		if err := factorySettingsChanged(path, false); err != nil {
			return removed, err
		}
	}
	return removed, nil
}

func isFactoryInstalledAt(path string) bool {
	return isSettingsEndpointInstalledAt(path, "factory")
}

func factorySettingsPath(level Level) (string, error) {
	switch level {
	case "", LevelUser:
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		return filepath.Join(home, ".factory", "settings.json"), nil
	case LevelProject:
		cwd, err := os.Getwd()
		if err != nil {
			return "", err
		}
		return filepath.Join(cwd, ".factory", "settings.json"), nil
	default:
		return "", fmt.Errorf("unknown hook level %q", level)
	}
}
