package hooks

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/clinesession"
	clineplugin "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/hooks/assets/cline"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

const (
	clinePluginFileName      = "beacon.ts"
	clineManagedPluginMarker = "beacon-managed-cline-plugin:v1"
)

type ClineOptions struct {
	Level    Level
	LogPath  string
	UserMode bool
}

type ClineStatus struct {
	Installed  bool   `json:"installed"`
	BinaryPath string `json:"binary_path,omitempty"`
	PluginPath string `json:"plugin_path,omitempty"`
	Message    string `json:"message,omitempty"`
}

// clineExtension is Beacon's Cline plugin: one TypeScript file Cline discovers in its plugins
// directory, handled exactly as the Pi family's extensions are.
var clineExtension = managedExtension{
	platform:    "cline",
	displayName: asymptoteobserve.HarnessDisplayName(asymptoteobserve.HarnessCline),
	kind:        "plugin",
	marker:      clineManagedPluginMarker,
	template:    clineplugin.Template,
	configPath:  clinePluginPath,
}

var clineRuntime = clineExtension.runtime()

func InstallCline(opts ClineOptions) (ClineStatus, error) {
	status, err := installRuntimeHooks(clineRuntime, RuntimeOptions(opts))
	if err != nil {
		return ClineStatus{}, err
	}
	return clineStatusFromRuntime(status), nil
}

func UninstallCline(opts ClineOptions) (ClineStatus, error) {
	status, err := uninstallRuntimeHooks(clineRuntime, RuntimeOptions(opts))
	if err != nil {
		return ClineStatus{}, err
	}
	return clineStatusFromRuntime(status), nil
}

func ClineHookStatus(opts ClineOptions) ClineStatus {
	return clineStatusFromRuntime(runtimeHookStatus(clineRuntime, RuntimeOptions(opts)))
}

func IsClineInstalled(opts ClineOptions) bool {
	return isRuntimeInstalled(clineRuntime, RuntimeOptions(opts))
}

// clineStatusFromRuntime reports installed only when the plugin can actually reach the hook binary.
func clineStatusFromRuntime(status runtimeStatus) ClineStatus {
	status = clineExtension.reachableStatus(status)
	return ClineStatus{
		Installed:  status.Installed,
		BinaryPath: status.BinaryPath,
		PluginPath: status.ConfigPath,
		Message:    status.Message,
	}
}

// clinePluginPath is where Cline auto-discovers plugins.
//
// Cline reads ~/.cline/plugins for global plugins and .cline/plugins in a repository for
// project-scoped ones, and discovers a bare .ts file dropped into either. That is why Beacon writes
// a file rather than running `cline plugin install`: no CLI has to be present, and an install works
// the same for the VS Code and JetBrains hosts, which ship no `cline` binary at all.
// ClinePluginPath is where Beacon installs its managed Cline plugin for the given level.
//
// Exported so discovery asks the installer where the plugin lives instead of rebuilding the path
// itself. Two copies of that path is how discovery comes to report on a file the installer does not
// write.
func ClinePluginPath(level Level) (string, error) {
	return clinePluginPath(level)
}

func clinePluginPath(level Level) (string, error) {
	dir, err := clinePluginDir(level)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, clinePluginFileName), nil
}

func clinePluginDir(level Level) (string, error) {
	switch level {
	case "", LevelUser:
		// Cline loads global plugins from <CLINE_DIR or ~/.cline>/plugins.
		home, err := os.UserHomeDir()
		dir := clinesession.ClineDir(home)
		if dir == "" {
			if err == nil {
				err = errors.New("home directory is empty")
			}
			return "", err
		}
		return filepath.Join(dir, "plugins"), nil
	case LevelProject:
		cwd, err := os.Getwd()
		if err != nil {
			return "", err
		}
		return filepath.Join(cwd, ".cline", "plugins"), nil
	default:
		return "", fmt.Errorf("unknown hook level %q", level)
	}
}
