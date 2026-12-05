package hooks

import (
	"fmt"
	"os"
	"path/filepath"

	ampplugin "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/hooks/assets/amp"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/homepath"
)

// Amp (Sourcegraph's ampcode) has no hooks configuration and no OpenTelemetry export. Its
// observation surface is the TypeScript plugin API: Amp loads every `*.ts` file in its plugin
// directories and calls the default export with a PluginAPI. Beacon writes one plugin file that
// forwards plugin events to the `beacon-hooks` binary, and managedExtension handles it as it
// handles the Pi-family extensions.
const (
	ampPluginFileName = "beacon.ts"

	// AmpManagedPluginMarker identifies a plugin file as one Beacon wrote for Amp. Exported for
	// harness discovery and inventory, which read it to decide whether a file is Beacon-managed.
	// Bump the version when the plugin's behavior changes so that an older installed copy is wrong.
	AmpManagedPluginMarker = "beacon-managed-amp-plugin:v1"

	// ampProjectPluginDir is where Amp looks for a workspace's plugins.
	ampProjectPluginDir = ".amp/plugins"
)

type AmpOptions struct {
	Level    Level
	LogPath  string
	UserMode bool
}

type AmpStatus struct {
	Installed  bool   `json:"installed"`
	BinaryPath string `json:"binary_path,omitempty"`
	PluginPath string `json:"plugin_path,omitempty"`
	Message    string `json:"message,omitempty"`
}

var ampPlugin = managedExtension{
	platform:    "amp",
	displayName: "Amp",
	marker:      AmpManagedPluginMarker,
	template:    ampplugin.Template,
	configPath:  AmpPluginPath,
}

var ampRuntime = ampPlugin.runtime()

func InstallAmp(opts AmpOptions) (AmpStatus, error) {
	status, err := installRuntimeHooks(ampRuntime, RuntimeOptions(opts))
	if err != nil {
		return AmpStatus{}, err
	}
	return ampStatusFromRuntime(status), nil
}

func UninstallAmp(opts AmpOptions) (AmpStatus, error) {
	status, err := uninstallRuntimeHooks(ampRuntime, RuntimeOptions(opts))
	if err != nil {
		return AmpStatus{}, err
	}
	return ampStatusFromRuntime(status), nil
}

func AmpHookStatus(opts AmpOptions) AmpStatus {
	return ampStatusFromRuntime(runtimeHookStatus(ampRuntime, RuntimeOptions(opts)))
}

func IsAmpInstalled(opts AmpOptions) bool {
	return isRuntimeInstalled(ampRuntime, RuntimeOptions(opts))
}

// ampStatusFromRuntime reports installed only when the plugin can actually reach the binary.
func ampStatusFromRuntime(status runtimeStatus) AmpStatus {
	status = ampPlugin.reachableStatus(status)
	return AmpStatus{
		Installed:  status.Installed,
		BinaryPath: status.BinaryPath,
		PluginPath: status.ConfigPath,
		Message:    status.Message,
	}
}

func ampEmbeddedPluginSourcePath() string {
	return filepath.Clean(filepath.Join("assets", "amp", "beacon.ts"))
}

func ampRootPluginSourcePath() string {
	return filepath.Clean(filepath.Join("..", "..", "..", "..", "..", "plugins", "amp-beacon", "src", "beacon.ts"))
}

// AmpPluginPath returns the plugin file Beacon manages for a given install level. The user level
// is the default, because it follows the operator rather than one checkout.
func AmpPluginPath(level Level) (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		if level == LevelProject {
			return AmpPluginPathForHome("", level)
		}
		return "", err
	}
	return AmpPluginPathForHome(home, level)
}

// AmpPluginPathForHome is AmpPluginPath against a caller-supplied home directory, for inventory,
// which scans a home it was handed. The user path is not fixed: XDG_CONFIG_HOME moves it.
func AmpPluginPathForHome(home string, level Level) (string, error) {
	dir, err := ampPluginDir(home, level)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, ampPluginFileName), nil
}

// ampPluginDir resolves the directory Amp scans for plugins. At the user level that is
// `$XDG_CONFIG_HOME/amp/plugins`, else `~/.config/amp/plugins` -- on Windows too, where Amp keeps
// its configuration under `%USERPROFILE%\.config\amp`. An XDG_CONFIG_HOME that is not absolute is
// ignored, as the XDG specification says, so a relative value cannot put the plugin under
// whatever directory the installer ran from.
func ampPluginDir(home string, level Level) (string, error) {
	switch level {
	case "", LevelUser:
		if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" {
			expanded, err := homepath.ExpandTilde(xdg, home)
			if err == nil && filepath.IsAbs(expanded) {
				return filepath.Join(expanded, "amp", "plugins"), nil
			}
		}
		if home == "" {
			return "", fmt.Errorf("home directory is required to resolve the Amp plugin path")
		}
		return filepath.Join(home, ".config", "amp", "plugins"), nil
	case LevelProject:
		cwd, err := os.Getwd()
		if err != nil {
			return "", err
		}
		return filepath.Join(cwd, filepath.FromSlash(ampProjectPluginDir)), nil
	default:
		return "", fmt.Errorf("unknown hook level %q", level)
	}
}
