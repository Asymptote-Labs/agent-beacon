package hooks

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/userfile"
)

// KiloManagedPluginMarker is the marker stamped into the Beacon-managed Kilo plugin. Exported so
// the inventory scan recognizes the file the installer writes without rebuilding the marker.
const KiloManagedPluginMarker = "beacon-managed-kilo-plugin:v1"

const kiloPluginFileName = "beacon.ts"

type KiloOptions struct {
	Level    Level
	LogPath  string
	UserMode bool
}

type KiloStatus struct {
	Installed  bool   `json:"installed"`
	BinaryPath string `json:"binary_path,omitempty"`
	PluginPath string `json:"plugin_path,omitempty"`
	Message    string `json:"message,omitempty"`
	// DefaultPluginPath is Beacon's user-level plugin in Kilo's default config directory while
	// KILO_CONFIG_DIR moves the one Beacon manages elsewhere. Kilo loads plugins from both
	// directories, so a copy left there reports every event a second time; install removes it
	// and status reports it while it exists.
	DefaultPluginPath string `json:"default_plugin_path,omitempty"`
}

var kiloRuntime = hookRuntime{
	displayName: "Kilo Code",
	configPath:  kiloPluginPath,
	install:     installKiloPlugin,
	uninstall:   removeKiloPlugin,
	isInstalled: isKiloInstalledAt,
}

func InstallKilo(opts KiloOptions) (KiloStatus, error) {
	status, err := installRuntimeHooks(kiloRuntime, RuntimeOptions(opts))
	if err != nil {
		return KiloStatus{}, err
	}
	// Remove the stale default copy first, so the status below does not warn about a copy that
	// is already gone.
	defaultPath := kiloDefaultDirPlugin(opts.Level)
	if defaultPath != "" {
		if _, err := removeKiloPlugin(defaultPath); err != nil {
			return KiloStatus{}, err
		}
	}
	out := kiloStatusFromRuntime(status, opts.Level)
	if defaultPath != "" {
		out.DefaultPluginPath = defaultPath
		out.Message += fmt.Sprintf("; removed the stale Beacon plugin at %s, which Kilo would have loaded alongside the new one and reported every event twice", defaultPath)
	}
	return out, nil
}

func UninstallKilo(opts KiloOptions) (KiloStatus, error) {
	status, err := uninstallRuntimeHooks(kiloRuntime, RuntimeOptions(opts))
	if err != nil {
		return KiloStatus{}, err
	}
	out := kiloStatusFromRuntime(status, opts.Level)
	if path := kiloDefaultDirPlugin(opts.Level); path != "" {
		if _, err := removeKiloPlugin(path); err != nil {
			return KiloStatus{}, err
		}
		out.DefaultPluginPath = path
		out.Message += fmt.Sprintf("; also removed the Beacon plugin at %s", path)
	}
	return out, nil
}

// kiloDefaultDirPlugin returns Beacon's user-level plugin in the default config directory when
// KILO_CONFIG_DIR moves the one Beacon manages elsewhere, or "" when there is none. An earlier
// Beacon, or an install run without the variable, wrote it. Kilo reads KILO_CONFIG_DIR as one more
// config directory after the default (packages/core/src/config/paths.ts), so unlike OpenCode 2.x,
// which loads only the first copy of a plugin ID, Kilo loads both copies and both report -- every
// event arrives twice until the stale one is gone. The two directories are compared by identity,
// not by name, so a symlink or a case-folding filesystem never makes the managed copy look like a
// second one.
func kiloDefaultDirPlugin(level Level) string {
	if (level != "" && level != LevelUser) || os.Getenv("KILO_CONFIG_DIR") == "" {
		return ""
	}
	home, _ := os.UserHomeDir()
	dir, err := kiloDefaultConfigDir(home)
	if err != nil {
		return ""
	}
	path := filepath.Join(dir, "plugin", kiloPluginFileName)
	current, err := kiloPluginPath(level)
	if err != nil || current == path {
		return ""
	}
	if a, err := userfile.Stat(filepath.Dir(current)); err == nil {
		if b, err := userfile.Stat(filepath.Dir(path)); err == nil && os.SameFile(a, b) {
			return ""
		}
	}
	if !isKiloInstalledAt(path) {
		return ""
	}
	return path
}

func KiloHookStatus(opts KiloOptions) KiloStatus {
	return kiloStatusFromRuntime(runtimeHookStatus(kiloRuntime, RuntimeOptions(opts)), opts.Level)
}

func IsKiloInstalled(opts KiloOptions) bool {
	return isRuntimeInstalled(kiloRuntime, RuntimeOptions(opts))
}

func kiloStatusFromRuntime(status runtimeStatus, level Level) KiloStatus {
	out := KiloStatus{
		Installed:  status.Installed,
		BinaryPath: status.BinaryPath,
		PluginPath: status.ConfigPath,
		Message:    status.Message,
	}
	if out.Installed && os.Getenv("KILO_PURE") == "1" {
		// KILO_PURE=1 disables all external plugins. The file is in place but Kilo will not
		// load it, so report it as not installed rather than work around the switch.
		out.Installed = false
		out.Message = "Kilo plugin is installed, but KILO_PURE=1 disables all external plugins, so Kilo will not load it"
		return out
	}
	if out.Installed && out.BinaryPath != "" {
		if _, err := userfile.Stat(out.BinaryPath); err != nil {
			out.Installed = false
			out.Message = fmt.Sprintf("Kilo plugin is installed, but Beacon hook binary is missing at %s", out.BinaryPath)
			return out
		}
		data, err := userfile.ReadFile(out.PluginPath)
		if err != nil || !extensionReferencesBinary(string(data), out.BinaryPath) || strings.Contains(string(data), "__BEACON_") {
			out.Installed = false
			out.Message = fmt.Sprintf("Kilo plugin at %s does not reference the active Beacon hook binary", out.PluginPath)
			return out
		}
	}
	if out.Installed {
		if path := kiloDefaultDirPlugin(level); path != "" {
			out.DefaultPluginPath = path
			out.Message += fmt.Sprintf("; a stale Beacon plugin also sits at %s, which Kilo loads alongside this one and reports every event twice: remove it", path)
		}
	}
	return out
}

func installKiloPlugin(path, binaryPath, logPath, configPath string) error {
	if existing, err := userfile.ReadFile(path); err == nil {
		if !strings.Contains(string(existing), KiloManagedPluginMarker) {
			return fmt.Errorf("refusing to overwrite unmanaged Kilo plugin at %s", path)
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	plugin, err := renderKiloPlugin(binaryPath, logPath, configPath)
	if err != nil {
		return err
	}
	return userfile.WriteFile(path, []byte(plugin), 0644)
}

func removeKiloPlugin(path string) (bool, error) {
	data, err := userfile.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	if !strings.Contains(string(data), KiloManagedPluginMarker) {
		return false, nil
	}
	return true, userfile.Remove(path)
}

func isKiloInstalledAt(path string) bool {
	data, err := userfile.ReadFile(path)
	if err != nil {
		return false
	}
	return strings.Contains(string(data), KiloManagedPluginMarker)
}

// KiloPluginPath is where Beacon installs its managed Kilo plugin for the given level.
//
// Exported so discovery and the inventory scan report on the same plugin the installer writes
// instead of rebuilding the path themselves. Two copies of that path is how discovery comes to
// report on a file the installer does not write.
func KiloPluginPath(level Level) (string, error) {
	return kiloPluginPath(level)
}

func kiloPluginPath(level Level) (string, error) {
	dir, err := kiloPluginDir(level)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, kiloPluginFileName), nil
}

// KiloConfigDir returns Kilo's global config directory for the given home directory.
//
// A non-empty KILO_CONFIG_DIR wins. Kilo reads it as one more config directory after the default
// (packages/core/src/config/paths.ts), not instead of it, so a plugin left in the default directory
// still loads; install removes that stale copy (see kiloDefaultDirPlugin). Kilo trims trailing
// newlines from the variable.
//
// Otherwise Kilo roots it at `$XDG_CONFIG_HOME/kilo` and falls back to `~/.config/kilo`
// (packages/opencode/src/config/paths.ts, which Kilo forked). The home directory is only needed
// for the default, so either override resolves without one.
//
// Exported because discovery and the inventory scan report on the same plugin the installer
// writes and must not rebuild the path themselves.
func KiloConfigDir(home string) (string, error) {
	if dir := strings.TrimRight(os.Getenv("KILO_CONFIG_DIR"), "\r\n"); dir != "" {
		return filepath.Abs(dir)
	}
	return kiloDefaultConfigDir(home)
}

// kiloDefaultConfigDir is Kilo's global config directory when KILO_CONFIG_DIR is unset.
func kiloDefaultConfigDir(home string) (string, error) {
	if base := os.Getenv("XDG_CONFIG_HOME"); base != "" {
		abs, err := filepath.Abs(base)
		if err != nil {
			return "", err
		}
		return filepath.Join(abs, "kilo"), nil
	}
	if home == "" {
		return "", fmt.Errorf("home directory is required to resolve kilo's config directory")
	}
	return filepath.Join(home, ".config", "kilo"), nil
}

func kiloPluginDir(level Level) (string, error) {
	switch level {
	case "", LevelUser:
		// KiloConfigDir reports a missing home directory only when no override needs one.
		home, _ := os.UserHomeDir()
		dir, err := KiloConfigDir(home)
		if err != nil {
			return "", err
		}
		return filepath.Join(dir, "plugin"), nil
	case LevelProject:
		cwd, err := os.Getwd()
		if err != nil {
			return "", err
		}
		return filepath.Join(cwd, ".kilo", "plugin"), nil
	default:
		return "", fmt.Errorf("unknown hook level %q", level)
	}
}

func renderKiloPlugin(binaryPath, logPath, configPath string) (string, error) {
	return renderKiloPluginTemplate(opencodePluginTemplate, binaryPath, logPath, configPath)
}

// renderKiloPluginTemplate renders the OpenCode plugin template for Kilo.
//
// Kilo forked OpenCode's core, so the plugin API the template targets -- the Hooks interface,
// the event stream, the V1 server field and V2 setup -- is the same one Kilo loads; only the
// product names, the debug switch, and the adapter command change. Each replacement below is a
// literal string from the template, so a template edit that renames one fails loudly here
// instead of shipping a Kilo plugin that still calls itself OpenCode. The hook invocation then goes
// in as the argv every managed extension renders (managedExtension.render), for kilo-event.
func renderKiloPluginTemplate(template, binaryPath, logPath, configPath string) (string, error) {
	replacements := []struct{ old, new string }{
		{"// Beacon endpoint telemetry plugin for opencode.", "// Beacon endpoint telemetry plugin for Kilo Code."},
		{"// Managed by beacon endpoint hooks install --harness opencode.", "// Managed by beacon endpoint hooks install --harness kilo."},
		{`Symbol("beacon.opencode.cleanupSession")`, `Symbol("beacon.kilo.cleanupSession")`},
		{"BEACON_OPENCODE_DEBUG", "BEACON_KILO_DEBUG"},
		{"// OpenCode 2.x gives plugins no logger and discards the server's stderr unless it runs\n// standalone with --print-logs, so debug lines without client.app.log go to this file.",
			"// Kilo gives plugins no logger of their own, so debug lines without client.app.log\n// go to this file."},
		{"opencode-plugin-debug.log", "kilo-plugin-debug.log"},
		{`service: "beacon-opencode-plugin"`, `service: "beacon-kilo-plugin"`},
		{`Symbol.for("beacon.opencode.testSender")`, `Symbol.for("beacon.kilo.testSender")`},
		{"// OpenCode logs through the client of the plugin instance that sent the event.",
			"// Kilo logs through the client of the plugin instance that sent the event."},
		{"// OpenCode 2.x loads only a default definition with an id and a setup\n// function; 1.x reads the same default export's server field. setup adapts\n// the V2 hooks and event stream onto the V1 handlers above, so both runtimes\n// send the same payloads to beacon-hooks.",
			"// Kilo loads only a default definition with an id and a setup function; the V1\n// path reads the same default export's server field. setup adapts the V2 hooks\n// and event stream onto the V1 handlers above, so both runtimes send the same\n// payloads to beacon-hooks."},
		{"// The step is the one event that always names the model: OpenCode often creates a session",
			"// The step is the one event that always names the model: Kilo often creates a session"},
		{"opencode: ctx?.app?.version,", "kilo: ctx?.app?.version,"},
		// Kilo's calls are classified by the table Kilo shares with the runtime it forked
		// (toolclass.OpenCode.As("kilo")), so the comment names the table by what it is to Kilo.
		{"// toolclass.OpenCode (pkg/asymptoteobserve/toolclass) classifies it:",
			"// Kilo's tool table (pkg/asymptoteobserve/toolclass) classifies it:"},
		{"// plugins/shared/testdata/opencode-mutating-tools.json, written from the table, pins this to it:",
			"// The mutating-tools fixture in plugins/shared/testdata, written from the table, pins this to it:"},
	}
	source := template
	for _, r := range replacements {
		if !strings.Contains(source, r.old) {
			return "", fmt.Errorf("kilo plugin template is missing the %q text to rebrand", r.old)
		}
		source = strings.ReplaceAll(source, r.old, r.new)
	}
	source, err := managedExtension{platform: "kilo", kind: "plugin", marker: KiloManagedPluginMarker, template: source}.
		render(binaryPath, logPath, configPath)
	if err != nil {
		return "", err
	}
	if strings.Contains(strings.ToLower(source), "opencode") {
		return "", fmt.Errorf("kilo plugin template still mentions opencode after rebranding")
	}
	return source, nil
}
