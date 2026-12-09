package harness

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/hooks"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/opencodesession"
)

// DiscoverKilo reports whether Kilo Code is present and whether Beacon's plugin is installed for it.
//
// Kilo runs as a CLI, a VS Code extension, and a JetBrains plugin over one runtime, and the IDE
// hosts ship no `kilo` binary at all -- so a binary probe reports "not detected" on the majority
// of real installs. The config directory is what every host shares, and the CLI binaries are
// treated as extra signals rather than the deciding one.
//
// The path comes from the installer rather than being rebuilt here so there is one definition of
// where the plugin lives; two copies is how discovery comes to report on a file the installer does
// not write.
func DiscoverKilo() Harness {
	h := Harness{Name: "kilo_code", DisplayName: "Kilo Code", Capability: "plugin"}
	detectExecutable(&h, "kilo", "kilocode")
	pluginPath, err := hooks.KiloPluginPath(hooks.LevelUser)
	if err != nil {
		h.TelemetryStatus = TelemetryMissing
		h.Message = "Kilo plugin directory could not be resolved: " + err.Error()
		return h
	}
	h.ConfigPath = pluginPath
	// "kilo" is also the name of an unrelated terminal text editor (antirez/kilo and the many
	// "build your own editor" builds of it), so neither a `kilo` on PATH nor the config directory
	// Beacon itself creates says Kilo Code is installed. Kilo Code counts as present only on a
	// signal unique to it: a `kilocode` executable or a `kilo` that resolves into its npm package,
	// its data directory, or something in its config directory besides Beacon's own plugin.
	// Otherwise auto install would write a plugin for an editor, and that plugin's directory would
	// then keep the false detection alive.
	configDir := filepath.Dir(filepath.Dir(pluginPath))
	kiloCode := (h.ExecutablePath != "" && kiloExecutableIsKiloCodes(h.ExecutablePath)) ||
		kiloDataDirExists() || kiloConfigHasOwnFiles(configDir, pluginPath)
	if !kiloCode {
		if h.Detected {
			h.Detected = false
			h.TelemetryStatus = TelemetryMissing
			h.Message = "a `kilo` executable was found at " + h.ExecutablePath + ", but nothing identifies it as Kilo Code (no " +
				opencodesession.DefaultKiloDataDir() + "); it may be the kilo text editor"
			return h
		}
	} else {
		h.Detected = true
	}
	if fileExists(pluginPath) {
		data, _ := os.ReadFile(pluginPath)
		if strings.Contains(string(data), hooks.KiloManagedPluginMarker) {
			// KILO_PURE=1 disables all external plugins: the file is in place but Kilo will not
			// load it, so report it as disabled rather than work around the switch.
			if os.Getenv("KILO_PURE") == "1" {
				h.TelemetryStatus = TelemetryDisabled
				h.Message = "KILO_PURE=1 disables all external plugins, so Kilo will not load the Beacon plugin"
			} else {
				h.TelemetryStatus = TelemetryEnabled
				h.Message = "Beacon Kilo Code plugin is configured"
			}
		} else {
			h.TelemetryStatus = TelemetryDisabled
			h.Message = "Kilo plugin file exists but Beacon endpoint plugin was not found"
		}
	} else {
		h.TelemetryStatus = TelemetryMissing
		h.Message = "Beacon Kilo Code plugin was not found"
	}
	return h
}

// kiloExecutableIsKiloCodes reports whether an executable is Kilo Code's: named `kilocode`, or
// resolving into its npm package (@kilocode/cli).
func kiloExecutableIsKiloCodes(path string) bool {
	if name := strings.TrimSuffix(strings.ToLower(filepath.Base(path)), ".exe"); name == "kilocode" {
		return true
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		resolved = path
	}
	for _, p := range []string{path, resolved} {
		if strings.Contains(filepath.ToSlash(p), "/@kilocode/") {
			return true
		}
	}
	return false
}

// kiloDataDirExists reports whether Kilo Code's data directory, which holds kilo.db, exists.
func kiloDataDirExists() bool {
	dir := opencodesession.DefaultKiloDataDir()
	return dir != "" && dirExists(dir)
}

// kiloConfigHasOwnFiles reports whether Kilo's config directory holds anything other than the
// plugin Beacon writes there: Kilo's own config, or another plugin.
func kiloConfigHasOwnFiles(configDir, pluginPath string) bool {
	entries, err := os.ReadDir(configDir)
	if err != nil {
		return false
	}
	pluginDir := filepath.Dir(pluginPath)
	for _, entry := range entries {
		if filepath.Join(configDir, entry.Name()) != pluginDir {
			return true
		}
		plugins, err := os.ReadDir(pluginDir)
		if err != nil {
			continue
		}
		for _, plugin := range plugins {
			if filepath.Join(pluginDir, plugin.Name()) != pluginPath {
				return true
			}
		}
	}
	return false
}
