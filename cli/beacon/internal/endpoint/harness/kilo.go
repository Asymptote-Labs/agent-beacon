package harness

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/hooks"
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
	if !h.Detected && dirExists(filepath.Dir(filepath.Dir(pluginPath))) {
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
