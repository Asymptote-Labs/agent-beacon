package harness

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/hooks"
)

// DiscoverAmp reports whether Amp (Sourcegraph's ampcode) is present and whether Beacon is
// observing it.
//
// Its capability is "plugin": Amp has no hooks configuration and no OpenTelemetry export, and its
// documented observation surface is the TypeScript plugin API, so what Beacon installs is one
// plugin file and what this reports is the state of that file.
func DiscoverAmp() Harness {
	h := Harness{Name: "amp", DisplayName: "Amp", Capability: "plugin"}
	detectExecutable(&h, "amp")

	pluginPath, err := hooks.AmpPluginPath(hooks.LevelUser)
	if err != nil {
		h.TelemetryStatus = TelemetryMissing
		h.Message = "Amp plugin directory could not be resolved: " + err.Error()
		return h
	}
	h.ConfigPath = pluginPath

	// Amp installed somewhere this process's PATH does not reach (a version manager, an editor
	// extension's bundled CLI) still keeps its settings directory, the one the plugin directory
	// lives under.
	if !h.Detected && dirExists(filepath.Dir(filepath.Dir(pluginPath))) {
		h.Detected = true
	}

	h.TelemetryStatus, h.Message = ampStatus(pluginPath)
	return h
}

// ampStatus classifies the plugin file at path. A beacon.ts without Beacon's marker is somebody
// else's plugin sharing the filename, so it is reported as disabled rather than enabled.
func ampStatus(path string) (TelemetryStatus, string) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return TelemetryMissing, "Beacon Amp plugin was not found"
		}
		return TelemetryMissing, err.Error()
	}
	if !strings.Contains(string(data), hooks.AmpManagedPluginMarker) {
		return TelemetryDisabled, "Amp plugin file exists but Beacon endpoint plugin was not found"
	}
	return TelemetryEnabled, "Beacon Amp plugin is configured"
}
