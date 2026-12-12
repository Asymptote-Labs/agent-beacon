package harness

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/hooks"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// DiscoverAmp reports whether Amp (Sourcegraph's ampcode) is present and whether Beacon is
// observing it.
//
// Its capability is "plugin": Amp has no hooks configuration and no OpenTelemetry export, and its
// documented observation surface is the TypeScript plugin API, so what Beacon installs is one
// plugin file and what this reports is the state of that file.
func DiscoverAmp() Harness {
	h := known(asymptoteobserve.HarnessAmp, "plugin")
	detectExecutable(&h, "amp")

	pluginPath, err := hooks.AmpPluginPath(hooks.LevelUser)
	if err != nil {
		h.TelemetryStatus = TelemetryMissing
		h.Message = "Amp plugin directory could not be resolved: " + err.Error()
		return h
	}
	h.ConfigPath = pluginPath

	// "amp" is also the name of an unrelated terminal text editor, which keeps its own config.yml in
	// the same ~/.config/amp directory. Neither an `amp` on PATH nor that directory says which one
	// is installed, so Amp counts as present only on a signal unique to Sourcegraph's: its
	// settings.json, its plugins directory, or an executable that resolves into its npm package or
	// its installer's ~/.amp/bin. Otherwise auto install would write a plugin into the editor's
	// config directory.
	configDir := filepath.Dir(filepath.Dir(pluginPath))
	sourcegraph := fileExists(filepath.Join(configDir, "settings.json")) ||
		dirExists(filepath.Dir(pluginPath)) ||
		(h.ExecutablePath != "" && ampExecutableIsSourcegraphs(h.ExecutablePath))
	if !sourcegraph {
		if h.Detected {
			h.Detected = false
			h.TelemetryStatus = TelemetryMissing
			h.Message = "an `amp` executable was found at " + h.ExecutablePath + ", but nothing identifies it as Sourcegraph Amp (no " +
				filepath.Join(configDir, "settings.json") + "); it may be the amp text editor"
			return h
		}
		h.TelemetryStatus, h.Message = TelemetryMissing, "Amp was not found"
		return h
	}
	// Amp installed somewhere this process's PATH does not reach (a version manager, an editor
	// extension's bundled CLI) is still found by its settings.
	h.Detected = true

	h.TelemetryStatus, h.Message = ampStatus(pluginPath)
	return h
}

// ampExecutableIsSourcegraphs reports whether an `amp` on PATH is Sourcegraph's: npm links it into
// the @sourcegraph/amp package, and the native installer puts it in ~/.amp/bin.
func ampExecutableIsSourcegraphs(path string) bool {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		resolved = path
	}
	for _, p := range []string{path, resolved} {
		slashed := filepath.ToSlash(p)
		if strings.Contains(slashed, "/@sourcegraph/amp/") || strings.Contains(slashed, "/.amp/bin/") {
			return true
		}
	}
	return false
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
