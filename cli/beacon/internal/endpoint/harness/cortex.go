package harness

import (
	"os"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/hooks"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// DiscoverCortex reports whether Snowflake Cortex Code is present and whether Beacon's hooks are
// installed in its user-level hooks.json.
//
// Its capability is "hooks": Cortex Code's OpenTelemetry settings belong to Snowflake's own
// telemetry, and what Beacon configures is its Claude Code-shaped hook system.
func DiscoverCortex() Harness {
	h := known(asymptoteobserve.HarnessCortexCode, "hooks")
	detectExecutable(&h, "cortex")

	hooksPath, err := hooks.CortexHooksPath(hooks.LevelUser)
	if err != nil {
		h.TelemetryStatus = TelemetryMissing
		h.Message = "Cortex Code directory could not be resolved: " + err.Error()
		return h
	}
	h.ConfigPath = hooksPath

	// The installer puts the binary under ~/.local/bin, which a login shell adds to PATH and a
	// launchd or systemd job usually does not; the directory it keeps its conversations and
	// hooks in is evidence the runtime is in use.
	home, _ := os.UserHomeDir()
	if !h.Detected && dirExists(hooks.CortexHomeDirForHome(home)) {
		h.Detected = true
	}

	h.TelemetryStatus, h.Message = cortexStatus(hooksPath)
	return h
}

// cortexStatus classifies Cortex Code's hooks.json. A file that does not parse is misconfigured,
// not missing: the installer refuses to touch it, and Cortex Code skips it with only a warning in
// its own log.
func cortexStatus(path string) (TelemetryStatus, string) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return TelemetryMissing, "Cortex Code hooks file was not found"
		}
		return TelemetryMissing, err.Error()
	}
	settings, err := decodeSettings("Cortex Code", path, data)
	if err != nil {
		return TelemetryMisconfigured, err.Error()
	}
	// Cortex Code's own kill switch: Beacon's hooks can be in the file and never run.
	if disabled, ok := settings["disableAllHooks"].(bool); ok && disabled {
		return TelemetryDisabled, "Cortex Code hooks are disabled by disableAllHooks in hooks.json"
	}
	installed, err := hooks.ConfigHasEndpointHook(data, "cortex")
	if err != nil || !installed {
		return TelemetryDisabled, "Cortex Code hooks file exists but Beacon endpoint hooks were not found"
	}
	return TelemetryEnabled, "Beacon Cortex Code hooks are configured"
}
