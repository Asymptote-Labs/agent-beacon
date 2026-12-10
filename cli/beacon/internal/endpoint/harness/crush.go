package harness

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/hooks"
)

// DiscoverCrush reports whether Charm's Crush is present and whether Beacon's hooks are in its
// user crush.json.
//
// Its capability is "hooks": Crush exports no OpenTelemetry Beacon can point at the local
// collector, so its hook system is the integration surface.
func DiscoverCrush() Harness {
	h := Harness{Name: "crush", DisplayName: "Crush", Capability: "hooks"}
	detectExecutable(&h, "crush")

	configPath, err := hooks.CrushConfigPath(hooks.LevelUser)
	if err != nil {
		h.TelemetryStatus = TelemetryMissing
		h.Message = "Crush config directory could not be resolved: " + err.Error()
		return h
	}
	h.ConfigPath = configPath

	// A binary off this process's PATH (go install, a version manager) still leaves the user
	// config or the data directory where Crush records its projects.
	if !h.Detected {
		if home, err := os.UserHomeDir(); err == nil {
			h.Detected = fileExists(configPath) || fileExists(filepath.Join(crushDataDirForHome(home), "projects.json"))
		}
	}

	status := hooks.CrushHookStatus(hooks.CrushOptions{Level: hooks.LevelUser, UserMode: true})
	switch status.State {
	case "installed", "stale", "modified":
		h.TelemetryStatus = TelemetryEnabled
	case "unreadable":
		h.TelemetryStatus = TelemetryMisconfigured
	case "absent":
		h.TelemetryStatus = TelemetryDisabled
		if !fileExists(configPath) {
			h.TelemetryStatus = TelemetryMissing
		}
	default:
		h.TelemetryStatus = TelemetryMissing
	}
	h.Message = status.Message
	return h
}

// crushDataDirForHome is Crush's data directory: CRUSH_GLOBAL_DATA, else XDG_DATA_HOME/crush,
// else %LOCALAPPDATA%\crush on Windows and ~/.local/share/crush elsewhere.
func crushDataDirForHome(home string) string {
	if dir := strings.TrimSpace(os.Getenv("CRUSH_GLOBAL_DATA")); dir != "" {
		return dir
	}
	if dir := strings.TrimSpace(os.Getenv("XDG_DATA_HOME")); dir != "" {
		return filepath.Join(dir, "crush")
	}
	if runtime.GOOS == "windows" {
		local := strings.TrimSpace(os.Getenv("LOCALAPPDATA"))
		if local == "" {
			local = filepath.Join(home, "AppData", "Local")
		}
		return filepath.Join(local, "crush")
	}
	return filepath.Join(home, ".local", "share", "crush")
}
