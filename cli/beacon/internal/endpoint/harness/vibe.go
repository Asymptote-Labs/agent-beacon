package harness

import (
	"os"

	"github.com/pelletier/go-toml/v2"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/hooks"
)

// DiscoverVibe reports whether Mistral Vibe is present and whether Beacon's hooks are in its
// user-level hooks.toml.
//
// Its capability is "hooks": Vibe is not configured to export OpenTelemetry Beacon can point at the
// local collector, so its engine-hook system is the whole integration surface.
func DiscoverVibe() Harness {
	h := Harness{Name: "mistral_vibe", DisplayName: "Mistral Vibe", Capability: "hooks"}
	detectExecutable(&h, "vibe")

	configPath, err := hooks.VibeConfigPath(hooks.LevelUser)
	if err != nil {
		h.TelemetryStatus = TelemetryMissing
		h.Message = "Mistral Vibe data directory could not be resolved: " + err.Error()
		return h
	}
	h.ConfigPath = configPath

	// Vibe installs through npm, which can leave the binary off the PATH this process inherited while
	// its hooks file is in use. The hooks.toml is evidence of the integration surface.
	if !h.Detected && fileExists(configPath) {
		h.Detected = true
	}

	h.TelemetryStatus, h.Message = vibeStatus(configPath)
	return h
}

// vibeStatus classifies Vibe's hooks.toml. Invalid TOML is misconfigured rather than missing:
// Beacon's installer refuses to rewrite a file it cannot read, and "not found" would send the user
// looking in the wrong place.
func vibeStatus(path string) (TelemetryStatus, string) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return TelemetryMissing, "Mistral Vibe hooks.toml was not found"
		}
		return TelemetryMissing, err.Error()
	}
	var doc map[string]interface{}
	if err := toml.Unmarshal(data, &doc); err != nil {
		return TelemetryMisconfigured, "Mistral Vibe hooks.toml is not valid TOML; Beacon will not rewrite it until it is fixed"
	}
	if hooks.VibeHookStatus(hooks.VibeOptions{Level: hooks.LevelUser, UserMode: true}).Installed {
		return TelemetryEnabled, "Beacon endpoint hooks are configured in Mistral Vibe hooks.toml"
	}
	if _, ok := doc["hooks"]; ok {
		return TelemetryDisabled, "Mistral Vibe hooks.toml has hooks, but not Beacon's"
	}
	return TelemetryDisabled, "Mistral Vibe hooks.toml has no Beacon endpoint hooks"
}
