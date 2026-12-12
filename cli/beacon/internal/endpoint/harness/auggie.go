package harness

import (
	"encoding/json"
	"os"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/hooks"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// DiscoverAuggie reports whether Augment's Auggie CLI is present and whether Beacon's hooks are in
// its user settings.
//
// Its capability is "hooks": Auggie exports no OpenTelemetry Beacon can point at the local
// collector, so its hook system is the whole integration surface.
func DiscoverAuggie() Harness {
	h := known(asymptoteobserve.HarnessAuggie, "hooks")
	detectExecutable(&h, "auggie")

	settingsPath, err := hooks.AuggieSettingsPath(hooks.LevelUser)
	if err != nil {
		h.TelemetryStatus = TelemetryMissing
		h.Message = "Auggie agent directory could not be resolved: " + err.Error()
		return h
	}
	h.ConfigPath = settingsPath

	// Auggie installs through npm, which can leave the binary off the PATH this process inherited
	// while its agent directory is in use. Only settings.json counts as evidence, not the directory:
	// ~/.augment is also written by Augment's IDE extensions, which this integration does not cover.
	if !h.Detected && fileExists(settingsPath) {
		h.Detected = true
	}

	h.TelemetryStatus, h.Message = auggieStatus(settingsPath)
	return h
}

// auggieStatus classifies Auggie's settings.json. Invalid JSON is misconfigured rather than
// missing: Beacon's installer refuses to rewrite a file it cannot read, and "not found" would send
// the user looking in the wrong place.
func auggieStatus(path string) (TelemetryStatus, string) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return TelemetryMissing, "Auggie settings.json was not found"
		}
		return TelemetryMissing, err.Error()
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(data, &doc); err != nil {
		return TelemetryMisconfigured, "Auggie settings.json is not valid JSON; Beacon will not rewrite it until it is fixed"
	}
	if hooks.AuggieHookStatus(hooks.AuggieOptions{Level: hooks.LevelUser, UserMode: true}).Installed {
		return TelemetryEnabled, "Beacon endpoint hooks are configured in Auggie settings.json"
	}
	if _, ok := doc["hooks"]; ok {
		return TelemetryDisabled, "Auggie settings.json has hooks, but not Beacon's"
	}
	return TelemetryDisabled, "Auggie settings.json has no Beacon endpoint hooks"
}
