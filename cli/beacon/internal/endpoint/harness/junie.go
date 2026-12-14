package harness

import (
	"encoding/json"
	"os"
	"path/filepath"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/hooks"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// DiscoverJunie reports whether JetBrains Junie CLI is present and whether Beacon's hooks are in
// its user config.
//
// Its capability is "hooks": Junie exports no OpenTelemetry Beacon can point at the local
// collector, so its hook system is the whole integration surface.
func DiscoverJunie() Harness {
	h := known(asymptoteobserve.HarnessJunieCLI, "hooks")
	detectExecutable(&h, "junie")

	configPath, err := hooks.JunieConfigPath(hooks.LevelUser)
	if err != nil {
		h.TelemetryStatus = TelemetryMissing
		h.Message = "Junie data directory could not be resolved: " + err.Error()
		return h
	}
	h.ConfigPath = configPath

	// Junie installs through npm or a standalone script, either of which can leave the binary off
	// the PATH this process inherited while its data directory (JUNIE_HOME, or ~/.junie) is in
	// use. That directory counts as evidence, as it does for Kimi Code and Qwen Code.
	if !h.Detected && dirExists(filepath.Dir(configPath)) {
		h.Detected = true
	}

	h.TelemetryStatus, h.Message = junieStatus(configPath)
	return h
}

// junieStatus classifies Junie's config.json. Invalid JSON is misconfigured rather than missing:
// Beacon's installer refuses to rewrite a file it cannot read, and "not found" would send the
// user looking in the wrong place.
func junieStatus(path string) (TelemetryStatus, string) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return TelemetryMissing, "Junie config.json was not found"
		}
		return TelemetryMissing, err.Error()
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(data, &doc); err != nil {
		return TelemetryMisconfigured, "Junie config.json is not valid JSON; Beacon will not rewrite it until it is fixed"
	}
	if hooks.JunieHookStatus(hooks.JunieOptions{Level: hooks.LevelUser, UserMode: true}).Installed {
		return TelemetryEnabled, "Beacon endpoint hooks are configured in Junie config.json"
	}
	if _, ok := doc["hooks"]; ok {
		return TelemetryDisabled, "Junie config.json has hooks, but not Beacon's"
	}
	return TelemetryDisabled, "Junie config.json has no Beacon endpoint hooks"
}
