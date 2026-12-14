package dashboard

import (
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/inventory"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/tokens"
)

// TokenCoverage is the coverage report `beacon token-usage --coverage` and the dashboard serve
// (tokens.CoverageFor), joined against the configs the inventory scanner finds Beacon set up. Both
// read it here, so they cannot come to different conclusions about one log.
func TokenCoverage(events []schema.Event, harness string) tokens.CoverageReport {
	scanned := scanInventory(inventory.Options{}).Configs
	configs := make([]tokens.InstalledConfig, len(scanned))
	for i, config := range scanned {
		configs[i] = tokens.InstalledConfig{
			Runtime:       config.Runtime,
			Path:          config.Path,
			Kind:          config.ConfigKind,
			BeaconManaged: config.BeaconManaged,
			Exists:        config.Exists,
		}
	}
	return tokens.CoverageFor(events, configs, harness)
}
