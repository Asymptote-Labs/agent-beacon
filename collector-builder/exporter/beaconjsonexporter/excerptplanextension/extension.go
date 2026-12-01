// Package excerptplanextension is a marker (see internal/marker): a collector that lists the
// beacon_excerpt_plan extension in `beacon-otelcol components` has a claude_api_body processor and
// a beaconjson exporter that take `excerpt_plan`, the excerpt plan of the endpoint's rules store.
//
// Collectors from before excerpts have neither setting and refuse a config that names it, which
// would stop every pipeline. The CLI therefore renders excerpt_plan only for a collector that lists
// this extension; any other gets the config without it.
package excerptplanextension

import (
	"go.opentelemetry.io/collector/extension"

	"github.com/asymptote-labs/agent-beacon/collector-builder/exporter/beaconjsonexporter/internal/marker"
)

// Type is the component name the CLI looks for.
const Type = "beacon_excerpt_plan"

func NewFactory() extension.Factory {
	return marker.NewFactory(Type)
}
