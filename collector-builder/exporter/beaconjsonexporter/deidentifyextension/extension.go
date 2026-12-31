// Package deidentifyextension is a marker (see internal/marker): a collector that lists the
// beacon_deidentify extension in `beacon-otelcol components` has a beaconjson exporter that
// takes `deidentify_config`, pointing at the endpoint config for local de-identification.
//
// Collectors from before de-identification do not know that setting and would refuse a config
// that names it, stopping every pipeline. The CLI therefore renders deidentify_config only for
// a collector that lists this extension.
package deidentifyextension

import (
	"go.opentelemetry.io/collector/extension"

	"github.com/asymptote-labs/agent-beacon/collector-builder/exporter/beaconjsonexporter/internal/marker"
)

// Type is the component name the CLI looks for.
const Type = "beacon_deidentify"

func NewFactory() extension.Factory {
	return marker.NewFactory(Type)
}
