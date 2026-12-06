// Package commandoutputplanextension is a marker (see internal/marker): a collector that lists the
// beacon_command_output_plan extension in `beacon-otelcol components` has a claude_api_body
// processor and a beaconjson exporter that read an excerpt plan holding command.output, and keep
// the excerpts of a command's output past their cut.
//
// Collectors that list only beacon_excerpt_plan refuse a whole plan that names command.output, and
// with it the excerpts of every rule. The CLI therefore points excerpt_plan at the store's whole
// plan only for a collector that lists this extension; any other that takes a plan gets the plan
// of the fields it knows.
package commandoutputplanextension

import (
	"go.opentelemetry.io/collector/extension"

	"github.com/asymptote-labs/agent-beacon/collector-builder/exporter/beaconjsonexporter/internal/marker"
)

// Type is the component name the CLI looks for.
const Type = "beacon_command_output_plan"

func NewFactory() extension.Factory {
	return marker.NewFactory(Type)
}
