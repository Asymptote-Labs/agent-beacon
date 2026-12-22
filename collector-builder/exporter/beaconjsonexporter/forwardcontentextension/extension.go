// Package forwardcontentextension is a marker (see internal/marker): a collector that lists the
// beacon_forward_content extension in `beacon-otelcol components` has a beacon_forward_filter
// processor that takes content, which with "metadata" redacts the text of each forwarded runtime's
// logs and spans but the labels it knows (asymptoteobserve.OTLPLabel).
//
// A collector from before the setting refuses a whole config that names it, so the CLI renders it
// only for a collector that lists this extension. For any other it renders no OTLP forward at all
// rather than one that sends content, and install and repair refuse that collector.
package forwardcontentextension

import (
	"go.opentelemetry.io/collector/extension"

	"github.com/asymptote-labs/agent-beacon/collector-builder/exporter/beaconjsonexporter/internal/marker"
)

// Type is the component name the CLI looks for.
const Type = "beacon_forward_content"

func NewFactory() extension.Factory {
	return marker.NewFactory(Type)
}
