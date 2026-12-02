// Package peerlookupextension is a marker (see internal/marker): a collector that lists the
// beacon_peer_lookup extension in `beacon-otelcol components` has a beacon_peer processor that can
// ask the operating system who owns a loopback client socket on Linux, macOS and Windows.
//
// Collectors from before macOS and Windows support already carry beacon_peer and beacon_otlp_http,
// built with a lookup that always answers "unsupported" there, so their component lists alone do
// not tell the CLI whether peer attribution would name anyone. A config rendered with peer_user for
// such a collector would record every OTLP event with no user at all, where it used to carry the
// collector's account. The CLI therefore renders peer attribution on macOS and Windows only for a
// collector that lists this extension, and the previous config otherwise.
package peerlookupextension

import (
	"go.opentelemetry.io/collector/extension"

	"github.com/asymptote-labs/agent-beacon/collector-builder/exporter/beaconjsonexporter/internal/marker"
)

// Type is the component name the CLI looks for.
const Type = "beacon_peer_lookup"

func NewFactory() extension.Factory {
	return marker.NewFactory(Type)
}
