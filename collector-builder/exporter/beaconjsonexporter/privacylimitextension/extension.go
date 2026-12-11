// Package privacylimitextension is a marker (see internal/marker): a collector that lists the
// beacon_privacy_string_limit extension in `beacon-otelcol components` has a beacon_privacy
// processor that takes string_limit, which cuts every string at that many bytes after redacting it.
//
// splunk_hec sends OTLP as it arrives, so the CLI gives it pipelines of its own whose beacon_privacy
// carries string_limit, holding what reaches Splunk to the per-field limit the JSONL writer applies.
// A collector from before the setting refuses a whole config that names it, so the CLI renders it
// only for a collector that lists this extension; any other keeps splunk_hec in Beacon's pipelines,
// redacted but not cut, as before.
package privacylimitextension

import (
	"go.opentelemetry.io/collector/extension"

	"github.com/asymptote-labs/agent-beacon/collector-builder/exporter/beaconjsonexporter/internal/marker"
)

// Type is the component name the CLI looks for.
const Type = "beacon_privacy_string_limit"

func NewFactory() extension.Factory {
	return marker.NewFactory(Type)
}
