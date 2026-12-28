package deidentifyextension

import (
	"testing"

	"go.opentelemetry.io/collector/confmap"

	"github.com/asymptote-labs/agent-beacon/collector-builder/exporter/beaconjsonexporter"
)

func TestAListedMarkerMeansBeaconJSONTakesDeidentifyConfig(t *testing.T) {
	if got := NewFactory().Type().String(); got != "beacon_deidentify" {
		t.Fatalf("type = %q, want beacon_deidentify", got)
	}
	const cfgPath = "/etc/beacon/endpoint/config.json"
	exporter := beaconjsonexporter.NewFactory().CreateDefaultConfig().(*beaconjsonexporter.Config)
	if err := confmap.NewFromStringMap(map[string]any{"deidentify_config": cfgPath}).Unmarshal(exporter); err != nil {
		t.Fatalf("beaconjson refuses deidentify_config: %v", err)
	}
	if exporter.DeidentifyConfig != cfgPath {
		t.Fatalf("deidentify_config = %q, want %q", exporter.DeidentifyConfig, cfgPath)
	}
}
