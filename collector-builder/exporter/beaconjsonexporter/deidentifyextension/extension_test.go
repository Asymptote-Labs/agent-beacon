package deidentifyextension

import (
	"testing"

	"go.opentelemetry.io/collector/confmap"

	"github.com/asymptote-labs/agent-beacon/collector-builder/exporter/beaconjsonexporter"
	"github.com/asymptote-labs/agent-beacon/collector-builder/exporter/beaconjsonexporter/falconhecexporter"
	"github.com/asymptote-labs/agent-beacon/collector-builder/exporter/beaconjsonexporter/privacyprocessor"
)

func TestAListedMarkerMeansAllEgressComponentsTakeDeidentifyConfig(t *testing.T) {
	if got := NewFactory().Type().String(); got != "beacon_deidentify" {
		t.Fatalf("type = %q, want beacon_deidentify", got)
	}
	const cfgPath = "/etc/beacon/endpoint/config.json"
	beaconExp := beaconjsonexporter.NewFactory().CreateDefaultConfig().(*beaconjsonexporter.Config)
	falconExp := falconhecexporter.NewFactory().CreateDefaultConfig().(*falconhecexporter.Config)
	privacyProc := privacyprocessor.NewFactory().CreateDefaultConfig().(*privacyprocessor.Config)
	for name, cfg := range map[string]any{
		"beaconjson":     beaconExp,
		"falcon_hec":     falconExp,
		"beacon_privacy": privacyProc,
	} {
		if err := confmap.NewFromStringMap(map[string]any{"deidentify_config": cfgPath}).Unmarshal(cfg); err != nil {
			t.Fatalf("%s refuses deidentify_config: %v", name, err)
		}
	}
	if beaconExp.DeidentifyConfig != cfgPath || falconExp.DeidentifyConfig != cfgPath || privacyProc.DeidentifyConfig != cfgPath {
		t.Fatalf("deidentify_config = %q (beaconjson), %q (falcon_hec), %q (beacon_privacy), want %q",
			beaconExp.DeidentifyConfig, falconExp.DeidentifyConfig, privacyProc.DeidentifyConfig, cfgPath)
	}
}
