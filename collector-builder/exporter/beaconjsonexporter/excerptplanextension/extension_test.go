package excerptplanextension

import (
	"testing"

	"go.opentelemetry.io/collector/confmap"

	"github.com/asymptote-labs/agent-beacon/collector-builder/exporter/beaconjsonexporter"
	"github.com/asymptote-labs/agent-beacon/collector-builder/exporter/beaconjsonexporter/claudeapibodyprocessor"
)

// The CLI renders excerpt_plan for a collector that lists this exact name, so a collector listing it
// must take the setting where the CLI writes it -- claude_api_body and beaconjson -- or it would
// refuse the whole config. Renaming the marker turns excerpts off for every collector built after
// the rename.
func TestAListedMarkerMeansBothComponentsTakeTheExcerptPlan(t *testing.T) {
	if got := NewFactory().Type().String(); got != "beacon_excerpt_plan" {
		t.Fatalf("type = %q, want beacon_excerpt_plan", got)
	}
	const plan = "/var/lib/beacon/endpoint/rules/.excerpt-plan.json"
	processor := claudeapibodyprocessor.NewFactory().CreateDefaultConfig().(*claudeapibodyprocessor.Config)
	exporter := beaconjsonexporter.NewFactory().CreateDefaultConfig().(*beaconjsonexporter.Config)
	for name, cfg := range map[string]any{"claude_api_body": processor, "beaconjson": exporter} {
		if err := confmap.NewFromStringMap(map[string]any{"excerpt_plan": plan}).Unmarshal(cfg); err != nil {
			t.Fatalf("%s refuses excerpt_plan: %v", name, err)
		}
	}
	if processor.ExcerptPlan != plan || exporter.ExcerptPlan != plan {
		t.Fatalf("excerpt_plan = %q (claude_api_body), %q (beaconjson), want %q", processor.ExcerptPlan, exporter.ExcerptPlan, plan)
	}
}
