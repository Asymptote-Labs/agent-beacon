package commandoutputplanextension

import (
	"context"
	"testing"

	"go.opentelemetry.io/collector/component/componenttest"
	"go.opentelemetry.io/collector/extension/extensiontest"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/textscan"
)

// The CLI points excerpt_plan at the store's whole plan for a collector that lists this exact name,
// so a collector listing it must search with a plan that holds command.output, which claude_api_body
// and beaconjson load through asymptoteobserve.ExcerptsFor, or it would drop the excerpts of every
// rule. Renaming the marker gives every collector built after the rename the plan without
// command.output.
func TestAListedMarkerMeansTheCollectorTakesAPlanWithCommandOutput(t *testing.T) {
	f := NewFactory()
	if got := f.Type().String(); got != "beacon_command_output_plan" {
		t.Fatalf("type = %q, want beacon_command_output_plan", got)
	}
	ext, err := f.Create(context.Background(), extensiontest.NewNopSettings(f.Type()), f.CreateDefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	if err := ext.Start(context.Background(), componenttest.NewNopHost()); err != nil {
		t.Fatal(err)
	}
	if err := ext.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}

	plan := &textscan.Plan{EngineSpec: "test", Fields: map[string]*textscan.PlanField{
		textscan.FieldCommandOutput: {Patterns: []string{`PROBE-MARK-[0-9]+`}, Rules: []textscan.PlanRule{{ID: "r", When: textscan.Pattern(0)}}},
	}}
	plan.Seal()
	path := textscan.PlanPath(t.TempDir())
	if err := textscan.WritePlanFile(path, plan); err != nil {
		t.Fatal(err)
	}
	if err := asymptoteobserve.ExcerptsFor(path, asymptoteobserve.BackgroundExcerptBudget).Load(); err != nil {
		t.Fatalf("the collector refuses a plan with command.output: %v", err)
	}
}
