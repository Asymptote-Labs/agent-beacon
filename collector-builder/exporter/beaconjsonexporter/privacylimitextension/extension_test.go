package privacylimitextension

import (
	"context"
	"testing"

	"go.opentelemetry.io/collector/component/componenttest"
	"go.opentelemetry.io/collector/confmap"
	"go.opentelemetry.io/collector/extension/extensiontest"

	"github.com/asymptote-labs/agent-beacon/collector-builder/exporter/beaconjsonexporter/privacyprocessor"
)

// The CLI renders beacon_privacy's string_limit for a collector that lists this exact name, so a
// collector listing it must have a beacon_privacy that takes the setting; renaming the marker sends
// every collector built after the rename uncut text to Splunk again.
func TestAListedMarkerMeansBeaconPrivacyTakesStringLimit(t *testing.T) {
	f := NewFactory()
	if got := f.Type().String(); got != "beacon_privacy_string_limit" {
		t.Fatalf("type = %q, want beacon_privacy_string_limit", got)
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

	cfg := privacyprocessor.NewFactory().CreateDefaultConfig()
	if err := confmap.NewFromStringMap(map[string]any{"string_limit": 4096}).Unmarshal(cfg); err != nil {
		t.Fatalf("beacon_privacy refuses string_limit: %v", err)
	}
	if got := cfg.(*privacyprocessor.Config).StringLimit; got != 4096 {
		t.Fatalf("string_limit = %d, want 4096", got)
	}
}
