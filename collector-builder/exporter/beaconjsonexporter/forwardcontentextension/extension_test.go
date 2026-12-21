package forwardcontentextension

import (
	"context"
	"testing"

	"go.opentelemetry.io/collector/component/componenttest"
	"go.opentelemetry.io/collector/confmap"
	"go.opentelemetry.io/collector/extension/extensiontest"

	"github.com/asymptote-labs/agent-beacon/collector-builder/exporter/beaconjsonexporter/forwardfilterprocessor"
)

// The CLI renders beacon_forward_filter's content for a collector that lists this exact name, so a
// collector listing it must have a beacon_forward_filter that takes the setting; a renamed marker
// would leave every collector built after the rename without an OTLP forward in metadata mode.
func TestAListedMarkerMeansTheForwardFilterTakesContent(t *testing.T) {
	f := NewFactory()
	if got := f.Type().String(); got != "beacon_forward_content" {
		t.Fatalf("type = %q, want beacon_forward_content", got)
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

	cfg := forwardfilterprocessor.NewFactory().CreateDefaultConfig()
	if err := confmap.NewFromStringMap(map[string]any{"content": "metadata"}).Unmarshal(cfg); err != nil {
		t.Fatalf("beacon_forward_filter refuses content: %v", err)
	}
	if got := cfg.(*forwardfilterprocessor.Config).Content; got != "metadata" {
		t.Fatalf("content = %q, want metadata", got)
	}
}
