package collector

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
)

func stubComponents(t *testing.T, out string, err error) {
	t.Helper()
	previous := listComponents
	listComponents = func(context.Context, string) ([]byte, error) { return []byte(out), err }
	t.Cleanup(func() { listComponents = previous })
}

// The v1.3.32 release collector lists these, and refuses a config that names claude_api_body.
const releaseComponents = `buildinfo:
    command: beacon-otelcol
    version: 0.121.0
receivers:
    - name: otlp
processors:
    - name: batch
      module: go.opentelemetry.io/collector/processor/batchprocessor v0.121.0
    - name: memory_limiter
      module: go.opentelemetry.io/collector/processor/memorylimiterprocessor v0.121.0
exporters:
    - name: beaconjson
extensions:
    - name: health_check
`

// baselineComponents is a collector with exactly the components the config names with no
// capabilities and no destination.
const baselineComponents = `buildinfo:
    command: beacon-otelcol
receivers:
    - name: otlp
processors:
    - name: batch
    - name: memory_limiter
    - name: claude_api_body
      module: github.com/asymptote-labs/agent-beacon/collector-builder/exporter/beaconjsonexporter v0.0.0
exporters:
    - name: beaconjson
extensions:
    - name: health_check
    - name: loopback_host
`

// withComponent is listing with name added to its kind's list ("processors", "extensions", ...).
func withComponent(listing, kinds, name string) string {
	return strings.Replace(listing, kinds+":\n", kinds+":\n    - name: "+name+"\n", 1)
}

func TestCheckComponentsRefusesACollectorWithoutTheBodyProcessor(t *testing.T) {
	stubComponents(t, releaseComponents, nil)
	err := CheckComponents("/usr/local/bin/beacon-otelcol", testConfig(t))
	if err == nil || !strings.Contains(err.Error(), `"claude_api_body" processor`) || !strings.Contains(err.Error(), "/usr/local/bin/beacon-otelcol") {
		t.Fatalf("CheckComponents = %v, want the missing processor and the binary named", err)
	}
	// Every missing component is named at once, so one replacement is enough.
	if !strings.Contains(err.Error(), `"loopback_host" extension`) {
		t.Fatalf("CheckComponents = %v, want the missing extension named too", err)
	}
}

func TestCheckComponentsAcceptsACollectorWithTheBodyProcessor(t *testing.T) {
	stubComponents(t, baselineComponents, nil)
	if err := CheckComponents("beacon-otelcol", testConfig(t)); err != nil {
		t.Fatalf("CheckComponents = %v, want a collector that has claude_api_body accepted", err)
	}
}

// What a destination adds to the config is required of the collector too -- its exporter, and
// beacon_privacy, which redacts before the fanout -- so an install that turns one on is refused up
// front rather than leaving a collector that will not start.
func TestCheckComponentsRequiresWhatEachDestinationAdds(t *testing.T) {
	for _, tc := range []struct {
		name         string
		destinations *endpointconfig.Destinations
		components   map[string]string // name -> listing section
	}{
		{"splunk", &endpointconfig.Destinations{SplunkHEC: &endpointconfig.SplunkHEC{Endpoint: "https://splunk.example/services/collector", Token: "t"}},
			map[string]string{"splunk_hec": "exporters", "beacon_privacy": "processors"}},
		{"falcon", &endpointconfig.Destinations{FalconHEC: &endpointconfig.FalconHEC{Endpoint: "https://falcon.example/api/v1/ingest/hec", Token: "t"}},
			map[string]string{"falcon_hec": "exporters", "beacon_privacy": "processors"}},
		{"otlp forward over HTTP", &endpointconfig.Destinations{OTLPForward: &endpointconfig.OTLPForward{Endpoint: "https://otel.example", Protocol: endpointconfig.OTLPForwardProtocolHTTP}},
			map[string]string{"otlphttp": "exporters", ForwardFilterProcessor: "processors", "beacon_privacy": "processors"}},
		{"otlp forward over gRPC", &endpointconfig.Destinations{OTLPForward: &endpointconfig.OTLPForward{Endpoint: "otel.example:4317"}},
			map[string]string{"otlp": "exporters", ForwardFilterProcessor: "processors", "beacon_privacy": "processors"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testConfig(t)
			cfg.Destinations = tc.destinations
			stubComponents(t, baselineComponents, nil)
			err := CheckComponents("beacon-otelcol", cfg)
			for name, kinds := range tc.components {
				if want := `"` + name + `" ` + strings.TrimSuffix(kinds, "s"); err == nil || !strings.Contains(err.Error(), want) {
					t.Fatalf("CheckComponents = %v, want %s named", err, want)
				}
			}
			listing := baselineComponents
			for name, kinds := range tc.components {
				listing = withComponent(listing, kinds, name)
			}
			stubComponents(t, listing, nil)
			if err := CheckComponents("beacon-otelcol", cfg); err != nil {
				t.Fatalf("CheckComponents = %v, want a collector with them accepted", err)
			}
		})
	}
}

// Collector v0.165 lists the OTLP exporters as otlp_grpc and otlp_http, and only those. Held to what
// a release collector really prints, an install with an OTLP forward is accepted, and its config names
// the exporter as that collector lists it; v1.3.68 to v1.4.6 rendered the old names and refused their
// own collector.
func TestCheckComponentsAcceptsTheReleaseCollectorWithAnOTLPForward(t *testing.T) {
	listing, err := os.ReadFile("testdata/release-components-v1.4.6.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		protocol, endpoint, exporter string
	}{
		{endpointconfig.OTLPForwardProtocolGRPC, "otel.example:4317", "otlp_grpc/forward"},
		{endpointconfig.OTLPForwardProtocolHTTP, "https://otel.example", "otlp_http/forward"},
	} {
		t.Run(tc.protocol, func(t *testing.T) {
			stubComponents(t, string(listing), nil)
			cfg := testConfig(t)
			cfg.Destinations = &endpointconfig.Destinations{OTLPForward: &endpointconfig.OTLPForward{Endpoint: tc.endpoint, Protocol: tc.protocol}}
			if err := CheckComponents("beacon-otelcol", cfg); err != nil {
				t.Fatalf("CheckComponents = %v, want the release collector accepted", err)
			}
			rendered := renderConfig(cfg, capabilitiesFor("beacon-otelcol"))
			if !strings.Contains(rendered, "  "+tc.exporter+":\n") || !strings.Contains(rendered, "exporters: ["+tc.exporter+"]") {
				t.Fatalf("config does not name the exporter as %s:\n%s", tc.exporter, rendered)
			}
		})
	}
}

// A forward that leaves content out needs a collector whose forward filter can: given the release
// collector from before the setting, install is refused, and a config rendered for that collector
// anyway has no forward rather than one that sends content. The collector that lists the marker
// gets the forward with content: metadata.
func TestAMetadataForwardNeedsACollectorThatCanLeaveContentOut(t *testing.T) {
	listing, err := os.ReadFile("testdata/release-components-v1.4.6.yaml")
	if err != nil {
		t.Fatal(err)
	}
	cfg := testConfig(t)
	cfg.Destinations = &endpointconfig.Destinations{OTLPForward: &endpointconfig.OTLPForward{Endpoint: "otel.example:4317", Content: endpointconfig.OTLPForwardContentMetadata}}

	stubComponents(t, string(listing), nil)
	if err := CheckComponents("beacon-otelcol", cfg); err == nil || !strings.Contains(err.Error(), "--otlp-forward-content metadata") {
		t.Fatalf("CheckComponents = %v, want the collector refused for the metadata forward", err)
	}
	if rendered := renderConfig(cfg, capabilitiesFor("beacon-otelcol")); strings.Contains(rendered, "/forward") {
		t.Fatalf("config for a collector that cannot leave content out still forwards:\n%s", rendered)
	}

	stubComponents(t, withComponent(string(listing), "extensions", ForwardContentExtension), nil)
	if err := CheckComponents("beacon-otelcol", cfg); err != nil {
		t.Fatalf("CheckComponents = %v, want the collector with the marker accepted", err)
	}
	rendered := renderConfig(cfg, capabilitiesFor("beacon-otelcol"))
	if !strings.Contains(rendered, "    content: metadata\n") || !strings.Contains(rendered, "exporters: [otlp_grpc/forward]") {
		t.Fatalf("config does not forward metadata only:\n%s", rendered)
	}
}

// A stand-in that cannot list its components is not judged on them.
func TestCheckComponentsAcceptsABinaryThatCannotListComponents(t *testing.T) {
	for name, stub := range map[string]struct {
		out string
		err error
	}{
		"command fails":    {"", errors.New("exit status 1")},
		"prints non-YAML":  {"fake beacon-otelcol for smoke test\n", nil},
		"lists processors": {"processors: []\n", nil},
	} {
		t.Run(name, func(t *testing.T) {
			stubComponents(t, stub.out, stub.err)
			if err := CheckComponents("beacon-otelcol", testConfig(t)); err != nil {
				t.Fatalf("CheckComponents = %v, want nil", err)
			}
		})
	}
}
