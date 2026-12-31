package collector

import (
	"context"
	"fmt"
	"os/exec"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
)

// capabilities are the parts of the collector config that a collector this CLI accepts may not be
// able to take. A collector refuses a whole config that names a component or a setting it does not
// have, and with it every pipeline, for every runtime. So renderConfig writes each of these only
// where its field is set, and ConfigYAML sets the fields from the collector the config is for
// (capabilitiesFor); with none set, renderConfig writes only what every collector CheckComponents
// accepts can take. A new optional component or setting is added here, with how a collector shows
// it has it -- a marker extension it lists, like ExcerptPlanExtension -- never rendered on its own.
type capabilities struct {
	// PeerAttribution renders the beacon_otlp_http receiver, the beacon_peer processor and
	// peer_user; see PeerAttribution and PeerLookupExtension.
	PeerAttribution bool
	// ExcerptPlan renders excerpt_plan on claude_api_body and beaconjson; see ExcerptPlanExtension.
	ExcerptPlan bool
	// CommandOutputPlan points excerpt_plan at the store's whole plan (textscan.PlanPath) rather
	// than the plan of the fields a collector from before command.output takes; see
	// CommandOutputPlanExtension.
	CommandOutputPlan bool
	// PrivacyStringLimit gives splunk_hec pipelines of its own whose beacon_privacy takes
	// string_limit; see PrivacyStringLimitExtension.
	PrivacyStringLimit bool
	// ForwardContent renders content on beacon_forward_filter, which a forward in metadata mode
	// needs; see ForwardContentExtension.
	ForwardContent bool
	// OTLPGRPCExporter and OTLPHTTPExporter render the OTLP forward's exporter under its current
	// type name, otlp_grpc or otlp_http, for a collector that lists it; see otlpForwardExporters.
	OTLPGRPCExporter bool
	OTLPHTTPExporter bool
	// Deidentify renders deidentify_config on beaconjson when local de-identification is enabled;
	// see DeidentifyExtension.
	Deidentify bool
}

// ExcerptPlanExtension is the marker a collector lists in `beacon-otelcol components` when its
// claude_api_body and beaconjson take excerpt_plan (collector-builder/.../excerptplanextension).
// A collector from before excerpts refuses that setting, so the config for it leaves it out, and it
// cuts text as it always did. No config names the marker.
const ExcerptPlanExtension = "beacon_excerpt_plan"

// CommandOutputPlanExtension is the marker a collector lists in `beacon-otelcol components` when
// the excerpt plan its claude_api_body and beaconjson read may hold command.output
// (collector-builder/.../commandoutputplanextension). A collector that lists only
// ExcerptPlanExtension refuses a whole plan that names that field, and with it the excerpts of
// every rule, so the config for it names the store's plan of the fields it takes
// (textscan.CompatPlanPath). No config names the marker.
const CommandOutputPlanExtension = "beacon_command_output_plan"

// PrivacyStringLimitExtension is the marker a collector lists in `beacon-otelcol components` when
// its beacon_privacy takes string_limit (collector-builder/.../privacylimitextension). A collector
// from before the setting refuses it, so the config for it keeps splunk_hec in Beacon's own
// pipelines, where what Splunk gets is redacted but not cut. No config names the marker.
const PrivacyStringLimitExtension = "beacon_privacy_string_limit"

// ForwardContentExtension is the marker a collector lists in `beacon-otelcol components` when its
// beacon_forward_filter takes content (collector-builder/.../forwardcontentextension). A collector
// from before the setting refuses it, and the forward must not send content its configuration
// leaves out, so the config for such a collector has no OTLP forward at all, and CheckComponents
// refuses it. No config names the marker.
const ForwardContentExtension = "beacon_forward_content"

// DeidentifyExtension is the marker a collector lists in `beacon-otelcol components` when its
// beaconjson exporter takes deidentify_config (collector-builder/.../deidentifyextension). A
// collector from before de-identification refuses that setting, so the config for it leaves it out.
// No config names the marker.
const DeidentifyExtension = "beacon_deidentify"

// capabilitiesOf is what a collector that lists listing can take. A collector that cannot list its
// components has the zero listing, and gets only what needs no marker.
func capabilitiesOf(listing componentListing) capabilities {
	return capabilities{
		PeerAttribution:    PeerAttribution && (!peerLookupMarkerRequired || listing.has("extension", PeerLookupExtension)),
		ExcerptPlan:        listing.has("extension", ExcerptPlanExtension),
		CommandOutputPlan:  listing.has("extension", CommandOutputPlanExtension),
		PrivacyStringLimit: listing.has("extension", PrivacyStringLimitExtension),
		ForwardContent:     listing.has("extension", ForwardContentExtension),
		OTLPGRPCExporter:   listing.has("exporter", otlpForwardExporters[endpointconfig.OTLPForwardProtocolGRPC].current),
		OTLPHTTPExporter:   listing.has("exporter", otlpForwardExporters[endpointconfig.OTLPForwardProtocolHTTP].current),
		Deidentify:         listing.has("extension", DeidentifyExtension),
	}
}

// capabilitiesFor is what the collector binary can take, from the components it lists; "" is no
// collector at all.
func capabilitiesFor(binary string) capabilities {
	var listing componentListing
	if binary != "" {
		listing, _ = readComponents(binary)
	}
	return capabilitiesOf(listing)
}

// capabilitiesForConfig is capabilitiesFor the collector cfg runs: the binary install, repair and
// the CI session resolve from cfg.Collector.BinaryPath, and that install and repair check with
// CheckComponents, before they write the config. When de-identification is enabled and the
// collector's components cannot be read (missing binary, timeout, or parse error), Deidentify
// fails closed to true so ConfigYAML still renders deidentify_config rather than silently
// dropping it and allowing raw PII to be written.
func capabilitiesForConfig(cfg endpointconfig.Config) capabilities {
	binary, err := ResolveBinary(cfg.Collector.BinaryPath)
	if err != nil {
		binary = ""
	}
	var listing componentListing
	ok := false
	if binary != "" {
		listing, ok = readComponents(binary)
	}
	caps := capabilitiesOf(listing)
	if !ok && deidentifyEnabled(cfg) {
		caps.Deidentify = true
	}
	return caps
}

// TakesExcerptPlan reports whether the config install and repair render for cfg gives the
// collector the excerpt plan: whether the collector cfg runs lists ExcerptPlanExtension. When it
// does not (it predates excerpts, or cannot list its components), rendering the config again
// leaves the plan out again; only another collector binary changes that.
func TakesExcerptPlan(cfg endpointconfig.Config) bool {
	return capabilitiesForConfig(cfg).ExcerptPlan
}

// listComponents runs `beacon-otelcol components`, which prints what the binary was built with.
var listComponents = func(ctx context.Context, binary string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, binary, "components")
	cmd.WaitDelay = componentsWaitDelay
	return cmd.Output()
}

type namedComponents []struct {
	Name string `yaml:"name"`
}

// componentListing is what `beacon-otelcol components` prints, by kind.
type componentListing struct {
	Receivers  namedComponents `yaml:"receivers"`
	Processors namedComponents `yaml:"processors"`
	Extensions namedComponents `yaml:"extensions"`
	Exporters  namedComponents `yaml:"exporters"`
}

func (l componentListing) has(kind, name string) bool {
	var list namedComponents
	switch kind {
	case "receiver":
		list = l.Receivers
	case "processor":
		list = l.Processors
	case "extension":
		list = l.Extensions
	case "exporter":
		list = l.Exporters
	}
	for _, c := range list {
		if c.Name == name {
			return true
		}
	}
	return false
}

// readComponents lists binary's components. ok is false for a binary that cannot list them -- a
// stand-in, or a build without the command -- or whose listing does not parse: nothing to judge it on.
func readComponents(binary string) (componentListing, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), componentsTimeout)
	defer cancel()
	out, err := listComponents(ctx, binary)
	if err != nil {
		return componentListing{}, false
	}
	var listed componentListing
	if yaml.Unmarshal(out, &listed) != nil || len(listed.Processors) == 0 {
		return componentListing{}, false
	}
	return listed, true
}

// CheckComponents refuses a collector binary that lacks a component named by the config cfg
// renders for it.
//
// Packages and archives ship the collector beside the CLI from the same release, so this fails only
// when something else is picked up: an older beacon-otelcol earlier on PATH, or one passed with
// --collector. Without it, install writes the config, the collector rejects it at start, and
// nothing is captured until someone reads the collector's own log.
//
// The components required are read from that config itself -- the one the binary gets, with the
// capabilities its listing shows -- so whatever the config names, for whatever cfg turns on (the
// restricted log access mode's beacon_ingest, an OTLP forward's exporter, a HEC destination), is
// required, and nothing it leaves out is.
//
// A binary that cannot list its components -- a stand-in, or a build that does not support the
// command -- is not refused: there is nothing to judge it on, and it fails at start as it would
// have before.
func CheckComponents(binary string, cfg endpointconfig.Config) error {
	listing, ok := readComponents(binary)
	if !ok {
		if deidentifyEnabled(cfg) {
			return fmt.Errorf("collector %s could not list its components (`%s components`), so Beacon cannot verify local de-identification support; "+
				"use the %s from the same Beacon release, or pass --collector with one", binary, BinaryName, BinaryName)
		}
		return nil
	}
	var rendered struct {
		Receivers  map[string]any `yaml:"receivers"`
		Processors map[string]any `yaml:"processors"`
		Exporters  map[string]any `yaml:"exporters"`
		Extensions map[string]any `yaml:"extensions"`
	}
	if err := yaml.Unmarshal([]byte(renderConfig(cfg, capabilitiesOf(listing))), &rendered); err != nil {
		return fmt.Errorf("render the collector config: %w", err)
	}
	var missing []string
	for _, section := range []struct {
		kind  string
		named map[string]any
	}{
		{"receiver", rendered.Receivers},
		{"processor", rendered.Processors},
		{"exporter", rendered.Exporters},
		{"extension", rendered.Extensions},
	} {
		absent := map[string]bool{}
		for id := range section.named {
			// An ID is type[/name]; the collector lists types.
			if name, _, _ := strings.Cut(id, "/"); !listing.has(section.kind, name) {
				absent[fmt.Sprintf("%q %s", name, section.kind)] = true
			}
		}
		names := make([]string, 0, len(absent))
		for name := range absent {
			names = append(names, name)
		}
		sort.Strings(names)
		missing = append(missing, names...)
	}
	if len(missing) > 0 {
		return fmt.Errorf("collector %s is older than this beacon CLI: it has no %s, which the collector config needs; "+
			"use the %s from the same Beacon release, or pass --collector with one", binary, strings.Join(missing, ", "), BinaryName)
	}
	if forwardsMetadataOnly(cfg) && !capabilitiesOf(listing).ForwardContent {
		return fmt.Errorf("collector %s is older than this beacon CLI: it cannot leave content out of the OTLP forward (--otlp-forward-content metadata), so it would get no forward at all; "+
			"use the %s from the same Beacon release, or pass --collector with one", binary, BinaryName)
	}
	if deidentifyEnabled(cfg) && !capabilitiesOf(listing).Deidentify {
		return fmt.Errorf("collector %s is older than this beacon CLI: it does not support local de-identification (deidentify_config); "+
			"use the %s from the same Beacon release, or pass --collector with one", binary, BinaryName)
	}
	return nil
}

// forwardsMetadataOnly reports whether cfg has an OTLP forward that leaves content out.
func forwardsMetadataOnly(cfg endpointconfig.Config) bool {
	if cfg.Destinations == nil || cfg.Destinations.OTLPForward == nil {
		return false
	}
	forward := cfg.Destinations.OTLPForward
	return (forward.Enabled || strings.TrimSpace(forward.Endpoint) != "") && forward.MetadataOnly()
}

// deidentifyEnabled reports whether cfg turns on local de-identification.
func deidentifyEnabled(cfg endpointconfig.Config) bool {
	return cfg.Deidentify != nil && cfg.Deidentify.Enabled
}

// componentsTimeout bounds `beacon-otelcol components`. A variable for tests.
var componentsTimeout = 10 * time.Second

// componentsWaitDelay is how long listComponents waits, after the timeout kills the binary, for its
// output pipes to close. A child the binary started keeps them open after the binary is killed (a
// shell script's commands are such children), and without a bound Output() would wait for that child
// however long it runs, so a binary that hangs on `components` would stall install, repair and every
// config render, which consult this listing for the config's capabilities.
const componentsWaitDelay = 2 * time.Second
