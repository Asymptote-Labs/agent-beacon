package collector

import (
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
)

func restrictedConfig(userMode bool) endpointconfig.Config {
	cfg := endpointconfig.Default(userMode, "/var/log/beacon-agent/runtime.jsonl")
	cfg.LogAccess = "restricted"
	return cfg
}

func parsedYAML(t *testing.T, text string) map[string]interface{} {
	t.Helper()
	var doc map[string]interface{}
	if err := yaml.Unmarshal([]byte(text), &doc); err != nil {
		t.Fatalf("collector config is not YAML: %v\n%s", err, text)
	}
	return doc
}

func TestConfigYAMLServesTheIngestSocketInTheRestrictedMode(t *testing.T) {
	doc := parsedYAML(t, ConfigYAML(restrictedConfig(false)))
	extensions := doc["extensions"].(map[string]interface{})
	ingest, ok := extensions[IngestExtension].(map[string]interface{})
	if !ok {
		t.Fatalf("no %s extension: %v", IngestExtension, extensions)
	}
	if ingest["log_path"] != "/var/log/beacon-agent/runtime.jsonl" {
		t.Fatalf("log_path = %v", ingest["log_path"])
	}
	// The exporter and the extension append to one log, so they must rotate it the same way.
	exporter := doc["exporters"].(map[string]interface{})["beaconjson"].(map[string]interface{})
	if ingest["rotate_bytes"] != exporter["rotate_bytes"] || ingest["rotate_archives"] != exporter["rotate_archives"] {
		t.Fatalf("rotation differs: ingest %v/%v, exporter %v/%v", ingest["rotate_bytes"], ingest["rotate_archives"], exporter["rotate_bytes"], exporter["rotate_archives"])
	}
	service := doc["service"].(map[string]interface{})
	enabled := service["extensions"].([]interface{})
	if len(enabled) != 3 || enabled[0] != "health_check" || enabled[1] != "loopback_host" || enabled[2] != IngestExtension {
		t.Fatalf("service extensions = %v", enabled)
	}
}

func TestConfigYAMLLeavesTheIngestSocketOutOtherwise(t *testing.T) {
	for name, cfg := range map[string]endpointconfig.Config{
		"shared":                  endpointconfig.Default(false, "/var/log/beacon-agent/runtime.jsonl"),
		"restricted in user mode": restrictedConfig(true),
	} {
		text := ConfigYAML(cfg)
		if strings.Contains(text, IngestExtension) {
			t.Errorf("%s: config names %s:\n%s", name, IngestExtension, text)
		}
		service := parsedYAML(t, text)["service"].(map[string]interface{})
		if enabled := service["extensions"].([]interface{}); len(enabled) != 2 || enabled[0] != "health_check" || enabled[1] != "loopback_host" {
			t.Errorf("%s: service extensions = %v", name, enabled)
		}
	}
}

func TestCheckComponentsRequiresTheIngestExtensionInTheRestrictedMode(t *testing.T) {
	const binary = "/opt/beacon/bin/beacon-otelcol"
	stubComponents(t, baselineComponents, nil)
	if err := CheckComponents(binary, endpointconfig.Default(false, "/var/log/beacon-agent/runtime.jsonl")); err != nil {
		t.Fatalf("shared mode: %v", err)
	}
	err := CheckComponents(binary, restrictedConfig(false))
	if err == nil || !strings.Contains(err.Error(), `"`+IngestExtension+`" extension`) {
		t.Fatalf("an old collector without %s = %v", IngestExtension, err)
	}
	stubComponents(t, withComponent(baselineComponents, "extensions", IngestExtension), nil)
	if err := CheckComponents(binary, restrictedConfig(false)); err != nil {
		t.Fatalf("a collector with %s: %v", IngestExtension, err)
	}
}

// A Windows log path reaches the extension intact: its backslashes are escaped in the YAML, not
// read as escape sequences.
func TestConfigYAMLCarriesAWindowsLogPath(t *testing.T) {
	cfg := restrictedConfig(false)
	cfg.LogPath = `C:\ProgramData\Beacon\Endpoint\logs\runtime.jsonl`
	doc := parsedYAML(t, ConfigYAML(cfg))
	ingest := doc["extensions"].(map[string]interface{})[IngestExtension].(map[string]interface{})
	if ingest["log_path"] != cfg.LogPath {
		t.Fatalf("log_path = %q, want %q", ingest["log_path"], cfg.LogPath)
	}
}
