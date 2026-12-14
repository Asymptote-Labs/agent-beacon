package datadog

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

func TestConfigSnippetUsesConfiguredPath(t *testing.T) {
	got, err := ConfigSnippet("/tmp/beacon/runtime.jsonl")
	if err != nil {
		t.Fatalf("ConfigSnippet returned unexpected error: %v", err)
	}
	if !strings.Contains(got, "/tmp/beacon/runtime.jsonl") {
		t.Fatalf("snippet did not include configured path: %s", got)
	}
	if strings.Contains(got, "{{LOG_PATH}}") {
		t.Fatalf("snippet still contains template token: %s", got)
	}
	for _, want := range []string{
		"logs:",
		"type: file",
		"service: beacon-endpoint-agent",
		"source: beacon",
		"vendor:beacon",
		"product:endpoint-agent",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("snippet missing %q: %s", want, got)
		}
	}
}

func TestInstallPackWritesExpectedFiles(t *testing.T) {
	dir := t.TempDir()
	if err := InstallPack(dir, "/tmp/beacon/runtime.jsonl"); err != nil {
		t.Fatalf("InstallPack returned error: %v", err)
	}
	for _, name := range []string{"README.md", "conf.yaml", "sample-event.jsonl"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Fatalf("expected %s: %v", name, err)
		}
	}
	config, err := os.ReadFile(filepath.Join(dir, "conf.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(config), "/tmp/beacon/runtime.jsonl") {
		t.Fatalf("generated conf.yaml missing configured log path: %s", config)
	}
}

func TestSampleEventsCoverValidationHookAndOTelShapes(t *testing.T) {
	scanner := bufio.NewScanner(strings.NewReader(mustRead("pack/sample-event.jsonl")))
	var sawValidation, sawHook, sawOTel bool
	for scanner.Scan() {
		var doc map[string]interface{}
		if err := json.Unmarshal(scanner.Bytes(), &doc); err != nil {
			t.Fatalf("sample-event.jsonl is not valid JSONL: %v", err)
		}
		if destination, ok := doc["destination"].(map[string]interface{}); ok && destination["type"] == "datadog" {
			sawValidation = true
		}
		if _, ok := doc["tool"].(map[string]interface{}); ok {
			sawHook = true
		}
		if raw, ok := doc["raw"].(map[string]interface{}); ok && raw["otel_signal"] != nil {
			sawOTel = true
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	if !sawValidation || !sawHook || !sawOTel {
		t.Fatalf("sample events should include validation, hook-rich, and OTel shapes; validation=%t hook=%t otel=%t", sawValidation, sawHook, sawOTel)
	}
}

// The Agent drops a line only when its own event block carries the writer's repeat mark: every
// marked line, as the writer encodes it and as it encodes a line cut down to fit, and no line whose
// mark-like text sits anywhere else.
func TestLogProcessingRuleDropsExactlyTheMarkedLines(t *testing.T) {
	var config struct {
		Logs []struct {
			LogProcessingRules []struct {
				Type    string `yaml:"type"`
				Pattern string `yaml:"pattern"`
			} `yaml:"log_processing_rules"`
		} `yaml:"logs"`
	}
	rendered, err := ConfigSnippet("/tmp/beacon/runtime.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal([]byte(rendered), &config); err != nil {
		t.Fatal(err)
	}
	if len(config.Logs) != 1 || len(config.Logs[0].LogProcessingRules) != 1 || config.Logs[0].LogProcessingRules[0].Type != "exclude_at_match" {
		t.Fatalf("want one exclude_at_match rule: %+v", config.Logs)
	}
	// The Agent compiles the pattern with Go's regexp package and drops a line it matches anywhere.
	exclude := regexp.MustCompile(config.Logs[0].LogProcessingRules[0].Pattern)

	event := func(info asymptoteobserve.EventInfo, raw map[string]interface{}, output string) asymptoteobserve.Event {
		e := asymptoteobserve.Event{
			Timestamp: "2026-12-10T10:00:00.000000000Z", Sequence: 7, Vendor: asymptoteobserve.Vendor,
			Product: asymptoteobserve.Product, SchemaVersion: "1.0", Event: info,
			Action:   &asymptoteobserve.ActionInfo{ID: "toolu_1", Kind: "tool_call"},
			Endpoint: asymptoteobserve.EndpointInfo{Hostname: "mac", OS: "darwin"},
			Harness:  asymptoteobserve.HarnessInfo{Name: "claude_code", CollectionMethod: "otlp"},
			Raw:      raw,
		}
		if output != "" {
			e.Command = &asymptoteobserve.CommandInfo{Command: "ls", Output: output}
		}
		return e
	}
	encode := func(e asymptoteobserve.Event) string {
		data, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	// cut encodes e as the writer does when the line is over the limit: decoded, cut down and
	// encoded again, its keys in sorted order.
	cut := func(e asymptoteobserve.Event) string {
		data, err := asymptoteobserve.FitEventLine([]byte(encode(e)), 4096, nil)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(string(data), `{"action":`) {
			t.Fatalf("the cut line kept its encoding: %s", data)
		}
		return string(data)
	}
	huge := strings.Repeat("x", 8192)
	marked := asymptoteobserve.EventInfo{ID: "e1", Kind: "agent_runtime", Action: "command.executed", Category: "command", Fidelity: "observed", Repeat: true}
	unmarked := marked
	unmarked.Repeat = false
	nested := map[string]interface{}{"event": map[string]interface{}{"kind": "agent_runtime", "action": "command.executed", "repeat": true}}

	for name, line := range map[string]string{
		"marked":            encode(event(marked, nil, "")),
		"marked without id": encode(event(asymptoteobserve.EventInfo{Kind: "agent_runtime", Action: "prompt.submitted", Repeat: true}, nil, "")),
		"marked and cut":    cut(event(marked, map[string]interface{}{"body": huge}, huge)),
	} {
		if !exclude.MatchString(line) {
			t.Errorf("%s line is sent: %s", name, line)
		}
	}
	for name, line := range map[string]string{
		"unmarked":               encode(event(unmarked, nil, "")),
		"unmarked and cut":       cut(event(unmarked, map[string]interface{}{"body": huge}, huge)),
		"marked event in raw":    encode(event(unmarked, nested, "")),
		"mark in another block":  encode(event(unmarked, map[string]interface{}{"repeat": true}, "")),
		"marked line as a value": encode(event(unmarked, nil, encode(event(marked, nil, "")))),
	} {
		if exclude.MatchString(line) {
			t.Errorf("%s line is dropped: %s", name, line)
		}
	}
	scanner := bufio.NewScanner(strings.NewReader(mustRead("pack/sample-event.jsonl")))
	for scanner.Scan() {
		if exclude.Match(scanner.Bytes()) {
			t.Errorf("sample line is dropped: %s", scanner.Text())
		}
	}
}
