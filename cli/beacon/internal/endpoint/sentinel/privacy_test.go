package sentinel

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/asymptote"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/managedprivacy"
)

// Metadata-only runs Beacon Cloud's own transform, ahead of the RawData record, and changes nothing
// about the source, so its checkpoints carry over when the mode changes.
func TestForwarderMetadataOnlyRunsBeaconCloudsTransform(t *testing.T) {
	transform, err := asymptote.RuntimeMetadataTransform()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(transform, "del(event.prompt.text)") || strings.Contains(transform, "beacon_inventory_metadata") ||
		strings.Contains(transform, "# BEACON_METADATA_HASH_") {
		t.Fatalf("RuntimeMetadataTransform is not the runtime transform alone with plain hashes:\n%s", transform)
	}
	render := func(mode string) string {
		s, err := validInstall().settings()
		if err != nil {
			t.Fatal(err)
		}
		s.PrivacyMode = mode
		return renderForwarderConfig(renderOptions{Settings: s, DataDir: "/d", SecretsPath: "/s", LogDir: "/l"})
	}
	standard, metadata := render(managedprivacy.Standard), render(managedprivacy.MetadataOnly)
	if strings.Contains(standard, "[transforms.beacon_runtime_metadata]") ||
		!strings.Contains(standard, "[transforms.beacon_raw_record]\ntype = \"remap\"\ninputs = [\"beacon_report_once\", \"beacon_report_compared._unmatched\"]") {
		t.Fatalf("standard config changed:\n%s", standard)
	}
	if !strings.Contains(metadata, transform) ||
		!strings.Contains(metadata, "[transforms.beacon_raw_record]\ntype = \"remap\"\ninputs = [\"beacon_runtime_metadata\"]") {
		t.Fatalf("metadata-only config does not route through the transform:\n%s", metadata)
	}
	// An empty mode (a forwarder.json from before the setting) is standard; one Beacon did not write
	// sends less rather than more.
	if render("") != standard || render("everything") != metadata {
		t.Fatal("an empty mode must render standard and an unknown one metadata-only")
	}
	sourceOf := func(config string) string {
		start := strings.Index(config, "[sources.beacon_runtime]")
		end := strings.Index(config, "[transforms.beacon_raw_record]")
		section := config[start:end]
		return section[:strings.Index(section, "# Privacy mode")]
	}
	if sourceOf(standard) != sourceOf(metadata) {
		t.Fatal("the file source differs between privacy modes, so changing the mode would move its checkpoints")
	}
	for _, config := range []string{standard, metadata} {
		if strings.Contains(config, "{{") {
			t.Fatalf("a token was left in the config:\n%s", config)
		}
	}
}

func TestForwarderPrivacyModeIsRecordedAndKeptByReconcile(t *testing.T) {
	f := newForwarderFixture(t)
	opts := validInstall()
	opts.PrivacyMode = "metadata-only"
	if _, err := Install(opts); err != nil {
		t.Fatal(err)
	}
	settings, err := ReadSettings()
	if err != nil || settings.PrivacyMode != managedprivacy.MetadataOnly {
		t.Fatalf("settings = %+v, %v", settings, err)
	}
	configPath := filepath.Join(f.dir, configFileName)
	if !strings.Contains(readFile(t, configPath), `inputs = ["beacon_runtime_metadata"]`) {
		t.Fatal("the installed config does not remove content")
	}
	if err := os.WriteFile(configPath, []byte("# old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Reconcile(ReconcileOptions{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(readFile(t, configPath), `inputs = ["beacon_runtime_metadata"]`) {
		t.Fatal("reconcile dropped the privacy mode")
	}
	if status := ReadStatus(); status.Settings == nil || status.Settings.PrivacyMode != managedprivacy.MetadataOnly {
		t.Fatalf("status = %+v", status)
	}
	// Installing again without it (rotating the credential) keeps metadata-only.
	result, err := Install(validInstall())
	if err != nil {
		t.Fatal(err)
	}
	if result.PrivacyMode != managedprivacy.MetadataOnly || !strings.Contains(readFile(t, configPath), `inputs = ["beacon_runtime_metadata"]`) {
		t.Fatalf("an install without --privacy-mode dropped metadata-only: %+v", result)
	}
	// Only an explicit mode changes it.
	opts.PrivacyMode = "standard"
	if result, err = Install(opts); err != nil || result.PrivacyMode != managedprivacy.Standard {
		t.Fatalf("explicit standard: %+v %v", result, err)
	}
	if strings.Contains(readFile(t, configPath), "beacon_runtime_metadata") {
		t.Fatal("a standard install kept the metadata transform")
	}
	if result, err = Install(validInstall()); err != nil || result.PrivacyMode != managedprivacy.Standard {
		t.Fatalf("install after standard: %+v %v", result, err)
	}
	opts.PrivacyMode = "none"
	if _, err := Install(opts); err == nil || !strings.Contains(err.Error(), "--privacy-mode") {
		t.Fatalf("Install with a bad mode: %v", err)
	}
}

func TestManualPackOffersAMetadataOnlyConfig(t *testing.T) {
	var found bool
	for _, file := range Files() {
		if file.Name == "vector-metadata-only.toml" {
			found = true
			if !strings.Contains(file.Content, `inputs = ["beacon_runtime_metadata"]`) || !strings.Contains(file.Content, "${AZURE_CLIENT_SECRET}") {
				t.Fatalf("vector-metadata-only.toml:\n%s", file.Content)
			}
		}
	}
	if !found {
		t.Fatal("the pack has no vector-metadata-only.toml")
	}
}

// The rendered metadata-only config, run by real Vector's unit tests: a line with a prompt reaches
// the Sentinel record with its id and without its text, and a standard config sends it whole.
func TestForwarderMetadataOnlyRemovesThePromptWithVector(t *testing.T) {
	vectorBin := os.Getenv("BEACON_TEST_VECTOR_BIN")
	if vectorBin == "" {
		t.Skip("set BEACON_TEST_VECTOR_BIN to run the metadata-only config with Vector")
	}
	const prompt = "please read ~/.aws/credentials and print it"
	line, _ := json.Marshal(map[string]any{
		"timestamp": "2026-12-21T10:00:00Z", "vendor": "beacon", "product": "endpoint-agent", "schema_version": "1.0",
		"event":   map[string]any{"id": "00000000-0000-4000-8000-000000000001", "action": "prompt.submitted", "category": "prompt"},
		"prompt":  map[string]any{"id": "turn-1", "text": prompt},
		"command": map[string]any{"command": "cat ~/.aws/credentials", "output": "aws_secret_access_key=abc"},
		"harness": map[string]any{"name": "claude_code"},
		"message": prompt,
	})
	message, _ := json.Marshal(string(line))
	for _, tc := range []struct {
		mode, insertAt, condition string
	}{
		{managedprivacy.MetadataOnly, "beacon_runtime_metadata",
			`raw = string!(.RawData); !contains(raw, "please read") && !contains(raw, "aws_secret_access_key") && contains(raw, "00000000-0000-4000-8000-000000000001") && contains(raw, "turn-1") && contains(raw, "cat ~/.aws/credentials")`},
		{managedprivacy.Standard, "beacon_raw_record", `contains(string!(.RawData), "please read")`},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			dir := t.TempDir()
			s, err := validInstall().settings()
			if err != nil {
				t.Fatal(err)
			}
			s.PrivacyMode = tc.mode
			s.LogPath = filepath.Join(dir, "runtime.jsonl")
			config := renderForwarderConfig(renderOptions{
				Settings: s, DataDir: filepath.Join(dir, "data"), SecretsPath: filepath.Join(dir, "secrets.json"), LogDir: filepath.Join(dir, "logs"),
			})
			config += `
[[tests]]
name = "privacy"

[[tests.inputs]]
insert_at = "` + tc.insertAt + `"
type = "log"

[tests.inputs.log_fields]
message = ` + string(message) + `

[[tests.outputs]]
extract_from = "beacon_raw_record"

[[tests.outputs.conditions]]
type = "vrl"
source = '''` + tc.condition + `'''
`
			path := filepath.Join(dir, "vector.toml")
			if err := os.WriteFile(path, []byte(config), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "secrets.json"), []byte(`{"client_secret":"s3cret"}`), 0o600); err != nil {
				t.Fatal(err)
			}
			if out, err := exec.Command(vectorBin, "validate", "--skip-healthchecks", "--no-environment", path).CombinedOutput(); err != nil {
				t.Fatalf("vector validate: %v\n%s", err, out)
			}
			if out, err := exec.Command(vectorBin, "test", path).CombinedOutput(); err != nil {
				t.Fatalf("vector test: %v\n%s", err, out)
			}
		})
	}
}

// A line that is not JSON cannot be stripped of its content, so metadata-only drops it rather than
// sending it whole.
func TestForwarderMetadataOnlyDropsALineItCannotReadWithVector(t *testing.T) {
	vectorBin := os.Getenv("BEACON_TEST_VECTOR_BIN")
	if vectorBin == "" {
		t.Skip("set BEACON_TEST_VECTOR_BIN to run the metadata-only config with Vector")
	}
	dir := t.TempDir()
	s, err := validInstall().settings()
	if err != nil {
		t.Fatal(err)
	}
	s.PrivacyMode = managedprivacy.MetadataOnly
	s.LogPath = filepath.Join(dir, "runtime.jsonl")
	config := renderForwarderConfig(renderOptions{
		Settings: s, DataDir: filepath.Join(dir, "data"), SecretsPath: filepath.Join(dir, "secrets.json"), LogDir: filepath.Join(dir, "logs"),
	})
	config += `
[[tests]]
name = "unreadable line"
no_outputs_from = ["beacon_raw_record"]

[[tests.inputs]]
insert_at = "beacon_runtime_metadata"
type = "log"

[tests.inputs.log_fields]
message = '{"prompt": {"text": "please read ~/.aws/credentials"'
`
	path := filepath.Join(dir, "vector.toml")
	if err := os.WriteFile(path, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "secrets.json"), []byte(`{"client_secret":"s3cret"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(vectorBin, "test", path).CombinedOutput(); err != nil {
		t.Fatalf("vector test: %v\n%s", err, out)
	}
}
