package lifecycle

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/service"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

func TestBuildConfigPreservesDeidentifyAndSidecarCleanup(t *testing.T) {
	testenv.SetHome(t, t.TempDir())
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")

	initial := endpointconfig.Config{
		UserMode: true,
		LogPath:  logPath,
		Deidentify: &asymptoteobserve.DeidentifyConfig{
			Enabled:     true,
			CustomTerms: []asymptoteobserve.DeidentifyTerm{{Label: "CLIENT", Term: "Northwind"}},
		},
	}
	cfgPath, err := endpointconfig.Save(initial)
	if err != nil {
		t.Fatalf("Save: %v", err)
	}
	sidecarPath := asymptoteobserve.DeidentifySidecarPath(cfgPath)
	keyPath := asymptoteobserve.DeidentifyKeyPath(cfgPath)
	if _, err := os.Stat(sidecarPath); err != nil {
		t.Fatalf("expected deidentify.json sidecar after Save: %v", err)
	}
	if _, err := os.Stat(keyPath); err != nil {
		t.Fatalf("expected deidentify-key after Save: %v", err)
	}

	// buildConfig during repair must preserve existing Deidentify settings.
	rebuilt := buildConfig(InstallOptions{UserMode: true, LogPath: logPath})
	if rebuilt.Deidentify == nil || !rebuilt.Deidentify.Enabled || len(rebuilt.Deidentify.CustomTerms) != 1 {
		t.Fatalf("buildConfig dropped Deidentify: %+v", rebuilt.Deidentify)
	}
}

func TestPreflightAndRepairRejectInvalidDeidentifyBeforeTeardown(t *testing.T) {
	testenv.SetHome(t, t.TempDir())
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")

	// Hand-edited config.json with an RE2-invalid PCRE lookahead pattern (even with enabled=false,
	// because Save validates the deidentify block regardless of enabled).
	cfgPath := endpointconfig.ConfigPath(true)
	if err := os.MkdirAll(filepath.Dir(cfgPath), 0o700); err != nil {
		t.Fatal(err)
	}
	rawCfg := `{"user_mode":true,"log_path":"` + filepath.ToSlash(logPath) + `","deidentify":{"enabled":false,"custom_patterns":[{"label":"TICKET","pattern":"(?=foo)bar"}]}}`
	if err := os.WriteFile(cfgPath, []byte(rawCfg), 0o600); err != nil {
		t.Fatal(err)
	}

	// Place a sentinel collector config and manifest to prove Repair refuses before teardown.
	collectorCfgPath := endpointconfig.Default(true, logPath).Collector.ConfigPath
	if err := os.MkdirAll(filepath.Dir(collectorCfgPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(collectorCfgPath, []byte("sentinel: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := writeManifest(true, Manifest{UserMode: true, Files: []string{collectorCfgPath}}); err != nil {
		t.Fatal(err)
	}

	built := buildConfig(InstallOptions{UserMode: true, LogPath: logPath})
	if err := preflight(built, false, service.KindAuto); err == nil || !strings.Contains(err.Error(), "invalid deidentify configuration") {
		t.Fatalf("preflight err = %v, want invalid deidentify configuration", err)
	}

	if _, err := Repair(InstallOptions{UserMode: true, LogPath: logPath}); err == nil || !strings.Contains(err.Error(), "invalid deidentify configuration") {
		t.Fatalf("Repair err = %v, want invalid deidentify configuration", err)
	}

	// Teardown must not have run: the existing collector config file must still be intact.
	got, err := os.ReadFile(collectorCfgPath)
	if err != nil {
		t.Fatalf("collector config was removed by Repair before validation: %v", err)
	}
	if string(got) != "sentinel: true\n" {
		t.Fatalf("collector config modified unexpectedly: %q", string(got))
	}
}
