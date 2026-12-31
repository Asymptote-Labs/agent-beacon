package lifecycle

import (
	"os"
	"path/filepath"
	"testing"

	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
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
