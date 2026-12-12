package inventory

import (
	"os"
	"path/filepath"
	"testing"
)

// Auggie's settings.json is the user's whole settings, so a file that exists is not an install:
// only Beacon's hook command marks it managed. AUGGIE_CODING_AGENT_DIR moves the user file, and a
// workspace's .augment/settings.json is scanned too, because Auggie runs its hooks untrusted.
func TestScanReportsAuggieSettingsOnlyAsManagedWhenBeaconWroteThem(t *testing.T) {
	home := t.TempDir()
	work := t.TempDir()
	root := filepath.Join(t.TempDir(), "auggie-root")
	t.Setenv("AUGGIE_CODING_AGENT_DIR", root)
	t.Setenv("AUGMENT_CACHE_DIR", "")
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	userPath := filepath.Join(root, "settings.json")

	if err := os.WriteFile(userPath, []byte(`{"model":"x","hooks":{"PreToolUse":[{"hooks":[{"type":"command","command":"~/.augment/hooks/check.sh"}]}]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	config := findConfig(Scan(Options{HomeDir: home, WorkingDir: work}).Configs, "auggie", userPath)
	if config == nil || !config.Exists {
		t.Fatalf("scan did not report %s under AUGGIE_CODING_AGENT_DIR", userPath)
	}
	if config.BeaconManaged {
		t.Fatal("settings carrying only the user's own hook were reported as Beacon-managed")
	}

	beacon := `{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"'/opt/beacon/bin/beacon-hooks' --platform auggie --log '/l' stop","timeout":30000}]}]}}`
	if err := os.WriteFile(userPath, []byte(beacon), 0o600); err != nil {
		t.Fatal(err)
	}
	config = findConfig(Scan(Options{HomeDir: home, WorkingDir: work}).Configs, "auggie", userPath)
	if config == nil || !config.BeaconManaged {
		t.Fatal("settings carrying Beacon's auggie hook were not reported as Beacon-managed")
	}

	projectPath := filepath.Join(work, ".augment", "settings.json")
	if err := os.MkdirAll(filepath.Dir(projectPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(projectPath, []byte(beacon), 0o600); err != nil {
		t.Fatal(err)
	}
	config = findConfig(Scan(Options{HomeDir: home, WorkingDir: work}).Configs, "auggie", projectPath)
	if config == nil || config.Scope != ScopeProject || !config.BeaconManaged {
		t.Fatalf("workspace settings = %#v, want a Beacon-managed project-scope config", config)
	}
}
