package inventory

import (
	"os"
	"path/filepath"
	"testing"
)

// Junie's config.json is the user's whole config, so a file that exists is not an install: only
// Beacon's hook command marks it managed, and JUNIE_HOME moves where it is looked for.
func TestScanReportsJunieConfigOnlyAsManagedWhenBeaconWroteIt(t *testing.T) {
	home := t.TempDir()
	work := t.TempDir()
	root := filepath.Join(t.TempDir(), "junie-root")
	t.Setenv("JUNIE_HOME", root)
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(root, "config.json")

	if err := os.WriteFile(configPath, []byte(`{"model":"x","hooks":{"PreToolUse":[{"hooks":[{"type":"command","command":"~/.junie/hooks/check.sh"}]}]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	config := findConfig(Scan(Options{HomeDir: home, WorkingDir: work}).Configs, "junie_cli", configPath)
	if config == nil || !config.Exists {
		t.Fatalf("scan did not report %s under JUNIE_HOME", configPath)
	}
	if config.BeaconManaged {
		t.Fatal("a config carrying only the user's own hook was reported as Beacon-managed")
	}

	if err := os.WriteFile(configPath, []byte(`{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"'/opt/beacon/bin/beacon-hooks' --platform junie --log '/l' stop"}]}]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	config = findConfig(Scan(Options{HomeDir: home, WorkingDir: work}).Configs, "junie_cli", configPath)
	if config == nil || !config.BeaconManaged {
		t.Fatal("a config carrying Beacon's junie hook was not reported as Beacon-managed")
	}
}
