package inventory

import (
	"os"
	"path/filepath"
	"testing"
)

// Junie CLI's config.json is the user's own file and holds every hook Junie runs, so the scan
// reports it whether or not Beacon wrote to it, and calls it managed only when Beacon's hook
// command is in it.
func TestScanReportsJunieConfigOnlyAsManagedWhenBeaconWroteIt(t *testing.T) {
	home := t.TempDir()
	work := t.TempDir()
	t.Setenv("JUNIE_HOME", "")

	dir := filepath.Join(home, ".junie")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	configPath := filepath.Join(dir, "config.json")
	if err := os.WriteFile(configPath, []byte(`{"hooks":{"PermissionRequest":[{"hooks":[{"type":"command","command":"true"}]}]}}`), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	config := findConfig(Scan(Options{HomeDir: home, WorkingDir: work}).Configs, "junie_cli", configPath)
	if config == nil || !config.Exists {
		t.Fatalf("scan did not report %s: %+v", configPath, config)
	}
	if config.BeaconManaged {
		t.Fatal("a config carrying only the user's own hook was reported as Beacon-managed")
	}

	if err := os.WriteFile(configPath, []byte(`{"hooks":{"PreToolUse":[{"hooks":[{"type":"command","command":"'/opt/beacon/bin/beacon-hooks' --platform junie --log '/l' pre-tool"}]}]}}`), 0o600); err != nil {
		t.Fatalf("rewrite config: %v", err)
	}
	config = findConfig(Scan(Options{HomeDir: home, WorkingDir: work}).Configs, "junie_cli", configPath)
	if config == nil || !config.BeaconManaged {
		t.Fatalf("a config carrying Beacon's hook command was not reported as managed: %+v", config)
	}
}

// JUNIE_HOME moves Junie's data directory, and the scan follows it as the installer does.
func TestScanHonorsJunieHome(t *testing.T) {
	home := t.TempDir()
	work := t.TempDir()
	elsewhere := filepath.Join(t.TempDir(), "junie-root")
	t.Setenv("JUNIE_HOME", elsewhere)
	if err := os.MkdirAll(elsewhere, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	configPath := filepath.Join(elsewhere, "config.json")
	if err := os.WriteFile(configPath, []byte(`{}`), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	result := Scan(Options{HomeDir: home, WorkingDir: work})
	if findConfig(result.Configs, "junie_cli", configPath) == nil {
		t.Fatalf("scan did not follow JUNIE_HOME to %s", configPath)
	}
	if findConfig(result.Configs, "junie_cli", filepath.Join(home, ".junie", "config.json")) != nil {
		t.Fatal("scan also reported the default path while JUNIE_HOME was set")
	}
}
