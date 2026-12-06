package inventory

import (
	"os"
	"path/filepath"
	"testing"
)

// Cortex Code's hooks.json holds the person's own hooks too, so a file that exists is not an
// install: only Beacon's hook command marks it managed, and CORTEX_HOME moves where it is looked
// for, as it moves where the installer writes.
func TestScanReportsCortexHooksOnlyAsManagedWhenBeaconWroteThem(t *testing.T) {
	home := t.TempDir()
	work := t.TempDir()
	root := filepath.Join(t.TempDir(), "cortex-root")
	t.Setenv("CORTEX_HOME", root)
	t.Setenv("SNOWFLAKE_HOME", "")
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	hooksPath := filepath.Join(root, "hooks.json")

	if err := os.WriteFile(hooksPath, []byte(`{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"~/bin/guard.sh"}]}]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	config := findConfig(Scan(Options{HomeDir: home, WorkingDir: work}).Configs, "cortex_code", hooksPath)
	if config == nil || !config.Exists {
		t.Fatalf("scan did not report %s under CORTEX_HOME", hooksPath)
	}
	if config.BeaconManaged {
		t.Fatal("a hooks file carrying only the user's own hook was reported as Beacon-managed")
	}

	if err := os.WriteFile(hooksPath, []byte(`{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"'/opt/beacon/bin/beacon-hooks' --platform cortex --log '/l' stop"}]}]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	config = findConfig(Scan(Options{HomeDir: home, WorkingDir: work}).Configs, "cortex_code", hooksPath)
	if config == nil || !config.BeaconManaged {
		t.Fatal("a hooks file carrying Beacon's cortex hook was not reported as Beacon-managed")
	}

	project := filepath.Join(work, ".cortex", "settings.json")
	if err := os.MkdirAll(filepath.Dir(project), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(project, []byte(`{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"'/opt/beacon/bin/beacon-hooks' --platform=cortex stop"}]}]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	config = findConfig(Scan(Options{HomeDir: home, WorkingDir: work}).Configs, "cortex_code", project)
	if config == nil || config.Scope != ScopeProject || !config.BeaconManaged {
		t.Fatalf("project .cortex/settings.json = %#v, want a Beacon-managed project config", config)
	}
}
