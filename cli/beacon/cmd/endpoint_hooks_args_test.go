package cmd

import (
	"testing"
)

func TestEndpointHooksRejectPositionalHarness(t *testing.T) {
	t.Setenv("BEACON_TELEMETRY", "0")
	for _, sub := range []string{"install", "uninstall"} {
		out, err := runBeaconCLI(t, "endpoint", "hooks", sub, "--dry-run", "claude")
		if err == nil {
			t.Errorf("hooks %s accepted a positional harness: %s", sub, out)
		}
	}
	if out, err := runBeaconCLI(t, "endpoint", "hooks", "status", "claude"); err == nil {
		t.Errorf("hooks status accepted a positional harness: %s", out)
	}
}

func TestUserConfigHarnessDefaultDoesNotReachHooksCommands(t *testing.T) {
	hooks := endpointHooksUninstallCmd.Flags().Lookup("harness")
	userConfig := endpointUserConfigRepairInstalledCmd.Flags().Lookup("harness")
	old := hooks.Value.String()
	t.Cleanup(func() { _ = hooks.Value.Set(old) })
	if err := hooks.Value.Set("cursor"); err != nil {
		t.Fatal(err)
	}
	oldUser := userConfig.Value.String()
	t.Cleanup(func() { _ = userConfig.Value.Set(oldUser) })
	if err := userConfig.Value.Set("claude,codex,cursor"); err != nil {
		t.Fatal(err)
	}
	if got := hooks.Value.String(); got != "cursor" {
		t.Errorf("hooks --harness = %q after user-config repair's flag was set, want cursor", got)
	}
}

func TestHooksRepairHarnessDefaultDoesNotReachHooksCommands(t *testing.T) {
	hooks := endpointHooksInstallCmd.Flags().Lookup("harness")
	repair := endpointHooksRepairInstalledCmd.Flags().Lookup("harness")
	old, oldRepair := hooks.Value.String(), repair.Value.String()
	t.Cleanup(func() {
		_ = hooks.Value.Set(old)
		_ = repair.Value.Set(oldRepair)
	})
	if err := hooks.Value.Set("cursor"); err != nil {
		t.Fatal(err)
	}
	if err := repair.Value.Set(""); err != nil {
		t.Fatal(err)
	}
	if got := hooks.Value.String(); got != "cursor" {
		t.Errorf("hooks --harness = %q after hooks repair-installed's flag was set, want cursor", got)
	}
}
