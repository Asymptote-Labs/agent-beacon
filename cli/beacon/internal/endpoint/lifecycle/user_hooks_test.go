package lifecycle

import (
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
)

// Which runtimes each person gets is an administrator's choice: a repair or package upgrade that
// rebuilt config.json without it would turn back on what they switched off.
func TestBuildConfigKeepsTheUserHooksSetting(t *testing.T) {
	testenv.SetHome(t, t.TempDir())
	writeInventoryConfig(t, true, `{"user_mode":true,"log_path":"/tmp/runtime.jsonl","user_hooks":"off"}`)
	if cfg := buildConfig(InstallOptions{UserMode: true}); cfg.UserHooks != "off" {
		t.Fatalf("UserHooks = %q, want the existing setting carried over", cfg.UserHooks)
	}
	if cfg := buildConfig(InstallOptions{UserMode: true, UserHooks: "claude,cursor"}); cfg.UserHooks != "claude,cursor" {
		t.Fatalf("UserHooks = %q, want the explicit option to win", cfg.UserHooks)
	}
	writeInventoryConfig(t, true, `{"user_mode":true,"log_path":"/tmp/runtime.jsonl"}`)
	if cfg := buildConfig(InstallOptions{UserMode: true}); cfg.UserHooks != "" || cfg.UserHooksSelection() != "auto" {
		t.Fatalf("UserHooks = %q (selection %q), want none recorded, which reads as auto", cfg.UserHooks, cfg.UserHooksSelection())
	}
}
