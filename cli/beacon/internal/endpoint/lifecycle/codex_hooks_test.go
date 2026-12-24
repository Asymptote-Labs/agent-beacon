package lifecycle

import (
	"testing"

	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
)

// Where the Codex hooks go is an administrator's choice: a repair or package upgrade that rebuilt
// config.json without it would move them back into the managed file the administrator opted out of.
func TestBuildConfigKeepsTheCodexHooksSetting(t *testing.T) {
	testenv.SetHome(t, t.TempDir())
	writeInventoryConfig(t, true, `{"user_mode":true,"log_path":"/tmp/runtime.jsonl","codex_hooks":"user"}`)
	if cfg := buildConfig(InstallOptions{UserMode: true}); cfg.CodexHooks != endpointconfig.CodexHooksUser {
		t.Fatalf("CodexHooks = %q, want the existing setting carried over", cfg.CodexHooks)
	}
	if cfg := buildConfig(InstallOptions{UserMode: true, CodexHooks: "managed"}); cfg.CodexHooks != endpointconfig.CodexHooksManaged {
		t.Fatalf("CodexHooks = %q, want the explicit option to win", cfg.CodexHooks)
	}
	// A value --codex-hooks would refuse is dropped, which reads as the default.
	writeInventoryConfig(t, true, `{"user_mode":true,"log_path":"/tmp/runtime.jsonl","codex_hooks":"both"}`)
	if cfg := buildConfig(InstallOptions{UserMode: true}); cfg.CodexHooks != "" {
		t.Fatalf("CodexHooks = %q, want an unrecognized value dropped", cfg.CodexHooks)
	}
}

func TestCodexHooksMode(t *testing.T) {
	for _, tc := range []struct {
		cfg  endpointconfig.Config
		want string
	}{
		{endpointconfig.Config{}, endpointconfig.CodexHooksManaged},
		{endpointconfig.Config{CodexHooks: "managed"}, endpointconfig.CodexHooksManaged},
		{endpointconfig.Config{CodexHooks: " User "}, endpointconfig.CodexHooksUser},
		{endpointconfig.Config{CodexHooks: "both"}, endpointconfig.CodexHooksManaged},
		// A user-mode endpoint can only write its own person's hooks.
		{endpointconfig.Config{UserMode: true, CodexHooks: "managed"}, endpointconfig.CodexHooksUser},
	} {
		if got := tc.cfg.CodexHooksMode(); got != tc.want {
			t.Fatalf("%+v: CodexHooksMode = %q, want %q", tc.cfg, got, tc.want)
		}
	}
}

// The Codex exporter kind is carried too: a fleet whose wrappers override otlp-grpc chose grpc, and
// an upgrade that went back to otlp-http would stop Codex starting under those wrappers.
func TestBuildConfigKeepsTheCodexOTLPProtocol(t *testing.T) {
	testenv.SetHome(t, t.TempDir())
	writeInventoryConfig(t, true, `{"user_mode":true,"log_path":"/tmp/runtime.jsonl","codex_otlp_protocol":"grpc"}`)
	if cfg := buildConfig(InstallOptions{UserMode: true}); cfg.CodexOTLPProtocolMode() != endpointconfig.CodexOTLPGRPC {
		t.Fatalf("CodexOTLPProtocol = %q, want the existing setting carried over", cfg.CodexOTLPProtocol)
	}
	if cfg := buildConfig(InstallOptions{UserMode: true, CodexOTLPProtocol: "http"}); cfg.CodexOTLPProtocolMode() != endpointconfig.CodexOTLPHTTP {
		t.Fatalf("CodexOTLPProtocol = %q, want the explicit option to win", cfg.CodexOTLPProtocol)
	}
	writeInventoryConfig(t, true, `{"user_mode":true,"log_path":"/tmp/runtime.jsonl","codex_otlp_protocol":"quic"}`)
	if cfg := buildConfig(InstallOptions{UserMode: true}); cfg.CodexOTLPProtocol != "" || cfg.CodexOTLPProtocolMode() != endpointconfig.CodexOTLPHTTP {
		t.Fatalf("CodexOTLPProtocol = %q, want an unrecognized value dropped", cfg.CodexOTLPProtocol)
	}
}
