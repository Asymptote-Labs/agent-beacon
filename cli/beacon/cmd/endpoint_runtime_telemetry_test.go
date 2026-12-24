package cmd

import (
	"strings"
	"testing"

	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/diagnostics"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/lifecycle"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/managedtelemetry"
)

func TestRuntimeTelemetryOption(t *testing.T) {
	prev := endpointOpts
	t.Cleanup(func() { endpointOpts = prev })

	for value, want := range map[string]string{"": "", "managed": "managed", " User ": "user"} {
		endpointOpts.runtimeTelemetry, endpointOpts.userMode, endpointOpts.systemMode = value, false, true
		got, err := runtimeTelemetryOption()
		if err != nil || got != want {
			t.Fatalf("--runtime-telemetry %q = %q, %v; want %q", value, got, err, want)
		}
	}
	endpointOpts.runtimeTelemetry = "pinned"
	if _, err := runtimeTelemetryOption(); err == nil {
		t.Fatal("--runtime-telemetry pinned was accepted")
	}
	endpointOpts.runtimeTelemetry, endpointOpts.userMode, endpointOpts.systemMode = "managed", true, false
	if _, err := runtimeTelemetryOption(); err == nil || !strings.Contains(err.Error(), "--system") {
		t.Fatalf("--runtime-telemetry in user mode = %v", err)
	}
}

// --runtime-telemetry-content applies in either mode, since a user-mode endpoint writes its person's
// own settings, and reaches the lifecycle from install and repair alike.
func TestRuntimeTelemetryContentOption(t *testing.T) {
	prev := endpointOpts
	t.Cleanup(func() { endpointOpts = prev })

	for _, userMode := range []bool{false, true} {
		for value, want := range map[string]string{"": "", "full": "full", " Metadata ": "metadata"} {
			endpointOpts.runtimeTelemetryContent, endpointOpts.userMode, endpointOpts.systemMode = value, userMode, !userMode
			got, err := runtimeTelemetryContentOption()
			if err != nil || got != want {
				t.Fatalf("user mode %t: --runtime-telemetry-content %q = %q, %v; want %q", userMode, value, got, err, want)
			}
		}
	}
	endpointOpts.runtimeTelemetryContent = "none"
	if _, err := runtimeTelemetryContentOption(); err == nil {
		t.Fatal("--runtime-telemetry-content none was accepted")
	}
	for _, repair := range []bool{false, true} {
		endpointOpts.runtimeTelemetryContent = "metadata"
		if opts := runRecordedEndpointCommand(t, repair, "claude"); opts.RuntimeTelemetryContent != "metadata" {
			t.Fatalf("repair=%t: RuntimeTelemetryContent = %q, want metadata", repair, opts.RuntimeTelemetryContent)
		}
	}
}

// The child that writes a person's settings is told to leave content out exactly when the endpoint
// does, and reads it back the same way.
func TestNativeConfigChildArgsCarryTheContentSetting(t *testing.T) {
	args := nativeConfigOptions{OmitContent: true, CaptureModelContext: true}.childArgs()
	if got := strings.Join(args, " "); got != "--claude-capture-model-context --runtime-telemetry-content metadata" {
		t.Fatalf("childArgs = %q", got)
	}
	if args := (nativeConfigOptions{}).childArgs(); len(args) != 0 {
		t.Fatalf("childArgs = %q, want none by default", args)
	}
	for value, want := range map[string]bool{"": false, "full": false, "metadata": true} {
		if got, err := parseChildContent(value); err != nil || got != want {
			t.Fatalf("parseChildContent(%q) = %t, %v; want %t", value, got, err, want)
		}
	}
	if _, err := parseChildContent("none"); err == nil {
		t.Fatal("parseChildContent accepted none")
	}
}

// The runtimes a system endpoint pins are those its user_hooks setting sets up for people, however a
// list spells them: a runtime the administrator left out is not monitored through its administrator
// settings.
func TestManagedTelemetryRuntimesFollowTheUserHooksSelection(t *testing.T) {
	for selection, want := range map[string]string{
		"":                  "claude,codex",
		"auto":              "claude,codex",
		"all":               "claude,codex",
		"off":               "",
		"cursor,claude":     "claude",
		"cursor,codex-cli":  "codex",
		"Claude_Code,codex": "claude,codex",
		"cursor":            "",
	} {
		got := strings.Join(managedTelemetryRuntimes(endpointconfig.Config{UserHooks: selection}), ",")
		if got != want {
			t.Errorf("user_hooks %q pins %q, want %q", selection, got, want)
		}
	}
}

// A failure while taking Beacon's settings out of a runtime it does not pin is reported as a removal,
// never as pinning an administrator did not ask for.
func TestReportManagedTelemetryNamesWhatFailed(t *testing.T) {
	failed := []managedtelemetry.Result{{Runtime: "codex", Path: "/etc/codex/requirements.toml", State: managedtelemetry.StateFailed, Detail: "boom"}}
	for _, tc := range []struct {
		pinned []string
		want   string
	}{
		{pinned: []string{"claude", "codex"}, want: "could not pin Codex telemetry"},
		{pinned: nil, want: "could not remove Beacon's Codex telemetry settings"},
	} {
		var out, errOut strings.Builder
		reportManagedTelemetry(&out, &errOut, failed, tc.pinned)
		if !strings.Contains(errOut.String(), tc.want) {
			t.Fatalf("pinned %v: warning = %q, want %q", tc.pinned, errOut.String(), tc.want)
		}
	}
}

func TestManagedTelemetryCheck(t *testing.T) {
	result := func(rt string, state managedtelemetry.State, conflicts ...string) managedtelemetry.Result {
		return managedtelemetry.Result{Runtime: rt, Path: "/etc/" + rt, State: state, Conflicts: conflicts}
	}
	for _, tc := range []struct {
		name     string
		status   *lifecycle.ManagedTelemetryStatus
		reported bool
		want     string
		evidence string
	}{
		{name: "user mode", status: nil},
		{name: "left to each person", status: &lifecycle.ManagedTelemetryStatus{Mode: endpointconfig.RuntimeTelemetryUser}},
		{name: "platform without administrator settings", status: &lifecycle.ManagedTelemetryStatus{Mode: endpointconfig.RuntimeTelemetryManaged}},
		{name: "pinned", reported: true, want: diagnostics.StatusOK, evidence: "managed_telemetry_current",
			status: &lifecycle.ManagedTelemetryStatus{Mode: "managed", Runtimes: []managedtelemetry.Result{result("claude", managedtelemetry.StateCurrent), result("codex", managedtelemetry.StateCurrent)}}},
		{name: "a stale port", reported: true, want: diagnostics.StatusWarn, evidence: "managed_telemetry_missing",
			status: &lifecycle.ManagedTelemetryStatus{Mode: "managed", Runtimes: []managedtelemetry.Result{result("claude", managedtelemetry.StateCurrent), result("codex", managedtelemetry.StateStale)}}},
		{name: "an administrator's collector", reported: true, want: diagnostics.StatusWarn, evidence: "managed_telemetry_conflict",
			status: &lifecycle.ManagedTelemetryStatus{Mode: "managed", Runtimes: []managedtelemetry.Result{result("claude", managedtelemetry.StateConflict, "/etc/claude-code/managed-settings.json: OTEL_EXPORTER_OTLP_ENDPOINT"), result("codex", managedtelemetry.StateAbsent)}}},
		{name: "a user-mode endpoint beside a pinning system endpoint", reported: true, want: diagnostics.StatusWarn, evidence: "managed_telemetry_pinned_by_system",
			status: &lifecycle.ManagedTelemetryStatus{Mode: endpointconfig.RuntimeTelemetryUser, PinnedBySystem: []string{"claude"}}},
	} {
		check, ok := managedTelemetryCheck(tc.status)
		if ok != tc.reported {
			t.Fatalf("%s: reported = %v, want %v", tc.name, ok, tc.reported)
		}
		if ok && (check.Status != tc.want || check.Evidence != tc.evidence) {
			t.Fatalf("%s: check = %+v, want %s/%s", tc.name, check, tc.want, tc.evidence)
		}
	}
}

// codex_otlp_protocol grpc reaches the per-person child as a flag, and the child writes Codex's
// gRPC exporters to the gRPC port; the default passes nothing and writes OTLP/HTTP.
func TestNativeConfigChildArgsCarryTheCodexOTLPProtocol(t *testing.T) {
	grpc := nativeConfigOptions{GRPCPort: 4317, HTTPPort: 4318, CodexOTLPProtocol: "grpc"}
	if got := strings.Join(grpc.childArgs(), " "); got != "--codex-otlp-protocol grpc" {
		t.Fatalf("childArgs = %q", got)
	}
	if got := strings.Join((nativeConfigOptions{CodexOTLPProtocol: "http"}).childArgs(), " "); got != "" {
		t.Fatalf("childArgs = %q, want none for http", got)
	}
	if got := grpc.endpointFor("codex"); got != "http://127.0.0.1:4317" {
		t.Fatalf("endpointFor(codex) = %q, want the gRPC port", got)
	}
	if got := (nativeConfigOptions{GRPCPort: 4317, HTTPPort: 4318}).endpointFor("codex"); got != "http://127.0.0.1:4318" {
		t.Fatalf("endpointFor(codex) = %q, want the HTTP port by default", got)
	}
}
