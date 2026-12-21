package cmd

import (
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/cliaccess"
	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/diagnostics"
	endpointhooks "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/hooks"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/lifecycle"
)

func TestCLIAccessOption(t *testing.T) {
	prev := endpointOpts
	t.Cleanup(func() { endpointOpts = prev })

	for value, want := range map[string]string{"": "", "restricted": "restricted", " Shared ": "shared"} {
		endpointOpts.cliAccess, endpointOpts.userMode, endpointOpts.systemMode = value, false, true
		got, err := cliAccessOption()
		if err != nil || got != want {
			t.Fatalf("--cli-access %q = %q, %v; want %q", value, got, err, want)
		}
	}
	endpointOpts.cliAccess = "root-only"
	if _, err := cliAccessOption(); err == nil {
		t.Fatal("--cli-access root-only was accepted")
	}
	endpointOpts.cliAccess, endpointOpts.userMode, endpointOpts.systemMode = "restricted", true, false
	if _, err := cliAccessOption(); err == nil || !strings.Contains(err.Error(), "--system") {
		t.Fatalf("--cli-access in user mode = %v", err)
	}
}

// The helper runs every command a system install runs as each person, exactly as the install calls
// it, and nothing else. A per-person step added later that the helper refused would fail for every
// person on a machine with a restricted CLI.
func TestHelperGateAllowsEveryPerPersonStepAndNothingElse(t *testing.T) {
	allowed := [][]string{
		{"endpoint", "user-config", "apply-auto", "--log-path", "/var/log/beacon-agent/runtime.jsonl", "--grpc-port", "4317", "--harness", "auto", "--only-missing"},
		{"endpoint", "user-config", "apply-native", "--harness", "claude,codex", "--grpc-port", "4317", "--claude-capture-model-context"},
		{"endpoint", "user-config", "apply-native", "--harness", "claude,codex", "--grpc-port", "4317", "--runtime-telemetry-content", "metadata"},
		{"endpoint", "user-config", "apply-auto", "--log-path", "/var/log/beacon-agent/runtime.jsonl", "--grpc-port", "4317", "--runtime-telemetry-content", "metadata", "--harness", "auto"},
		{"endpoint", "user-config", "apply-native", "--harness", "claude", "--grpc-port", "4317", "--claude-metrics-temporality", "cumulative"},
		{"endpoint", "user-config", "apply-auto", "--log-path", "/var/log/beacon-agent/runtime.jsonl", "--grpc-port", "4317", "--claude-metrics-temporality", "cumulative"},
		{"endpoint", "hooks", "install", "--harness", "claude,cursor", "--level", "user", "--log-path", "/var/log/beacon-agent/runtime.jsonl"},
		{"endpoint", "hooks", "uninstall", "--harness", "codex", "--level", string(endpointhooks.LevelUser)},
		{"endpoint", "hooks", "uninstall", "--" + onlyLogFlag, "/var/log/beacon-agent/runtime.jsonl", "--level", string(endpointhooks.LevelUser)},
		{"endpoint", "inventory", "resolve-packages"},
	}
	for _, args := range allowed {
		if err := helperGate(rootCmd, args); err != nil {
			t.Errorf("helper refused a per-person step %v: %v", args, err)
		}
	}
	for _, args := range [][]string{
		{},
		{"endpoint", "status"},
		{"endpoint", "uninstall", "--system"},
		{"share", "--current"},
		{"endpoint", "hooks"},
		{"no-such-command"},
		{"--help"},
		{"__complete", "endpoint", ""},
	} {
		if err := helperGate(rootCmd, args); err == nil {
			t.Errorf("helper ran %v", args)
		}
	}
}

func TestCLIAccessCheck(t *testing.T) {
	yes, no := true, false
	status := func(mode string, open, helper bool, current *bool) *lifecycle.CLIAccessStatus {
		return &lifecycle.CLIAccessStatus{Mode: mode, Status: cliaccess.Status{
			Program: "/opt/beacon/bin/beacon", ProgramPresent: true, ProgramOpen: open, ProgramMode: "0700",
			Helper: "/etc/beacon/endpoint/helper/beacon-user", HelperPresent: helper, HelperUsable: helper, HelperMode: "0711", HelperCurrent: current,
		}}
	}
	unusable := status(endpointconfig.CLIAccessRestricted, false, true, &[]bool{true}[0])
	unusable.HelperUsable, unusable.HelperMode = false, "0710"
	// Run by an account that cannot enter the helper's directory: not known to be missing.
	unseen := status(endpointconfig.CLIAccessRestricted, false, false, nil)
	unseen.Unreadable = []string{"/etc/beacon/endpoint/helper/beacon-user: permission denied"}
	shared, restricted := endpointconfig.CLIAccessShared, endpointconfig.CLIAccessRestricted
	for _, tc := range []struct {
		name     string
		status   *lifecycle.CLIAccessStatus
		reported bool
		want     string
		evidence string
	}{
		{name: "user mode", status: nil},
		{name: "the package's default", status: status(shared, true, false, nil)},
		{name: "closed by configuration management", status: status(shared, false, false, nil), reported: true, want: diagnostics.StatusWarn, evidence: "cli_not_runnable_by_people"},
		{name: "restricted", status: status(restricted, false, true, &yes), reported: true, want: diagnostics.StatusOK, evidence: "cli_access_restricted"},
		{name: "opened by an upgrade", status: status(restricted, true, true, &yes), reported: true, want: diagnostics.StatusWarn, evidence: "cli_access_open"},
		{name: "helper missing", status: status(restricted, false, false, nil), reported: true, want: diagnostics.StatusWarn, evidence: "cli_access_helper_missing"},
		{name: "helper stale", status: status(restricted, false, true, &no), reported: true, want: diagnostics.StatusWarn, evidence: "cli_access_helper_stale"},
		{name: "helper closed to other accounts", status: unusable, reported: true, want: diagnostics.StatusWarn, evidence: "cli_access_helper_unusable"},
		{name: "helper this account cannot see", status: unseen, reported: true, want: diagnostics.StatusUnknown, evidence: "permission_denied"},
	} {
		check, ok := cliAccessCheck(tc.status)
		if ok != tc.reported {
			t.Fatalf("%s: reported = %v, want %v", tc.name, ok, tc.reported)
		}
		if ok && (check.Status != tc.want || check.Evidence != tc.evidence) {
			t.Fatalf("%s: check = %+v, want %s/%s", tc.name, check, tc.want, tc.evidence)
		}
	}
}
