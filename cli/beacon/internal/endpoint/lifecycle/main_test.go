package lifecycle

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/cliaccess"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/netd"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/sentinel"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/service"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/vectorforwarder"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/managedtelemetry"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/telemetry"
)

// TestMain puts stand-ins for the service managers first on PATH for the whole package.
//
// Uninstall and repair unload every backend speculatively (service.ManagedKinds), and the names
// they unload belong to the machine, not the test. A temp HOME moves the plist and unit files but
// not gui/<uid>/com.beacon.endpoint.collector.user or beacon-collector.service. Run against the
// real launchctl, these tests booted out the developer's own collector and inventory agent.
//
// The stand-ins answer as a machine with nothing installed, which is what CI sees, and refuse
// anything that would register or start a service.
//
// It also clears CLAUDE_CONFIG_DIR, which a developer's shell may set: tests that write Claude Code
// settings assume ~/.claude unless they set the variable themselves. It unsets the variables
// inventoryJobEnv records whenever they are set (the telemetry opt-out included), so the job-env tests see only what they set.
func TestMain(m *testing.M) {
	_ = os.Unsetenv("CLAUDE_CONFIG_DIR")
	for _, name := range append(append(append([]string{}, inventoryJobPathEnv...), inventoryJobNameEnv...), telemetry.OptOutVariables...) {
		_ = os.Unsetenv(name)
	}
	// Tests that run a system install or uninstall must not reach a real Sentinel forwarder under
	// the machine's system directory; the ones about it set these themselves.
	reconcileSentinelForwarder = func(string, bool) (sentinel.ReconcileResult, error) {
		return sentinel.ReconcileResult{Skipped: "not installed"}, nil
	}
	removeSentinelForwarder = func(bool) error { return nil }
	removeManagedCodexHooks = func() error { return nil }
	removeManagedCopilotHooks = func() error { return nil }
	removeManagedCursorHooks = func() error { return nil }
	removeManagedGrokHooks = func() error { return nil }
	// Claude Code's and Codex's administrator settings belong to the machine too: an install or
	// status reads none and writes none unless a test points them at a directory of its own.
	managedtelemetry.ReplaceDefaultPathsForTests(managedtelemetry.Paths{}, false)
	managedClaudeHooks = func(string, bool) (json.RawMessage, error) { return nil, nil }
	prepareManagedTelemetryFolder = func(string) func(string, string) error {
		return func(string, string) error { return nil }
	}
	// So is who may run the machine's own beacon CLI.
	cliaccess.ReplaceDefaultPathsForTests(cliaccess.Paths{}, false)
	sentinelForwarderStatus = func() sentinel.Status { return sentinel.Status{} }
	preflightVectorForwarder = func(vectorforwarder.InstallOptions) error { return nil }
	installVectorForwarder = func(vectorforwarder.InstallOptions) (vectorforwarder.InstallResult, error) {
		return vectorforwarder.InstallResult{}, nil
	}
	reconcileVectorForwarder = func(bool, bool) (vectorforwarder.ReconcileResult, error) {
		return vectorforwarder.ReconcileResult{Skipped: "not installed"}, nil
	}
	removeVectorForwarder = func(bool, bool) error { return nil }
	vectorForwarderStatus = func(bool) vectorforwarder.Status { return vectorforwarder.Status{} }
	reconcileNetd = func(string, bool) (netd.ReconcileResult, error) { return netd.ReconcileResult{Skipped: true}, nil }
	removeNetd = func() error { return nil }
	suspendNetd = func() error { return nil }
	netdStatus = func() netd.Status { return netd.Status{} }
	// Status must not depend on whether the machine running the tests has a system config.
	systemDashboardDisabled = func() (bool, error) { return false, nil }
	// On Windows the scheduled jobs are Task Scheduler tasks: never register real ones.
	service.ReplaceTaskSchedulerForTests(service.AbsentTaskScheduler)
	os.Exit(runWithServiceManagerStandIns(m))
}

func runWithServiceManagerStandIns(m *testing.M) int {
	// Windows has no launchctl or systemctl to reach, and user mode there is the supervised
	// backend, whose state lives under HOME.
	if runtime.GOOS == "windows" {
		return m.Run()
	}
	dir, err := os.MkdirTemp("", "beacon-lifecycle-bin-")
	if err != nil {
		fmt.Fprintln(os.Stderr, "service manager stand-ins:", err)
		return 1
	}
	defer os.RemoveAll(dir)
	for name, script := range serviceManagerStandIns {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0o755); err != nil {
			fmt.Fprintln(os.Stderr, "service manager stand-ins:", err)
			return 1
		}
	}
	if err := os.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH")); err != nil {
		fmt.Fprintln(os.Stderr, "service manager stand-ins:", err)
		return 1
	}
	return m.Run()
}

// Each stand-in prints what the real tool prints for an absent job or unit, in the form the
// service package parses (launchctlNoSuchProcess, systemdUnitMissing).
var serviceManagerStandIns = map[string]string{
	"launchctl": `#!/bin/sh
case "$1" in
print)
	echo "Could not find service \"${2##*/}\" in domain for port"
	exit 113
	;;
bootout)
	echo "Boot-out failed: 3: No such process"
	exit 3
	;;
esac
echo "lifecycle tests do not run launchctl $*" >&2
exit 1
`,
	"systemctl": `#!/bin/sh
verb=
for arg in "$@"; do
	case "$arg" in
	-*) ;;
	*) verb=$arg; break ;;
	esac
done
for unit in "$@"; do :; done
case "$verb" in
stop | disable | restart)
	echo "Failed to $verb $unit: Unit $unit not loaded." >&2
	exit 5
	;;
is-enabled)
	echo "Failed to get unit file state for $unit: No such file or directory" >&2
	exit 1
	;;
is-active)
	echo inactive
	exit 3
	;;
daemon-reload)
	exit 0
	;;
esac
echo "lifecycle tests do not run systemctl $*" >&2
exit 1
`,
	"loginctl": `#!/bin/sh
if [ "$1" = show-user ]; then
	echo no
	exit 0
fi
echo "lifecycle tests do not run loginctl $*" >&2
exit 1
`,
}
