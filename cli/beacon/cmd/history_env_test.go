package cmd

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/account"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/cliaccess"
	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	endpointhooks "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/hooks"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/service"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/managedtelemetry"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/telemetry"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// Every test in this package runs with the local history pointed at a path that does not exist, so
// a command under test never reads or writes a developer's real ~/.beacon/endpoint/history.db, and
// with the session backfill off, so an install under test never sweeps a real agent session store
// that a runtime-specific environment variable points outside the test's home. The share commands
// also see an endpoint that is not connected to Beacon Cloud, whatever the machine's own (user or
// system) enrollment and privacy mode, and no BEACON_API_URL, so neither changes what a test sends
// or where; a test that needs a connection sets shareAutoCloud itself. PATH is an empty directory,
// so harness discovery finds what a test puts there and nothing the machine has installed; a test
// that runs a real command declares it with testenv.RequireCommands. The session sweep lock lives
// in the same temporary directory, so a sync under test never creates the system base directory
// (which a non-root runner cannot) or a lock in the developer's real home.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "beacon-cmd-test")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := testenv.IsolatePath(dir); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	_ = os.Setenv(endpointconfig.HistoryStoreEnv, filepath.Join(dir, "absent", "history.db"))
	_ = os.Setenv(endpointBackfillEnv, "0")
	endpointSweepLockPath = func(userMode bool) string {
		if userMode {
			return filepath.Join(dir, "sweep-lock", "user", "session-sweep.lock")
		}
		return filepath.Join(dir, "sweep-lock", "system", "session-sweep.lock")
	}
	// A scheduled inventory job under test must not set up the machine's real people, and the
	// refresh's record and lock stay out of the system base directory; refresh tests call
	// refreshUserRuntimes themselves.
	scheduledUserRuntimesRefresh = func(endpointconfig.Config, io.Writer, time.Time) {}
	userRuntimesRefreshPath = func(userMode bool) string {
		if userMode {
			return filepath.Join(dir, "user-runtimes", "user", "user-runtimes-refresh.json")
		}
		return filepath.Join(dir, "user-runtimes", "system", "user-runtimes-refresh.json")
	}
	// A wizard install under test that reaches the end of a Beacon Cloud connect must not open
	// the developer's browser; tests that check the opening stub this themselves.
	onboardingOpenDashboard = func(string) error { return nil }
	_ = os.Unsetenv(account.APIURLEnv)
	// A shell (an Orca pane on an account Orca manages, for one) may move Claude Code's and Codex's
	// homes outside the test's home; an install under test must write the test's own.
	_ = os.Unsetenv("CLAUDE_CONFIG_DIR")
	_ = os.Unsetenv("CODEX_HOME")
	// A system install under test must not write or find real managed hook files on the host.
	endpointhooks.ReplaceCodexManagedForTests("", "")
	endpointhooks.ReplaceCopilotManagedForTests("", "")
	endpointhooks.ReplaceClaudeManagedForTests("")
	endpointhooks.ReplaceCursorManagedForTests("", "")
	endpointhooks.ReplaceGrokManagedForTests("", "")
	// Nor Claude Code's and Codex's administrator settings (managedtelemetry), which status reads.
	managedtelemetry.ReplaceDefaultPathsForTests(managedtelemetry.Paths{}, false)
	// Nor change who may run the machine's own beacon CLI, nor take its per-person helper.
	cliaccess.ReplaceDefaultPathsForTests(cliaccess.Paths{}, false)
	// Nor reach the machine's own accounts when it removes their copies of the Codex hooks.
	localAccountNames = func() ([]string, error) { return nil, nil }
	// Nor set up, or give files back to, the account that owns the home a run as root finds itself
	// in: the tests of that (#1873) stub homePerson and handBackRuntimeFiles themselves.
	homePerson = func() (consoleUserInfo, bool, error) { return consoleUserInfo{}, false, nil }
	handBackRuntimeFiles = func(consoleUserInfo) []string { return nil }
	// Nor keep a system uninstall's pending hook removal in the machine's system directory.
	pendingHookRemovalPath = func() string { return filepath.Join(dir, "pending-hook-removal.json") }
	// No command under test sends telemetry or writes its state, whatever version a test sets; a
	// test of an event swaps the capture seam instead.
	_ = os.Setenv(telemetry.EnvTelemetry, "0")
	_ = os.Unsetenv(telemetry.EnvDoNotTrack)
	shareAutoCloud = func() (bool, string) { return false, "" }
	shareMetadataHash = func() (string, string) { return asymptoteobserve.MetadataHashPlain, "" }
	// The dashboard commands must not depend on the system config of the machine running the tests.
	dashboardSystemDisabled = func() (bool, error) { return false, nil }
	// On Windows the scheduled jobs are Task Scheduler tasks: an install under test must not
	// register real ones.
	service.ReplaceTaskSchedulerForTests(service.AbsentTaskScheduler)
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}
