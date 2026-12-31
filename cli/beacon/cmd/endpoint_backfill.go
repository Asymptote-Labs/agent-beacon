package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/antigravitysession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/claudesession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/clinesession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/codexsession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/copilotsession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/crushsession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/cursorsession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/devinsession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/dshsession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/asymptote"
	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/forwardorigin"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/sysacl"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/writer"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/factorysession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/fxsession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/groksession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/harness2session"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/hermessession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/openclawsession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/opencodesession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/piformat"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/pisession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/primesession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionfs"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionsync"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/warpsession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/workspacespool"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/zedsession"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/filelock"
)

// The install-time session backfill reads recent history from every agent's own session store,
// the same sweep `beacon endpoint <runtime> sync` runs, so the local dashboard and a first Beacon
// Cloud connect have something to show before any agent runs again.
//
// It is bounded twice. The window keeps it to recent sessions, and the byte budget keeps it to a
// fraction of the runtime log's rotation window (DefaultRotateBytes times the live file and
// DefaultRotateArchives archives, about 510 MiB), so a machine with years of history cannot rotate out
// the live telemetry the log already holds. No one runtime may take more than its share, so a
// heavy Claude Code history still leaves room for Codex. Whatever does not fit is not lost: the
// cursors move only past what was written, and a manual sync reads the rest.
const (
	endpointBackfillWindow = 30 * 24 * time.Hour
	// endpointBackfillEnv set to 0 turns the backfill off for install and connect.
	endpointBackfillEnv = "BEACON_BACKFILL"
)

// Every sweep compares what it writes only with reports every forwarder sent.
func init() { sessionsync.ForwardedFrom = forwardorigin.Sent }

// The byte limits are variables only so tests can make them small.
var (
	endpointBackfillMaxBytes   int64 = 24 << 20
	endpointBackfillShareBytes int64 = 12 << 20
)

// endpointBackfillRun is what one runtime's sweep needs from the orchestrator.
type endpointBackfillRun struct {
	LogPath string
	// UserMode picks the endpoint's own cursor files and log permissions. A system endpoint keeps
	// its cursors under the system base directory while it reads the console user's stores.
	UserMode bool
	Since    time.Time
	Budget   *writer.Budget
}

// endpointBackfillRunner is one session-store collector.
type endpointBackfillRunner struct {
	// Harness is the runtime's canonical name (asymptoteobserve.Harness*), which the sweep files
	// its floor and snapshot time under (key).
	Harness string
	// Name is how the summary names the runtime.
	Name string
	// Sync is the command that reads the rest when the budget runs out.
	Sync string
	// Run sweeps the store once and reports how many events it wrote.
	Run func(endpointBackfillRun) (int, error)
	// State lists the cursor files Run saves for a mode, resolved in the home the sweep reads. A
	// skipped backfill floors only the runtimes with none of them (recordSkippedBackfill).
	State func(userMode bool) []string
	// SQLite says the store is a SQLite database, which a confined (system) sweep reads from a
	// private copy; the scheduled session sync takes that copy at most every endpointSnapshotInterval.
	SQLite bool
}

// endpointBackfillRunners lists every session-store collector, a seam for tests. Each one runs with
// the same defaults its own sync command uses for the endpoint's mode, and reads its store only
// through internal/sessionfs, so a system sweep is confined to the console user's home; a new
// collector joins the list in sessionfs's collectors_test.go too.
var endpointBackfillRunners = func() []endpointBackfillRunner {
	return []endpointBackfillRunner{
		{Harness: asymptoteobserve.HarnessClaudeCode, Name: "Claude Code", Sync: "beacon endpoint claude sync", State: func(m bool) []string { return []string{claudesession.CursorFile.Resolve("", m)} }, Run: func(r endpointBackfillRun) (int, error) {
			s, err := claudesession.CollectOnce(claudesession.CollectOptions{Options: sessionsync.Options{Write: true, UserMode: r.UserMode, LogPath: r.LogPath, StatePath: claudesession.CursorFile.Resolve("", r.UserMode), Since: r.Since, Budget: r.Budget}})
			return s.EventsEmitted, err
		}},
		{Harness: asymptoteobserve.HarnessCodexCLI, Name: "Codex CLI", Sync: "beacon endpoint codex sync", State: func(m bool) []string { return []string{codexsession.CursorFile.Resolve("", m)} }, Run: func(r endpointBackfillRun) (int, error) {
			s, err := codexsession.CollectOnce(codexsession.CollectOptions{Options: sessionsync.Options{Write: true, UserMode: r.UserMode, LogPath: r.LogPath, StatePath: codexsession.CursorFile.Resolve("", r.UserMode), Since: r.Since, Budget: r.Budget}})
			return s.EventsEmitted, err
		}},
		{Harness: asymptoteobserve.HarnessCursor, Name: "Cursor", Sync: "beacon endpoint cursor sync", State: func(m bool) []string { return []string{cursorsession.CursorFile.Resolve("", m)} }, Run: func(r endpointBackfillRun) (int, error) {
			s, err := cursorsession.CollectOnce(cursorsession.CollectOptions{Options: sessionsync.Options{Write: true, UserMode: r.UserMode, LogPath: r.LogPath, StatePath: cursorsession.CursorFile.Resolve("", r.UserMode), Since: r.Since, Budget: r.Budget}})
			return s.EventsEmitted, err
		}, SQLite: true},
		{Harness: asymptoteobserve.HarnessOpenCode, Name: asymptoteobserve.HarnessDisplayName(asymptoteobserve.HarnessOpenCode), Sync: "beacon endpoint opencode sync", State: func(m bool) []string { return []string{opencodesession.CursorFile.Resolve("", m)} }, Run: func(r endpointBackfillRun) (int, error) {
			s, err := opencodesession.CollectOnce(opencodesession.CollectOptions{Options: sessionsync.Options{Write: true, UserMode: r.UserMode, LogPath: r.LogPath, StatePath: opencodesession.CursorFile.Resolve("", r.UserMode), Since: r.Since, Budget: r.Budget}})
			return s.EventsEmitted, err
		}, SQLite: true},
		{Harness: asymptoteobserve.HarnessKiloCode, Name: "Kilo Code", Sync: "beacon endpoint kilo sync", State: func(m bool) []string { return []string{opencodesession.KiloCursorFile.Resolve("", m)} }, Run: func(r endpointBackfillRun) (int, error) {
			s, err := opencodesession.CollectOnce(opencodesession.CollectOptions{Options: sessionsync.Options{Write: true, UserMode: r.UserMode, LogPath: r.LogPath, StatePath: opencodesession.KiloCursorFile.Resolve("", r.UserMode), Since: r.Since, Budget: r.Budget}, Harness: opencodesession.HarnessKilo})
			return s.EventsEmitted, err
		}, SQLite: true},
		{Harness: asymptoteobserve.HarnessCopilotCLI, Name: "GitHub Copilot CLI", Sync: "beacon endpoint copilot sync", State: func(m bool) []string { return []string{copilotsession.CursorFile.Resolve("", m)} }, Run: func(r endpointBackfillRun) (int, error) {
			s, err := copilotsession.CollectOnce(copilotsession.CollectOptions{Options: sessionsync.Options{Write: true, UserMode: r.UserMode, LogPath: r.LogPath, StatePath: copilotsession.CursorFile.Resolve("", r.UserMode), Since: r.Since, Budget: r.Budget}})
			return s.EventsEmitted, err
		}},
		{Harness: asymptoteobserve.HarnessCline, Name: "Cline", Sync: "beacon endpoint cline sync", State: func(m bool) []string { return []string{clinesession.CursorFile.Resolve("", m)} }, Run: func(r endpointBackfillRun) (int, error) {
			s, err := clinesession.CollectOnce(clinesession.CollectOptions{Options: sessionsync.Options{Write: true, UserMode: r.UserMode, LogPath: r.LogPath, StatePath: clinesession.CursorFile.Resolve("", r.UserMode), Since: r.Since, Budget: r.Budget}})
			return s.EventsEmitted, err
		}},
		{Harness: asymptoteobserve.HarnessFactory, Name: "Factory Droid", Sync: "beacon endpoint factory sync", State: func(m bool) []string { return []string{factorysession.CursorFile.Resolve("", m)} }, Run: func(r endpointBackfillRun) (int, error) {
			s, err := factorysession.CollectOnce(factorysession.CollectOptions{Options: sessionsync.Options{Write: true, UserMode: r.UserMode, LogPath: r.LogPath, StatePath: factorysession.CursorFile.Resolve("", r.UserMode), Since: r.Since, Budget: r.Budget}})
			return s.EventsEmitted, err
		}},
		{Harness: asymptoteobserve.HarnessPiCLI, Name: "Pi", Sync: "beacon endpoint pi sync", State: func(m bool) []string { return []string{pisession.Runtime.State.Resolve("", m)} }, Run: func(r endpointBackfillRun) (int, error) {
			s, err := pisession.Runtime.CollectOnce(piformat.CollectOptions{Options: sessionsync.Options{Write: true, UserMode: r.UserMode, LogPath: r.LogPath, StatePath: pisession.Runtime.State.Resolve("", r.UserMode), Since: r.Since, Budget: r.Budget}})
			return s.EventsEmitted, err
		}},
		{Harness: asymptoteobserve.HarnessPrimeAgent, Name: "Prime Agent", Sync: "beacon endpoint prime sync", State: func(m bool) []string { return []string{primesession.Runtime.State.Resolve("", m)} }, Run: func(r endpointBackfillRun) (int, error) {
			s, err := primesession.Runtime.CollectOnce(piformat.CollectOptions{Options: sessionsync.Options{Write: true, UserMode: r.UserMode, LogPath: r.LogPath, StatePath: primesession.Runtime.State.Resolve("", r.UserMode), Since: r.Since, Budget: r.Budget}})
			return s.EventsEmitted, err
		}},
		{Harness: asymptoteobserve.HarnessHermes, Name: "Hermes Agent", Sync: "beacon endpoint hermes sync", State: func(m bool) []string {
			return []string{resolveHermesStatePath("", "", m), legacyHermesStatePath("", "", m)}
		}, Run: func(r endpointBackfillRun) (int, error) {
			s, err := hermessession.CollectOnce(hermessession.CollectOptions{Options: sessionsync.Options{Write: true, UserMode: r.UserMode, LogPath: r.LogPath, StatePath: resolveHermesStatePath("", "", r.UserMode), Since: r.Since, Budget: r.Budget}, LegacyStatePath: legacyHermesStatePath("", "", r.UserMode)})
			return s.EventsEmitted, err
		}, SQLite: true},
		{Harness: asymptoteobserve.HarnessDevinCLI, Name: "Devin CLI", Sync: "beacon endpoint devin sync", State: func(m bool) []string { return []string{devinsession.CursorFile.Resolve("", m)} }, Run: func(r endpointBackfillRun) (int, error) {
			s, err := devinsession.CollectOnce(devinsession.CollectOptions{Options: sessionsync.Options{Write: true, UserMode: r.UserMode, LogPath: r.LogPath, StatePath: devinsession.CursorFile.Resolve("", r.UserMode), Since: r.Since, Budget: r.Budget}, LiveCoverage: endpointDevinLiveCoverage(r.LogPath)})
			return s.EventsEmitted, err
		}, SQLite: true},
		{Harness: asymptoteobserve.HarnessDeepSeek, Name: "DeepSeek Harness", Sync: "beacon endpoint dsh sync", State: func(m bool) []string { return []string{dshsession.CursorFile.Resolve("", m)} }, Run: func(r endpointBackfillRun) (int, error) {
			s, err := dshsession.CollectOnce(dshsession.CollectOptions{Options: sessionsync.Options{Write: true, UserMode: r.UserMode, LogPath: r.LogPath, StatePath: dshsession.CursorFile.Resolve("", r.UserMode), Since: r.Since, Budget: r.Budget}})
			return s.EventsEmitted + s.SpoolEvents, err
		}},
		{Harness: asymptoteobserve.HarnessVercelFx, Name: asymptoteobserve.HarnessDisplayName(asymptoteobserve.HarnessVercelFx), Sync: "beacon endpoint fx sync", State: func(m bool) []string { return []string{fxsession.CursorFile.Resolve("", m)} }, Run: func(r endpointBackfillRun) (int, error) {
			s, err := fxsession.CollectOnce(fxsession.CollectOptions{Options: sessionsync.Options{Write: true, UserMode: r.UserMode, LogPath: r.LogPath, StatePath: fxsession.CursorFile.Resolve("", r.UserMode), Since: r.Since, Budget: r.Budget}})
			return s.EventsEmitted, err
		}},
		// Warp's store is SQLite, but it is not marked so: the mark only spaces the scheduled system
		// sweep's copies an hour apart, which suits runtimes their hooks capture live. Warp has no
		// live path, so its store is read every run; a confined read still copies it.
		{Harness: asymptoteobserve.HarnessWarp, Name: "Warp", Sync: "beacon endpoint warp sync", State: func(m bool) []string { return []string{warpsession.CursorFile.Resolve("", m)} }, Run: func(r endpointBackfillRun) (int, error) {
			s, err := warpsession.CollectOnce(warpsession.CollectOptions{Options: sessionsync.Options{Write: true, UserMode: r.UserMode, LogPath: r.LogPath, StatePath: warpsession.CursorFile.Resolve("", r.UserMode), Since: r.Since, Budget: r.Budget}})
			return s.EventsEmitted, err
		}},
		{Harness: asymptoteobserve.HarnessGrok, Name: "Grok Build", Sync: "beacon endpoint grok sync", State: func(m bool) []string { return []string{groksession.CursorFile.Resolve("", m)} }, Run: func(r endpointBackfillRun) (int, error) {
			s, err := groksession.CollectOnce(groksession.CollectOptions{Options: sessionsync.Options{Write: true, UserMode: r.UserMode, LogPath: r.LogPath, StatePath: groksession.CursorFile.Resolve("", r.UserMode), Since: r.Since, Budget: r.Budget}})
			return s.EventsEmitted, err
		}},
		{Harness: asymptoteobserve.HarnessAntigravityCLI, Name: "Antigravity CLI", Sync: "beacon endpoint antigravity sync", State: func(m bool) []string { return []string{antigravitysession.CursorFile.Resolve("", m)} }, Run: func(r endpointBackfillRun) (int, error) {
			s, err := antigravitysession.CollectOnce(antigravitysession.CollectOptions{Options: sessionsync.Options{Write: true, UserMode: r.UserMode, LogPath: r.LogPath, StatePath: antigravitysession.CursorFile.Resolve("", r.UserMode), Since: r.Since, Budget: r.Budget}, LiveCoverage: endpointAntigravityLiveCoverage(r.LogPath)})
			return s.EventsEmitted, err
		}, SQLite: true},
		{Harness: asymptoteobserve.HarnessHarness2, Name: "Harness²", Sync: "beacon endpoint harness2 sync", State: func(m bool) []string { return []string{harness2session.CursorFile.Resolve("", m)} }, Run: func(r endpointBackfillRun) (int, error) {
			opts := harness2session.CollectOptions{Options: sessionsync.Options{Write: true, UserMode: r.UserMode, LogPath: r.LogPath, StatePath: harness2session.CursorFile.Resolve("", r.UserMode), Since: r.Since, Budget: r.Budget}}
			opts.ExtraRoots = harness2BackfillExtraRoots(r.UserMode)
			s, err := harness2session.CollectOnce(opts)
			return s.EventsEmitted, err
		}},
		{Harness: asymptoteobserve.HarnessOpenClawGateway, Name: "OpenClaw Gateway", Sync: "beacon endpoint integrations openclaw sessions sync", State: func(m bool) []string { return []string{openclawsession.CursorFile.Resolve("", m)} }, Run: func(r endpointBackfillRun) (int, error) {
			s, err := openclawsession.CollectOnce(openclawsession.CollectOptions{Options: sessionsync.Options{Write: true, UserMode: r.UserMode, LogPath: r.LogPath, StatePath: openclawsession.CursorFile.Resolve("", r.UserMode), Since: r.Since, Budget: r.Budget}})
			return s.EventsEmitted, err
		}},
		{Harness: asymptoteobserve.HarnessZedAgent, Name: "Zed Agent", Sync: "beacon endpoint zed sync", State: func(m bool) []string { return []string{zedsession.CursorFile.Resolve("", m)} }, Run: func(r endpointBackfillRun) (int, error) {
			s, err := zedsession.CollectOnce(zedsession.CollectOptions{Options: sessionsync.Options{Write: true, UserMode: r.UserMode, LogPath: r.LogPath, StatePath: zedsession.CursorFile.Resolve("", r.UserMode), Since: r.Since, Budget: r.Budget}})
			return s.EventsEmitted, err
		}, SQLite: true},
		{Harness: asymptoteobserve.HarnessCrush, Name: "Crush", Sync: "beacon endpoint crush sync", State: func(m bool) []string { return []string{crushsession.CursorFile.Resolve("", m)} }, Run: func(r endpointBackfillRun) (int, error) {
			s, err := crushsession.CollectOnce(crushsession.CollectOptions{Options: sessionsync.Options{Write: true, UserMode: r.UserMode, LogPath: r.LogPath, StatePath: crushsession.CursorFile.Resolve("", r.UserMode), Since: r.Since, Budget: r.Budget}, LiveCoverage: endpointCrushLiveCoverage(r.LogPath)})
			return s.EventsEmitted, err
		}, SQLite: true},
	}
}

// harness2BackfillExtraRoots is the runs directories a backfill reads beyond its own cursor's. A
// system backfill keeps its cursor beside the system log, but a --runs-dir the console user named
// was remembered in their own cursor file, which the home the backfill runs under names; without it
// a checkout outside ~/harness2 would be read by the user's syncs and never by the system install.
func harness2BackfillExtraRoots(userMode bool) []string {
	if userMode {
		return nil
	}
	return harness2session.UserRememberedRoots(harness2session.CursorFile.Path(true))
}

// endpointBackfillScratchDir is where a system backfill copies SQLite stores it reads as root: under
// the root-owned system base directory, on disk, rather than a /tmp that is often memory-backed. A
// seam for tests.
var endpointBackfillScratchDir = func() string {
	return filepath.Join(endpointconfig.BaseDir(false), "state", "backfill-snapshots")
}

// secureBackfillScratchDir makes the scratch directory readable by SYSTEM and Administrators alone
// before a system backfill copies anything into it. A seam for tests.
var secureBackfillScratchDir = sysacl.SecureSecretDir

// endpointBackfillNow is time.Now, a seam for tests.
var endpointBackfillNow = time.Now

// endpointBackfillRuntimeResult is one runtime's part of a backfill.
type endpointBackfillRuntimeResult struct {
	Name    string
	Sync    string
	Events  int
	Limited bool
	// RetentionLimited says the runtime stopped before log rotation would move what it had written
	// out of the local view of the log, rather than at its share of the size budget.
	RetentionLimited bool
	Err              error
	// Oversized names the databases a system backfill would not copy because they are too large;
	// Sync, run as the user, reads them in place.
	Oversized []string
}

// endpointBackfillResult is what one backfill wrote.
type endpointBackfillResult struct {
	Since    time.Time
	Events   int
	Bytes    int64
	Limited  bool
	Runtimes []endpointBackfillRuntimeResult
	// Skipped says why nothing was read, such as a system endpoint with no console user to read for.
	Skipped string
	// Refused counts the store paths a system backfill would not read as root, and RefusedExamples
	// names a few of them with the reason.
	Refused         int
	RefusedExamples []string
	// Floored is the earliest floor a skipped backfill left that limited a runtime in this sweep,
	// or zero.
	Floored time.Time
	// Sessions are the sessions this sweep wrote records for, read back from the log only when
	// telemetry is on (endpointSweepRecordsSessions); nil otherwise.
	Sessions []sweptSession
}

// endpointBackfillEnabled reports whether this install or connect should backfill. Every real
// install and connect does, in user and system mode alike; only a dry run, --no-backfill and
// BEACON_BACKFILL=0 turn it off.
func endpointBackfillEnabled() bool {
	if endpointOpts.dryRun || endpointOpts.noBackfill {
		return false
	}
	return strings.TrimSpace(os.Getenv(endpointBackfillEnv)) != "0"
}

// endpointBackfillDays is the backfill window in days for an interactive user install, or zero when
// the backfill is off; the onboarding wizard names it on its confirm screen.
func endpointBackfillDays() int {
	if !endpointBackfillEnabled() {
		return 0
	}
	return int(endpointBackfillWindow / (24 * time.Hour))
}

// runEndpointBackfill sweeps every session store once into logPath, newest sessions first, within
// the window and the budget. A runtime that fails is reported and the rest still run: the backfill
// is a convenience on top of a working install and never fails it.
//
// A user endpoint reads the invoking user's stores. A system endpoint runs as root, whose home holds
// no agent sessions, so it reads the active console user's stores instead, the same person system
// hook repair and inventory resolve, while its cursors stay under the system base directory. With
// nobody to read for, it reads nothing and says so.
func runEndpointBackfill(logPath string, userMode bool) endpointBackfillResult {
	return runEndpointBackfillLocked(logPath, userMode, endpointSweepLockWait, sweepBackfill)
}

// endpointSweepKind is who runs a sweep, which decides the window it reads and how it treats the
// session sync floor and SQLite copies.
type endpointSweepKind int

const (
	// sweepBackfill is install or connect: the whole window, and it lifts the session sync floor.
	sweepBackfill endpointSweepKind = iota
	// sweepManualSync is `beacon endpoint sessions sync` run by hand: it honours the floor.
	sweepManualSync
	// sweepScheduledSync is the scheduled job: it honours the floor and, confined, copies each
	// SQLite store at most every endpointSnapshotInterval.
	sweepScheduledSync
)

// runEndpointBackfillLocked is runEndpointBackfill with an explicit wait for the sweep lock. Every
// sweep (install, connect, `beacon endpoint sessions sync` and its scheduled job) and every
// per-runtime `beacon endpoint <runtime> sync` that writes (collectUnderSweepLock) holds one
// exclusive lock per mode for its whole run, because each collector loads its cursors at the start
// and saves them at the end: two sweeps running together would both start from the same cursors
// and append the same records twice. A sweep that waits for another starts from the cursors that
// one saved and reads only what is new. wait <= 0 does not wait: the scheduled job skips a run
// while another sweep holds the lock, since the next run picks up whatever it leaves.
//
// A session sync (manual or scheduled) reads no session older than the floor a skipped backfill
// recorded (recordSkippedBackfill). An install or connect backfill reads the whole window, so it
// lifts that floor.
func runEndpointBackfillLocked(logPath string, userMode bool, wait time.Duration, kind endpointSweepKind) endpointBackfillResult {
	release, err := acquireEndpointSweepLock(userMode, wait)
	if err != nil {
		return endpointBackfillResult{Skipped: err.Error()}
	}
	defer release()
	sweep := endpointSweep{ThrottleSnapshots: kind == sweepScheduledSync && !userMode}
	if kind == sweepBackfill {
		_ = os.Remove(sessionSyncFloorPath(userMode))
	} else {
		sweep.Floors = readSessionSyncFloors(userMode)
		floorRuntimesAddedSinceTheSkip(userMode, sweep.Floors)
	}
	if !endpointSweepRecordsSessions() {
		return runEndpointBackfillUnlocked(logPath, userMode, sweep)
	}
	// Under the lock, nothing else appends session-store records, so what follows offset is this
	// sweep's.
	offset := logSize(logPath)
	result := runEndpointBackfillUnlocked(logPath, userMode, sweep)
	result.Sessions = sessionsWrittenSince(logPath, offset)
	return result
}

// endpointSweep is what a sweep reads beyond the window: for a runtime with a floor, no session
// older than it, and, with ThrottleSnapshots, a SQLite store only if its private copy is due.
type endpointSweep struct {
	Floors            map[string]time.Time
	ThrottleSnapshots bool
}

// floorRuntimesAddedSinceTheSkip gives every runtime a skipped backfill did not floor, because an
// upgrade added it later, the earliest recorded floor, and records it. The operator opted out of
// the window before then for every runtime, not only the ones that existed at the time. The floor
// is persisted rather than derived per sweep: the first floored sweep saves the runtime's cursors,
// and a derived floor would then lapse and let the next sweep read the window the skip excluded.
// A runtime with cursors reads on from them and gets none, as in recordSkippedBackfill. Without
// recorded floors, nothing was skipped and nothing changes.
func floorRuntimesAddedSinceTheSkip(userMode bool, floors map[string]time.Time) {
	var earliest time.Time
	for _, floor := range floors {
		if earliest.IsZero() || floor.Before(earliest) {
			earliest = floor
		}
	}
	if earliest.IsZero() || !floorUnreadRuntimes(userMode, floors, earliest) {
		return
	}
	// Unwritten, the floor still holds for this sweep; the next one derives it again only while
	// the runtime has no cursors, which is the best a sweep that cannot write its state can do.
	_ = writeSessionSyncFloors(userMode, floors)
}

// floorUnreadRuntimes sets at as the floor of every runtime with neither a floor nor cursors, and
// reports whether it set any.
func floorUnreadRuntimes(userMode bool, floors map[string]time.Time, at time.Time) bool {
	changed := false
	withSweepHome(userMode, func() {
		for _, runner := range endpointBackfillRunners() {
			if _, ok := floors[runner.key()]; ok || runnerHasCursors(runner, userMode) {
				continue
			}
			floors[runner.key()] = at
			changed = true
		}
	})
	return changed
}

func writeSessionSyncFloors(userMode bool, floors map[string]time.Time) error {
	path := sessionSyncFloorPath(userMode)
	data, _ := json.Marshal(sessionSyncFloors{NotBefore: floors})
	tmp := path + ".tmp"
	err := os.MkdirAll(filepath.Dir(path), 0o700)
	if err == nil {
		err = os.WriteFile(tmp, append(data, '\n'), 0o600)
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		_ = os.Remove(tmp)
	}
	return err
}

// endpointSnapshotInterval is how often the scheduled system session sync copies a SQLite store
// (Cursor's state.vscdb, OpenCode, Devin CLI, Hermes Agent) to read it. A copy can approach
// sessionfs.MaxSnapshotBytes, and those runtimes are captured live by their hooks or plugins, so
// their stores are read hourly rather than every run. JSONL stores, which are read in place, are
// read every run.
const endpointSnapshotInterval = time.Hour

// endpointSnapshotTimesPath records when the scheduled system session sync last copied each
// runtime's SQLite store, beside the lock.
func endpointSnapshotTimesPath() string {
	return filepath.Join(filepath.Dir(endpointSweepLockPath(false)), "session-sync-snapshots.json")
}

func readEndpointSnapshotTimes() map[string]time.Time {
	times := map[string]time.Time{}
	if data, err := os.ReadFile(endpointSnapshotTimesPath()); err == nil {
		_ = json.Unmarshal(data, &times)
	}
	// A copy taken more recently under another spelling of the runtime is the one that counts.
	return byRuntimeKey(times, func(kept, other time.Time) bool { return other.After(kept) })
}

func writeEndpointSnapshotTimes(times map[string]time.Time) {
	path := endpointSnapshotTimesPath()
	data, err := json.Marshal(times)
	if err != nil || os.MkdirAll(filepath.Dir(path), 0o700) != nil {
		return
	}
	tmp := path + ".tmp"
	if os.WriteFile(tmp, data, 0o600) != nil || os.Rename(tmp, path) != nil {
		_ = os.Remove(tmp)
	}
}

// sessionSyncFloorPath records, per runtime, when an install or connect skipped its backfill,
// beside the lock.
func sessionSyncFloorPath(userMode bool) string {
	return filepath.Join(filepath.Dir(endpointSweepLockPath(userMode)), "session-sync-floor.json")
}

type sessionSyncFloors struct {
	NotBefore map[string]time.Time `json:"not_before"`
}

// recordSkippedBackfill notes that an install or connect skipped its backfill (--no-backfill or
// BEACON_BACKFILL=0). A runtime no sweep has read has no cursors, so without a floor the next
// session sync would read its whole window, which the operator opted out of, and on a connected
// endpoint forward it, as lines written after the connection point. With one, a session sync reads
// only that runtime's sessions active since.
//
// The floor is per runtime and set once. A runtime whose cursors exist reads on from them, and a
// floor set then would drop every session that went idle with records its cursors have not
// reached; so a runtime with cursors gets none, and an existing floor is never moved later. A dry
// run records nothing.
func recordSkippedBackfill(out io.Writer, userMode bool) {
	if endpointOpts.dryRun {
		return
	}
	floors := readSessionSyncFloors(userMode)
	if !floorUnreadRuntimes(userMode, floors, endpointBackfillNow().UTC()) {
		return
	}
	if err := writeSessionSyncFloors(userMode, floors); err != nil {
		fmt.Fprintf(out, "Warning: could not record the skipped session backfill (%v); a scheduled session sync may read the last %d days.\n", err, int(endpointBackfillWindow/(24*time.Hour)))
	}
}

// withSweepHome runs fn in the home a sweep for the mode reads: the invoking user's, or for a system
// endpoint the console user's, which some cursor paths are keyed by (Hermes). With nobody logged in
// it runs in place.
func withSweepHome(userMode bool, fn func()) {
	if !userMode {
		if info, ok, err := activeConsoleUser(); err == nil && ok && strings.TrimSpace(info.HomeDir) != "" {
			_, _ = withUserHome(info.HomeDir, func() (struct{}, error) { fn(); return struct{}{}, nil })
			return
		}
	}
	fn()
}

// runnerHasCursors reports whether a sweep has saved any of runner's cursor files for the mode.
func runnerHasCursors(runner endpointBackfillRunner, userMode bool) bool {
	if runner.State == nil {
		return false
	}
	for _, path := range runner.State(userMode) {
		if path == "" {
			continue
		}
		if _, err := os.Stat(path); err == nil {
			return true
		}
	}
	return false
}

// readSessionSyncFloors is the per-runtime floors recordSkippedBackfill left, never nil.
func readSessionSyncFloors(userMode bool) map[string]time.Time {
	var floors sessionSyncFloors
	if data, err := os.ReadFile(sessionSyncFloorPath(userMode)); err == nil {
		_ = json.Unmarshal(data, &floors)
	}
	// Two spellings of one runtime keep the earlier floor: the operator opted out of everything
	// before it.
	return byRuntimeKey(floors.NotBefore, func(kept, other time.Time) bool { return other.Before(kept) })
}

// key is what the sweep files the runtime's floor and snapshot time under: its canonical name.
// Files written while runners were keyed by their display names are read under the same key
// (byRuntimeKey), which is why it is never derived from Name: a display name need not spell its
// runtime back ("fx (Vercel Labs)" is no registry spelling), and the floor filed under the
// runtime's key would not be found.
func (r endpointBackfillRunner) key() string {
	return r.Harness
}

// byRuntimeKey re-keys a persisted per-runtime map by the canonical name each key spells, the one
// endpointBackfillRunner.key gives, never nil.
// Where two keys name one runtime, replace says whether the other value wins over the one kept.
func byRuntimeKey(byName map[string]time.Time, replace func(kept, other time.Time) bool) map[string]time.Time {
	out := make(map[string]time.Time, len(byName))
	for name, at := range byName {
		key := asymptoteobserve.NormalizeHarnessName(name)
		if kept, ok := out[key]; !ok || replace(kept, at) {
			out[key] = at
		}
	}
	return out
}

// collectUnderSweepLock runs one per-runtime sync (`beacon endpoint <runtime> sync`, once or per
// --watch tick) under the sweep lock, so it never overlaps the scheduled session sync or an install
// backfill reading the same cursor files. A run that writes nothing (--print) moves no cursors and
// takes no lock. A one-shot sync waits like install does; a watch tick passes wait 0 and reports
// the busy lock as that tick's error, and the next tick reads what the other sweep left.
func collectUnderSweepLock[O, S any](write, userMode bool, wait time.Duration, collect func(O) (S, error), opts O) (S, error) {
	if !write {
		return collect(opts)
	}
	release, err := acquireEndpointSweepLock(userMode, wait)
	if err != nil {
		var zero S
		return zero, &sweepNotRunError{err}
	}
	defer release()
	return collect(opts)
}

// sweepNotRunError is a sync that never started because it could not take the sweep lock.
type sweepNotRunError struct{ err error }

func (e *sweepNotRunError) Error() string { return e.err.Error() }
func (e *sweepNotRunError) Unwrap() error { return e.err }

// sweepDidNotRun reports whether err says the sync never started, so a one-shot sync prints no
// summary: its zero counts would read as a clean run that found nothing.
func sweepDidNotRun(err error) bool {
	var notRun *sweepNotRunError
	return errors.As(err, &notRun)
}

// endpointSweepLockWait bounds how long an install, connect or manual sync waits for a sweep that
// is already running (normally a scheduled run).
var endpointSweepLockWait = 10 * time.Minute

// errEndpointSweepBusy is the skip reason when another sweep holds the lock.
var errEndpointSweepBusy = errors.New("another session sync is already running; its cursors carry over to the next run")

// endpointSweepLockPath is the lock file every sweep for the mode takes, beside the cursors. A
// seam for tests, which must not create the system base directory.
var endpointSweepLockPath = func(userMode bool) string {
	return filepath.Join(endpointconfig.BaseDir(userMode), "state", "session-sweep.lock")
}

func acquireEndpointSweepLock(userMode bool, wait time.Duration) (func(), error) {
	path := endpointSweepLockPath(userMode)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, withSystemPrivilegeHint(fmt.Errorf("could not create the session sync lock directory: %w", err), userMode)
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, withSystemPrivilegeHint(fmt.Errorf("could not open the session sync lock: %w", err), userMode)
	}
	var lock *filelock.Lock
	if wait <= 0 {
		lock, err = filelock.TryExclusive(f)
	} else {
		ctx, cancel := context.WithTimeout(context.Background(), wait)
		lock, err = filelock.ExclusiveContext(ctx, f)
		cancel()
	}
	if err != nil {
		_ = f.Close()
		return nil, errEndpointSweepBusy
	}
	return func() {
		_ = lock.Release()
		_ = f.Close()
	}, nil
}

func runEndpointBackfillUnlocked(logPath string, userMode bool, sweep endpointSweep) endpointBackfillResult {
	if userMode {
		return sweepEndpointBackfill(logPath, true, sweep)
	}
	info, ok, err := activeConsoleUser()
	switch {
	case err != nil:
		return endpointBackfillResult{Skipped: fmt.Sprintf("could not resolve the console user: %v", err)}
	case !ok || strings.TrimSpace(info.HomeDir) == "":
		return endpointBackfillResult{Skipped: "no active console user to read agent sessions for"}
	}
	// Root reads a home the console user controls, so every read is confined to that home and to
	// regular files that user owns: a planted symlink, hard link, FIFO or device is skipped rather
	// than read with root's privileges. See internal/sessionfs.
	uid, err := sessionfs.OwnerUID(info.HomeDir)
	if err != nil {
		return endpointBackfillResult{Skipped: fmt.Sprintf("could not read the owner of the console user's home: %v", err)}
	}
	// The snapshots are copies of that user's session stores. On Windows their directory would
	// inherit the machine-wide tree's grant of read to every user, which 0700 does nothing about, so
	// it is made SYSTEM and Administrators only first, and nothing is copied when that fails.
	// Elsewhere root ownership and 0700 already keep it private.
	scratch := endpointBackfillScratchDir()
	if err := secureBackfillScratchDir(scratch); err != nil {
		return endpointBackfillResult{Skipped: fmt.Sprintf("could not make the snapshot directory %s private: %v", scratch, err)}
	}
	confined, err := sessionfs.Confine(info.HomeDir, uid, sessionfs.Options{ScratchDir: scratch})
	if err != nil {
		return endpointBackfillResult{Skipped: err.Error()}
	}
	defer confined.Release()
	// The sweep runs as root, and every session it reads is the console user's: record them under
	// that account, as the person's own hooks do, not under root's.
	defer asymptoteobserve.RecordAs(sweptAccount(info, uid))()
	result, _ := withUserHome(info.HomeDir, func() (endpointBackfillResult, error) {
		return sweepEndpointBackfill(logPath, false, sweep), nil
	})
	result.Refused, result.RefusedExamples = confined.Refused()
	return result
}

// sweepEndpointBackfill reads sessions active within the window, or since sweep.Floor when that is
// later.
func sweepEndpointBackfill(logPath string, userMode bool, sweep endpointSweep) endpointBackfillResult {
	now := endpointBackfillNow()
	result := endpointBackfillResult{Since: now.Add(-endpointBackfillWindow)}
	var copied map[string]time.Time
	if sweep.ThrottleSnapshots {
		copied = readEndpointSnapshotTimes()
		defer writeEndpointSnapshotTimes(copied)
	}
	total := writer.NewBudget(endpointBackfillMaxBytes)
	for _, runner := range endpointBackfillRunners() {
		if sweep.ThrottleSnapshots && runner.SQLite {
			if last, ok := copied[runner.key()]; ok && now.Sub(last) < endpointSnapshotInterval && !last.After(now) {
				continue
			}
			copied[runner.key()] = now
		}
		since := result.Since
		if floor := sweep.Floors[runner.key()]; floor.After(since) {
			since = floor
			if result.Floored.IsZero() || floor.Before(result.Floored) {
				result.Floored = floor
			}
		}
		share := total.Sub(endpointBackfillShareBytes)
		events, err := runner.Run(endpointBackfillRun{LogPath: logPath, UserMode: userMode, Since: since, Budget: share})
		// A confined (system) sweep reads SQLite stores through private snapshots; drop each
		// runtime's before the next one runs. A no-op otherwise.
		sessionfs.DropSnapshots()
		runtime := endpointBackfillRuntimeResult{Name: runner.Name, Sync: runner.Sync, Events: events, Oversized: sessionfs.TakeOversized()}
		if sessionsync.Stopped(err) || share.Refused() {
			runtime.Limited = true
			result.Limited = true
		}
		runtime.RetentionLimited = errors.Is(err, writer.ErrRetentionWindowFull)
		if err != nil && !onlyStopped(err) {
			runtime.Err = err
		}
		result.Events += events
		if events > 0 || runtime.Limited || runtime.Err != nil || len(runtime.Oversized) > 0 {
			result.Runtimes = append(result.Runtimes, runtime)
		}
	}
	if userMode && !sessionfs.Active() {
		if runtime, ok := drainWorkspaceSpools(logPath, total); ok {
			result.Events += runtime.Events
			result.Limited = result.Limited || runtime.Limited
			result.Runtimes = append(result.Runtimes, runtime)
		}
	}
	result.Bytes = total.Used()
	return result
}

// drainWorkspaceSpools moves the events sandboxed hooks staged in session workspaces (#605, #1284)
// into the runtime log, within the sweep's budget like every runtime. The sessions are the ones
// Beacon has recorded plus those under the operator's workspace_spool_roots, so a spool planted in
// a cloned repository for an invented session is never read. Only a user sweep drains: root must
// not write or remove files in a user's workspace, and the user's own sweep reaches them. ok is
// false when there is nothing to report.
func drainWorkspaceSpools(logPath string, total *writer.Budget) (endpointBackfillRuntimeResult, bool) {
	if logPath == "" {
		// The sink's writer appends to the default path then; the recorded sessions are there.
		logPath = writer.DefaultPath(true)
	}
	var roots []string
	if cfg, err := endpointconfig.Load(true); err == nil {
		roots = cfg.WorkspaceSpoolRoots
	}
	sessions, err := workspacespool.Discover(logPath, roots, nil)
	share := total.Sub(endpointBackfillShareBytes)
	opts := sessionsync.Options{Write: true, LogPath: logPath, UserMode: true, Budget: share}
	opts.StartSweep()
	sink := opts.Sink()
	var summary workspacespool.Summary
	err = errors.Join(err, workspacespool.Drain(sessions, sink.Emit, &summary))
	runtime := endpointBackfillRuntimeResult{Name: "Workspace spools", Sync: "beacon endpoint spool drain", Events: summary.Events}
	if sessionsync.Stopped(err) || share.Refused() {
		runtime.Limited = true
	}
	runtime.RetentionLimited = errors.Is(err, writer.ErrRetentionWindowFull)
	if err != nil && !onlyStopped(err) {
		runtime.Err = err
	}
	return runtime, runtime.Events > 0 || runtime.Limited || runtime.Err != nil
}

// onlyStopped reports whether err says nothing but that the sweep stopped early: the budget ran
// out, or writing more would have rotated the sweep's own output out of the local view. Either way the
// collector's cursors stop at what was written and the runtime's sync reads the rest.
func onlyStopped(err error) bool {
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		for _, e := range joined.Unwrap() {
			if !onlyStopped(e) {
				return false
			}
		}
		return true
	}
	return sessionsync.Stopped(err)
}

// reportEndpointBackfill prints what a backfill wrote: one line when it went cleanly, plus a line
// per runtime that hit the limit or failed, each naming the command that picks up from there.
func reportEndpointBackfill(out io.Writer, result endpointBackfillResult) {
	reportSessionSweep(out, "Session backfill", result)
}

// reportSessionSweep is reportEndpointBackfill under another name: `beacon endpoint sessions sync`
// and its scheduled job run the same sweep and say "Session sync".
func reportSessionSweep(out io.Writer, label string, result endpointBackfillResult) {
	window := fmt.Sprintf("from the last %d days", int(endpointBackfillWindow/(24*time.Hour)))
	if result.Skipped != "" {
		fmt.Fprintf(out, "%s skipped: %s.\n", label, result.Skipped)
		return
	}
	if result.Events == 0 && !result.Limited && len(result.Runtimes) == 0 {
		fmt.Fprintf(out, "%s: no new agent session activity %s.\n", label, window)
		reportSessionSyncFloor(out, result)
		reportEndpointBackfillRefusals(out, result)
		return
	}
	var parts []string
	for _, r := range result.Runtimes {
		if r.Events > 0 {
			parts = append(parts, fmt.Sprintf("%s %d", r.Name, r.Events))
		}
	}
	line := fmt.Sprintf("%s: %d events %s", label, result.Events, window)
	if len(parts) > 0 {
		line += " (" + strings.Join(parts, ", ") + ")"
	}
	fmt.Fprintln(out, line+".")
	for _, r := range result.Runtimes {
		for _, path := range r.Oversized {
			fmt.Fprintf(out, "  %s: %s is too large for a system backfill to copy; run `%s` as the console user to read it.\n", r.Name, path, r.Sync)
		}
		switch {
		case r.Err != nil && len(r.Oversized) > 0:
			// The error is the collector failing to open the store named just above.
		case r.Err != nil:
			fmt.Fprintf(out, "  %s: %v; retry with `%s`.\n", r.Name, r.Err, r.Sync)
		case r.RetentionLimited:
			fmt.Fprintf(out, "  %s: stopped before log rotation would move what it wrote out of the local view; `%s` reads the rest.\n", r.Name, r.Sync)
		case r.Limited:
			fmt.Fprintf(out, "  %s: stopped at the backfill size limit; `%s` reads the rest.\n", r.Name, r.Sync)
		}
	}
	reportSessionSyncFloor(out, result)
	reportEndpointBackfillRefusals(out, result)
}

// reportSessionSyncFloor says when a skipped backfill limited what some runtimes read.
func reportSessionSyncFloor(out io.Writer, result endpointBackfillResult) {
	if !result.Floored.IsZero() {
		fmt.Fprintf(out, "  Runtimes not read before the skipped backfill at %s read only sessions active since.\n", result.Floored.Format(time.RFC3339))
	}
}

// endpointConnectBackfill is the backfill a connect ships, or nil when it ships none. Every connect
// ships one, first or not, user or system: the staged lines keep the deterministic event.id they
// were written with, so history the forwarder already shipped is the same event to the ingest side
// rather than a second one. synced says this process has just run the install-time backfill, so
// connect does not sweep again and spend a second budget; it still stages what the first sweep wrote.
func endpointConnectBackfill(out io.Writer, userMode bool, logPath string, synced bool) *asymptote.ConnectBackfill {
	if !endpointBackfillEnabled() {
		recordSkippedBackfill(out, userMode)
		return nil
	}
	backfill := &asymptote.ConnectBackfill{Options: asymptote.BackfillOptions{
		Since:    endpointBackfillNow().Add(-endpointBackfillWindow),
		MaxBytes: endpointBackfillMaxBytes,
	}}
	if !synced {
		backfill.Sync = func() error {
			reportEndpointBackfill(out, runEndpointBackfill(logPath, userMode))
			return nil
		}
	}
	return backfill
}

// reportEndpointBackfillRefusals says what a system backfill left out of the console user's home.
func reportEndpointBackfillRefusals(out io.Writer, result endpointBackfillResult) {
	if result.Refused == 0 {
		return
	}
	fmt.Fprintf(out, "  Skipped %d session store path(s) a system backfill does not read as root (links leading out of the console user's home, files that user does not own, special files, or stores too large to copy):\n", result.Refused)
	for _, example := range result.RefusedExamples {
		fmt.Fprintf(out, "    %s\n", example)
	}
}

// sweptAccount is the account a system sweep records the console user's sessions under: the name
// and id os/user gives that account, which is what the person's own hooks record (a uid on POSIX,
// a SID on Windows), else the owner of the home it reads.
func sweptAccount(info consoleUserInfo, homeOwner int) asymptoteobserve.UserInfo {
	account := asymptoteobserve.UserInfo{Name: strings.TrimSpace(info.Username)}
	if account.Name != "" {
		if found, err := lookupSweptAccount(account.Name); err == nil && found.Uid != "" {
			account.UID = found.Uid
			return account
		}
	}
	if homeOwner >= 0 {
		account.UID = strconv.Itoa(homeOwner)
	}
	return account
}

// lookupSweptAccount is user.Lookup, a seam for tests.
var lookupSweptAccount = user.Lookup
