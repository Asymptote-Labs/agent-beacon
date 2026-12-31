package lifecycle

import (
	"encoding/json"
	"errors"
	"fmt"
	endpointhooks "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/hooks"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/atomicfile"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/brewpath"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/claudesession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/codexsession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/asymptote"
	endpointcollector "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/collector"
	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/detect"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/diagnostics"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/harness"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/integrations"
	endpointinventory "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/inventory"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/netd"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/selfupdate"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/sentinel"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/service"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/sysacl"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/vectorforwarder"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/writer"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/hermessession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/telemetry"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/userfile"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/version"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// packageUpgradeEnv set to 1 says this uninstall is the first half of a package upgrade: the
// Windows MSI's uninstall script sets it when Windows Installer removes the old product to install
// the new one ([UPGRADINGPRODUCTCODE]), and not for a removal.
const packageUpgradeEnv = "BEACON_PACKAGE_UPGRADE"

var (
	writeCollectorConfig = endpointcollector.WriteConfig
	// collectorReadyTimeout is how long Install waits for a started collector to answer on all of
	// its ports. A variable so tests of a collector that exits on start need not wait it out.
	collectorReadyTimeout = 10 * time.Second
	// portReleaseTimeout is how long preflight waits for a busy collector port to be released,
	// which covers a collector that is still shutting down from a previous uninstall or repair.
	portReleaseTimeout   = 10 * time.Second
	saveEndpointConfig   = endpointconfig.Save
	appendInstallEvent   = writer.AppendEvent
	detectUpdaterInstall = selfupdate.DetectInstall
	removeUpdaterJob     = func() {
		updater := service.UpdaterManager{}
		_ = updater.Unload()
		updater.RemoveUnits()
	}
	// newInventoryJob and removeInventoryJob are the seams tests replace so Install, Uninstall
	// and Repair can be exercised without touching launchd, systemd or Task Scheduler.
	newInventoryJob = func(userMode bool, kind service.Kind) service.ScheduledJob {
		return service.InventoryManager{UserMode: userMode, Kind: kind, Env: inventoryJobEnv(userMode)}
	}
	removeInventoryJob = func(userMode bool) {
		job := newInventoryJob(userMode, service.KindAuto)
		_ = job.Unload()
		job.RemoveUnits()
	}
	// removeScriptForwarders is the seam for the S3, GCS and Falcon forwarders the package
	// helpers install, so tests can see whether an uninstall reaches them without touching
	// /Library.
	removeScriptForwarders = service.RemoveScriptForwarders
	// scriptForwarderStatuses is the seam for reading those forwarders' state in GetStatus.
	scriptForwarderStatuses = service.ScriptForwarderStatuses
	// reconcileManagedForwarder is the seam for the Beacon Cloud forwarder reconcile, so tests can
	// see whether Install reaches it without a connected endpoint or a service manager. It always
	// restarts a running forwarder, as the Sentinel one below does: an install or repair may have
	// replaced the log with a copy (switching to restricted log access does), which Vector only
	// notices when it restarts, and a package upgrade may have installed a new Vector.
	// start false (Windows system installs only, see Install) registers a service the MSI's
	// uninstall step removed without starting it, and restarts nothing.
	reconcileManagedForwarder = func(userMode bool, logPath string, start bool) (asymptote.ReconcileResult, error) {
		return asymptote.ReconcileForwarder(asymptote.ReconcileOptions{UserMode: userMode, LogPath: logPath, Restart: start, NoStart: !start})
	}
	// managedForwarderKeptByPackageUninstall says a system `endpoint uninstall --keep-config` that is
	// the first half of a package upgrade (packageUpgradeEnv) keeps the Beacon Cloud connection and
	// removes only its service. On Windows, where the MSI runs that command at the start of every
	// upgrade to free vector.exe; elsewhere the package upgrade never uninstalls. Any other
	// uninstall, a removal of the MSI included, keeps only the credentials, as it always has.
	managedForwarderKeptByPackageUninstall = runtime.GOOS == "windows"
	// reconcileSentinelForwarder and removeSentinelForwarder are the seams for the managed Sentinel
	// forwarder. Install always restarts it: an install or repair may have replaced the log with a
	// copy (switching log access does), which Vector only notices when it restarts.
	reconcileSentinelForwarder = func(logPath string, start bool) (sentinel.ReconcileResult, error) {
		return sentinel.Reconcile(sentinel.ReconcileOptions{LogPath: logPath, Restart: start, NoStart: !start})
	}
	removeSentinelForwarder = sentinel.Remove
	sentinelForwarderStatus = sentinel.ReadStatus
	// Seams for the custom Vector forwarder (--vector-config / --no-vector-forwarder).
	preflightVectorForwarder = vectorforwarder.Preflight
	installVectorForwarder   = vectorforwarder.Install
	reconcileVectorForwarder = func(userMode, start bool) (vectorforwarder.ReconcileResult, error) {
		return vectorforwarder.Reconcile(vectorforwarder.ReconcileOptions{UserMode: userMode, Restart: start, NoStart: !start})
	}
	removeVectorForwarder = vectorforwarder.Remove
	vectorForwarderStatus = vectorforwarder.ReadStatus
	// reconcileNetd, removeNetd and netdStatus are the seams for beacon-netd. Install restarts it in
	// place, keeping its port held, since an upgrade may have installed a new beacon-netd.
	reconcileNetd = func(logPath string, start bool) (netd.ReconcileResult, error) {
		return netd.Reconcile(netd.ReconcileOptions{LogPath: logPath, Restart: start, NoStart: !start})
	}
	removeNetd = func() error {
		if err := netd.Disable(); err != nil && !errors.Is(err, netd.ErrNotEnabled) {
			return err
		}
		return nil
	}
	// suspendNetd is the seam for the package upgrade's uninstall on Windows, which stops beacon-netd
	// and removes its service but keeps it enabled, so the install that follows starts it again.
	suspendNetd = netd.Suspend
	netdStatus  = netd.ReadStatus
)

// InventoryJobOptions drives ReconcileInventoryJob.
type InventoryJobOptions struct {
	UserMode bool
	Kind     service.Kind
	// Program is the beacon binary the scheduler invokes.
	Program string
	// LogPath pins the runtime log the inventory log sits beside; empty means the mode's default.
	LogPath string
	// Load activates the schedule after writing the unit. False writes the unit only (--no-start).
	Load bool
}

// InventoryJobResult reports what ReconcileInventoryJob did.
type InventoryJobResult struct {
	Enabled  bool   `json:"enabled"`
	UnitPath string `json:"unit_path,omitempty"`
	Loaded   bool   `json:"loaded"`
	Removed  bool   `json:"removed"`
	// Skipped names why no job was installed on a host without a scheduler.
	Skipped string `json:"skipped,omitempty"`
}

// ReconcileInventoryJob makes the scheduled inventory job match the endpoint config for the
// mode: installed and loaded when `inventory_heartbeat.enabled` is true or absent (the default),
// removed when it is false. It runs on every install, repair and package upgrade, which is how
// an endpoint installed before the job existed gets it without anyone doing anything.
func ReconcileInventoryJob(opts InventoryJobOptions) (InventoryJobResult, error) {
	return reconcileInventoryJobWith(newInventoryJob(opts.UserMode, opts.Kind), opts)
}

func reconcileInventoryJobWith(job service.ScheduledJob, opts InventoryJobOptions) (InventoryJobResult, error) {
	result := InventoryJobResult{Enabled: inventoryEnabledFromConfigFile(endpointconfig.ConfigPath(opts.UserMode))}
	if !job.Supported() {
		result.Skipped = job.UnsupportedReason()
		return result, nil
	}
	if !result.Enabled {
		_ = job.Unload()
		job.RemoveUnits()
		result.Removed = true
		return result, nil
	}
	path, err := job.WriteUnit(opts.Program, opts.LogPath)
	if err != nil {
		return result, err
	}
	result.UnitPath = path
	if opts.Load {
		if err := job.Load(); err != nil {
			return result, err
		}
		result.Loaded = true
	}
	return result, nil
}

// inventoryJobEnv is the environment written into a per-user inventory job. launchd and systemd
// start the job without the user's shell environment, so a variable exported in a shell profile
// that moves a runtime's user directory -- CODEX_HOME, HERMES_HOME, CLINE_DIR, GEMINI_CLI_HOME,
// CLAUDE_CONFIG_DIR, or one in inventoryJobPathEnv or inventoryJobNameEnv -- would not reach it,
// and the scheduled scan would inventory the default directory while the runtime reads the moved
// one. Each value is taken from the install's shell, so a relative path still means the directory
// it named at install time:
//   - CODEX_HOME must name an existing directory, as Codex requires; otherwise nothing is recorded.
//   - HERMES_HOME is trimmed and expanded as Hermes does, and HERMES_DATA_DIR_SUFFIX is recorded as
//     it is. HERMES_HOME is recorded before profiles are applied, so the job still follows a later
//     `hermes profile use`.
//   - CLINE_DIR is used whenever it is non-empty after trimming, as Cline uses it.
//   - GEMINI_CLI_HOME is used whenever it is non-empty, as Gemini CLI uses it.
//   - CLAUDE_CONFIG_DIR is used whenever it is non-empty after trimming, as Claude Code uses it.
//   - Neither is recorded when it is the home Orca sets in its panes for an account it manages,
//     which Orca rebuilds from the user's own (claudesession.InstallConfigDir,
//     codexsession.InstallHomeDir): Orca's CLAUDE_CONFIG_DIR records the one it replaced, if any.
//   - The rest are recorded whenever they are set, even to an empty value, because Oh My Pi's
//     OMP_PROFILE and OMO's agent-directory overrides treat a set-but-empty variable differently
//     from an unset one. See inventoryJobPathValue for how a path is recorded.
//
// On Windows a Task Scheduler task cannot hold an environment, so the same map is written to a
// file beside the task's definition, which the task names with --job-env (service.JobEnvFlag).
//
// A variable that is unset records nothing, and the job falls back to the default as before.
// System mode records nothing: this process's environment is root's, not the console user's.
func inventoryJobEnv(userMode bool) map[string]string {
	if !userMode {
		return nil
	}
	env := map[string]string{}
	if os.Getenv("CODEX_HOME") != "" {
		if dir, orca, err := codexsession.InstallHomeDir(""); err == nil && !orca {
			env["CODEX_HOME"] = dir
		}
	}
	if dir, err := hermessession.HomeOverride(""); err == nil && dir != "" {
		env["HERMES_HOME"] = dir
	}
	if suffix := os.Getenv("HERMES_DATA_DIR_SUFFIX"); suffix != "" {
		env["HERMES_DATA_DIR_SUFFIX"] = suffix
	}
	if value := strings.TrimSpace(os.Getenv("CLINE_DIR")); value != "" {
		if dir, err := filepath.Abs(value); err == nil {
			env["CLINE_DIR"] = dir
		}
	}
	if value := os.Getenv("GEMINI_CLI_HOME"); value != "" {
		if dir, err := filepath.Abs(value); err == nil {
			env["GEMINI_CLI_HOME"] = dir
		}
	}
	if value, _ := claudesession.InstallConfigDir(""); value != "" {
		if dir, err := filepath.Abs(value); err == nil {
			env["CLAUDE_CONFIG_DIR"] = dir
		}
	}
	for _, name := range inventoryJobPathEnv {
		if value, ok := os.LookupEnv(name); ok {
			if inventoryJobAbsoluteOnlyEnv[name] && !filepath.IsAbs(value) {
				// The runtime ignores this value, so recording it made absolute would send
				// the scan to a directory the installer never wrote.
				continue
			}
			env[name] = inventoryJobPathValue(value)
		}
	}
	for _, name := range inventoryJobNameEnv {
		if value, ok := os.LookupEnv(name); ok {
			env[name] = value
		}
	}
	// The CLI telemetry opt-out is read by every beacon command, the job's included, so one set in
	// the install's shell holds for the job too.
	for _, name := range telemetry.OptOutVariables {
		if value, ok := os.LookupEnv(name); ok {
			env[name] = value
		}
	}
	if len(env) == 0 {
		return nil
	}
	return env
}

// inventoryJobPathEnv are the variables naming a directory that the inventory scan resolves
// through a runtime's own path rules (inventory's *UserDir helpers, and the hooks installers'
// *PathForHome resolvers it calls), beyond the ones inventoryJobEnv resolves itself.
var inventoryJobPathEnv = []string{
	"KIRO_HOME",
	"GOOSE_PATH_ROOT",
	"KIMI_CODE_HOME",
	"CORTEX_HOME",    // Cortex Code's hooks.json
	"SNOWFLAKE_HOME", // Cortex Code, when CORTEX_HOME is unset
	"AUGGIE_CODING_AGENT_DIR",
	"AUGMENT_CACHE_DIR",
	"JUNIE_HOME",
	"CRUSH_GLOBAL_CONFIG",
	"CRUSH_GLOBAL_DATA",
	"DSH_HOME",
	"OH_PERSISTENCE_DIR",
	"OPENCLAW_STATE_DIR",
	"XDG_CONFIG_HOME",              // Amp, Muse, OpenCode, and VS Code on Linux
	"OPENCODE_CONFIG_DIR",          // OpenCode
	"KILO_CONFIG_DIR",              // Kilo Code
	"PI_CODING_AGENT_DIR",          // Pi, Oh My Pi's default profile, and OMO's last fallback
	"OMO_CODING_AGENT_DIR",         // OMO
	"SENPI_CODING_AGENT_DIR",       // OMO's legacy name
	"PRIME_AGENT_CODING_AGENT_DIR", // Prime Agent
	"QWEN_HOME",                    // Qwen Code
}

// inventoryJobAbsoluteOnlyEnv are the inventoryJobPathEnv variables whose runtime uses them only
// when they hold an absolute path and otherwise falls back to its default directory: goose ignores
// a relative GOOSE_PATH_ROOT. A relative value is not recorded, so the job resolves the default too.
var inventoryJobAbsoluteOnlyEnv = map[string]bool{"GOOSE_PATH_ROOT": true}

// inventoryJobNameEnv are the variables the inventory scan reads as names rather than paths, so
// they are recorded exactly as set: Oh My Pi's config directory name under the home directory and
// its active profile.
var inventoryJobNameEnv = []string{"PI_CONFIG_DIR", "OMP_PROFILE", "PI_PROFILE"}

// inventoryJobPathValue is how one inventoryJobPathEnv value is recorded. A relative path is made
// absolute against the install's working directory, after trimming, which every resolver that
// trims ignores. Anything else is recorded exactly as set: an absolute path already means the same
// thing in the job, an empty value means what unset does, and a leading `~` is left for each
// resolver to expand against the same HOME the job runs with, as it did at install time.
func inventoryJobPathValue(value string) string {
	path := strings.TrimSpace(value)
	if path == "" || filepath.IsAbs(path) || path == "~" || strings.HasPrefix(path, "~/") || strings.HasPrefix(path, `~\`) {
		return value
	}
	if abs, err := filepath.Abs(path); err == nil {
		return abs
	}
	return value
}

// inventoryEnabledFromConfigFile reads only the inventory_heartbeat.enabled key. A missing or
// unreadable config, or an absent key, means enabled: the job is on by default.
func inventoryEnabledFromConfigFile(path string) bool {
	data, err := os.ReadFile(path)
	if err != nil {
		return true
	}
	var partial struct {
		Inventory *endpointconfig.Inventory `json:"inventory_heartbeat"`
	}
	if err := json.Unmarshal(data, &partial); err != nil || partial.Inventory == nil || partial.Inventory.Enabled == nil {
		return true
	}
	return *partial.Inventory.Enabled
}

// DefaultInventoryJobProgram is the binary the scheduled job should run: this one. Under the
// package postinstall that is /opt/beacon/bin/beacon; under Homebrew it is the keg's binary, by
// its linked path. A system job instead runs the package's beacon when root may not run this one
// (service.CheckSystemProgram) and the package's is installed.
func DefaultInventoryJobProgram(userMode bool) string {
	if exe, err := os.Executable(); err == nil {
		program := stableProgramPath(exe)
		// A system job runs as root, so a beacon another account could replace (a Homebrew one
		// first on sudo's PATH) gives way to the package's when that one is installed and safe.
		if !userMode && checkSystemProgram(userMode, program) != nil {
			if system := systemBeaconPath(); systemProgramUsable(system) {
				return system
			}
		}
		return program
	}
	if !userMode {
		return selfupdate.SystemBeaconPath()
	}
	return "beacon"
}

// checkSystemProgram and systemBeaconPath are variables so tests can stand in for root and the
// package's install.
var (
	checkSystemProgram = service.CheckSystemProgram
	systemBeaconPath   = selfupdate.SystemBeaconPath
)

// systemProgramUsable says program exists and root may run it.
func systemProgramUsable(program string) bool {
	if _, err := os.Stat(program); err != nil {
		return false
	}
	return checkSystemProgram(false, program) == nil
}

// stableProgramPath keeps the scheduled unit pointing at a path that survives upgrades: a Homebrew
// binary's linked <prefix>/bin/beacon rather than its versioned keg, which `brew upgrade` deletes.
func stableProgramPath(exe string) string { return brewpath.Stable(exe) }

// InventoryHeartbeatStatus is the status view of the scheduled inventory job.
type InventoryHeartbeatStatus struct {
	Enabled       bool           `json:"enabled"`
	Scheduled     bool           `json:"scheduled"`
	Interval      string         `json:"interval"`
	Job           service.Status `json:"job"`
	LastEmittedAt string         `json:"last_emitted_at,omitempty"`
	LogPath       string         `json:"log_path"`
}

func inventoryHeartbeatStatus(requestedUserMode bool, logPath string) InventoryHeartbeatStatus {
	cfg := loadOrDefault(requestedUserMode, logPath)
	job := newInventoryJob(requestedUserMode, service.KindAuto).Status()
	status := InventoryHeartbeatStatus{
		Enabled:   endpointconfig.InventoryConfig(cfg).Enabled,
		Scheduled: job.Loaded,
		Interval:  service.InventoryInterval().String(),
		Job:       job,
		LogPath:   endpointinventory.LogPath(cfg.LogPath, requestedUserMode),
	}
	if state, err := endpointinventory.ReadState(endpointinventory.StatePathForLog(cfg.LogPath, requestedUserMode)); err == nil {
		status.LastEmittedAt = state.LastEmittedAt
	}
	return status
}

type InstallOptions struct {
	UserMode bool
	LogPath  string
	// Harnesses lists the OTLP runtimes whose settings install writes. nil means unspecified
	// and falls back to the config default (Claude Code and Codex); a non-nil empty list means
	// configure none. A caller that resolved an explicit selection must pass it non-nil, or a
	// selection with no OTLP runtime silently configures the default ones (#640).
	Harnesses []string
	GRPCPort  int
	HTTPPort  int
	// HealthPort is the collector health_check port. Zero derives it from the OTLP ports
	// (endpointconfig.DeriveHealthCheckPort), which keeps 13133 for the default ports.
	HealthPort                int
	CollectorPath             string
	StartService              bool
	IncludeRuntimeMetrics     bool
	IncludeCodexSpans         bool
	ClaudeCaptureModelContext bool
	// ClaudeMetricsTemporality is the metrics temporality Claude Code is asked for, "delta" or
	// "cumulative"; empty keeps the recorded setting.
	ClaudeMetricsTemporality string
	SplunkHEC                *endpointconfig.SplunkHEC
	FalconHEC                *endpointconfig.FalconHEC
	// OTLPForward replaces the configured OTLP forward; nil keeps what the existing config has,
	// so repair and package upgrades carry it.
	OTLPForward *endpointconfig.OTLPForward
	// ServiceKind selects the service manager. Empty auto-detects: launchd on macOS,
	// systemd when it is PID 1, otherwise a supervised child process.
	ServiceKind service.Kind
	// LogAccess sets the system log's access mode, "shared" or "restricted". Empty keeps what the
	// existing config records, so repair and a package upgrade never change it.
	LogAccess string
	// LogReaders are accounts to add to the readers group of a restricted system log after the
	// install. Members are only ever added, never removed, and an account that cannot be added is
	// reported rather than failing the install. Ignored, and reported, for a shared log.
	LogReaders []string
	// SessionSync turns the scheduled session-store sync on or off; nil keeps what the existing
	// config records (off for a new install), so repair and package upgrades never change it.
	SessionSync *bool
	// Dashboard is the administrator's switch for the local dashboard, "enabled" or "disabled".
	// Empty keeps what the existing config records (enabled for a new install). It applies to a
	// system install only.
	Dashboard string
	// CodexHooks is where a system install writes Beacon's Codex hooks, "managed" or "user"; empty
	// keeps the recorded setting.
	CodexHooks string
	// CodexOTLPProtocol is the exporter kind Beacon writes into each person's Codex config.toml,
	// "http" or "grpc"; empty keeps the recorded setting.
	CodexOTLPProtocol string
	// RuntimeTelemetry is where a system install points Claude Code's and Codex's telemetry, "user"
	// or "managed" (see endpointconfig.Config.RuntimeTelemetry); empty keeps the recorded setting.
	// The command applies it once the install succeeded (ReconcileManagedTelemetry).
	RuntimeTelemetry string
	// RuntimeTelemetryContent is what Beacon's runtime telemetry settings ask Claude Code and Codex
	// to export, "full" or "metadata" (see endpointconfig.Config.RuntimeTelemetryContent); empty
	// keeps the recorded setting.
	RuntimeTelemetryContent string
	// CLIAccess is who may run a system install's CLI, "shared" or "restricted" (see
	// endpointconfig.Config.CLIAccess); empty keeps the recorded setting.
	CLIAccess string
	// UserHooks is which runtimes a system install sets up in each person's own config ("auto",
	// "all", "off" or a list; see endpointconfig.Config.UserHooks); empty keeps the recorded setting.
	UserHooks string
	// VectorForwarder installs or removes a custom Vector forwarder config; nil leaves any
	// existing custom Vector forwarder in place and reconciles it.
	VectorForwarder *VectorForwarderOptions
}

// VectorForwarderOptions is what InstallOptions carries for --vector-config / --no-vector-forwarder.
type VectorForwarderOptions struct {
	ConfigPath string
	VectorBin  string
	Remove     bool
	// NonFatal is set for package installs/upgrades (BEACON_INSTALL_SOURCE=package) so a
	// fleet-configured BEACON_VECTOR_CONFIG that Vector rejects warns and keeps any already-stored
	// forwarder running instead of failing dpkg/rpm postinstall or rolling back the Windows MSI.
	// Explicit operator CLI invocations keep NonFatal=false so bad configs fail fast in preflight.
	NonFatal bool
}

type UninstallOptions struct {
	UserMode    bool
	LogPath     string
	KeepLogs    bool
	KeepConfig  bool
	KeepUpdater bool
	// KeepForwarders leaves the package-helper forwarders (S3, GCS, Falcon) running. Repair
	// sets it: it uninstalls and reinstalls the endpoint, and nothing in Install puts those
	// forwarders back.
	KeepForwarders bool
	// KeepManagedIngest leaves the Beacon Cloud forwarder, its config, its Vector checkpoints and
	// its credentials in place. Repair sets it: Install re-renders that config in place instead,
	// and nothing short of a re-connect, which rotates the device key, could bring it back.
	KeepManagedIngest bool
}

type InstallResult struct {
	ConfigPath          string   `json:"config_path"`
	CollectorConfigPath string   `json:"collector_config_path"`
	PlistPath           string   `json:"plist_path"`
	LogPath             string   `json:"log_path"`
	ManifestPath        string   `json:"manifest_path"`
	HarnessConfigPaths  []string `json:"harness_config_paths,omitempty"`
	// The linger fields report the optional logout-persistence step, so a caller can tell a
	// fully persistent install from one that collects only until this user logs out. Flat rather
	// than nested, matching how Manifest already records the same outcome.
	LingerApplicable  bool   `json:"linger_applicable,omitempty"`
	LingerEnabled     bool   `json:"linger_enabled,omitempty"`
	LingerDetail      string `json:"linger_detail,omitempty"`
	LingerRemediation string `json:"linger_remediation,omitempty"`
	// The scheduled inventory job is reconciled on every install; a host without a scheduler
	// reports why in InventoryJobDetail and the install still succeeds.
	InventoryJobPath string `json:"inventory_job_path,omitempty"`
	// LogAccess is the system log's access mode after the install; empty in user mode.
	LogAccess string `json:"log_access,omitempty"`
	// LogReadersGroupCreated is true when this install created the readers group a restricted log
	// is readable by, which then has no members yet.
	LogReadersGroupCreated bool `json:"log_readers_group_created,omitempty"`
	// LogReadersAdded are the LogReaders accounts now in the readers group; LogReaderErrors say why
	// any others are not, or that they were ignored because the log is shared.
	LogReadersAdded    []string `json:"log_readers_added,omitempty"`
	LogReaderErrors    []string `json:"log_reader_errors,omitempty"`
	InventoryJobDetail string   `json:"inventory_job_detail,omitempty"`
	// SessionSyncJobPath is the scheduled session sync unit when `session_sync.enabled` is on;
	// SessionSyncJobDetail says why it is not installed on a host without a scheduler.
	SessionSyncJobPath   string `json:"session_sync_job_path,omitempty"`
	SessionSyncJobDetail string `json:"session_sync_job_detail,omitempty"`
	// NotifyJobPath is the user-mode notification watcher unit when `notify.enabled` is on;
	// NotifyJobDetail says why it was not installed on a host without a scheduler or on error.
	NotifyJobPath   string `json:"notify_job_path,omitempty"`
	NotifyJobDetail string `json:"notify_job_detail,omitempty"`
	// ManagedForwarder reports the Beacon Cloud forwarder reconcile. It never fails the install:
	// a config Vector rejects leaves the running forwarder on its old one and is reported here.
	ManagedForwarder *asymptote.ReconcileResult `json:"managed_forwarder,omitempty"`
	// SentinelForwarder reports the managed Sentinel forwarder reconcile on a system install. Like
	// ManagedForwarder it never fails the install.
	SentinelForwarder *sentinel.ReconcileResult `json:"sentinel_forwarder,omitempty"`
	// VectorForwarderInstall reports an explicit --vector-config install.
	VectorForwarderInstall *vectorforwarder.InstallResult `json:"vector_forwarder_install,omitempty"`
	// VectorForwarderRemoved is true when --no-vector-forwarder removed the custom Vector forwarder.
	VectorForwarderRemoved bool `json:"vector_forwarder_removed,omitempty"`
	// VectorForwarder reports the custom Vector forwarder reconcile when --vector-config was not
	// passed. Like SentinelForwarder it never fails the install.
	VectorForwarder *vectorforwarder.ReconcileResult `json:"vector_forwarder,omitempty"`
	// Netd reports the beacon-netd reconcile on a system install where it is enabled. It never
	// fails the install.
	Netd *netd.ReconcileResult `json:"netd,omitempty"`
	// ExcerptPlanError says why the rules store's excerpt plan could not be written for this
	// version's rules. It never fails the install: the writers then search past their cut with
	// the plan they find, or the one built into Beacon, and say which in each event.
	ExcerptPlanError string `json:"excerpt_plan_error,omitempty"`
	// CLIAccess reports what a system install did to who may run its CLI; nil in user mode. It
	// never fails the install.
	CLIAccess *CLIAccessResult `json:"cli_access,omitempty"`
}

type Status struct {
	Version string `json:"version"`
	// Edition is set only for a build that is not the default edition (see version.Edition).
	Edition       string                        `json:"edition,omitempty"`
	ConfigPath    string                        `json:"config_path"`
	LogPath       string                        `json:"log_path"`
	RuntimeLog    RuntimeLogSource              `json:"runtime_log"`
	Collector     endpointcollector.Status      `json:"collector"`
	Service       service.Status                `json:"service"`
	Harnesses     []harness.Harness             `json:"harnesses"`
	Diagnostics   []diagnostics.Check           `json:"diagnostics"`
	LastEvent     string                        `json:"last_event,omitempty"`
	Destinations  DestinationStatus             `json:"destinations"`
	ManagedIngest asymptote.ManagedIngestStatus `json:"managed_ingest"`
	// LastEventAt is the timestamp of the newest event a runtime sent (RFC 3339, UTC), and
	// LastEventHarness that event's canonical harness name (integrations.LastEvent): the newest
	// event rather than the last line, which a session sync can fill with older events, and only
	// events a capture path wrote, not Beacon's own records (an install, a detected harness, a
	// commit linked to a session), which carry a harness and the time Beacon wrote them. Each is
	// omitted when no such event carries a usable timestamp.
	LastEventAt      string `json:"last_event_at,omitempty"`
	LastEventHarness string `json:"last_event_harness,omitempty"`
	// InventoryHeartbeat follows the requested mode, like ManagedIngest: each mode has its own job.
	InventoryHeartbeat InventoryHeartbeatStatus `json:"inventory_heartbeat"`
	// SessionSync follows the requested mode too.
	SessionSync SessionSyncStatus `json:"session_sync"`
	// ScriptForwarders are the S3, GCS and Falcon forwarders the package helpers install, one entry
	// per forwarder that is set up on this machine.
	ScriptForwarders []service.Status `json:"script_forwarders,omitempty"`
	// SentinelForwarder is the managed Sentinel forwarder, on a system endpoint where one is set up
	// and this account can read its settings.
	SentinelForwarder *sentinel.Status `json:"sentinel_forwarder,omitempty"`
	// VectorForwarder is the custom Vector forwarder (--vector-config), when one is set up and
	// this account can read its settings.
	VectorForwarder *vectorforwarder.Status `json:"vector_forwarder,omitempty"`
	// Netd is beacon-netd, on a system endpoint where it is enabled.
	Netd *netd.Status `json:"netd,omitempty"`
	// LogAccess is the system log's access mode, "shared" or "restricted"; empty in user mode.
	LogAccess string `json:"log_access,omitempty"`
	// Dashboard is "enabled" or "disabled": whether the system config lets anyone on this machine
	// run `beacon endpoint dashboard`. It is reported in both modes, because the system setting
	// applies to every account. DashboardError says why the setting could not be read, in which
	// case the dashboard refuses to start and Dashboard reads disabled.
	Dashboard      string `json:"dashboard"`
	DashboardError string `json:"dashboard_error,omitempty"`
	// ManagedTelemetry is what Claude Code's and Codex's administrator settings hold of a system
	// endpoint's; nil in user mode.
	ManagedTelemetry *ManagedTelemetryStatus `json:"managed_telemetry,omitempty"`
	// CLIAccess is who may run a system endpoint's CLI and what its files are; nil in user mode and
	// where Beacon does not restrict it (Windows, for now).
	CLIAccess *CLIAccessStatus `json:"cli_access,omitempty"`
}

type DestinationStatus struct {
	SplunkHEC ConfiguredStatus `json:"splunk_hec"`
	FalconHEC ConfiguredStatus `json:"falcon_hec"`
	// OTLPForward reports the endpoint and protocol only; header values can be credentials.
	OTLPForward OTLPForwardStatus `json:"otlp_forward"`
}

type OTLPForwardStatus struct {
	Configured bool     `json:"configured"`
	Endpoint   string   `json:"endpoint,omitempty"`
	Protocol   string   `json:"protocol,omitempty"`
	Harnesses  []string `json:"harnesses,omitempty"`
	// Content is "metadata" when the forward leaves content out, and empty when it carries it all.
	Content string   `json:"content,omitempty"`
	Headers []string `json:"headers,omitempty"`
	// HeadersMissing means config.json names headers whose values file is gone, so the forward
	// sends without them; re-run install or repair with --otlp-forward-header.
	HeadersMissing bool `json:"headers_missing,omitempty"`
}

type ConfiguredStatus struct {
	Configured bool   `json:"configured"`
	Endpoint   string `json:"endpoint,omitempty"`
	Index      string `json:"index,omitempty"`
	Source     string `json:"source,omitempty"`
	Sourcetype string `json:"sourcetype,omitempty"`
}

type RuntimeLogSource struct {
	RequestedUserMode bool   `json:"requested_user_mode"`
	EffectiveUserMode bool   `json:"effective_user_mode"`
	RequestedLogPath  string `json:"requested_log_path"`
	EffectiveLogPath  string `json:"effective_log_path"`
	Reason            string `json:"reason,omitempty"`
	Warning           string `json:"warning,omitempty"`
}

type Manifest struct {
	CreatedAt       string   `json:"created_at"`
	UserMode        bool     `json:"user_mode"`
	Files           []string `json:"files"`
	Backups         []string `json:"backups,omitempty"`
	HarnessConfigs  []string `json:"harness_configs,omitempty"`
	CopilotProfiles []string `json:"copilot_profiles,omitempty"`
	ServiceLabel    string   `json:"service_label"`
	LogPath         string   `json:"log_path"`
	// LingerEnabled and LingerDetail record whether a systemd --user unit was made to survive
	// logout. Recorded rather than silently attempted, so status and doctor can report the gap
	// instead of the user discovering it after their next logout. Absent on other backends.
	LingerEnabled bool   `json:"linger_enabled,omitempty"`
	LingerDetail  string `json:"linger_detail,omitempty"`
}

type fileSnapshot struct {
	Existed bool
	Data    []byte
	Mode    os.FileMode
	// Secret is set for a file that carried sysacl.SecretFileDACL (on Windows, a system file holding
	// a credential), so restoring it does not hand it the tree's DACL that every user can read.
	Secret bool
}

// serviceController is the part of service.Manager that rollback uses.
//
// Narrow on purpose: rollback's decision about a running service is the branch worth testing, and
// without a seam here it can only be reached by driving a real install to fail against a real
// service manager. service.Manager satisfies this as-is.
type serviceController interface {
	Unload() error
	Load() error
}

type installRollback struct {
	// InventoryJob and InventoryLoaded let a failed install unload the scheduled inventory job
	// it started, so the scheduler is not left registered against rolled-back config.
	// InventoryWasLoaded records a job that was already scheduled before this install began; a
	// reinstall that re-enabled it and then failed must bring it back, exactly like the collector.
	InventoryJob       service.ScheduledJob
	InventoryLoaded    bool
	InventoryWasLoaded bool
	// SessionSyncJob and the two flags beside it do the same for the scheduled session sync.
	// SessionSyncRemoved records that this install unloaded and removed the job (the setting
	// turned off): unlike the inventory job, off is an ordinary choice here, so a rollback has to
	// put back a job that was scheduled before as well as unload one it started.
	SessionSyncJob       service.ScheduledJob
	SessionSyncLoaded    bool
	SessionSyncRemoved   bool
	SessionSyncWasLoaded bool
	// NotifyJob and the three flags beside it do the same for the user-mode notification watcher.
	NotifyJob       service.ScheduledJob
	NotifyLoaded    bool
	NotifyRemoved   bool
	NotifyWasLoaded bool
	Manager         serviceController
	ServiceLoaded   bool
	// ServiceWasRunning records whether a collector was already up when this install began.
	//
	// It decides what rollback owes the machine. Unloading is right for a service this transaction
	// created -- leaving a half-installed endpoint registered would be worse. It is wrong for one
	// that was already running: a failed upgrade of a healthy endpoint would then stop and disable
	// it, and on systemd the disable survives reboot, so a machine that was collecting fine before
	// the attempt is left collecting nothing afterwards.
	ServiceWasRunning bool
	// RestoreLogAccess puts the system log back in the access mode it had before this install, so
	// a rollback cannot leave a restricted log world-writable while the restored config and
	// collector still say restricted, or the reverse. Nil in user mode.
	RestoreLogAccess func()
	files            []string
	snapshots        map[string]fileSnapshot
	// copilotEdits is what this install changed in Copilot CLI shell profiles. A rollback undoes
	// exactly these; the manifest's CopilotProfiles also lists profiles that already carried the
	// same block, which only an uninstall may remove.
	copilotEdits []harness.CopilotProfileEdit
}

func newInstallRollback(manager service.Manager) *installRollback {
	return &installRollback{
		Manager:   manager,
		snapshots: map[string]fileSnapshot{},
	}
}

func (r *installRollback) Track(path string) {
	if r == nil || path == "" {
		return
	}
	if _, ok := r.snapshots[path]; ok {
		return
	}
	r.snapshots[path] = snapshotFile(path)
	r.files = append(r.files, path)
}

// TrackCopilotEdits records shell profile edits for Rollback to undo.
func (r *installRollback) TrackCopilotEdits(edits []harness.CopilotProfileEdit) {
	if r == nil {
		return
	}
	r.copilotEdits = append(r.copilotEdits, edits...)
}

func (r *installRollback) Rollback(manifest Manifest) {
	if r == nil {
		rollback(manifest)
		return
	}
	// Stop first, always, and while the service state on disk still describes the process this
	// install started.
	//
	// Ordering is the whole of it. The supervised backend's "unit file" *is* its pidfile, and that
	// file is one of the tracked files below -- so restoring it puts back the pid from before the
	// install, which by then names a process that has already been terminated. Unloading after the
	// restore would therefore look up a dead pid, stop nothing, and leave the collector this failed
	// install started running on the new config, holding the ports, with a second one spawned
	// beside it.
	if r.ServiceLoaded {
		_ = r.Manager.Unload()
	}
	if r.InventoryLoaded && r.InventoryJob != nil && !r.InventoryWasLoaded {
		_ = r.InventoryJob.Unload()
	}
	if r.SessionSyncLoaded && r.SessionSyncJob != nil && !r.SessionSyncWasLoaded {
		_ = r.SessionSyncJob.Unload()
	}
	if r.NotifyLoaded && r.NotifyJob != nil && !r.NotifyWasLoaded {
		_ = r.NotifyJob.Unload()
	}

	restoreBackups(manifest.Backups)
	harness.UndoCopilotCLIProfileEdits(r.copilotEdits)
	for i := len(r.files) - 1; i >= 0; i-- {
		path := r.files[i]
		restoreFile(path, r.snapshots[path])
	}
	if r.RestoreLogAccess != nil {
		r.RestoreLogAccess()
	}

	// Bring back a service that was running before this install, now that the configuration it was
	// running is back on disk. A collector reads its config at startup, so this has to come after
	// the restore to be worth doing at all.
	//
	// Without it a failed reinstall of a healthy endpoint would leave the machine with the service
	// stopped and, on systemd, disabled -- surviving reboot. The upgrade would not merely fail, it
	// would end collection. A service this install created has no such claim: nothing was running
	// before, and leaving a half-installed endpoint registered is worse than leaving it absent.
	//
	// Best-effort. If it does not come back, the endpoint is no worse off than the failure that
	// brought us here, and the install error the caller receives is the more useful signal.
	if r.ServiceLoaded && r.ServiceWasRunning {
		_ = r.Manager.Load()
	}
	// Same claim for the inventory job: its unit file has just been restored to what was scheduled
	// before, so re-loading it puts the schedule back rather than leaving it stopped and, on
	// systemd, disabled across reboot.
	if r.InventoryLoaded && r.InventoryWasLoaded && r.InventoryJob != nil {
		_ = r.InventoryJob.Load()
	}
	if (r.SessionSyncLoaded || r.SessionSyncRemoved) && r.SessionSyncWasLoaded && r.SessionSyncJob != nil {
		_ = r.SessionSyncJob.Load()
	}
	if (r.NotifyLoaded || r.NotifyRemoved) && r.NotifyWasLoaded && r.NotifyJob != nil {
		_ = r.NotifyJob.Load()
	}
}

// scheduledWithoutLoad reports whether a job an install wrote without loading it (--no-start) is
// scheduled anyway. On Windows writing a job registers its task, so a rollback has to delete one
// this install registered, and register again one it replaced, though Load never ran.
func scheduledWithoutLoad(job service.ScheduledJob, unitPath string, loaded bool) bool {
	return !loaded && unitPath != "" && job.Status().Loaded
}

// usableCollectorBinary resolves the collector an install of cfg runs and checks that it has every
// component cfg's collector config needs.
func usableCollectorBinary(cfg endpointconfig.Config) (string, error) {
	collectorBinary, err := endpointcollector.ResolveBinary(cfg.Collector.BinaryPath)
	if err != nil {
		return "", err
	}
	// A system collector runs as root, so one another account could replace (the collector beside
	// a Homebrew beacon) is refused here, before install or repair changes anything.
	if err := service.CheckSystemProgram(cfg.UserMode, collectorBinary); err != nil {
		return "", err
	}
	if err := endpointcollector.CheckComponents(collectorBinary, cfg); err != nil {
		return "", err
	}
	return collectorBinary, nil
}

func Install(opts InstallOptions) (InstallResult, error) {
	cfg := buildConfig(opts)
	if err := preflight(cfg, opts.StartService, opts.ServiceKind); err != nil {
		return InstallResult{}, err
	}
	manager := service.Manager{UserMode: cfg.UserMode, Kind: opts.ServiceKind}
	collectorBinary, err := usableCollectorBinary(cfg)
	if err != nil {
		return InstallResult{}, err
	}
	var vectorPreflightErr error
	if opts.VectorForwarder != nil && opts.VectorForwarder.ConfigPath != "" {
		if err := preflightVectorForwarder(vectorforwarder.InstallOptions{
			UserMode:   cfg.UserMode,
			ConfigPath: opts.VectorForwarder.ConfigPath,
			VectorBin:  opts.VectorForwarder.VectorBin,
			NoStart:    !opts.StartService,
		}); err != nil {
			if !opts.VectorForwarder.NonFatal {
				return InstallResult{}, err
			}
			vectorPreflightErr = err
		}
	}

	logReadersGroupCreated := false
	var restoreLogAccess func()
	manifest := Manifest{
		CreatedAt:    time.Now().UTC().Format(time.RFC3339),
		UserMode:     cfg.UserMode,
		ServiceLabel: manager.Label(),
		LogPath:      cfg.LogPath,
	}

	// Make the log directory writable by the people whose sessions this endpoint captures, before
	// anything writes to it.
	//
	// A no-op on POSIX, where the file mode carries the same guarantee. On Windows a system-mode
	// log lives under %ProgramData%, which denies ordinary users write access -- and hooks run as
	// the console user. Skipping this produces an install where every visible signal is healthy
	// (the service runs, status and doctor agree) and nothing the agent does is ever recorded,
	// because all of those describe the collector rather than the hooks exporting to it.
	//
	// Only for system mode: a user-mode log lives in that user's own profile, which they can
	// already write, and widening its ACL would hand their prompt text to every interactive
	// account on the machine.
	//
	// Before that, the machine-wide directory itself. On Windows %ProgramData%\Beacon is created --
	// or, when it already exists, reset -- with Administrators as owner and a protected ACL that
	// gives ordinary users read and execute only. It holds the config the SYSTEM collector reads and
	// the hooks binary every user's agent runs, and %ProgramData% lets any user create a
	// subdirectory, so a directory found here may have been made by someone else before Beacon was
	// installed. A no-op elsewhere, where root ownership carries the same guarantee.
	if !cfg.UserMode {
		root := sysacl.SystemRoot(endpointconfig.SystemBaseDir())
		if err := sysacl.SecureSystemTree(root, filepath.Dir(cfg.LogPath)); err != nil {
			return InstallResult{}, fmt.Errorf("secure %s: %w", root, err)
		}
		restore := logAccessRestorer(cfg)
		created, err := prepareSystemLog(cfg)
		if err != nil {
			restore()
			return InstallResult{}, fmt.Errorf("prepare the log directory: %w", err)
		}
		logReadersGroupCreated = created
		restoreLogAccess = restore
	}
	logReadersAdded, logReaderErrors := addLogReaders(cfg, opts.LogReaders)

	tx := newInstallRollback(manager)
	tx.RestoreLogAccess = restoreLogAccess
	tx.Track(cfg.Collector.ConfigPath)
	manifest.Files = append(manifest.Files, cfg.Collector.ConfigPath)
	if err := writeCollectorConfig(cfg); err != nil {
		tx.Rollback(manifest)
		return InstallResult{}, err
	}

	plistPath, err := manager.UnitPath()
	if err != nil {
		tx.Rollback(manifest)
		return InstallResult{}, err
	}
	tx.Track(plistPath)
	manifest.Files = append(manifest.Files, plistPath)
	if _, err := manager.WriteUnit(collectorBinary, cfg.Collector.ConfigPath); err != nil {
		tx.Rollback(manifest)
		return InstallResult{}, err
	}

	configPath := endpointconfig.ConfigPath(cfg.UserMode)
	tx.Track(configPath)
	manifest.Files = append(manifest.Files, configPath)
	forwardSecretsPath := endpointconfig.OTLPForwardSecretsPath(cfg.UserMode)
	tx.Track(forwardSecretsPath)
	// Save writes or removes the dashboard marker and de-identification sidecar/key beside the
	// config; a failed install puts them back as they were, so they keep matching the config the
	// rollback restores.
	tx.Track(endpointconfig.DashboardMarkerPath(configPath))
	tx.Track(asymptoteobserve.DeidentifySidecarPath(configPath))
	tx.Track(asymptoteobserve.DeidentifyKeyPath(configPath))
	if _, err := saveEndpointConfig(cfg); err != nil {
		tx.Rollback(manifest)
		return InstallResult{}, err
	}
	if _, err := os.Stat(forwardSecretsPath); err == nil {
		manifest.Files = append(manifest.Files, forwardSecretsPath)
	}

	// The scheduled inventory job is on by default and reconciled on every install, which is
	// how a package upgrade turns it on for an endpoint installed before it existed. The unit is
	// tracked for rollback but kept out of the manifest, like the updater's, and a host with no
	// scheduler does not fail the install: it is reported and the endpoint still collects.
	inventoryJob := newInventoryJob(cfg.UserMode, opts.ServiceKind)
	for _, path := range inventoryJob.UnitPaths() {
		tx.Track(path)
	}
	tx.InventoryJob = inventoryJob
	tx.InventoryWasLoaded = inventoryJob.Status().Loaded
	inventoryResult, inventoryErr := reconcileInventoryJobWith(inventoryJob, InventoryJobOptions{
		UserMode: cfg.UserMode,
		Kind:     opts.ServiceKind,
		Program:  DefaultInventoryJobProgram(cfg.UserMode),
		LogPath:  cfg.LogPath,
		Load:     opts.StartService,
	})
	tx.InventoryLoaded = inventoryResult.Loaded || scheduledWithoutLoad(inventoryJob, inventoryResult.UnitPath, opts.StartService)
	inventoryDetail := inventoryResult.Skipped
	if inventoryErr != nil {
		// Written but not enabled is not installed: report the failure, not the unit path.
		inventoryResult.UnitPath = ""
		inventoryDetail = "scheduled inventory job: " + inventoryErr.Error()
	}

	// The scheduled session sync is opt-in (`session_sync.enabled`) and reconciled the same way:
	// installed and loaded when on, removed when off, never failing the install.
	sessionSyncJob := newSessionSyncJob(cfg.UserMode, opts.ServiceKind)
	for _, path := range sessionSyncJob.UnitPaths() {
		tx.Track(path)
	}
	tx.SessionSyncJob = sessionSyncJob
	tx.SessionSyncWasLoaded = sessionSyncJob.Status().Loaded
	sessionSyncResult, sessionSyncErr := reconcileSessionSyncJobWith(sessionSyncJob, InventoryJobOptions{
		UserMode: cfg.UserMode,
		Kind:     opts.ServiceKind,
		Program:  DefaultInventoryJobProgram(cfg.UserMode),
		LogPath:  cfg.LogPath,
		Load:     opts.StartService,
	})
	tx.SessionSyncLoaded = sessionSyncResult.Loaded || scheduledWithoutLoad(sessionSyncJob, sessionSyncResult.UnitPath, opts.StartService)
	tx.SessionSyncRemoved = sessionSyncResult.Removed
	if sessionSyncErr != nil {
		sessionSyncResult.UnitPath = ""
		sessionSyncResult.Skipped = "scheduled session sync job: " + sessionSyncErr.Error()
	}

	var notifyResult NotifyJobResult
	if cfg.UserMode {
		notifyJob := newNotifyJob(opts.ServiceKind)
		for _, path := range notifyJob.UnitPaths() {
			tx.Track(path)
		}
		tx.NotifyJob = notifyJob
		tx.NotifyWasLoaded = notifyJob.Status().Loaded
		var notifyErr error
		notifyResult, notifyErr = reconcileNotifyJobWith(notifyJob, NotifyJobOptions{
			UserMode: true,
			Kind:     opts.ServiceKind,
			Program:  DefaultInventoryJobProgram(true),
			LogPath:  cfg.LogPath,
			Load:     opts.StartService,
		})
		tx.NotifyLoaded = notifyResult.Loaded || scheduledWithoutLoad(notifyJob, notifyResult.UnitPath, opts.StartService)
		tx.NotifyRemoved = notifyResult.Removed
		if notifyErr != nil {
			notifyResult.UnitPath = ""
			notifyResult.Skipped = "notification watcher: " + notifyErr.Error()
		}
	}

	harnessPaths, copilotProfiles, err := configureHarnesses(cfg, tx)
	allHarnessConfigs := make([]string, 0, len(harnessPaths)+len(copilotProfiles))
	allHarnessConfigs = append(allHarnessConfigs, harnessPaths...)
	allHarnessConfigs = append(allHarnessConfigs, copilotProfiles...)
	manifest.HarnessConfigs = allHarnessConfigs
	manifest.CopilotProfiles = copilotProfiles
	// Only JSON/TOML harness configs (including Copilot settings.json) use full-file backups.
	// Shell profiles stay out of manifest.Backups so uninstall/rollback deletes only Beacon's
	// managed block without wiping edits the user made later.
	manifest.Backups = discoverBackups(harnessPaths)
	if err != nil {
		tx.Rollback(manifest)
		return InstallResult{}, err
	}
	// Declared out here so the outcome survives the StartService block and reaches the result.
	// A --no-start install never reaches the attempt, and reports the zero value: not applicable.
	var lingerOutcome service.LingerOutcome
	if opts.StartService {
		// Restart when something is already running, rather than Load.
		//
		// Load is a no-op on a live service in every backend: `systemctl enable --now` does not
		// restart an active unit, launchd's bootstrap refuses an already-bootstrapped label, and the
		// supervised backend returns early on a live pid. That is correct for a first install and
		// wrong for every subsequent one, because by this point the install has already rewritten
		// the collector config and, during a package upgrade, the package manager has already
		// replaced the collector binary underneath the running process.
		//
		// Without this, `apt install ./beacon.deb` over an older version left the previous
		// collector serving OTLP -- holding a deleted inode, ignoring the new config -- while the
		// install reported success and the ports answered. The endpoint looked healthy and was a
		// version behind until the machine rebooted. The same path made `endpoint install
		// --splunk-hec-endpoint ...` write a destination that never took effect.
		// Read once and remember it. The same answer decides two things: whether to restart rather
		// than load now, and whether rollback is allowed to unload later. Asking twice would risk
		// the two decisions disagreeing about the state they are reasoning about.
		wasRunning := manager.Status().Running
		tx.ServiceWasRunning = wasRunning
		// Note where the collector's log ends before starting it, so a failed start can quote
		// what this start wrote rather than whatever an earlier run left in the same file.
		collectorLog := manager.CollectorLog()
		collectorLogOffset := endpointcollector.LogSize(collectorLog.Path)
		if wasRunning {
			if err := manager.Restart(); err != nil {
				tx.Rollback(manifest)
				return InstallResult{}, err
			}
		} else if err := manager.Load(); err != nil {
			tx.Rollback(manifest)
			return InstallResult{}, err
		}
		tx.ServiceLoaded = true
		// A systemd --user unit is torn down when the user logs out unless linger is set, so
		// without this a user-mode install silently stops collecting at logout. launchd has no
		// equivalent: its gui/<uid> domain persists for the login session on its own.
		//
		// Best-effort and non-fatal: enabling linger needs privileges a plain user may not
		// have, and refusing to install over it would be worse than collecting until logout.
		// The outcome is recorded so status and doctor can report the gap rather than leaving
		// the user to discover it after their next logout.
		lingerOutcome = manager.EnableLingerIfNeeded()
		if lingerOutcome.Applicable {
			manifest.LingerEnabled = lingerOutcome.Enabled
			manifest.LingerDetail = lingerOutcome.Detail
		}
		if err := endpointcollector.WaitUntilReady(cfg, collectorReadyTimeout); err != nil {
			tx.Rollback(manifest)
			return InstallResult{}, collectorStartError(err, collectorLog, collectorLogOffset)
		}
	}
	tx.Track(manifestPath(cfg.UserMode))
	manifestPath, err := writeManifest(cfg.UserMode, manifest)
	if err != nil {
		tx.Rollback(manifest)
		return InstallResult{}, err
	}
	event := schema.NewEvent(schema.NewEventOptions{
		Action:       "telemetry.enabled",
		Category:     "telemetry",
		Severity:     schema.SeverityInfo,
		AgentVersion: version.GetVersion(),
		Harness:      schema.HarnessInfo{Name: "endpoint"},
		Message:      "Beacon endpoint local telemetry configured",
	})
	event.Destination = installDestination(cfg)
	if _, err := appendInstallEvent(event, writer.Options{Path: cfg.LogPath, UserMode: cfg.UserMode}); err != nil {
		tx.Rollback(manifest)
		return InstallResult{}, err
	}
	// Bring a connected endpoint's Beacon Cloud forwarder config up to this version's pack, in
	// place and without re-enrolling. After everything else, so it can never be the reason an
	// install rolls back; and only when services are started, since it may restart the forwarder
	// (the macOS package installs with --no-start and runs `beacon endpoint asymptote reconcile`
	// itself once the collector is back). A Windows system install runs it without StartService too,
	// as the Sentinel one below does: an MSI upgrade can be told not to start services, and its
	// uninstall step removed the registration, which only this puts back, registered and stopped.
	var managedForwarder *asymptote.ReconcileResult
	if opts.StartService || (managedForwarderKeptByPackageUninstall && !cfg.UserMode) {
		reconciled, err := reconcileManagedForwarder(cfg.UserMode, cfg.LogPath, opts.StartService)
		if err != nil && reconciled.Warning == "" {
			reconciled.Warning = err.Error()
		}
		managedForwarder = &reconciled
	}
	// Unlike the Beacon Cloud forwarder, this runs without StartService too: an MSI upgrade can be
	// told not to start services, and its uninstall step removed the registration, which only this
	// puts back. Without StartService it registers the service and leaves it stopped.
	var sentinelForwarder *sentinel.ReconcileResult
	if !cfg.UserMode {
		reconciled, err := reconcileSentinelForwarder(cfg.LogPath, opts.StartService)
		if err != nil && reconciled.Warning == "" {
			reconciled.Warning = err.Error()
		}
		sentinelForwarder = &reconciled
	}
	// Custom Vector forwarder runs after the endpoint install has committed, like the Beacon Cloud
	// and Sentinel forwarders above, so a late service-manager error never aborts an already
	// completed install, skips beacon-netd/rules-store reconcile, or makes Repair restore a stale
	// config snapshot.
	var vectorForwarderInstall *vectorforwarder.InstallResult
	var vectorForwarderRemoved bool
	var vectorForwarder *vectorforwarder.ReconcileResult
	switch {
	case opts.VectorForwarder != nil && opts.VectorForwarder.Remove:
		if err := removeVectorForwarder(cfg.UserMode, false); err != nil {
			vectorForwarder = &vectorforwarder.ReconcileResult{
				Warning: fmt.Sprintf("could not remove custom Vector forwarder: %v", err),
			}
		} else {
			vectorForwarderRemoved = true
		}
	case opts.VectorForwarder != nil && opts.VectorForwarder.ConfigPath != "" && vectorPreflightErr != nil:
		// Package install/upgrade whose BEACON_VECTOR_CONFIG failed validation: keep and reconcile
		// any already-stored custom forwarder rather than breaking the package install or upgrade.
		reconciled, recErr := reconcileVectorForwarder(cfg.UserMode, opts.StartService)
		warn := fmt.Sprintf("kept existing custom Vector forwarder because %s was rejected: %v", opts.VectorForwarder.ConfigPath, vectorPreflightErr)
		if recErr != nil && reconciled.Warning == "" {
			reconciled.Warning = recErr.Error()
		}
		if reconciled.Warning != "" {
			warn += "; " + reconciled.Warning
		}
		reconciled.Skipped = ""
		reconciled.Warning = warn
		vectorForwarder = &reconciled
	case opts.VectorForwarder != nil && opts.VectorForwarder.ConfigPath != "":
		installed, err := installVectorForwarder(vectorforwarder.InstallOptions{
			UserMode:   cfg.UserMode,
			ConfigPath: opts.VectorForwarder.ConfigPath,
			VectorBin:  opts.VectorForwarder.VectorBin,
			NoStart:    !opts.StartService,
		})
		if err != nil {
			vectorForwarder = &vectorforwarder.ReconcileResult{Warning: err.Error()}
		} else {
			vectorForwarderInstall = &installed
		}
	default:
		reconciled, err := reconcileVectorForwarder(cfg.UserMode, opts.StartService)
		if err != nil && reconciled.Warning == "" {
			reconciled.Warning = err.Error()
		}
		vectorForwarder = &reconciled
	}
	// beacon-netd keeps its settings and job current on every install, repair and upgrade. It is
	// never enabled here: that changes trust and proxy settings, which needs a person's consent.
	var netdResult *netd.ReconcileResult
	if !cfg.UserMode {
		reconciled, err := reconcileNetd(cfg.LogPath, opts.StartService)
		if err != nil && reconciled.Warning == "" {
			reconciled.Warning = err.Error()
		}
		if !reconciled.Skipped || reconciled.Warning != "" {
			netdResult = &reconciled
		}
	}
	// Write the excerpt plan of this version's engine and baseline beside the rules store, which
	// a package upgrade reaches through Repair, so writers do not keep cutting text under a plan
	// an older Beacon generated. A plan that cannot be written is reported, not a failed install.
	var excerptPlanError string
	if _, err := detect.EnsureStore(cfg.UserMode); err != nil {
		excerptPlanError = err.Error()
	}
	// Last of the system steps, before the command runs anything as each person: those steps run
	// the helper once the CLI is restricted, so the helper is in place first.
	cliAccess := reconcileCLIAccessFn(cfg)
	return InstallResult{
		CLIAccess:              cliAccess,
		ManagedForwarder:       managedForwarder,
		SentinelForwarder:      sentinelForwarder,
		VectorForwarderInstall: vectorForwarderInstall,
		VectorForwarderRemoved: vectorForwarderRemoved,
		VectorForwarder:        vectorForwarder,
		Netd:                   netdResult,
		ConfigPath:             configPath,
		CollectorConfigPath:    cfg.Collector.ConfigPath,
		PlistPath:              plistPath,
		LogPath:                cfg.LogPath,
		ManifestPath:           manifestPath,
		HarnessConfigPaths:     allHarnessConfigs,
		LingerApplicable:       lingerOutcome.Applicable,
		LingerEnabled:          lingerOutcome.Enabled,
		LingerDetail:           lingerOutcome.Detail,
		LingerRemediation:      lingerOutcome.Remediation,
		InventoryJobPath:       inventoryResult.UnitPath,
		InventoryJobDetail:     inventoryDetail,
		SessionSyncJobPath:     sessionSyncResult.UnitPath,
		SessionSyncJobDetail:   sessionSyncResult.Skipped,
		NotifyJobPath:          notifyResult.UnitPath,
		NotifyJobDetail:        notifyResult.Skipped,
		LogAccess:              logAccessOf(cfg),
		ExcerptPlanError:       excerptPlanError,
		LogReadersGroupCreated: logReadersGroupCreated,
		LogReadersAdded:        logReadersAdded,
		LogReaderErrors:        logReaderErrors,
	}, nil
}

// packageUpgradeUninstall says this is a system `endpoint uninstall --keep-config` that is the first
// half of a Windows package upgrade (packageUpgradeEnv): the MSI runs it only to free the binaries
// it replaces, so what the endpoint is connected to and has enabled stays for the install that
// follows.
func packageUpgradeUninstall(cfg endpointconfig.Config, opts UninstallOptions) bool {
	return opts.KeepConfig && !cfg.UserMode && managedForwarderKeptByPackageUninstall && os.Getenv(packageUpgradeEnv) == "1"
}

// Uninstall removes the endpoint and reports what it could not remove.
//
// Every step used to discard its error and the function could only return nil, so
// `beacon endpoint uninstall --system` without privileges printed "Endpoint service, config, and
// managed files removed." and exited 0 while the systemd unit stayed enabled -- the collector came
// back at the next reboot, after the operator had been told it was gone.
//
// Removal still continues past a failure rather than stopping at the first one: a partial uninstall
// that removes what it can is more useful than one that abandons the job halfway, and the caller
// needs to hear about every leftover, not just the first. The failures are collected and returned
// together.
// removeManagedCodexHooks takes Beacon's hooks out of Codex's system hooks file. Tests replace it,
// since that file belongs to the machine running them.
var removeManagedCodexHooks = func() error {
	_, err := endpointhooks.UninstallCodexManaged()
	return err
}

// removeManagedCopilotHooks takes Beacon's hooks out of Copilot CLI's policy.d drop-in. Tests
// replace it, since that file belongs to the machine running them.
var removeManagedCopilotHooks = func() error {
	_, err := endpointhooks.UninstallCopilotManaged()
	return err
}

var removeManagedCursorHooks = func() error {
	_, err := endpointhooks.UninstallCursorManaged()
	return err
}

var removeManagedGrokHooks = func() error {
	_, err := endpointhooks.UninstallGrokManaged()
	return err
}

// removeManagedTelemetryFn removes Claude Code's and Codex's administrator settings. Tests point
// managedtelemetry's paths away (ReplaceDefaultPathsForTests) rather than replace it.
var removeManagedTelemetryFn = removeManagedTelemetry

func Uninstall(opts UninstallOptions) error {
	cfg := loadOrDefault(opts.UserMode, opts.LogPath)
	// Refuse a system uninstall we cannot carry out, instead of half-doing it and reporting
	// success. Install has always had this gate; uninstall never did, which is the asymmetry that
	// let an unprivileged removal look like it worked.
	if !cfg.UserMode && !HasSystemPrivileges() {
		return fmt.Errorf("removing a system endpoint needs elevated privileges; %s, or pass --user to remove a user-mode install",
			SystemPrivilegeHint())
	}

	var problems []string
	fail := func(what string, err error) {
		if err != nil && !os.IsNotExist(err) {
			problems = append(problems, fmt.Sprintf("%s: %v", what, err))
		}
	}

	// Unload every backend that could plausibly hold this service, not just the one
	// detection picks now. An install performed under systemd and uninstalled from a
	// container would otherwise leave the unit enabled, and "uninstall" has to mean nothing
	// is left behind. Unload already tolerates a backend that is unusable here.
	manager := service.Manager{UserMode: cfg.UserMode}
	for _, kind := range service.ManagedKinds() {
		fail(fmt.Sprintf("unload %s service", kind), (service.Manager{UserMode: cfg.UserMode, Kind: kind}).Unload())
	}
	if !cfg.UserMode && !opts.KeepUpdater {
		removeUpdaterJob()
	}
	removeInventoryJob(cfg.UserMode)
	removeSessionSyncJob(cfg.UserMode)
	if cfg.UserMode {
		removeNotifyJob()
	}
	if !opts.KeepForwarders {
		fail("remove the custom Vector forwarder", removeVectorForwarder(cfg.UserMode, opts.KeepConfig))
	}
	// The S3, GCS and Falcon forwarders run from /opt/beacon and read the customer's credentials
	// from their env files, so they go with the endpoint the same way the managed forwarder does.
	if !cfg.UserMode && !opts.KeepForwarders {
		fail("remove package forwarders", removeScriptForwarders(opts.KeepConfig))
		// The service always goes, so a package upgrade can replace Vector's binary; its settings,
		// credential and read positions stay with --keep-config, which is how the MSI upgrade runs
		// the old package's uninstall, so the install that follows brings it back where it was.
		fail("remove the Sentinel forwarder", removeSentinelForwarder(opts.KeepConfig))
		// beacon-netd goes whole, with or without --keep-config: its CA trusted with nothing to
		// remove it later, or proxy settings pointing at a daemon that is gone, must not outlive it.
		// Except in the MSI's uninstall at the start of an upgrade, which must only free
		// beacon-netd.exe: disabling there would turn it off on every upgrade, since the install
		// that follows never enables it (that needs a person's consent). It reconciles it instead.
		if packageUpgradeUninstall(cfg, opts) {
			fail("stop beacon-netd", suspendNetd())
		} else {
			fail("disable beacon-netd", removeNetd())
		}
	}
	// The managed-ingest forwarder and its credentials go with the endpoint; server-side the
	// device stays registered until it is revoked from the dashboard. Repair keeps all of it. On
	// Windows a system uninstall that keeps config (the MSI's, on every upgrade) removes only the
	// service, so vector.exe can be replaced and the install that follows resumes the connection.
	if !opts.KeepManagedIngest {
		fail("disconnect managed ingest", asymptote.Disconnect(asymptote.DisconnectOptions{
			UserMode:           cfg.UserMode,
			LogPath:            cfg.LogPath,
			KeepCredentials:    opts.KeepConfig,
			KeepForwarderState: packageUpgradeUninstall(cfg, opts),
		}))
	}
	// Beacon's managed Codex hooks run, for every account, a hooks binary in the system directory,
	// and no person can turn them off, so they go with every system uninstall, --keep-config
	// included: a Linux package removal runs that, and no install follows it. Only repair keeps them.
	// (Package upgrades do not uninstall on macOS or Linux; the MSI's does, and the install that
	// follows it writes them again.)
	if !cfg.UserMode && !opts.KeepManagedIngest {
		fail("remove the managed Codex hooks", removeManagedCodexHooks())
		fail("remove the managed Copilot CLI policy hooks", removeManagedCopilotHooks())
		fail("remove the managed Cursor hooks", removeManagedCursorHooks())
		fail("remove the managed Grok Build CLI hooks", removeManagedGrokHooks())
		// The administrator settings pin every account's Claude Code and Codex to this collector,
		// so they go with it on the same terms as the managed hooks.
		fail("remove the managed runtime telemetry settings", removeManagedTelemetryFn())
		// The CLI is runnable by every account again, as the package installs it, once nothing of
		// this endpoint needs it restricted.
		fail("restore who may run the beacon CLI", shareCLIAccessFn())
	}
	manifest, _ := ReadManifest(cfg.UserMode)
	if !opts.KeepConfig {
		restoreBackups(manifest.Backups)
		harness.RemoveCopilotCLIProfiles(manifest.CopilotProfiles)
	}
	// Repair (KeepManagedIngest) keeps config.json so the reinstall carries over what connect,
	// disconnect and the operator own in it (managed_ingest, inventory, auto_update); without it
	// a repaired endpoint that kept forwarding read as unconnected on disk. `uninstall
	// --keep-config` keeps harness settings only, so it still removes Beacon's own config.
	endpointConfigPath := endpointconfig.ConfigPath(cfg.UserMode)
	forwardSecretsPath := endpointconfig.OTLPForwardSecretsPath(cfg.UserMode)
	for _, path := range manifest.Files {
		// The forward's header values belong with config.json: repair keeps both.
		if opts.KeepManagedIngest && (path == endpointConfigPath || path == forwardSecretsPath) {
			continue
		}
		fail("remove "+path, os.Remove(path))
	}
	if len(manifest.Files) == 0 {
		if path, err := manager.UnitPath(); err == nil {
			fail("remove "+path, os.Remove(path))
		}
		fail("remove "+cfg.Collector.ConfigPath, os.Remove(cfg.Collector.ConfigPath))
		if !opts.KeepManagedIngest {
			fail("remove endpoint config", os.Remove(endpointConfigPath))
		}
	}
	// The forward's header values are a credential, so they go with config.json whether or not the
	// manifest lists them: an install interrupted before writing it, or one whose manifest was lost,
	// would otherwise leave the backend's token behind.
	if !opts.KeepManagedIngest {
		fail("remove the OTLP forward headers", os.Remove(forwardSecretsPath))
		// The dashboard marker records config.json's switch, so it goes whenever config.json does,
		// however that was removed: left behind, a later install's buildConfig would read it as
		// the switch of a config that no longer exists and come back disabled.
		fail("remove the dashboard switch marker", os.Remove(endpointconfig.DashboardMarkerPath(endpointConfigPath)))
		fail("remove the deidentify sidecar", os.Remove(asymptoteobserve.DeidentifySidecarPath(endpointConfigPath)))
		fail("remove the deidentify key", os.Remove(asymptoteobserve.DeidentifyKeyPath(endpointConfigPath)))
	}
	if !opts.KeepLogs {
		for _, path := range runtimeLogFiles(cfg.LogPath) {
			fail("remove "+path, os.Remove(path))
		}
		// What Beacon Cloud forwarding had confirmed describes those files, and holds staged lines
		// copied from them.
		fail("remove the forwarding ledger", asymptote.RemoveForwardLedger(cfg.LogPath))
		// With the logs gone there is nothing left for the restricted mode to protect, and a
		// marker left behind would narrow the log a later shared install starts.
		if !cfg.UserMode {
			fail("remove the log access marker", os.Remove(asymptoteobserve.LogAccessMarkerPath(cfg.LogPath)))
		}
		// The local history holds what the log held, and more, so it goes with the logs. It lives
		// in the user's own endpoint directory, which a system uninstall does not own.
		if cfg.UserMode {
			history := endpointconfig.HistoryStorePath()
			for _, suffix := range []string{"", "-wal", "-shm", ".lock"} {
				fail("remove "+history+suffix, os.Remove(history+suffix))
			}
		}
	}
	fail("remove install manifest", os.Remove(manifestPath(cfg.UserMode)))

	if len(problems) > 0 {
		return fmt.Errorf("endpoint uninstall left %d item(s) behind:\n  %s",
			len(problems), strings.Join(problems, "\n  "))
	}
	return nil
}

// runtimeLogFiles lists the runtime log and everything rotation has produced from it.
//
// Removing only runtime.jsonl left every rotated archive holding retained prompt text and
// command lines on disk after an uninstall that was not asked to keep logs -- the opposite of what
// the operator requested, and invisible because the file they would check was gone.
func runtimeLogFiles(logPath string) []string {
	if logPath == "" {
		return nil
	}
	paths := []string{logPath, logPath + ".lock"}
	if rotated, err := filepath.Glob(logPath + ".*"); err == nil {
		for _, p := range rotated {
			if p != logPath+".lock" {
				paths = append(paths, p)
			}
		}
	}
	return paths
}

// repairUninstallOptions is the teardown half of Repair: everything the reinstall recreates goes,
// and everything it does not recreate stays.
func repairUninstallOptions(opts InstallOptions) UninstallOptions {
	return UninstallOptions{
		UserMode:          opts.UserMode,
		LogPath:           opts.LogPath,
		KeepLogs:          true,
		KeepConfig:        true,
		KeepUpdater:       true,
		KeepForwarders:    true,
		KeepManagedIngest: true,
	}
}

func Repair(opts InstallOptions) (InstallResult, error) {
	configPath := endpointconfig.ConfigPath(opts.UserMode)
	configSnapshot := snapshotFile(configPath)
	forwardSecretsPath := endpointconfig.OTLPForwardSecretsPath(opts.UserMode)
	forwardSecretsSnapshot := snapshotFile(forwardSecretsPath)
	deidentifySidecarPath := asymptoteobserve.DeidentifySidecarPath(configPath)
	deidentifySidecarSnapshot := snapshotFile(deidentifySidecarPath)
	deidentifyKeyPath := asymptoteobserve.DeidentifyKeyPath(configPath)
	deidentifyKeySnapshot := snapshotFile(deidentifyKeyPath)
	priorAutoUpdateMode := ""
	if !opts.UserMode {
		if mode, err := autoUpdateModeFromConfigFile(configPath); err == nil {
			priorAutoUpdateMode = mode
		}
	}
	// The teardown below removes the collector's unit and config, and a failed install restores
	// only the endpoint config, so options or a collector the install would refuse are refused
	// first, while the endpoint still runs. Whether the ports are free is left to the install: the
	// endpoint's own collector may hold them until the teardown.
	cfg := buildConfig(opts)
	if err := checkInstallOptions(cfg, opts.ServiceKind); err != nil {
		return InstallResult{}, err
	}
	if _, err := usableCollectorBinary(cfg); err != nil {
		return InstallResult{}, err
	}
	// The teardown also removes the scheduled jobs, and the install writes them again only for a
	// program root may run, so a repair that could not put them back is refused here too.
	if err := checkSystemProgram(opts.UserMode, DefaultInventoryJobProgram(opts.UserMode)); err != nil {
		return InstallResult{}, err
	}
	if opts.VectorForwarder != nil && opts.VectorForwarder.ConfigPath != "" && !opts.VectorForwarder.NonFatal {
		if err := preflightVectorForwarder(vectorforwarder.InstallOptions{
			UserMode:   opts.UserMode,
			ConfigPath: opts.VectorForwarder.ConfigPath,
			VectorBin:  opts.VectorForwarder.VectorBin,
			NoStart:    !opts.StartService,
		}); err != nil {
			return InstallResult{}, err
		}
	}
	_ = Uninstall(repairUninstallOptions(opts))
	result, err := Install(opts)
	if err != nil {
		restoreFile(configPath, configSnapshot)
		restoreFile(forwardSecretsPath, forwardSecretsSnapshot)
		restoreFile(deidentifySidecarPath, deidentifySidecarSnapshot)
		restoreFile(deidentifyKeyPath, deidentifyKeySnapshot)
		return result, err
	}
	if !opts.UserMode {
		if priorAutoUpdateMode != "" {
			if err := setAutoUpdateModeInConfigFile(configPath, priorAutoUpdateMode); err != nil {
				return result, err
			}
		}
		if err := reconcileUpdaterFromConfig(opts.LogPath); err != nil {
			return result, err
		}
	}
	return result, nil
}

func reconcileUpdaterFromConfig(logPath string) error {
	if !detectUpdaterInstall().SupportsSeamlessUpdate() {
		return nil
	}
	localMode := ""
	if mode, err := autoUpdateModeFromConfigFile(endpointconfig.ConfigPath(false)); err == nil {
		localMode = mode
	}
	mode := selfupdate.ResolveMode(localMode)
	mgr := service.UpdaterManager{}
	if mode == selfupdate.ModeOff {
		_ = mgr.Unload()
		mgr.RemoveUnits()
		return nil
	}
	if _, err := mgr.WriteUnit(selfupdate.SystemBeaconPath()); err != nil {
		return err
	}
	return mgr.Load()
}

func autoUpdateModeFromConfigFile(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	var partial struct {
		AutoUpdate *endpointconfig.AutoUpdate `json:"auto_update"`
	}
	if err := json.Unmarshal(data, &partial); err != nil {
		return "", err
	}
	if partial.AutoUpdate == nil {
		return "", nil
	}
	return partial.AutoUpdate.Mode, nil
}

func setAutoUpdateModeInConfigFile(path, mode string) error {
	return setConfigFileKey(false, path, "auto_update", endpointconfig.AutoUpdate{Mode: mode})
}

// setConfigFileKey replaces one top-level key of config.json and leaves every other key as it is,
// where install and repair rebuild the whole config from their flags.
func setConfigFileKey(userMode bool, path, key string, value any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return err
	}
	raw[key] = encoded
	out, err := json.MarshalIndent(raw, "", "  ")
	if err != nil {
		return err
	}
	return endpointconfig.RewriteConfig(userMode, path, out, configIsPrivate(path))
}

// configIsPrivate reports whether the file at path is readable by its owner only. Only POSIX modes
// say so; on Windows RewriteSystemConfig decides from the content.
func configIsPrivate(path string) bool {
	info, err := os.Stat(path)
	return err == nil && runtime.GOOS != "windows" && info.Mode().Perm()&0o077 == 0
}

func GetStatus(userMode bool, logPath string) Status {
	cfg := loadOrDefault(userMode, logPath)
	runtimeLog := ResolveRuntimeLog(userMode, logPath)
	effectiveCfg := cfg
	effectiveCfg.UserMode = runtimeLog.EffectiveUserMode
	if runtimeLog.EffectiveUserMode != cfg.UserMode {
		effectiveCfg = loadOrDefault(runtimeLog.EffectiveUserMode, runtimeLog.EffectiveLogPath)
	}
	effectiveCfg.LogPath = runtimeLog.EffectiveLogPath
	return buildStatus(userMode, effectiveCfg, runtimeLog, asymptote.StatusOptions{})
}

// buildStatus assembles the status from the effective collector configuration. Everything
// about the collector and the runtime log follows effectiveCfg, which may have switched to
// the system install when its collector holds the OTLP ports. Managed ingest does not: a
// connection belongs to the install the caller asked about (`--user` or `--system`), each
// mode keeps its own enrollment and forwarder, and the system record is unreadable
// without root anyway.
func buildStatus(requestedUserMode bool, effectiveCfg endpointconfig.Config, runtimeLog RuntimeLogSource, managedOpts asymptote.StatusOptions) Status {
	last, _ := writer.LastLine(effectiveCfg.LogPath)
	var lastAt, lastHarness string
	if at, name, ok := integrations.LastEvent(effectiveCfg.LogPath); ok {
		lastAt, lastHarness = at.UTC().Format(time.RFC3339Nano), name
	}
	checks := diagnostics.Run(effectiveCfg)
	if runtimeLog.Warning != "" {
		checks = append(checks, diagnostics.Check{
			Name:     "runtime_log_source",
			Status:   "warn",
			Severity: "medium",
			Message:  runtimeLog.Warning,
		})
	}
	dashboardMode, dashboardErr := dashboardStatus()
	return Status{
		Version:            version.GetVersion(),
		Edition:            version.ReportedEdition(),
		ConfigPath:         endpointconfig.ConfigPath(effectiveCfg.UserMode),
		LogPath:            effectiveCfg.LogPath,
		RuntimeLog:         runtimeLog,
		Collector:          endpointcollector.CheckStatus(effectiveCfg),
		Service:            service.Manager{UserMode: effectiveCfg.UserMode}.Status(),
		Harnesses:          harness.DiscoverAll(),
		Diagnostics:        checks,
		LastEvent:          last,
		LastEventAt:        lastAt,
		LastEventHarness:   lastHarness,
		Destinations:       destinationStatus(effectiveCfg),
		ManagedIngest:      asymptote.Status(requestedUserMode, managedOpts),
		InventoryHeartbeat: inventoryHeartbeatStatus(requestedUserMode, runtimeLog.RequestedLogPath),
		SessionSync:        sessionSyncStatus(requestedUserMode, runtimeLog.RequestedLogPath),
		ScriptForwarders:   scriptForwarderStatuses(),
		SentinelForwarder:  sentinelForwarderStatusFor(requestedUserMode),
		VectorForwarder:    vectorForwarderStatusFor(requestedUserMode),
		Netd:               netdStatusFor(requestedUserMode),
		LogAccess:          logAccessOf(effectiveCfg),
		Dashboard:          dashboardMode,
		DashboardError:     dashboardErr,
		ManagedTelemetry:   managedTelemetryStatusFor(effectiveCfg),
		CLIAccess:          cliAccessStatusFor(effectiveCfg, false),
	}
}

// carriedDashboard is the dashboard switch a repair or upgrade keeps from the existing config. A
// value --dashboard would refuse (one written into config.json by hand, such as "off") is kept as
// disabled, which is how the dashboard already reads it, rather than carried raw into a preflight
// that would then fail every repair and package upgrade over a flag nobody passed.
func carriedDashboard(value string) string {
	mode, err := endpointconfig.ParseDashboardMode(value)
	if err != nil {
		return endpointconfig.DashboardDisabled
	}
	return mode
}

// systemDashboardMarked reports whether the disabled-dashboard marker sits beside the system config.
// A variable so tests need not write to the system config directory.
var systemDashboardMarked = func() bool {
	_, err := os.Stat(endpointconfig.DashboardMarkerPath(endpointconfig.SystemConfigPath()))
	return err == nil
}

// systemDashboardDisabled is the seam status reads the administrator's dashboard switch through.
var systemDashboardDisabled = endpointconfig.SystemDashboardDisabled

// dashboardStatus is the dashboard switch as status reports it. A setting that cannot be read
// reads disabled, because that is what `beacon endpoint dashboard` then does.
func dashboardStatus() (string, string) {
	disabled, err := systemDashboardDisabled()
	switch {
	case err != nil:
		return endpointconfig.DashboardDisabled, err.Error()
	case disabled:
		return endpointconfig.DashboardDisabled, ""
	}
	return endpointconfig.DashboardEnabled, ""
}

func sentinelForwarderStatusFor(userMode bool) *sentinel.Status {
	if userMode {
		return nil
	}
	status := sentinelForwarderStatus()
	if !status.Installed {
		return nil
	}
	return &status
}

func vectorForwarderStatusFor(userMode bool) *vectorforwarder.Status {
	status := vectorForwarderStatus(userMode)
	if !status.Installed {
		return nil
	}
	return &status
}

func netdStatusFor(userMode bool) *netd.Status {
	if userMode {
		return nil
	}
	status := netdStatus()
	if !status.Enabled && !status.Unfinished {
		return nil
	}
	return &status
}

func ResolveRuntimeLog(userMode bool, logPath string) RuntimeLogSource {
	cfg := loadOrDefault(userMode, logPath)
	source := RuntimeLogSource{
		RequestedUserMode: userMode,
		EffectiveUserMode: userMode,
		RequestedLogPath:  cfg.LogPath,
		EffectiveLogPath:  cfg.LogPath,
		Reason:            "requested endpoint configuration",
	}
	if logPath != "" {
		source.Reason = "explicit runtime log path"
		return source
	}
	if !userMode {
		return source
	}
	systemCfg, err := endpointconfig.Load(false)
	if err != nil || !sameCollectorPorts(cfg, systemCfg) || systemCfg.LogPath == "" || systemCfg.LogPath == cfg.LogPath {
		return source
	}
	return selectRuntimeLog(source, service.Manager{UserMode: true}.Status(), service.Manager{UserMode: false}.Status(), systemCfg)
}

func selectRuntimeLog(source RuntimeLogSource, requestedService, systemService service.Status, systemCfg endpointconfig.Config) RuntimeLogSource {
	if systemService.Running && !requestedService.Running {
		source.Reason = "requested endpoint configuration; system collector is also running on the configured OTLP ports"
		source.EffectiveUserMode = false
		source.EffectiveLogPath = systemCfg.LogPath
		source.Warning = fmt.Sprintf("system collector is writing OTLP events to %s instead of the user runtime log %s; stop the system collector or install user mode to keep all events in one file", systemCfg.LogPath, source.RequestedLogPath)
	}
	return source
}

func sameCollectorPorts(left, right endpointconfig.Config) bool {
	return left.Collector.GRPCPort == right.Collector.GRPCPort && left.Collector.HTTPPort == right.Collector.HTTPPort
}

func buildConfig(opts InstallOptions) endpointconfig.Config {
	logPath := opts.LogPath
	if logPath == "" {
		logPath = writer.DefaultPath(opts.UserMode)
	}
	cfg := endpointconfig.Default(opts.UserMode, logPath)
	if mode, err := autoUpdateModeFromConfigFile(endpointconfig.ConfigPath(opts.UserMode)); err == nil && mode != "" {
		cfg.AutoUpdate = &endpointconfig.AutoUpdate{Mode: mode}
	}
	// A re-install (upgrades run one) must not disconnect the machine on paper: the
	// managed_ingest block is owned by connect/disconnect, so carry the existing one over.
	// The same goes for inventory_heartbeat: an operator's `enabled: false` must survive the
	// package upgrade that re-runs install, or the scheduled job would come back.
	if existing, err := endpointconfig.Load(opts.UserMode); err == nil {
		if existing.ManagedIngest != nil {
			cfg.ManagedIngest = existing.ManagedIngest
		}
		if existing.Inventory != nil {
			cfg.Inventory = existing.Inventory
		}
		if existing.SessionSync != nil {
			cfg.SessionSync = existing.SessionSync
		}
		if opts.UserMode && existing.Notify != nil {
			cfg.Notify = existing.Notify
		}
		if existing.Deidentify != nil {
			cfg.Deidentify = existing.Deidentify
		}
		// Spool roots are an operator's vouching for where hooks may stage; a repair that dropped
		// them would leave those sessions' events staged for good.
		cfg.WorkspaceSpoolRoots = existing.WorkspaceSpoolRoots
		// The OTLP forward replaces the export a runtime had to another backend before Beacon
		// pointed it at the collector. An upgrade or repair that dropped it would silently cut that
		// backend off, so it is kept until --no-otlp-forward removes it.
		if existing.Destinations != nil && existing.Destinations.OTLPForward != nil {
			cfg.Destinations = &endpointconfig.Destinations{OTLPForward: existing.Destinations.OTLPForward}
		}
		// The log access mode is an operator's security choice; a repair or upgrade that dropped
		// it would silently make a restricted log world-writable again.
		cfg.LogAccess = existing.LogAccess
		// The dashboard switch is an administrator's choice too; an upgrade must not turn it back on.
		cfg.Dashboard = carriedDashboard(existing.Dashboard)
		// So is where the Codex hooks go: an upgrade must not move them back into a managed file an
		// administrator opted out of. A value --codex-hooks would refuse is dropped, which reads as
		// the default.
		if mode, err := endpointconfig.ParseCodexHooksMode(existing.CodexHooks); err == nil {
			cfg.CodexHooks = mode
		}
		// And which exporter kind Codex is given: fleets whose wrappers override otlp-grpc chose
		// it, and an upgrade that switched back to otlp-http would stop Codex starting for them.
		if mode, err := endpointconfig.ParseCodexOTLPProtocol(existing.CodexOTLPProtocol); err == nil {
			cfg.CodexOTLPProtocol = mode
		}
		// And whether each runtime's telemetry is pinned in its administrator settings: an upgrade
		// must not pin what an administrator chose to leave to each person.
		if mode, err := endpointconfig.ParseRuntimeTelemetryMode(existing.RuntimeTelemetry); err == nil {
			cfg.RuntimeTelemetry = mode
		}
		// And what that telemetry carries: an upgrade must not turn prompt export back on for an
		// endpoint whose administrator turned it off.
		if mode, err := endpointconfig.ParseRuntimeTelemetryContent(existing.RuntimeTelemetryContent); err == nil {
			cfg.RuntimeTelemetryContent = mode
		}
		// And the metrics temporality a backend was set up for: an upgrade must not switch it back.
		if mode, err := endpointconfig.ParseClaudeMetricsTemporality(existing.ClaudeMetricsTemporality); err == nil {
			cfg.ClaudeMetricsTemporality = mode
		}
		// And who may run the CLI: an upgrade must not open a CLI an administrator restricted.
		if mode, err := endpointconfig.ParseCLIAccess(existing.CLIAccess); err == nil {
			cfg.CLIAccess = mode
		}
		// And which runtimes each person gets: an upgrade must not turn back on what an
		// administrator switched off, or widen a list they narrowed.
		if selection, err := endpointconfig.ParseUserHooks(existing.UserHooks); err == nil {
			cfg.UserHooks = selection
		}
	} else if !opts.UserMode {
		if logIsRestricted(cfg.LogPath) {
			// No config to carry the mode over from -- an uninstall with --keep-logs removed it, or it
			// does not load -- but the root-owned marker beside the kept log still records restricted.
			// Defaulting to shared here would make every kept event world-readable.
			cfg.LogAccess = asymptoteobserve.LogAccessRestricted
		}
		if systemDashboardMarked() {
			// Likewise a config that no longer loads still has the dashboard marker beside it, so a
			// repair of a damaged file keeps the dashboard off instead of turning it back on.
			cfg.Dashboard = endpointconfig.DashboardDisabled
		}
		if cliAccessMarked() {
			// The per-person helper is written only by a restricted install and removed by every
			// way back to shared, so it marks the setting: defaulting to shared here would open the
			// CLI to every account and delete the helper.
			cfg.CLIAccess = endpointconfig.CLIAccessRestricted
		}
		if managedTelemetryMarked() {
			// Likewise Beacon's own administrator telemetry settings are there only while an
			// administrator chose them: defaulting to user here would take the pin away.
			cfg.RuntimeTelemetry = endpointconfig.RuntimeTelemetryManaged
		}
		if managedTelemetryOmitsContent() {
			// And when those settings export no prompt text, the administrator chose metadata:
			// defaulting to full here would turn prompt export back on.
			cfg.RuntimeTelemetryContent = endpointconfig.RuntimeTelemetryContentMetadata
		}
	}
	if opts.LogAccess != "" {
		cfg.LogAccess = opts.LogAccess
	}
	if opts.SessionSync != nil {
		cfg.SessionSync = &endpointconfig.SessionSync{Enabled: *opts.SessionSync}
	}
	if opts.Dashboard != "" {
		cfg.Dashboard = opts.Dashboard
	}
	if opts.CodexHooks != "" {
		cfg.CodexHooks = opts.CodexHooks
	}
	if opts.CodexOTLPProtocol != "" {
		cfg.CodexOTLPProtocol = opts.CodexOTLPProtocol
	}
	if opts.RuntimeTelemetry != "" {
		cfg.RuntimeTelemetry = opts.RuntimeTelemetry
	}
	if opts.RuntimeTelemetryContent != "" {
		cfg.RuntimeTelemetryContent = opts.RuntimeTelemetryContent
	}
	if opts.ClaudeMetricsTemporality != "" {
		cfg.ClaudeMetricsTemporality = opts.ClaudeMetricsTemporality
	}
	if opts.CLIAccess != "" {
		cfg.CLIAccess = opts.CLIAccess
	}
	if opts.UserHooks != "" {
		cfg.UserHooks = opts.UserHooks
	}
	if opts.Harnesses != nil {
		cfg.Harnesses = opts.Harnesses
	}
	if opts.GRPCPort != 0 {
		cfg.Collector.GRPCPort = opts.GRPCPort
	}
	if opts.HTTPPort != 0 {
		cfg.Collector.HTTPPort = opts.HTTPPort
	}
	// Derived afresh from the ports in effect rather than carried from the existing config, the
	// same way the OTLP ports themselves are taken from this install's options: an install that
	// moves the OTLP ports has to move the health port with them, or a user-mode collector moved
	// off the system one's ports would still collide with it on 13133.
	cfg.Collector.HealthPort = opts.HealthPort
	if cfg.Collector.HealthPort == 0 {
		cfg.Collector.HealthPort = endpointconfig.DeriveHealthCheckPort(cfg.Collector.GRPCPort, cfg.Collector.HTTPPort)
	}
	cfg.Collector.BinaryPath = opts.CollectorPath
	cfg.Collector.IncludeRuntimeMetrics = opts.IncludeRuntimeMetrics
	cfg.Collector.IncludeCodexSpans = opts.IncludeCodexSpans
	cfg.ClaudeCaptureModelContext = opts.ClaudeCaptureModelContext
	if opts.SplunkHEC != nil {
		if cfg.Destinations == nil {
			cfg.Destinations = &endpointconfig.Destinations{}
		}
		cfg.Destinations.SplunkHEC = opts.SplunkHEC
	}
	if opts.FalconHEC != nil {
		if cfg.Destinations == nil {
			cfg.Destinations = &endpointconfig.Destinations{}
		}
		cfg.Destinations.FalconHEC = opts.FalconHEC
	}
	if opts.OTLPForward != nil {
		if cfg.Destinations == nil {
			cfg.Destinations = &endpointconfig.Destinations{}
		}
		if opts.OTLPForward.Endpoint == "" && !opts.OTLPForward.Enabled {
			cfg.Destinations.OTLPForward = nil
		} else {
			cfg.Destinations.OTLPForward = opts.OTLPForward
		}
	}
	if cfg.Destinations != nil {
		endpointconfig.NormalizeDestinations(&cfg)
	}
	return cfg
}

// collectorStartError adds the collector's own explanation to a readiness failure.
//
// The readiness check can only see the symptom -- ports not listening, health check not ready --
// and the symptom points at the wrong thing when the collector exited on start: a user-mode
// collector killed by a health-check port the system collector held was reported as "Collector
// ports are not listening", which blames the OTLP ports (#447). The collector's last error line
// names the real cause.
func collectorStartError(err error, log service.CollectorLog, offset int64) error {
	if log.Path != "" {
		if line := endpointcollector.LogErrorSince(log.Path, offset); line != "" {
			return fmt.Errorf("%w; collector reported: %s (full log: %s)", err, line, log.Path)
		}
		return fmt.Errorf("%w; the collector wrote nothing new to %s", err, log.Path)
	}
	if log.Hint != "" {
		return fmt.Errorf("%w; for the collector's own error see %s", err, log.Hint)
	}
	return err
}

func installDestination(cfg endpointconfig.Config) *schema.DestinationInfo {
	destination := &schema.DestinationInfo{Type: "local_jsonl", Mode: "file", Status: "configured"}
	if cfg.Destinations != nil && cfg.Destinations.SplunkHEC != nil && cfg.Destinations.SplunkHEC.Enabled {
		destination.Type += ",splunk_hec"
		destination.Mode += ",hec"
	}
	if cfg.Destinations != nil && cfg.Destinations.FalconHEC != nil && cfg.Destinations.FalconHEC.Enabled {
		destination.Type += ",falcon_hec"
		destination.Mode += ",hec"
	}
	if cfg.Destinations != nil && cfg.Destinations.OTLPForward != nil && cfg.Destinations.OTLPForward.Enabled {
		destination.Type += ",otlp_forward"
		destination.Mode += ",otlp"
	}
	return destination
}

func destinationStatus(cfg endpointconfig.Config) DestinationStatus {
	status := DestinationStatus{}
	if cfg.Destinations == nil {
		return status
	}
	if cfg.Destinations.SplunkHEC != nil && cfg.Destinations.SplunkHEC.Enabled {
		splunk := cfg.Destinations.SplunkHEC
		status.SplunkHEC = ConfiguredStatus{
			Configured: true,
			Endpoint:   splunk.Endpoint,
			Index:      splunk.Index,
			Source:     splunk.Source,
			Sourcetype: splunk.Sourcetype,
		}
	}
	if cfg.Destinations.FalconHEC != nil && cfg.Destinations.FalconHEC.Enabled {
		falcon := cfg.Destinations.FalconHEC
		status.FalconHEC = ConfiguredStatus{
			Configured: true,
			Endpoint:   falcon.Endpoint,
			Index:      falcon.Index,
			Source:     falcon.Source,
			Sourcetype: falcon.Sourcetype,
		}
	}
	if forward := cfg.Destinations.OTLPForward; forward != nil && forward.Enabled {
		status.OTLPForward = OTLPForwardStatus{Configured: true, Endpoint: forward.Endpoint, Protocol: forward.Protocol, Harnesses: forward.Harnesses, Content: forward.Content, Headers: forward.HeaderNames, HeadersMissing: forward.HeadersMissing}
	}
	return status
}

func loadOrDefault(userMode bool, logPath string) endpointconfig.Config {
	if cfg, err := endpointconfig.Load(userMode); err == nil {
		if logPath != "" {
			cfg.LogPath = logPath
		}
		return cfg
	}
	if logPath == "" {
		logPath = writer.DefaultPath(userMode)
	}
	return endpointconfig.Default(userMode, logPath)
}

func snapshotFile(path string) fileSnapshot {
	snapshot := fileSnapshot{}
	if data, err := os.ReadFile(path); err == nil {
		snapshot.Existed = true
		snapshot.Data = data
		if info, statErr := os.Stat(path); statErr == nil {
			snapshot.Mode = info.Mode().Perm()
		}
		snapshot.Secret = sysacl.IsSecretFile(path)
	}
	return snapshot
}

func restoreFile(path string, snapshot fileSnapshot) {
	if !snapshot.Existed {
		_ = os.Remove(path)
		return
	}
	if snapshot.Secret {
		_ = sysacl.WriteSecretFile(path, snapshot.Data)
		return
	}
	mode := snapshot.Mode
	if mode == 0 {
		mode = 0600
	}
	_ = atomicfile.Write(path, snapshot.Data, mode)
}

func preflight(cfg endpointconfig.Config, startService bool, kind service.Kind) error {
	if err := checkInstallOptions(cfg, kind); err != nil {
		return err
	}
	if !startService {
		return nil
	}
	healthPort := endpointconfig.HealthCheckPort(cfg.Collector)
	grpcAvailable := endpointcollector.PortAvailable(cfg.Collector.GRPCPort)
	httpAvailable := endpointcollector.PortAvailable(cfg.Collector.HTTPPort)
	healthAvailable := endpointcollector.PortAvailable(healthPort)
	if grpcAvailable && httpAvailable && healthAvailable {
		return nil
	}
	own := service.Manager{UserMode: cfg.UserMode, Kind: kind}.Status()
	if own.Loaded && existingCollectorReady(cfg) {
		return nil
	}
	// This mode's own running collector may be what holds the health port: a reinstall that moves
	// only the gRPC port keeps the same derived health port, and the restart that follows releases
	// it. Only a health port held while this mode's collector is not running -- by the system
	// collector, beside a first user-mode install -- is a conflict worth failing on here.
	if grpcAvailable && httpAvailable && own.Running {
		return nil
	}
	if err := endpointcollector.WaitForPortsAvailable(cfg.Collector.GRPCPort, cfg.Collector.HTTPPort, healthPort, portReleaseTimeout); err != nil {
		return fmt.Errorf("%w; if this persists, another process may be using the ports Beacon's collector needs", err)
	}
	return nil
}

// checkInstallOptions is the part of preflight that does not depend on what is running: the
// options themselves, the service manager and the privileges the install needs.
func checkInstallOptions(cfg endpointconfig.Config, kind service.Kind) error {
	if cfg.Deidentify != nil {
		if err := cfg.Deidentify.Validate(); err != nil {
			return fmt.Errorf("invalid deidentify configuration: %w", err)
		}
	}
	if err := endpointconfig.ValidateDestinations(cfg.Destinations); err != nil {
		return err
	}
	if err := validateLogAccess(cfg); err != nil {
		return err
	}
	if err := validateDashboard(cfg); err != nil {
		return err
	}
	// Replaces a blanket "macOS only" refusal. What actually matters is whether a service
	// manager can run the collector here, which is a property of the host rather than of the
	// operating system name: a Linux VM with systemd is fully supported, and a container
	// without an init system is supported through the supervised backend.
	mgr := service.Manager{UserMode: cfg.UserMode, Kind: kind}
	if !mgr.Available() {
		reason := mgr.UnsupportedReason()
		if kind == service.KindAuto {
			// Detection picked something unusable, which should not happen since detection
			// falls back to supervised; surface it rather than failing opaquely.
			return fmt.Errorf("no usable service manager on this host: %s", reason)
		}
		return fmt.Errorf("--service=%s is not usable here: %s", kind, reason)
	}
	if !cfg.UserMode && !HasSystemPrivileges() {
		return fmt.Errorf("system install needs elevated privileges; %s, or omit --system for the default user install",
			SystemPrivilegeHint())
	}
	return endpointconfig.ValidateCollectorPorts(cfg.Collector)
}

// existingCollectorReady reports whether this mode's loaded collector is already serving the OTLP
// ports this install asks for, in which case the busy ports are its own and the install's restart
// releases them.
//
// Its health endpoint is looked for on the port this install will use and, failing that, on the one
// recorded by the install that started it. The two differ whenever the health port moves under a
// running collector -- a legacy config with alternate OTLP ports, which ran on 13133, being
// reinstalled onto its derived port, or an explicit --health-port change -- and probing only the
// new port would take the endpoint's own collector for a stranger holding its ports.
//
// The caller has already checked that the service is loaded: the kind is threaded through rather
// than re-detected, since preflight honours an explicit --service= and auto-detecting would consult
// a different backend than the one the install is about to use.
func existingCollectorReady(cfg endpointconfig.Config) bool {
	status := endpointcollector.CheckStatus(cfg)
	if !status.GRPCReady || !status.HTTPReady {
		return false
	}
	if status.HealthReady {
		return true
	}
	existing, err := endpointconfig.Load(cfg.UserMode)
	if err != nil || endpointconfig.HealthCheckPort(existing.Collector) == status.HealthPort {
		return false
	}
	existing.Collector.GRPCPort, existing.Collector.HTTPPort = cfg.Collector.GRPCPort, cfg.Collector.HTTPPort
	return endpointcollector.CheckStatus(existing).HealthReady
}

// configureHarnesses writes each runtime's telemetry settings. It returns the config files (backed
// up whole) and the shell profiles that carry Beacon's Copilot block, and records on tx what it
// changed in those profiles, so a rollback leaves a block an earlier install wrote.
func configureHarnesses(cfg endpointconfig.Config, tx *installRollback) ([]string, []string, error) {
	grpcEndpoint := fmt.Sprintf("http://127.0.0.1:%d", cfg.Collector.GRPCPort)
	httpEndpoint := fmt.Sprintf("http://127.0.0.1:%d", cfg.Collector.HTTPPort)
	var paths []string
	var copilotProfiles []string
	for _, name := range cfg.Harnesses {
		switch name {
		case "claude", "claude_code":
			path, err := harness.ConfigureClaude(harness.ConfigureOptions{Endpoint: grpcEndpoint, UserMode: cfg.UserMode, CaptureModelContext: cfg.ClaudeCaptureModelContext, OmitContent: cfg.RuntimeTelemetryOmitsContent(), MetricsTemporality: cfg.ClaudeMetricsTemporalityMode()})
			if err != nil {
				return paths, copilotProfiles, err
			}
			paths = append(paths, path)
		case "codex", "codex_cli":
			codexGRPC := cfg.CodexOTLPProtocolMode() == endpointconfig.CodexOTLPGRPC
			codexEndpoint := httpEndpoint
			if codexGRPC {
				codexEndpoint = grpcEndpoint
			}
			path, err := harness.ConfigureCodex(harness.ConfigureOptions{Endpoint: codexEndpoint, UserMode: cfg.UserMode, OmitContent: cfg.RuntimeTelemetryOmitsContent(), CodexGRPC: codexGRPC})
			if err != nil {
				return paths, copilotProfiles, err
			}
			paths = append(paths, path)
		case "gemini", "gemini_cli":
			path, err := harness.ConfigureGemini(harness.ConfigureOptions{Endpoint: grpcEndpoint, UserMode: cfg.UserMode})
			if err != nil {
				return paths, copilotProfiles, err
			}
			paths = append(paths, path)
		case "vscode", "vs_code", "vscode_copilot":
			path, err := harness.ConfigureVSCode(harness.VSCodeConfigOptions{Endpoint: httpEndpoint, PreserveCaptureContent: true})
			if err != nil {
				return paths, copilotProfiles, err
			}
			paths = append(paths, path)
		case "opencode":
			return paths, copilotProfiles, fmt.Errorf("opencode telemetry is installed with `beacon endpoint hooks install --harness opencode`, not endpoint install")
		case "kilo", "kilo_code", "kilo-code", "kilocode":
			return paths, copilotProfiles, fmt.Errorf("Kilo Code telemetry is installed with `beacon endpoint hooks install --harness kilo`, not endpoint install")
		case "cline":
			return paths, copilotProfiles, fmt.Errorf("Cline telemetry is installed with `beacon endpoint hooks install --harness cline`, not endpoint install")
		case "pi", "pi_cli":
			return paths, copilotProfiles, fmt.Errorf("Pi telemetry is installed with `beacon endpoint hooks install --harness pi`, not endpoint install")
		case "omp", "oh_my_pi", "oh-my-pi":
			return paths, copilotProfiles, fmt.Errorf("Oh My Pi telemetry is installed with `beacon endpoint hooks install --harness omp`, not endpoint install")
		case "prime", "prime_agent", "prime-agent":
			return paths, copilotProfiles, fmt.Errorf("Prime Agent telemetry is installed with `beacon endpoint hooks install --harness prime`, not endpoint install")
		// OpenClaw has an OTLP surface, and it is still not one `endpoint install` can configure:
		// it lives in OpenClaw's own config behind its diagnostics-otel plugin, so Beacon prints
		// the settings rather than writing them. The agent-activity path is the managed plugin.
		// Both commands are named, because an operator who reached for --harness openclaw wants
		// one of them and cannot tell from here which.
		case "openclaw", "openclaw_gateway", "openclaw-gateway":
			return paths, copilotProfiles, fmt.Errorf("OpenClaw agent telemetry is installed with `beacon endpoint hooks install --harness openclaw`, and its gateway OTLP export is set up with `beacon endpoint integrations openclaw print-config`, not endpoint install")
		// Qwen Code has no OpenTelemetry export to point at the local collector, so `endpoint
		// install --harness qwen` has nothing to configure. Saying so beats the generic
		// "unsupported harness", which reads as "Beacon does not support Qwen Code" when the
		// support exists behind a different command.
		case "qwen", "qwen_code":
			return paths, copilotProfiles, fmt.Errorf("Qwen Code telemetry is installed with `beacon endpoint hooks install --harness qwen`, not endpoint install")
		case "copilot", "copilot_cli", "github_copilot":
			res, err := harness.ConfigureCopilotCLI(harness.ConfigureOptions{Endpoint: httpEndpoint, UserMode: cfg.UserMode})
			if res.SettingsPath != "" {
				paths = append(paths, res.SettingsPath)
			}
			copilotProfiles = append(copilotProfiles, res.ProfilePaths...)
			tx.TrackCopilotEdits(res.Edits)
			if err != nil {
				return paths, copilotProfiles, err
			}
		case "factory", "droid":
			return paths, copilotProfiles, fmt.Errorf("Factory Droid telemetry is MDM-managed; set OTEL_TELEMETRY_ENDPOINT=http://127.0.0.1:%d in the Droid launch environment instead of using --harness %s", cfg.Collector.HTTPPort, name)
		case "":
		default:
			return paths, copilotProfiles, fmt.Errorf("unsupported harness %q", name)
		}
	}
	return paths, copilotProfiles, nil
}

func discoverBackups(paths []string) []string {
	var backups []string
	for _, path := range paths {
		matches, _ := filepath.Glob(path + ".beacon.*.bak")
		backups = append(backups, matches...)
		if _, err := os.Stat(path + ".beacon.bak"); err == nil {
			backups = append(backups, path+".beacon.bak")
		}
	}
	return backups
}

// restoreBackups puts each backup back over the file it was taken from. Through userfile: a system
// uninstall or rollback runs as root or SYSTEM, the paths come from the manifest, and the user
// owns the directory both live in, so either may since have become a link. Root restores only
// under its own home directory as it resolves now; a backup in another account's home is
// confined to it, and one outside it is left alone.
func restoreBackups(backups []string) {
	for _, backup := range backups {
		target := restoreTarget(backup)
		if target == "" {
			continue
		}
		data, err := userfile.ReadFile(backup)
		if err == nil {
			_ = userfile.WriteFile(target, data, 0600)
		}
	}
}

func writeManifest(userMode bool, manifest Manifest) (string, error) {
	path := manifestPath(userMode)
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return "", err
	}
	data, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return "", err
	}
	return path, os.WriteFile(path, data, 0600)
}

func ReadManifest(userMode bool) (Manifest, error) {
	data, err := os.ReadFile(manifestPath(userMode))
	if err != nil {
		return Manifest{}, err
	}
	var manifest Manifest
	if err := json.Unmarshal(data, &manifest); err != nil {
		return Manifest{}, err
	}
	return manifest, nil
}

func manifestPath(userMode bool) string {
	return filepath.Join(endpointconfig.BaseDir(userMode), "install-manifest.json")
}

// rollback is Rollback with nothing tracked. Copilot shell profiles are left alone: without the
// edits this install made it cannot tell a block it added from one an earlier install wrote.
func rollback(manifest Manifest) {
	restoreBackups(manifest.Backups)
	for i := len(manifest.Files) - 1; i >= 0; i-- {
		_ = os.Remove(manifest.Files[i])
	}
}

func restoreTarget(backup string) string {
	for _, suffix := range []string{".beacon.bak", ".beacon."} {
		for i := len(backup) - len(suffix); i >= 0; i-- {
			if i+len(suffix) <= len(backup) && backup[i:i+len(suffix)] == suffix {
				return backup[:i]
			}
		}
	}
	return ""
}
