package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/atomicfile"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/sysacl"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

const (
	// DarwinSystemBaseDir is the macOS system-mode state directory.
	DarwinSystemBaseDir = "/Library/Application Support/Beacon/Endpoint"
	// LinuxSystemBaseDir follows the FHS: configuration under /etc, which is where a
	// package-managed install and an admin both expect to find it.
	LinuxSystemBaseDir = "/etc/beacon/endpoint"
	// WindowsSystemBaseFallback is used when %ProgramData% is unset. Windows always defines it in
	// practice, but a service running under an unusual profile can arrive without it, and writing
	// to a relative path in that case would scatter machine state into whatever directory the
	// process happened to start in.
	WindowsSystemBaseFallback = `C:\ProgramData`

	UserConfigPath  = ".beacon/endpoint/config.json"
	DefaultGRPCPort = 4317
	DefaultHTTPPort = 4318
	// DefaultHealthCheckPort is where the collector's health_check extension listens on an
	// install with the default OTLP ports, and on any configuration written before the port was
	// recorded (see HealthCheckPort).
	DefaultHealthCheckPort = 13133
)

// SystemBaseDir is the single source of truth for the system-mode state directory.
//
// Everything else derives from this, replacing what used to be several independently
// hardcoded copies of the macOS path in the service, diagnostics, collector, and selfupdate
// packages.
func SystemBaseDir() string {
	switch runtime.GOOS {
	case "linux":
		return LinuxSystemBaseDir
	case "windows":
		// %ProgramData% is the documented home for machine-wide application state that outlives
		// any one user, and is the closest equivalent to both /Library/Application Support and
		// /etc. Read from the environment rather than hardcoded because a redirected or localized
		// install puts it elsewhere, and writing to the wrong root would be silent.
		//
		// Windows is a named case rather than sharing the default: before it was, an endpoint
		// there resolved its state directory to the *macOS* path, so the log directory derived
		// from it came out as "\Library\Application Support\...". Nothing would have failed
		// loudly; it would simply have written machine state to a directory no Windows tool,
		// installer or admin looks in.
		if programData := os.Getenv("ProgramData"); programData != "" {
			return filepath.Join(programData, "Beacon", "Endpoint")
		}
		return filepath.Join(WindowsSystemBaseFallback, "Beacon", "Endpoint")
	default:
		return DarwinSystemBaseDir
	}
}

// SystemConfigPath is the system-mode config file location.
func SystemConfigPath() string {
	return filepath.Join(SystemBaseDir(), "config.json")
}

// SystemLogDir is the single source of truth for where a system-mode endpoint writes its logs.
//
// The runtime log path was previously a literal repeated in fourteen places -- every destination
// pack, the writer, the hook adapter's default, the inventory heartbeat and the self-updater --
// which is exactly the shape SystemBaseDir was introduced to remove for the config directory. One
// function is what makes a second platform possible at all: fourteen literals cannot disagree with
// each other on Linux, but they cannot be given a Windows value either.
//
// The Linux and macOS value is unchanged, and deliberately so. /var/log/beacon-agent is where
// installed endpoints already write, where the packaging scripts create directories, and what the
// forwarder packs tail; moving it would be a migration, not a refactor.
func SystemLogDir() string {
	switch runtime.GOOS {
	case "windows":
		// Alongside the config rather than under a separate root. Windows has no /var/log
		// equivalent, and %ProgramData% is the documented home for machine-wide application state
		// that outlives any one user.
		return filepath.Join(SystemBaseDir(), "logs")
	default:
		return "/var/log/beacon-agent"
	}
}

// SystemLogPath is the system-mode runtime log.
func SystemLogPath() string {
	return filepath.Join(SystemLogDir(), "runtime.jsonl")
}

const (
	DefaultSplunkSource     = "beacon-endpoint-agent"
	DefaultSplunkSourcetype = "beacon:endpoint"
	DefaultFalconSource     = "beacon-endpoint-agent"
	DefaultFalconSourcetype = "json"
)

type Config struct {
	UserMode        bool      `json:"user_mode"`
	LogPath         string    `json:"log_path"`
	Collector       Collector `json:"collector"`
	Harnesses       []string  `json:"harnesses"`
	EventCategories []string  `json:"event_categories,omitempty"`
	// ClaudeCaptureModelContext is the --claude-capture-model-context opt-in, recorded so the per-user
	// config repair writes Claude Code's settings the way the install did.
	ClaudeCaptureModelContext bool `json:"claude_capture_model_context,omitempty"`
	// ClaudeMetricsTemporality is the OTLP metrics temporality Beacon asks Claude Code for:
	// "delta" (empty, the default) or "cumulative", for a backend such as Prometheus or
	// VictoriaMetrics that takes cumulative counters. Read it through ClaudeMetricsTemporalityMode.
	ClaudeMetricsTemporality string     `json:"claude_metrics_temporality,omitempty"`
	Inventory                *Inventory `json:"inventory_heartbeat,omitempty"`
	// SessionSync turns on the scheduled job that reads the agent runtimes' own session stores
	// into the runtime log. Off unless set: see SessionSync.
	SessionSync *SessionSync `json:"session_sync,omitempty"`
	// Notify controls local desktop notifications (`beacon notify`). Off unless set and
	// user-mode only: system-mode installs never enable it.
	Notify *Notify `json:"notify,omitempty"`
	// Deidentify enables local de-identification of personal and business data in retained
	// content before events are written to disk or forwarded. Off unless set and enabled.
	Deidentify    *asymptoteobserve.DeidentifyConfig `json:"deidentify,omitempty"`
	Destinations  *Destinations                      `json:"destinations,omitempty"`
	ManagedIngest *ManagedIngest                     `json:"managed_ingest,omitempty"`
	AutoUpdate    *AutoUpdate                        `json:"auto_update,omitempty"`
	// LogAccess is the system log's access mode: "shared" (empty, the default) or "restricted".
	// Read it through RestrictedLogAccess, which also accounts for user mode.
	LogAccess string `json:"log_access,omitempty"`
	// Dashboard is the administrator's switch for `beacon endpoint dashboard`: "enabled" (empty,
	// the default) or "disabled". Only the system config's value counts, and it applies to every
	// account on the machine; read it through SystemDashboardDisabled.
	Dashboard string `json:"dashboard,omitempty"`
	// CodexHooks is where a system endpoint installs Beacon's Codex hooks: "managed" (empty, the
	// default), in Codex's system hooks file, where Codex runs them without asking each person to
	// review them; or "user", in each person's own ~/.codex/hooks.json. Read it through
	// CodexHooksMode.
	CodexHooks string `json:"codex_hooks,omitempty"`
	// CodexOTLPProtocol is the exporter kind Beacon writes into each person's Codex config.toml:
	// "http" (empty, the default), otlp-http to the collector's HTTP receiver, or "grpc",
	// otlp-grpc to its gRPC one. Codex deep-merges `codex -c` overrides into config.toml, so a
	// wrapper can override only the kind Beacon wrote; this is for fleets whose wrappers override
	// otlp-grpc. Read it through CodexOTLPProtocolMode.
	CodexOTLPProtocol string `json:"codex_otlp_protocol,omitempty"`
	// RuntimeTelemetry is where a system endpoint points Claude Code's and Codex's telemetry at its
	// collector: "user" (empty, the default), in each person's own settings only; or "managed", the
	// administrator's opt-in, in each runtime's administrator settings as well (Claude Code's
	// managed-settings.d, Codex's requirements.toml; see managedtelemetry), which a person's own
	// settings do not override. Read it through RuntimeTelemetryMode.
	RuntimeTelemetry string `json:"runtime_telemetry,omitempty"`
	// RuntimeTelemetryContent is what the telemetry settings Beacon writes for Claude Code and Codex
	// ask them to export: "full" (empty, the default), prompt text and tool details included; or
	// "metadata", without either (OTEL_LOG_USER_PROMPTS and OTEL_LOG_TOOL_DETAILS 0, log_user_prompt
	// false). It applies to each person's settings and to the administrator settings alike, and it
	// changes only the runtimes' own OTLP export: Beacon's hooks still record prompt text into the
	// runtime log. Read it through RuntimeTelemetryOmitsContent.
	RuntimeTelemetryContent string `json:"runtime_telemetry_content,omitempty"`
	// CLIAccess is who may run a system endpoint's beacon CLI: "shared" (empty, the default), every
	// account, as the package installs it; or "restricted", the administrator's opt-in, root only,
	// with the per-person steps run through a helper that runs nothing else (see cliaccess). Read
	// it through CLIAccessMode.
	CLIAccess string `json:"cli_access,omitempty"`
	// UserHooks is which agent runtimes a system endpoint sets up in each person's own config, in
	// the per-user step a package install runs as every signed-in person: "auto" (empty, the
	// default), the runtimes found in that person's home and on their PATH; "off", none; "all",
	// every runtime Beacon supports; or a comma-separated list. Read it through UserHooksSelection.
	UserHooks string `json:"user_hooks,omitempty"`
	// WorkspaceSpoolRoots are absolute paths, or globs of them, naming workspace directories whose
	// staged hook spools (<workspace>/.beacon/spool) a sweep drains even for sessions Beacon has
	// not recorded: the operator configuring a root vouches for what is staged under it. Load drops
	// any entry that is not absolute or not a valid glob.
	WorkspaceSpoolRoots []string `json:"workspace_spool_roots,omitempty"`
}

const (
	DashboardEnabled  = "enabled"
	DashboardDisabled = "disabled"
)

// ParseDashboardMode normalizes a --dashboard value. Empty stays empty, which install and repair
// read as "keep the recorded setting".
func ParseDashboardMode(value string) (string, error) {
	switch mode := strings.ToLower(strings.TrimSpace(value)); mode {
	case "", DashboardEnabled, DashboardDisabled:
		return mode, nil
	default:
		return "", fmt.Errorf("--dashboard must be enabled or disabled, not %q", value)
	}
}

// DashboardMode is the setting this config records. Empty and "enabled" read as enabled; any other
// value, including one written by hand that --dashboard would refuse ("off", "no"), reads as
// disabled, so a mistyped switch fails closed rather than leaving the dashboard on.
func (c Config) DashboardMode() string {
	switch strings.ToLower(strings.TrimSpace(c.Dashboard)) {
	case "", DashboardEnabled:
		return DashboardEnabled
	default:
		return DashboardDisabled
	}
}

const (
	CodexHooksManaged = "managed"
	CodexHooksUser    = "user"
)

// ParseCodexHooksMode normalizes a --codex-hooks value. Empty stays empty, which install and repair
// read as "keep the recorded setting".
func ParseCodexHooksMode(value string) (string, error) {
	switch mode := strings.ToLower(strings.TrimSpace(value)); mode {
	case "", CodexHooksManaged, CodexHooksUser:
		return mode, nil
	default:
		return "", fmt.Errorf("--codex-hooks must be managed or user, not %q", value)
	}
}

// CodexHooksMode is where this config's endpoint installs Beacon's Codex hooks. A user-mode endpoint
// can only write its own person's hooks; a system endpoint writes the managed copy unless the
// administrator chose "user". A value --codex-hooks would refuse reads as the default.
func (c Config) CodexHooksMode() string {
	if c.UserMode || strings.EqualFold(strings.TrimSpace(c.CodexHooks), CodexHooksUser) {
		return CodexHooksUser
	}
	return CodexHooksManaged
}

const (
	CodexOTLPHTTP = "http"
	CodexOTLPGRPC = "grpc"
)

// ParseCodexOTLPProtocol normalizes a --codex-otlp-protocol value. Empty stays empty, which install
// and repair read as "keep the recorded setting".
func ParseCodexOTLPProtocol(value string) (string, error) {
	switch mode := strings.ToLower(strings.TrimSpace(value)); mode {
	case "", CodexOTLPHTTP, CodexOTLPGRPC:
		return mode, nil
	default:
		return "", fmt.Errorf("--codex-otlp-protocol must be http or grpc, not %q", value)
	}
}

// CodexOTLPProtocolMode is the exporter kind Beacon writes for Codex. Any value but "grpc" reads as
// the default, http.
func (c Config) CodexOTLPProtocolMode() string {
	if strings.EqualFold(strings.TrimSpace(c.CodexOTLPProtocol), CodexOTLPGRPC) {
		return CodexOTLPGRPC
	}
	return CodexOTLPHTTP
}

const (
	RuntimeTelemetryContentFull     = "full"
	RuntimeTelemetryContentMetadata = "metadata"
)

// ParseRuntimeTelemetryContent normalizes a --runtime-telemetry-content value. Empty stays empty,
// which install and repair read as "keep the recorded setting".
func ParseRuntimeTelemetryContent(value string) (string, error) {
	switch mode := strings.ToLower(strings.TrimSpace(value)); mode {
	case "", RuntimeTelemetryContentFull, RuntimeTelemetryContentMetadata:
		return mode, nil
	default:
		return "", fmt.Errorf("--runtime-telemetry-content must be full or metadata, not %q", value)
	}
}

// RuntimeTelemetryOmitsContent reports whether the runtime telemetry settings Beacon writes leave
// out prompt text and tool details. Any value but "metadata" reads as the default, full.
func (c Config) RuntimeTelemetryOmitsContent() bool {
	return strings.EqualFold(strings.TrimSpace(c.RuntimeTelemetryContent), RuntimeTelemetryContentMetadata)
}

const (
	ClaudeMetricsDelta      = "delta"
	ClaudeMetricsCumulative = "cumulative"
)

// ParseClaudeMetricsTemporality normalizes a --claude-metrics-temporality value. Empty stays empty,
// which install and repair read as "keep the recorded setting".
func ParseClaudeMetricsTemporality(value string) (string, error) {
	switch mode := strings.ToLower(strings.TrimSpace(value)); mode {
	case "", ClaudeMetricsDelta, ClaudeMetricsCumulative:
		return mode, nil
	default:
		return "", fmt.Errorf("--claude-metrics-temporality must be delta or cumulative, not %q", value)
	}
}

// ClaudeMetricsTemporalityMode is the temporality Beacon writes into Claude Code's settings. Any
// value but "cumulative" reads as the default, delta.
func (c Config) ClaudeMetricsTemporalityMode() string {
	if strings.EqualFold(strings.TrimSpace(c.ClaudeMetricsTemporality), ClaudeMetricsCumulative) {
		return ClaudeMetricsCumulative
	}
	return ClaudeMetricsDelta
}

const (
	RuntimeTelemetryManaged = "managed"
	RuntimeTelemetryUser    = "user"
)

// ParseRuntimeTelemetryMode normalizes a --runtime-telemetry value. Empty stays empty, which install
// and repair read as "keep the recorded setting".
func ParseRuntimeTelemetryMode(value string) (string, error) {
	switch mode := strings.ToLower(strings.TrimSpace(value)); mode {
	case "", RuntimeTelemetryManaged, RuntimeTelemetryUser:
		return mode, nil
	default:
		return "", fmt.Errorf("--runtime-telemetry must be managed or user, not %q", value)
	}
}

// RuntimeTelemetryMode is where this config's endpoint points Claude Code's and Codex's telemetry. A
// user-mode endpoint can write only its own person's settings; a system endpoint writes the
// administrator settings too only when its administrator chose "managed". Any other value reads as
// the default, so nothing is pinned that was not asked for.
func (c Config) RuntimeTelemetryMode() string {
	if !c.UserMode && strings.EqualFold(strings.TrimSpace(c.RuntimeTelemetry), RuntimeTelemetryManaged) {
		return RuntimeTelemetryManaged
	}
	return RuntimeTelemetryUser
}

const (
	CLIAccessShared     = "shared"
	CLIAccessRestricted = "restricted"
)

// ParseCLIAccess normalizes a --cli-access value. Empty stays empty, which install and repair read
// as "keep the recorded setting".
func ParseCLIAccess(value string) (string, error) {
	switch mode := strings.ToLower(strings.TrimSpace(value)); mode {
	case "", CLIAccessShared, CLIAccessRestricted:
		return mode, nil
	default:
		return "", fmt.Errorf("--cli-access must be shared or restricted, not %q", value)
	}
}

// CLIAccessMode is who may run this config's endpoint's CLI. Only a system endpoint whose
// administrator chose "restricted" restricts it; any other value reads as the default, so nothing
// is taken away that was not asked for.
func (c Config) CLIAccessMode() string {
	if !c.UserMode && strings.EqualFold(strings.TrimSpace(c.CLIAccess), CLIAccessRestricted) {
		return CLIAccessRestricted
	}
	return CLIAccessShared
}

const (
	UserHooksAuto = "auto"
	UserHooksAll  = "all"
	UserHooksOff  = "off"
)

// ParseUserHooks normalizes a --user-hooks value: "auto", "all", "off" or a comma-separated list of
// runtimes, lowercased with blanks removed. Empty stays empty, which install and repair read as
// "keep the recorded setting". The runtime names of a list are checked by the command, which knows
// them.
func ParseUserHooks(value string) (string, error) {
	var parts []string
	for _, part := range strings.Split(strings.ToLower(value), ",") {
		if part = strings.TrimSpace(part); part != "" {
			parts = append(parts, part)
		}
	}
	if len(parts) > 1 {
		for _, part := range parts {
			switch part {
			case UserHooksAuto, UserHooksAll, UserHooksOff:
				return "", fmt.Errorf("--user-hooks %s must be used alone, not in a list (%q)", part, value)
			}
		}
	}
	return strings.Join(parts, ","), nil
}

// UserHooksSelection is the setting this config records, "auto" when none is.
func (c Config) UserHooksSelection() string {
	if selection, err := ParseUserHooks(c.UserHooks); err == nil && selection != "" {
		return selection
	}
	return UserHooksAuto
}

// dashboardDisabledMarker is the file, beside the system config, that records a disabled dashboard
// for the accounts that cannot read config.json itself: Save makes config.json readable only by root
// (SYSTEM and Administrators on Windows) once it holds a Splunk or Falcon HEC token, and the switch
// has to reach exactly those ordinary accounts. It holds no secret, so it is readable by everyone,
// and it lives in the root-owned system config directory, so no one else can create or remove it.
const dashboardDisabledMarker = "dashboard-disabled"

// DashboardMarkerPath is the disabled-dashboard marker that goes with the config file at configPath.
func DashboardMarkerPath(configPath string) string {
	return filepath.Join(filepath.Dir(configPath), dashboardDisabledMarker)
}

// SystemDashboardDisabled reports whether the system config turns the local dashboard off for
// everyone on this machine. A machine without a system config (a user-mode endpoint) has it on.
func SystemDashboardDisabled() (bool, error) {
	return DashboardDisabledAt(SystemConfigPath())
}

// DashboardDisabledAt is SystemDashboardDisabled for the config file at path. The config decides
// when it can be read. When it exists but this account may not read it (it holds a HEC token, so
// it is root-only), the marker Save keeps beside it decides instead. A missing config means enabled;
// one that does not parse, or a marker whose presence cannot be checked, is an error, so a broken
// file never silently turns the administrator's switch back on.
func DashboardDisabledAt(path string) (bool, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if errors.Is(err, os.ErrPermission) {
		_, markerErr := os.Stat(DashboardMarkerPath(path))
		switch {
		case markerErr == nil:
			return true, nil
		case errors.Is(markerErr, os.ErrNotExist):
			return false, nil
		default:
			return false, fmt.Errorf("check %s: %w", DashboardMarkerPath(path), markerErr)
		}
	}
	if err != nil {
		return false, err
	}
	var cfg struct {
		Dashboard string `json:"dashboard"`
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return false, fmt.Errorf("parse %s: %w", path, err)
	}
	return Config{Dashboard: cfg.Dashboard}.DashboardMode() == DashboardDisabled, nil
}

// syncDashboardMarker writes the disabled-dashboard marker beside a system config that disables the
// dashboard, and removes it beside one that does not.
func syncDashboardMarker(configPath string, disabled bool) error {
	marker := DashboardMarkerPath(configPath)
	if disabled {
		return atomicfile.Write(marker, []byte("The administrator disabled the local Beacon dashboard on this machine (config.json \"dashboard\").\n"), 0644)
	}
	if err := os.Remove(marker); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// syncDeidentifySidecar writes the non-secret deidentify.json sidecar (0644 in system mode,
// 0600 in user mode) and the restricted deidentify-key file (0600 root-only in system mode via
// writeSecretFile, 0600 user-only in user mode) beside config.json when de-identification is
// enabled, and removes both when disabled. Separating the key from deidentify.json ensures
// unprivileged writers can read the non-secret settings without giving every local user on a
// system install access to the HMAC key.
func syncDeidentifySidecar(configPath string, cfg *asymptoteobserve.DeidentifyConfig, userMode bool) error {
	sidecarPath := asymptoteobserve.DeidentifySidecarPath(configPath)
	keyPath := asymptoteobserve.DeidentifyKeyPath(configPath)
	if cfg == nil || !cfg.Enabled {
		if err := os.Remove(sidecarPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := os.Remove(keyPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}

	// Preserve existing key in deidentify-key (or inline cfg.PlaceholderKey) or generate a new one.
	key := strings.TrimSpace(cfg.PlaceholderKey)
	if key == "" {
		if existing, err := os.ReadFile(keyPath); err == nil {
			key = strings.TrimSpace(string(existing))
		}
	}
	if key == "" {
		var err error
		key, err = asymptoteobserve.GenerateDeidentifyKey()
		if err != nil {
			return err
		}
	}
	if err := writeSecretFile(userMode, keyPath, []byte(key+"\n")); err != nil {
		return err
	}

	// Never write placeholder_key into the readable deidentify.json sidecar.
	sidecar := *cfg
	sidecar.PlaceholderKey = ""
	data, err := json.MarshalIndent(sidecar, "", "  ")
	if err != nil {
		return err
	}
	mode := os.FileMode(0644)
	if userMode {
		mode = 0600
	}
	return atomicfile.Write(sidecarPath, append(data, '\n'), mode)
}

// RestrictedLogAccess reports whether this endpoint's system log is in the restricted access mode:
// written only by the privileged collector, readable by root (SYSTEM and Administrators on
// Windows) and the beacon-log group, with hooks sending their events over the local ingest socket
// or pipe. It is never true in user mode, whose log is already private.
func (c Config) RestrictedLogAccess() bool {
	return !c.UserMode && strings.EqualFold(strings.TrimSpace(c.LogAccess), "restricted")
}

// ManagedIngest records that this endpoint forwards to Asymptote managed ingest. It holds
// only non-secret identity so status and diagnostics never need the device key, which lives
// in the 0600 secrets file under the asymptote/ directory and is read only by Vector.
type ManagedIngest struct {
	Enabled        bool   `json:"enabled"`
	IngestURL      string `json:"ingest_url,omitempty"`
	DeviceID       string `json:"device_id,omitempty"`
	OrganizationID string `json:"organization_id,omitempty"`
	PrivacyMode    string `json:"privacy_mode,omitempty"`
	// MetadataHash is the enrollment's metadata hash mode, here so `beacon share` and the
	// diagnostics bundle, run by an account that cannot read the system enrollment, write digests
	// and ids the way forwarding does.
	MetadataHash string `json:"metadata_hash,omitempty"`
}

// AutoUpdate controls Beacon's endpoint update checker. Phase 1 supports
// check-only/off behavior; an empty mode uses the built-in default of off.
type AutoUpdate struct {
	Mode string `json:"mode,omitempty"`
}

type Collector struct {
	BinaryPath string `json:"binary_path,omitempty"`
	ConfigPath string `json:"config_path,omitempty"`
	GRPCPort   int    `json:"grpc_port"`
	HTTPPort   int    `json:"http_port"`
	// HealthPort is the collector health_check extension's loopback port. Zero, which is what a
	// config.json written before the field existed decodes to, means DefaultHealthCheckPort:
	// that is the port such an install rendered into its collector config. Read it through
	// HealthCheckPort rather than directly.
	HealthPort            int    `json:"health_port,omitempty"`
	SpoolPath             string `json:"spool_path,omitempty"`
	IncludeRuntimeMetrics bool   `json:"include_runtime_metrics,omitempty"`
	IncludeCodexSpans     bool   `json:"include_codex_spans,omitempty"`
}

// SessionSync is the `session_sync` block. Unlike the inventory heartbeat it is opt-in: the job
// re-reads session stores that hooks and OTLP already capture live, so turning it on adds poll
// events (`harness.collection_method=poll`) alongside the live ones, which a deployment that
// forwards the runtime log elsewhere chooses deliberately.
type SessionSync struct {
	Enabled bool `json:"enabled"`
}

// SessionSyncEnabled reports whether cfg turns the scheduled session sync on.
func SessionSyncEnabled(cfg Config) bool {
	return cfg.SessionSync != nil && cfg.SessionSync.Enabled
}

// Notify is the `notify` block in config.json. Local desktop notifications are opt-in (off by
// default) and user-mode only: system-mode installs never enable them.
type Notify struct {
	Enabled bool          `json:"enabled"`
	Events  *NotifyEvents `json:"events,omitempty"`
	// DashboardURL optionally pins the base URL used when clicking a notification opens the
	// session in the dashboard (for example http://127.0.0.1:8787).
	DashboardURL string `json:"dashboard_url,omitempty"`
}

// NotifyEvents toggles individual desktop notification triggers in config.json (`notify.events`).
// Omitted (nil) fields use the built-in defaults: approval, long_task, and finding on;
// session_idle off.
type NotifyEvents struct {
	Approval    *bool `json:"approval,omitempty"`
	LongTask    *bool `json:"long_task,omitempty"`
	SessionIdle *bool `json:"session_idle,omitempty"`
	Finding     *bool `json:"finding,omitempty"`
}

// NotifyEventSettings holds the resolved boolean toggle for each desktop notification trigger.
type NotifyEventSettings struct {
	Approval    bool `json:"approval"`
	LongTask    bool `json:"long_task"`
	SessionIdle bool `json:"session_idle"`
	Finding     bool `json:"finding"`
}

// NotifyEventDefaults returns the built-in defaults for `notify.events`.
func NotifyEventDefaults() NotifyEventSettings {
	return NotifyEventSettings{
		Approval:    true,
		LongTask:    true,
		SessionIdle: false,
		Finding:     true,
	}
}

// NotifyEnabled reports whether cfg turns local desktop notifications on. System-mode configs
// never enable desktop notifications.
func NotifyEnabled(cfg Config) bool {
	return cfg.UserMode && cfg.Notify != nil && cfg.Notify.Enabled
}

// NotifyEventsConfig resolves cfg.Notify.Events against NotifyEventDefaults.
func NotifyEventsConfig(cfg Config) NotifyEventSettings {
	settings := NotifyEventDefaults()
	if cfg.Notify == nil || cfg.Notify.Events == nil {
		return settings
	}
	if cfg.Notify.Events.Approval != nil {
		settings.Approval = *cfg.Notify.Events.Approval
	}
	if cfg.Notify.Events.LongTask != nil {
		settings.LongTask = *cfg.Notify.Events.LongTask
	}
	if cfg.Notify.Events.SessionIdle != nil {
		settings.SessionIdle = *cfg.Notify.Events.SessionIdle
	}
	if cfg.Notify.Events.Finding != nil {
		settings.Finding = *cfg.Notify.Events.Finding
	}
	return settings
}

// Inventory is the `inventory_heartbeat` block. `enabled` nil means enabled; it governs both the
// scheduled job and the writer. A `ttl_seconds` key written by older versions is ignored: the
// heartbeat runs on the scheduler's interval, not a TTL.
type Inventory struct {
	Enabled         *bool    `json:"enabled,omitempty"`
	Runtimes        []string `json:"runtimes,omitempty"`
	IncludeContents *bool    `json:"include_contents,omitempty"`
	MaxContentBytes int      `json:"max_content_bytes,omitempty"`
}

type InventorySettings struct {
	Enabled         bool
	Runtimes        []string
	IncludeContents bool
	MaxContentBytes int
}

type Destinations struct {
	SplunkHEC *SplunkHEC `json:"splunk_hec,omitempty"`
	FalconHEC *FalconHEC `json:"falcon_hec,omitempty"`
	// OTLPForward sends the OTLP the local collector receives on to a second OTLP endpoint,
	// unchanged, alongside Beacon's own pipeline. It exists for machines whose runtimes already
	// exported to another OTLP backend before Beacon took over their export settings.
	OTLPForward *OTLPForward `json:"otlp_forward,omitempty"`
}

// OTLP forwarding protocols.
const (
	OTLPForwardProtocolGRPC = "grpc"
	OTLPForwardProtocolHTTP = "http/protobuf"
)

type OTLPForward struct {
	Enabled bool `json:"enabled,omitempty"`
	// Endpoint is the receiving collector: host:port or a URL for gRPC, the base URL for HTTP
	// (the exporter appends /v1/logs, /v1/traces and /v1/metrics).
	Endpoint string `json:"endpoint,omitempty"`
	// Protocol is "grpc" (the default) or "http/protobuf".
	Protocol string `json:"protocol,omitempty"`
	// Harnesses are the canonical harness names whose OTLP is forwarded; empty means Claude Code
	// and Codex (DefaultOTLPForwardHarnesses). Every other source the collector receives, such as
	// the browser extension's chats, stays local.
	Harnesses []string `json:"harnesses,omitempty"`
	// Content is what the forward carries of those runtimes' telemetry: "full" (empty, the
	// default), everything they export; or "metadata", their logs and spans with every text value
	// redacted but the names, ids and categories Beacon knows to be labels
	// (asymptoteobserve.OTLPLabel): no prompt or reply text, tool arguments, commands, file paths,
	// results or error messages. It changes only what the forward sends, not what the runtimes
	// export or what Beacon's own pipelines write to the runtime log. Read it through MetadataOnly.
	Content string `json:"content,omitempty"`
	// Headers are sent with every export, typically an authorization header the backend issued.
	// Their values are credentials, so they are kept out of config.json (which ordinary accounts
	// read to find the system log) and stored in the root-only OTLPForwardSecretsPath; config.json
	// carries only HeaderNames.
	Headers     map[string]string `json:"-"`
	HeaderNames []string          `json:"header_names,omitempty"`
	// HeadersMissing is set by Load when config.json names headers but their file is gone (a
	// package removal or a manual cleanup took it). The forward would then send no credentials,
	// so status reports it and install and repair warn.
	HeadersMissing     bool   `json:"-"`
	Insecure           bool   `json:"insecure,omitempty"`
	InsecureSkipVerify bool   `json:"insecure_skip_verify,omitempty"`
	CAFile             string `json:"ca_file,omitempty"`
}

// MetadataOnly reports whether the forward leaves content out. Any value but "metadata" reads as
// the default, full.
func (f *OTLPForward) MetadataOnly() bool {
	return f != nil && strings.EqualFold(strings.TrimSpace(f.Content), OTLPForwardContentMetadata)
}

// OTLPForward content values.
const (
	OTLPForwardContentFull     = "full"
	OTLPForwardContentMetadata = "metadata"
)

// ParseOTLPForwardContent normalizes an --otlp-forward-content value; empty stays empty, the default.
func ParseOTLPForwardContent(value string) (string, error) {
	switch content := strings.ToLower(strings.TrimSpace(value)); content {
	case "", OTLPForwardContentFull, OTLPForwardContentMetadata:
		return content, nil
	default:
		return "", fmt.Errorf("--otlp-forward-content must be %s or %s, not %q", OTLPForwardContentFull, OTLPForwardContentMetadata, value)
	}
}

// DefaultOTLPForwardHarnesses are the runtimes a forward carries when none are named: the two
// whose OTLP export Beacon takes over, each with every surface of it (HarnessFamilyMembers), as
// naming them with --otlp-forward-harness gives.
var DefaultOTLPForwardHarnesses = append(asymptoteobserve.HarnessFamilyMembers(asymptoteobserve.HarnessClaudeCode),
	asymptoteobserve.HarnessFamilyMembers(asymptoteobserve.HarnessCodexCLI)...)

// OTLPForwardSecretsPath holds the forward's header values, beside config.json and 0600.
func OTLPForwardSecretsPath(userMode bool) string {
	return filepath.Join(filepath.Dir(ConfigPath(userMode)), "otlp-forward-headers.json")
}

type otlpForwardSecrets struct {
	Headers map[string]string `json:"headers"`
}

// loadOTLPForwardSecrets fills in the forward's header values. An account that cannot read the
// secrets file (anyone but root, for a system install) gets the forward without them, which is
// all status and the runtime-log lookup need; only root renders the collector config.
func loadOTLPForwardSecrets(cfg *Config) {
	if cfg.Destinations == nil || cfg.Destinations.OTLPForward == nil || len(cfg.Destinations.OTLPForward.HeaderNames) == 0 {
		return
	}
	data, err := os.ReadFile(OTLPForwardSecretsPath(cfg.UserMode))
	if os.IsNotExist(err) {
		cfg.Destinations.OTLPForward.HeadersMissing = true
		return
	}
	if err != nil {
		return
	}
	var secrets otlpForwardSecrets
	if json.Unmarshal(data, &secrets) == nil && len(secrets.Headers) > 0 {
		cfg.Destinations.OTLPForward.Headers = secrets.Headers
	}
}

// saveOTLPForwardSecrets writes the forward's header values to their root-only file, or removes
// the file when the forward has none.
func saveOTLPForwardSecrets(cfg Config) error {
	path := OTLPForwardSecretsPath(cfg.UserMode)
	if cfg.Destinations == nil || cfg.Destinations.OTLPForward == nil || !cfg.Destinations.OTLPForward.Enabled || len(cfg.Destinations.OTLPForward.Headers) == 0 {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	data, err := json.MarshalIndent(otlpForwardSecrets{Headers: cfg.Destinations.OTLPForward.Headers}, "", "  ")
	if err != nil {
		return err
	}
	return writeSecretFile(cfg.UserMode, path, data)
}

// RewriteSystemConfig replaces the system config.json with data, for the callers that edit its raw
// JSON in place (the auto-update mode) rather than going through Save. It is written the way Save
// would write it: SYSTEM and Administrators only on Windows, 0600 on POSIX, when it holds a
// credential or was already private, and otherwise readable like any config.json. Writing it with
// atomicfile.Write alone gave a Windows file the tree's DACL, so every user could read a HEC token.
func RewriteSystemConfig(path string, data []byte, wasPrivate bool) error {
	return RewriteConfig(false, path, data, wasPrivate)
}

// RewriteConfig is RewriteSystemConfig for either mode: a private user config is written 0600.
func RewriteConfig(userMode bool, path string, data []byte, wasPrivate bool) error {
	if wasPrivate || rawConfigHoldsCredential(data) {
		return writeSecretFile(userMode, path, data)
	}
	return atomicfile.Write(path, data, 0644)
}

// rawConfigHoldsCredential reports whether config.json text holds a HEC token. It reads only the
// token fields, so a field elsewhere of an unexpected type (a hand-edited "grpc_port": "4317")
// cannot hide one, and text it cannot parse at all counts as holding one: the private write is the
// safe one to fall back to.
func rawConfigHoldsCredential(data []byte) bool {
	var partial struct {
		Destinations struct {
			SplunkHEC struct {
				Token json.RawMessage `json:"token"`
			} `json:"splunk_hec"`
			FalconHEC struct {
				Token json.RawMessage `json:"token"`
			} `json:"falcon_hec"`
		} `json:"destinations"`
	}
	if err := json.Unmarshal(data, &partial); err != nil {
		var typeErr *json.UnmarshalTypeError
		if !errors.As(err, &typeErr) {
			return true
		}
	}
	present := func(raw json.RawMessage) bool {
		text := strings.TrimSpace(string(raw))
		return text != "" && text != "null" && text != `""`
	}
	return present(partial.Destinations.SplunkHEC.Token) || present(partial.Destinations.FalconHEC.Token)
}

// writeSecretFile writes a file holding a credential. A system install's files sit in the
// machine-wide tree, whose Windows DACL lets every user read what is below it and ignores the
// mode, so they are created with SYSTEM and Administrators only (sysacl.WriteSecretFile); per-user
// files are in the person's own profile and keep the mode.
func writeSecretFile(userMode bool, path string, data []byte) error {
	if userMode {
		return atomicfile.Write(path, data, 0600)
	}
	return sysacl.WriteSecretFile(path, data)
}

type SplunkHEC struct {
	Enabled            bool   `json:"enabled,omitempty"`
	Endpoint           string `json:"endpoint,omitempty"`
	Token              string `json:"token,omitempty"`
	Index              string `json:"index,omitempty"`
	Source             string `json:"source,omitempty"`
	Sourcetype         string `json:"sourcetype,omitempty"`
	InsecureSkipVerify bool   `json:"insecure_skip_verify,omitempty"`
	CAFile             string `json:"ca_file,omitempty"`
}

type FalconHEC struct {
	Enabled            bool   `json:"enabled,omitempty"`
	Endpoint           string `json:"endpoint,omitempty"`
	Token              string `json:"token,omitempty"`
	Index              string `json:"index,omitempty"`
	Source             string `json:"source,omitempty"`
	Sourcetype         string `json:"sourcetype,omitempty"`
	InsecureSkipVerify bool   `json:"insecure_skip_verify,omitempty"`
	CAFile             string `json:"ca_file,omitempty"`
}

func Default(userMode bool, logPath string) Config {
	base := BaseDir(userMode)
	return Config{
		UserMode:  userMode,
		LogPath:   logPath,
		Harnesses: []string{"claude", "codex"},
		Collector: Collector{
			ConfigPath: filepath.Join(base, "otelcol.yaml"),
			GRPCPort:   DefaultGRPCPort,
			HTTPPort:   DefaultHTTPPort,
			SpoolPath:  filepath.Join(base, "spool", "otlp.jsonl"),
		},
	}
}

// HealthCheckPort is the port the collector's health_check extension listens on for this config.
//
// A config with no recorded port predates the field, and every such install rendered the fixed
// DefaultHealthCheckPort into its collector config, so that is the answer for it; deriving one
// here instead would point status at a port the running collector never bound.
func HealthCheckPort(collector Collector) int {
	if collector.HealthPort > 0 {
		return collector.HealthPort
	}
	return DefaultHealthCheckPort
}

// DeriveHealthCheckPort picks the health-check port for an install that did not name one.
//
// The port moves with the OTLP HTTP port: it is DefaultHealthCheckPort shifted by however far the
// HTTP port was moved from DefaultHTTPPort. The default install therefore keeps 13133, and a second
// collector installed on alternate OTLP ports -- a user-mode endpoint beside the system one, which
// is the case that needs different ports at all -- gets a different health port without being
// told (4328 gives 13143). The fixed port was why those two could not run together (#447).
//
// When that shift leaves the valid range or lands on an OTLP port, the next free-looking neighbour
// of the HTTP port is used instead. The result is a pure function of the two ports, so install,
// repair and status agree without consulting anything else.
func DeriveHealthCheckPort(grpcPort, httpPort int) int {
	if grpcPort <= 0 {
		grpcPort = DefaultGRPCPort
	}
	if httpPort <= 0 {
		httpPort = DefaultHTTPPort
	}
	candidates := []int{
		DefaultHealthCheckPort + (httpPort - DefaultHTTPPort),
		httpPort + 1,
		httpPort - 1,
		httpPort + 2,
		httpPort - 2,
	}
	for _, port := range candidates {
		if validPort(port) && port != grpcPort && port != httpPort {
			return port
		}
	}
	return DefaultHealthCheckPort
}

// ValidateCollectorPorts rejects out-of-range or shared collector endpoints before install writes
// a configuration the collector cannot bind. A zero health port keeps the legacy default.
func ValidateCollectorPorts(collector Collector) error {
	if !validPort(collector.GRPCPort) {
		return fmt.Errorf("collector OTLP gRPC port %d is out of range; choose a port between 1 and 65535 with --otlp-grpc-port", collector.GRPCPort)
	}
	if !validPort(collector.HTTPPort) {
		return fmt.Errorf("collector OTLP HTTP port %d is out of range; choose a port between 1 and 65535 with --otlp-http-port", collector.HTTPPort)
	}
	if collector.GRPCPort == collector.HTTPPort {
		return fmt.Errorf("collector OTLP gRPC and HTTP ports are both %d; choose different --otlp-grpc-port and --otlp-http-port values", collector.GRPCPort)
	}
	health := HealthCheckPort(collector)
	if collector.HealthPort < 0 || !validPort(health) {
		return fmt.Errorf("collector health-check port %d is out of range; choose a port between 1 and 65535 with --health-port", collector.HealthPort)
	}
	if health == collector.GRPCPort || health == collector.HTTPPort {
		return fmt.Errorf("collector health-check port %d is also an OTLP receiver port; choose a different --health-port", health)
	}
	return nil
}

func validPort(port int) bool {
	return port > 0 && port <= 65535
}

func InventoryDefaults() InventorySettings {
	return InventorySettings{
		Enabled:  true,
		Runtimes: []string{},
	}
}

func InventoryConfig(cfg Config) InventorySettings {
	settings := InventoryDefaults()
	if cfg.Inventory == nil {
		return settings
	}
	if cfg.Inventory.Enabled != nil {
		settings.Enabled = *cfg.Inventory.Enabled
	}
	if len(cfg.Inventory.Runtimes) > 0 {
		settings.Runtimes = append([]string(nil), cfg.Inventory.Runtimes...)
	}
	if cfg.Inventory.IncludeContents != nil {
		settings.IncludeContents = *cfg.Inventory.IncludeContents
	}
	if cfg.Inventory.MaxContentBytes > 0 {
		settings.MaxContentBytes = cfg.Inventory.MaxContentBytes
	}
	return settings
}

func BaseDir(userMode bool) string {
	if userMode {
		home, err := os.UserHomeDir()
		if err != nil {
			return filepath.Join(".", ".beacon", "endpoint")
		}
		return filepath.Join(home, ".beacon", "endpoint")
	}
	return SystemBaseDir()
}

// HistoryStoreFile is the durable local history `beacon endpoint traces` reads once the user
// opts in to it.
const HistoryStoreFile = "history.db"

// HistoryStoreEnv overrides where the local history lives.
const HistoryStoreEnv = "BEACON_HISTORY_DB"

// HistoryStorePath is where the local history lives: BEACON_HISTORY_DB when set, otherwise the
// user's own endpoint directory, whichever log it indexes. The system log's directory is root's,
// and the history holds the same prompts and commands the log does, so it belongs to the person
// reading it.
func HistoryStorePath() string {
	if path := strings.TrimSpace(os.Getenv(HistoryStoreEnv)); path != "" {
		return path
	}
	return filepath.Join(BaseDir(true), HistoryStoreFile)
}

func ConfigPath(userMode bool) string {
	if userMode {
		home, err := os.UserHomeDir()
		if err != nil {
			return filepath.Join(".", UserConfigPath)
		}
		return filepath.Join(home, UserConfigPath)
	}
	return SystemConfigPath()
}

func Load(userMode bool) (Config, error) {
	path := ConfigPath(userMode)
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, err
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return Config{}, err
	}
	loadOTLPForwardSecrets(&cfg)
	NormalizeDestinations(&cfg)
	cfg.WorkspaceSpoolRoots = validWorkspaceSpoolRoots(cfg.WorkspaceSpoolRoots)
	if err := ValidateDestinations(cfg.Destinations); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// validWorkspaceSpoolRoots keeps the roots that are absolute paths or well-formed globs of them.
// A relative root would resolve against whatever directory a sweep happens to run in, so it names
// nothing; like an unknown harness, an invalid entry is dropped rather than failing the load.
func validWorkspaceSpoolRoots(roots []string) []string {
	var out []string
	for _, root := range roots {
		root = strings.TrimSpace(root)
		if root == "" || !filepath.IsAbs(root) {
			continue
		}
		if _, err := filepath.Match(root, ""); err != nil {
			continue
		}
		out = append(out, root)
	}
	return out
}

func Save(cfg Config) (string, error) {
	NormalizeDestinations(&cfg)
	if err := ValidateDestinations(cfg.Destinations); err != nil {
		return "", err
	}
	if cfg.Deidentify != nil {
		if err := cfg.Deidentify.Validate(); err != nil {
			return "", fmt.Errorf("deidentify: %w", err)
		}
	}
	path := ConfigPath(cfg.UserMode)
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return "", err
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return "", err
	}
	// The forward's header values live in their own root-only file, so a forward alone leaves
	// config.json readable to the accounts that look up the system log through it.
	if err := saveOTLPForwardSecrets(cfg); err != nil {
		return "", err
	}
	if hasSecretConfigFields(cfg) {
		if err := writeSecretFile(cfg.UserMode, path, data); err != nil {
			return "", err
		}
	} else if err := atomicfile.Write(path, data, 0644); err != nil {
		return "", err
	}
	// Publish the non-secret deidentify.json sidecar so unprivileged writers (hooks, CLI, share)
	// can read de-identification settings even when config.json is root-only, and share one
	// per-install local placeholder key across processes.
	if err := syncDeidentifySidecar(path, cfg.Deidentify, cfg.UserMode); err != nil {
		return "", fmt.Errorf("sync deidentify sidecar: %w", err)
	}
	// The dashboard switch has to reach accounts that cannot read a root-only config.json.
	if !cfg.UserMode {
		if err := syncDashboardMarker(path, cfg.DashboardMode() == DashboardDisabled); err != nil {
			return "", fmt.Errorf("record the dashboard switch: %w", err)
		}
	}
	return path, nil
}

func NormalizeDestinations(cfg *Config) {
	if cfg == nil || cfg.Destinations == nil {
		return
	}
	if splunk := cfg.Destinations.SplunkHEC; splunk != nil {
		if splunk.Endpoint != "" || splunk.Token != "" {
			splunk.Enabled = true
		}
		if splunk.Enabled {
			if splunk.Source == "" {
				splunk.Source = DefaultSplunkSource
			}
			if splunk.Sourcetype == "" {
				splunk.Sourcetype = DefaultSplunkSourcetype
			}
		}
	}
	if forward := cfg.Destinations.OTLPForward; forward != nil {
		forward.Endpoint = strings.TrimSpace(forward.Endpoint)
		forward.Protocol = strings.ToLower(strings.TrimSpace(forward.Protocol))
		switch forward.Protocol {
		case "http", "http/protobuf", "otlphttp":
			forward.Protocol = OTLPForwardProtocolHTTP
		}
		if forward.Endpoint != "" {
			forward.Enabled = true
		}
		if forward.Enabled && forward.Protocol == "" {
			forward.Protocol = OTLPForwardProtocolGRPC
		}
		if forward.Enabled && len(forward.Harnesses) == 0 {
			forward.Harnesses = append([]string(nil), DefaultOTLPForwardHarnesses...)
		}
		forward.Content = strings.ToLower(strings.TrimSpace(forward.Content))
		if forward.Content == OTLPForwardContentFull {
			forward.Content = ""
		}
		if forward.Headers != nil {
			forward.HeaderNames = forward.HeaderNames[:0:0]
			for name := range forward.Headers {
				forward.HeaderNames = append(forward.HeaderNames, name)
			}
			sort.Strings(forward.HeaderNames)
		}
	}
	if falcon := cfg.Destinations.FalconHEC; falcon != nil {
		if falcon.Endpoint != "" || falcon.Token != "" {
			falcon.Enabled = true
		}
		if falcon.Enabled {
			if falcon.Source == "" {
				falcon.Source = DefaultFalconSource
			}
			if falcon.Sourcetype == "" {
				falcon.Sourcetype = DefaultFalconSourcetype
			}
		}
	}
}

func ValidateDestinations(destinations *Destinations) error {
	if destinations == nil {
		return nil
	}
	if forward := destinations.OTLPForward; forward != nil {
		configured := forward.Enabled ||
			forward.Endpoint != "" ||
			len(forward.Headers) > 0 ||
			forward.Insecure ||
			forward.InsecureSkipVerify ||
			forward.CAFile != ""
		if configured {
			if strings.TrimSpace(forward.Endpoint) == "" {
				return fmt.Errorf("OTLP forward endpoint is required when OTLP forwarding is configured")
			}
			switch forward.Protocol {
			case "", OTLPForwardProtocolGRPC, OTLPForwardProtocolHTTP:
			default:
				return fmt.Errorf("unsupported OTLP forward protocol %q: use %q or %q", forward.Protocol, OTLPForwardProtocolGRPC, OTLPForwardProtocolHTTP)
			}
			if forward.Protocol == OTLPForwardProtocolHTTP && !strings.HasPrefix(forward.Endpoint, "https://") && !strings.HasPrefix(forward.Endpoint, "http://") {
				return fmt.Errorf("OTLP forward endpoint %q must be an http:// or https:// URL for the %s protocol", forward.Endpoint, OTLPForwardProtocolHTTP)
			}
			if _, err := ParseOTLPForwardContent(forward.Content); err != nil {
				return fmt.Errorf("OTLP forward content: %w", err)
			}
			for name, value := range forward.Headers {
				if strings.TrimSpace(name) == "" || strings.ContainsAny(name, ":\r\n") {
					return fmt.Errorf("invalid OTLP forward header name %q", name)
				}
				if strings.ContainsAny(value, "\r\n") {
					return fmt.Errorf("OTLP forward header %q has a line break in its value", name)
				}
			}
		}
	}
	if destinations.SplunkHEC != nil {
		splunk := destinations.SplunkHEC
		configured := splunk.Enabled ||
			splunk.Endpoint != "" ||
			splunk.Token != "" ||
			splunk.Index != "" ||
			splunk.Source != "" ||
			splunk.Sourcetype != "" ||
			splunk.InsecureSkipVerify ||
			splunk.CAFile != ""
		if configured {
			if splunk.Endpoint == "" {
				return fmt.Errorf("splunk HEC endpoint is required when Splunk forwarding is configured")
			}
			if splunk.Token == "" {
				return fmt.Errorf("splunk HEC token is required when Splunk forwarding is configured")
			}
		}
	}
	if destinations.FalconHEC != nil {
		falcon := destinations.FalconHEC
		configured := falcon.Enabled ||
			falcon.Endpoint != "" ||
			falcon.Token != "" ||
			falcon.Index != "" ||
			falcon.Source != "" ||
			falcon.Sourcetype != "" ||
			falcon.InsecureSkipVerify ||
			falcon.CAFile != ""
		if configured {
			if falcon.Endpoint == "" {
				return fmt.Errorf("falcon HEC endpoint is required when Falcon forwarding is configured")
			}
			if falcon.Token == "" {
				return fmt.Errorf("falcon HEC token is required when Falcon forwarding is configured")
			}
		}
	}
	return nil
}

func HasSecretDestinations(cfg Config) bool {
	return cfg.Destinations != nil &&
		((cfg.Destinations.SplunkHEC != nil && cfg.Destinations.SplunkHEC.Token != "") ||
			(cfg.Destinations.FalconHEC != nil && cfg.Destinations.FalconHEC.Token != "") ||
			(cfg.Destinations.OTLPForward != nil && len(cfg.Destinations.OTLPForward.Headers) > 0))
}

// hasSecretConfigFields reports whether config.json itself holds a credential. The forward's
// header values are not in it (see OTLPForwardSecretsPath), so they do not count here; they do
// for the collector config, which renders them (HasSecretDestinations).
func hasSecretConfigFields(cfg Config) bool {
	return cfg.Destinations != nil &&
		((cfg.Destinations.SplunkHEC != nil && cfg.Destinations.SplunkHEC.Token != "") ||
			(cfg.Destinations.FalconHEC != nil && cfg.Destinations.FalconHEC.Token != ""))
}
