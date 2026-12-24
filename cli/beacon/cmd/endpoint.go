package cmd

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/spf13/cobra"

	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/dashboard"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/integrations/cowork"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/integrations/openclaw"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/integrations/vscode"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/sysacl"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/writer"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

var endpointOpts struct {
	userMode                  bool
	systemMode                bool
	logPath                   string
	harnesses                 string
	hookHarnesses             string
	userConfigHarnesses       string
	repairHookHarnesses       string
	configAccounts            []string
	outputDir                 string
	jsonOutput                bool
	grpcPort                  int
	httpPort                  int
	healthPort                int
	collectorPath             string
	includeRuntimeMetrics     bool
	includeCodexSpans         bool
	claudeCaptureModelContext bool
	claudeMetricsTemporality  string
	keepLogs                  bool
	keepConfig                bool
	noStart                   bool
	serviceKind               string
	dryRun                    bool
	onboardingReset           bool
	onboardingResend          bool
	connect                   bool
	email                     string
	noBackfill                bool
	sessionSync               bool
	noSessionSync             bool
	noBrowser                 bool
	fix                       bool
	allTargets                bool
	coworkHeaders             string
	coworkEndpoint            string
	coworkResourceAttributes  string
	coworkNgrok               bool
	coworkOpen                bool
	coworkSince               string
	openClawEndpoint          string
	openClawSince             string
	vscodeEndpoint            string
	vscodeSince               string
	vscodeWorkspace           string
	vscodeCaptureContent      bool
	elasticPackDir            string
	hookLevel                 string
	hooksOnlyLog              string
	codexHooks                string
	codexOTLPProtocol         string
	runtimeTelemetry          string
	runtimeTelemetryContent   string
	cliAccess                 string
	userHooks                 string
	logAccess                 string
	logReaders                []string
	dashboardSwitch           string
	contentRetention          string
	splunkHECEndpoint         string
	splunkHECToken            string
	splunkIndex               string
	splunkSource              string
	splunkSourcetype          string
	splunkInsecureSkipVerify  bool
	splunkCAFile              string
	falconHECEndpoint         string
	falconHECToken            string
	falconIndex               string
	falconSource              string
	falconSourcetype          string
	falconInsecureSkipVerify  bool
	falconCAFile              string
	otlpForwardEndpoint       string
	otlpForwardProtocol       string
	otlpForwardHeaders        []string
	otlpForwardHeadersFile    string
	otlpForwardHarnesses      string
	otlpForwardInsecure       bool
	otlpForwardSkipVerify     bool
	otlpForwardCAFile         string
	otlpForwardContent        string
	noOTLPForward             bool
	vectorConfig              string
	vectorBin                 string
	noVectorForwarder         bool
	dashboardAddr             string
	dashboardOpen             bool
	includeEventSummaries     bool
	includeRawEvents          bool
	writeInventoryEvent       bool
	inventoryMCP              bool
	inventorySkills           bool
	inventoryHooks            bool
	inventoryContents         bool
	inventoryHeartbeatForce   bool
	inventoryScheduled        bool
	inventoryHeartbeatConfig  string
	inventoryWorkingDir       string
	inventoryTrigger          string
	inventoryTriggerHarness   string
}

const claudeMetricsTemporalityUsage = "Metrics temporality Beacon asks Claude Code for: delta (the default) or cumulative, for a backend such as Prometheus or VictoriaMetrics; empty keeps the recorded setting"

const claudeCaptureModelContextUsage = "Record context Claude Code gives the model that no other event reports: the pages its WebFetch tool fetches and the MCP tool descriptions it shows the model. " +
	"Turns on Claude Code's API body logs; the collector keeps only that context and drops every body"

var endpointCmd = &cobra.Command{
	Use:   "endpoint",
	Short: "Manage the local Beacon endpoint agent",
	Long: `Manage the open-source Beacon endpoint agent for local AI runtime
discovery, telemetry collection, and Wazuh-compatible JSON logs.`,
}

var endpointDoctorCmd = &cobra.Command{
	Use:          "doctor",
	Short:        "Run local endpoint health checks",
	SilenceUsage: true,
	RunE:         runEndpointDoctor,
}

var endpointInventoryCmd = &cobra.Command{
	Use:          "inventory",
	Short:        "Show installed, configured, and observed endpoint inventory",
	SilenceUsage: true,
	RunE:         runEndpointInventory,
}

var endpointInventoryHeartbeatCmd = &cobra.Command{
	Use:          "heartbeat",
	Short:        "Write endpoint inventory heartbeat events",
	Hidden:       true,
	SilenceUsage: true,
	RunE:         runEndpointInventoryHeartbeat,
}

var endpointTestEventCmd = &cobra.Command{
	Use:          "test-event",
	Aliases:      []string{"validate-pipeline"},
	Short:        "Write a synthetic endpoint validation event",
	SilenceUsage: true,
	RunE:         runEndpointTestEvent,
}

var endpointBundleDiagnosticsCmd = &cobra.Command{
	Use:          "bundle-diagnostics",
	Short:        "Write a redacted local diagnostics bundle",
	SilenceUsage: true,
	RunE:         runEndpointBundleDiagnostics,
}

var endpointIntegrationsCmd = &cobra.Command{
	Use:   "integrations",
	Short: "Manage admin-configured endpoint integrations",
}

var endpointIntegrationsValidateCmd = &cobra.Command{
	Use:          "validate",
	Short:        "Validate admin-configured endpoint integrations",
	SilenceUsage: true,
	RunE:         runEndpointIntegrationsValidate,
}

var endpointConfigCmd = &cobra.Command{
	Use:   "config",
	Short: "Inspect and safely update endpoint configuration",
}

var endpointConfigShowCmd = &cobra.Command{
	Use:          "show",
	Short:        "Print endpoint configuration with secrets redacted",
	SilenceUsage: true,
	RunE:         runEndpointConfigShow,
}

var endpointConfigValidateCmd = &cobra.Command{
	Use:          "validate",
	Short:        "Validate endpoint configuration",
	SilenceUsage: true,
	RunE:         runEndpointConfigValidate,
}

var topLevelDoctorCmd = &cobra.Command{
	Use:          "doctor",
	Short:        "Alias for beacon endpoint doctor",
	SilenceUsage: true,
	RunE:         runEndpointDoctor,
}

var topLevelStatusCmd = &cobra.Command{
	Use:          "status",
	Short:        "Alias for beacon endpoint status",
	SilenceUsage: true,
	RunE:         runEndpointStatus,
}

var topLevelInventoryCmd = &cobra.Command{
	Use:          "inventory",
	Short:        "Alias for beacon endpoint inventory",
	SilenceUsage: true,
	RunE:         runEndpointInventory,
}

var endpointCoworkCmd = &cobra.Command{
	Use:   "claude-cowork",
	Short: "Manage Claude Cowork OpenTelemetry integration",
}

var endpointCoworkPrintConfigCmd = &cobra.Command{
	Use:   "print-config",
	Short: "Print Claude Cowork OTLP setup guidance",
	Run: func(cmd *cobra.Command, args []string) {
		cfg := loadOrDefaultConfig()
		endpoint := endpointOpts.coworkEndpoint
		if endpoint == "" {
			endpoint = fmt.Sprintf("http://127.0.0.1:%d", cfg.Collector.HTTPPort)
		}
		fmt.Print(cowork.PrintConfig(cowork.Config{
			Endpoint:           endpoint,
			Protocol:           "HTTP/protobuf",
			Headers:            endpointOpts.coworkHeaders,
			ResourceAttributes: endpointOpts.coworkResourceAttributes,
		}))
	},
}

var endpointCoworkSetupCmd = &cobra.Command{
	Use:          "setup",
	Short:        "Print or create Claude Cowork OTLP admin settings",
	SilenceUsage: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		return runEndpointCoworkSetup(cmd.Context())
	},
}

var endpointCoworkStatusCmd = &cobra.Command{
	Use:   "status",
	Short: "Show Claude Cowork endpoint integration status",
	Run: func(cmd *cobra.Command, args []string) {
		cfg := loadOrDefaultConfig()
		status := cowork.GetStatus(cfg.LogPath)
		if endpointOpts.jsonOutput {
			_ = json.NewEncoder(os.Stdout).Encode(status)
			return
		}
		fmt.Printf("%s: detected=%t observed=%t", status.DisplayName, status.Detected, status.LastEventObserved)
		if status.LastEventObservedAt != "" {
			fmt.Printf(" last=%s", status.LastEventObservedAt)
		}
		fmt.Println()
		fmt.Println(status.Message)
	},
}

var endpointCoworkValidateCmd = &cobra.Command{
	Use:          "validate",
	Short:        "Validate whether Claude Cowork events are arriving",
	SilenceUsage: true,
	RunE:         func(cmd *cobra.Command, args []string) error { return runEndpointCoworkValidate() },
}

var endpointOpenClawCmd = &cobra.Command{
	Use:   "openclaw",
	Short: "Manage OpenClaw Gateway OpenTelemetry integration",
}

var endpointOpenClawPrintConfigCmd = &cobra.Command{
	Use:   "print-config",
	Short: "Print OpenClaw Gateway OTLP setup guidance",
	Run: func(cmd *cobra.Command, args []string) {
		cfg := loadOrDefaultConfig()
		endpoint := endpointOpts.openClawEndpoint
		if endpoint == "" {
			endpoint = fmt.Sprintf("http://127.0.0.1:%d", cfg.Collector.HTTPPort)
		}
		fmt.Print(openclaw.PrintConfig(openclaw.Config{
			Endpoint:    endpoint,
			Protocol:    "http/protobuf",
			ServiceName: "openclaw-gateway",
		}))
	},
}

var endpointOpenClawStatusCmd = &cobra.Command{
	Use:   "status",
	Short: "Show OpenClaw Gateway endpoint integration status",
	Run: func(cmd *cobra.Command, args []string) {
		cfg := loadOrDefaultConfig()
		status := openclaw.GetStatus(cfg.LogPath)
		if endpointOpts.jsonOutput {
			_ = json.NewEncoder(os.Stdout).Encode(status)
			return
		}
		fmt.Printf("%s: observed=%t", status.DisplayName, status.LastEventObserved)
		if status.LastEventObservedAt != "" {
			fmt.Printf(" last=%s", status.LastEventObservedAt)
		}
		fmt.Println()
		fmt.Println(status.Message)
	},
}

var endpointOpenClawValidateCmd = &cobra.Command{
	Use:          "validate",
	Short:        "Validate whether OpenClaw OTLP-derived events are arriving",
	SilenceUsage: true,
	RunE:         func(cmd *cobra.Command, args []string) error { return runEndpointOpenClawValidate() },
}

var endpointVSCodeCmd = &cobra.Command{
	Use:   "vscode",
	Short: "Manage VS Code Copilot OpenTelemetry integration",
}

var endpointVSCodePrintConfigCmd = &cobra.Command{
	Use:   "print-config",
	Short: "Print VS Code Copilot OpenTelemetry setup guidance",
	Run: func(cmd *cobra.Command, args []string) {
		cfg := loadOrDefaultConfig()
		endpoint := endpointOpts.vscodeEndpoint
		if endpoint == "" {
			endpoint = fmt.Sprintf("http://127.0.0.1:%d", cfg.Collector.HTTPPort)
		}
		fmt.Print(vscode.PrintConfig(vscode.Config{
			Endpoint:       endpoint,
			CaptureContent: endpointOpts.vscodeCaptureContent,
			WorkspacePath:  endpointOpts.vscodeWorkspace,
		}))
	},
}

var endpointVSCodeSetupCmd = &cobra.Command{
	Use:          "setup",
	Short:        "Configure VS Code Copilot OpenTelemetry for local Beacon collection",
	SilenceUsage: true,
	RunE:         func(cmd *cobra.Command, args []string) error { return runEndpointVSCodeSetup() },
}

var endpointVSCodeStatusCmd = &cobra.Command{
	Use:   "status",
	Short: "Show VS Code endpoint integration status",
	Run: func(cmd *cobra.Command, args []string) {
		cfg := loadOrDefaultConfig()
		endpoint := endpointOpts.vscodeEndpoint
		if endpoint == "" {
			endpoint = fmt.Sprintf("http://127.0.0.1:%d", cfg.Collector.HTTPPort)
		}
		status := vscode.GetStatusForConfig(cfg.LogPath, endpoint, vscode.Config{
			WorkspacePath: endpointOpts.vscodeWorkspace,
		})
		if endpointOpts.jsonOutput {
			_ = json.NewEncoder(os.Stdout).Encode(status)
			return
		}
		fmt.Printf("%s: detected=%t telemetry=%s", status.DisplayName, status.Detected, status.TelemetryStatus)
		if status.LastEventObservedAt != "" {
			fmt.Printf(" last=%s", status.LastEventObservedAt)
		}
		fmt.Println()
		fmt.Println(status.Message)
	},
}

var endpointVSCodeValidateCmd = &cobra.Command{
	Use:          "validate",
	Short:        "Validate whether VS Code events are arriving",
	SilenceUsage: true,
	RunE:         func(cmd *cobra.Command, args []string) error { return runEndpointVSCodeValidate() },
}

func init() {
	rootCmd.AddCommand(endpointCmd)
	rootCmd.AddCommand(topLevelDoctorCmd)
	rootCmd.AddCommand(topLevelStatusCmd)
	rootCmd.AddCommand(topLevelInventoryCmd)
	rootCmd.AddCommand(topLevelTracesCmd)

	endpointCmd.AddCommand(endpointInstallCmd)
	endpointCmd.AddCommand(endpointStatusCmd)
	endpointCmd.AddCommand(endpointDoctorCmd)
	endpointCmd.AddCommand(endpointInventoryCmd)
	endpointCmd.AddCommand(endpointDiscoverCmd)
	endpointCmd.AddCommand(endpointTestEventCmd)
	endpointCmd.AddCommand(endpointBundleDiagnosticsCmd)
	endpointCmd.AddCommand(endpointUninstallCmd)
	endpointCmd.AddCommand(endpointRepairCmd)
	endpointCmd.AddCommand(endpointDashboardCmd)
	endpointCmd.AddCommand(endpointOnboardingCmd)
	endpointCmd.AddCommand(endpointTracesCmd)
	endpointCmd.AddCommand(newEndpointProxyCommand())
	endpointCmd.AddCommand(newEndpointVectorCommand())
	for _, c := range buildDestinationCommands() {
		endpointCmd.AddCommand(c)
	}
	endpointCmd.AddCommand(endpointIntegrationsCmd)
	endpointCmd.AddCommand(endpointHooksCmd)
	endpointCmd.AddCommand(endpointUserConfigCmd)
	endpointCmd.AddCommand(endpointConfigCmd)
	endpointInventoryCmd.AddCommand(endpointInventoryHeartbeatCmd)
	endpointInventoryCmd.AddCommand(endpointInventoryInstallDaemonCmd)
	endpointConfigCmd.AddCommand(endpointConfigShowCmd)
	endpointConfigCmd.AddCommand(endpointConfigValidateCmd)
	endpointIntegrationsCmd.AddCommand(endpointIntegrationsValidateCmd)
	endpointIntegrationsCmd.AddCommand(endpointCoworkCmd)
	endpointIntegrationsCmd.AddCommand(endpointOpenClawCmd)
	endpointIntegrationsCmd.AddCommand(endpointVSCodeCmd)
	endpointHooksCmd.AddCommand(endpointHooksInstallCmd)
	endpointHooksCmd.AddCommand(endpointHooksUninstallCmd)
	endpointHooksCmd.AddCommand(endpointHooksStatusCmd)
	endpointHooksCmd.AddCommand(endpointHooksRepairInstalledCmd)
	endpointUserConfigCmd.AddCommand(endpointUserConfigRepairInstalledCmd)
	endpointUserConfigCmd.AddCommand(endpointUserConfigApplyNativeCmd)
	endpointUserConfigCmd.AddCommand(endpointUserConfigApplyAutoCmd)
	endpointTracesCmd.AddCommand(endpointTracesStatusCmd)
	endpointTracesCmd.AddCommand(endpointTracesReindexCmd)
	endpointTracesCmd.AddCommand(endpointTracesListCmd)
	endpointTracesCmd.AddCommand(endpointTracesSearchCmd)
	endpointTracesCmd.AddCommand(endpointTracesShowCmd)
	endpointTracesCmd.AddCommand(endpointTracesDiffCmd)
	endpointTracesCmd.AddCommand(endpointTracesResetCmd)
	endpointCoworkCmd.AddCommand(endpointCoworkPrintConfigCmd)
	endpointCoworkCmd.AddCommand(endpointCoworkSetupCmd)
	endpointCoworkCmd.AddCommand(endpointCoworkStatusCmd)
	endpointCoworkCmd.AddCommand(endpointCoworkValidateCmd)
	endpointOpenClawCmd.AddCommand(endpointOpenClawPrintConfigCmd)
	endpointOpenClawCmd.AddCommand(endpointOpenClawStatusCmd)
	endpointOpenClawCmd.AddCommand(endpointOpenClawValidateCmd)
	endpointVSCodeCmd.AddCommand(endpointVSCodePrintConfigCmd)
	endpointVSCodeCmd.AddCommand(endpointVSCodeSetupCmd)
	endpointVSCodeCmd.AddCommand(endpointVSCodeStatusCmd)
	endpointVSCodeCmd.AddCommand(endpointVSCodeValidateCmd)

	for _, c := range []*cobra.Command{endpointInstallCmd, endpointStatusCmd, endpointDoctorCmd, endpointInventoryCmd, endpointInventoryHeartbeatCmd, endpointInventoryInstallDaemonCmd, endpointDiscoverCmd, endpointTestEventCmd, endpointBundleDiagnosticsCmd, endpointUninstallCmd, endpointRepairCmd, endpointConfigShowCmd, endpointConfigValidateCmd, endpointIntegrationsValidateCmd, endpointUserConfigRepairInstalledCmd, endpointTracesStatusCmd, endpointTracesReindexCmd, endpointTracesListCmd, endpointTracesSearchCmd, endpointTracesShowCmd, endpointTracesDiffCmd, endpointTracesResetCmd, topLevelDoctorCmd, topLevelStatusCmd, topLevelInventoryCmd} {
		c.Flags().BoolVar(&endpointOpts.userMode, "user", true, "Use per-user endpoint paths")
		c.Flags().BoolVar(&endpointOpts.systemMode, "system", false, "Use system endpoint paths and the system collector service")
		c.Flags().StringVar(&endpointOpts.logPath, "log-path", "", "Runtime JSONL log path")
	}
	topLevelTracesCmd.Flags().BoolVar(&endpointOpts.userMode, "user", true, "Use per-user endpoint paths")
	topLevelTracesCmd.Flags().BoolVar(&endpointOpts.systemMode, "system", false, "Use system endpoint paths and the system collector service")
	topLevelTracesCmd.Flags().StringVar(&endpointOpts.logPath, "log-path", "", "Runtime JSONL log path")

	endpointInstallCmd.Flags().StringVar(&endpointOpts.harnesses, "harness", endpointHarnessAuto, "Harnesses to configure: auto (detected runtimes), all, or a comma-separated list")
	endpointInstallCmd.Flags().IntVar(&endpointOpts.grpcPort, "otlp-grpc-port", endpointconfig.DefaultGRPCPort, "Local OTLP gRPC port")
	endpointInstallCmd.Flags().IntVar(&endpointOpts.httpPort, "otlp-http-port", endpointconfig.DefaultHTTPPort, "Local OTLP HTTP port")
	endpointInstallCmd.Flags().IntVar(&endpointOpts.healthPort, "health-port", 0, "Local collector health-check port; 0 derives it from --otlp-http-port (13133 with the default ports)")
	endpointInstallCmd.Flags().StringVar(&endpointOpts.collectorPath, "collector", "", "Path to a beacon-otelcol binary")
	endpointInstallCmd.Flags().BoolVar(&endpointOpts.includeRuntimeMetrics, "include-runtime-metrics", false, "Include generic process/runtime OTLP metrics and harness operational metrics (OpenClaw, Copilot CLI) in the runtime JSONL log")
	endpointInstallCmd.Flags().BoolVar(&endpointOpts.includeCodexSpans, "include-codex-spans", false, "Include high-volume Codex OTLP spans for troubleshooting")
	endpointInstallCmd.Flags().BoolVar(&endpointOpts.claudeCaptureModelContext, "claude-capture-model-context", false, claudeCaptureModelContextUsage)
	endpointInstallCmd.Flags().StringVar(&endpointOpts.claudeMetricsTemporality, "claude-metrics-temporality", "", claudeMetricsTemporalityUsage)
	endpointInstallCmd.Flags().BoolVar(&endpointOpts.noStart, "no-start", false, "Write files without starting the collector service")
	endpointInstallCmd.Flags().BoolVar(&endpointOpts.noBrowser, "no-browser", false, "During interactive setup, print the sign-in and dashboard URLs instead of opening a browser")
	endpointInstallCmd.Flags().StringVar(&endpointOpts.serviceKind, "service", "", "Service manager to use: auto (default), launchd, systemd, or none for a supervised collector process")
	endpointInstallCmd.Flags().BoolVar(&endpointOpts.dryRun, "dry-run", false, "Print planned actions without changing endpoint files or services")
	endpointInstallCmd.Flags().BoolVar(&endpointOpts.noBackfill, "no-backfill", false, "Skip reading the last 30 days of agent sessions from their local session stores into the runtime log (also "+endpointBackfillEnv+"=0)")
	endpointInstallCmd.Flags().StringVar(&endpointOpts.email, "email", "", "Your email, so Beacon knows who installed it when you do not sign in (also "+installEmailEnv+"); never sent with your agent telemetry")
	endpointInstallCmd.Flags().BoolVar(&endpointOpts.connect, "connect", false, "After installing, attempt to connect this endpoint to Beacon Cloud (user mode uses the signed-in account; system mode opens browser approval)")
	endpointInstallCmd.Flags().StringVar(&connectOpts.metadataHash, "metadata-hash", "", metadataHashUsage+"; applies when this install connects")
	endpointOnboardingCmd.Flags().BoolVar(&endpointOpts.onboardingReset, "reset", false, "Clear the onboarding record so the question is asked again")
	endpointOnboardingCmd.Flags().BoolVar(&endpointOpts.onboardingResend, "resend", false, "Retry a signup that could not be delivered")
	endpointOnboardingCmd.Flags().BoolVar(&endpointOpts.jsonOutput, "json", false, "Print the onboarding record as JSON")
	endpointOnboardingCmd.Flags().BoolVar(&endpointOpts.userMode, "user", true, "Use per-user endpoint paths")
	endpointOnboardingCmd.Flags().BoolVar(&endpointOpts.systemMode, "system", false, "Use system endpoint paths and the system collector service")
	endpointInstallCmd.Flags().StringVar(&endpointOpts.contentRetention, "content-retention", "", "Deprecated no-op; Beacon always captures full content subject to redaction and size limits")
	_ = endpointInstallCmd.Flags().MarkHidden("content-retention")
	_ = endpointInstallCmd.Flags().MarkDeprecated("content-retention", "Beacon now always captures full content; this flag is ignored")
	endpointInstallCmd.Flags().StringVar(&endpointOpts.logAccess, "log-access", "", logAccessUsage)
	endpointInstallCmd.Flags().StringSliceVar(&endpointOpts.logReaders, "log-readers", nil, logReadersUsage)
	registerDashboardSwitchFlag(endpointInstallCmd)
	registerCodexHooksFlag(endpointInstallCmd)
	registerCodexOTLPProtocolFlag(endpointInstallCmd)
	registerRuntimeTelemetryFlag(endpointInstallCmd)
	registerCLIAccessFlag(endpointInstallCmd)
	registerUserHooksFlag(endpointInstallCmd)
	registerSplunkFlags(endpointInstallCmd)
	registerFalconFlags(endpointInstallCmd)
	registerOTLPForwardFlags(endpointInstallCmd)
	registerVectorForwarderFlags(endpointInstallCmd)
	registerSessionSyncFlags(endpointInstallCmd)
	endpointRepairCmd.Flags().StringVar(&endpointOpts.harnesses, "harness", endpointHarnessAuto, "Harnesses to configure: auto (detected runtimes), all, or a comma-separated list")
	endpointRepairCmd.Flags().IntVar(&endpointOpts.grpcPort, "otlp-grpc-port", endpointconfig.DefaultGRPCPort, "Local OTLP gRPC port")
	endpointRepairCmd.Flags().IntVar(&endpointOpts.httpPort, "otlp-http-port", endpointconfig.DefaultHTTPPort, "Local OTLP HTTP port")
	endpointRepairCmd.Flags().IntVar(&endpointOpts.healthPort, "health-port", 0, "Local collector health-check port; 0 derives it from --otlp-http-port (13133 with the default ports)")
	endpointRepairCmd.Flags().StringVar(&endpointOpts.collectorPath, "collector", "", "Path to a beacon-otelcol binary")
	endpointRepairCmd.Flags().BoolVar(&endpointOpts.includeRuntimeMetrics, "include-runtime-metrics", false, "Include generic process/runtime OTLP metrics and harness operational metrics (OpenClaw, Copilot CLI) in the runtime JSONL log")
	endpointRepairCmd.Flags().BoolVar(&endpointOpts.includeCodexSpans, "include-codex-spans", false, "Include high-volume Codex OTLP spans for troubleshooting")
	endpointRepairCmd.Flags().BoolVar(&endpointOpts.claudeCaptureModelContext, "claude-capture-model-context", false, claudeCaptureModelContextUsage)
	endpointRepairCmd.Flags().StringVar(&endpointOpts.claudeMetricsTemporality, "claude-metrics-temporality", "", claudeMetricsTemporalityUsage)
	endpointRepairCmd.Flags().BoolVar(&endpointOpts.noStart, "no-start", false, "Write files without starting the collector service")
	endpointRepairCmd.Flags().StringVar(&endpointOpts.serviceKind, "service", "", "Service manager to use: auto (default), launchd, systemd, or none for a supervised collector process")
	endpointRepairCmd.Flags().BoolVar(&endpointOpts.dryRun, "dry-run", false, "Print planned actions without changing endpoint files or services")
	endpointRepairCmd.Flags().StringVar(&endpointOpts.contentRetention, "content-retention", "", "Deprecated no-op; Beacon always captures full content subject to redaction and size limits")
	_ = endpointRepairCmd.Flags().MarkHidden("content-retention")
	_ = endpointRepairCmd.Flags().MarkDeprecated("content-retention", "Beacon now always captures full content; this flag is ignored")
	endpointRepairCmd.Flags().StringVar(&endpointOpts.logAccess, "log-access", "", logAccessUsage)
	endpointRepairCmd.Flags().StringSliceVar(&endpointOpts.logReaders, "log-readers", nil, logReadersUsage)
	registerDashboardSwitchFlag(endpointRepairCmd)
	registerCodexHooksFlag(endpointRepairCmd)
	registerCodexOTLPProtocolFlag(endpointRepairCmd)
	registerRuntimeTelemetryFlag(endpointRepairCmd)
	registerCLIAccessFlag(endpointRepairCmd)
	registerUserHooksFlag(endpointRepairCmd)
	registerSplunkFlags(endpointRepairCmd)
	registerFalconFlags(endpointRepairCmd)
	registerOTLPForwardFlags(endpointRepairCmd)
	registerVectorForwarderFlags(endpointRepairCmd)
	registerSessionSyncFlags(endpointRepairCmd)
	endpointDashboardCmd.Flags().BoolVar(&endpointOpts.userMode, "user", true, "Use per-user endpoint paths")
	endpointDashboardCmd.Flags().BoolVar(&endpointOpts.systemMode, "system", false, "Use system endpoint paths and the system collector service")
	endpointDashboardCmd.Flags().StringVar(&endpointOpts.logPath, "log-path", "", "Runtime JSONL log path")
	endpointDashboardCmd.Flags().StringVar(&endpointOpts.dashboardAddr, "addr", dashboard.DefaultAddr, "Local dashboard listen address")
	endpointDashboardCmd.Flags().BoolVar(&endpointOpts.dashboardOpen, "open", false, "Open the dashboard in a browser")

	for _, c := range []*cobra.Command{endpointTracesStatusCmd, endpointTracesReindexCmd, endpointTracesListCmd, endpointTracesSearchCmd, endpointTracesShowCmd, endpointTracesDiffCmd} {
		c.Flags().BoolVar(&endpointOpts.jsonOutput, "json", false, "Print machine-readable JSON")
	}
	for _, c := range []*cobra.Command{endpointTracesListCmd, endpointTracesSearchCmd, endpointTracesShowCmd} {
		c.Flags().IntVar(&endpointTraceOpts.limit, "limit", 100, "Limit returned traces or events")
		c.Flags().StringVar(&endpointTraceOpts.eventTypes, "event-type", "", "Filter trace events by comma-separated type")
	}
	for _, c := range []*cobra.Command{endpointTracesListCmd, endpointTracesSearchCmd} {
		c.Flags().StringVar(&endpointTraceOpts.harness, "harness", "", "Filter events by harness (runtime log only)")
		c.Flags().StringVar(&endpointTraceOpts.repository, "repository", "", "Filter events by repository substring (runtime log only)")
		c.Flags().StringVar(&endpointTraceOpts.since, "since", "", "Filter events at or after an RFC3339 time (runtime log only)")
		c.Flags().StringVar(&endpointTraceOpts.until, "until", "", "Filter events at or before an RFC3339 time (runtime log only)")
	}
	endpointTracesReindexCmd.Flags().IntVar(&endpointTraceHistoryOpts.retentionDays, "retention-days", 0, "Keep traces whose last event is newer than this many days (default 90; kept once set)")
	endpointTracesReindexCmd.Flags().Int64Var(&endpointTraceHistoryOpts.maxSizeMB, "max-size-mb", 0, "Drop the oldest traces once the history reaches this size (default 1024; kept once set)")
	endpointTracesReindexCmd.Flags().BoolVar(&endpointTraceHistoryOpts.rebuild, "rebuild", false, "Recompute search text and summaries from the stored events")
	endpointTracesResetCmd.Flags().BoolVar(&endpointTraceHistoryOpts.yes, "yes", false, "Delete without asking")
	endpointTracesListCmd.Flags().StringVarP(&endpointTraceOpts.query, "query", "q", "", "Filter traces by text")
	endpointTracesListCmd.Flags().IntVar(&endpointTraceOpts.page, "page", 1, "Page number for trace listing")
	endpointTracesListCmd.Flags().StringVar(&endpointTraceOpts.state, "state", "", "Filter by sharing state: local_only, shared (including stale) or stale")
	endpointTracesListCmd.Flags().StringVar(&endpointTraceOpts.visibility, "visibility", "", "Filter by sharing visibility")
	endpointTracesSearchCmd.Flags().StringVar(&endpointTraceOpts.resultLevel, "result-level", "trace", "Return trace or event results")
	endpointTracesShowCmd.Flags().IntVar(&endpointTraceOpts.offset, "offset", 1, "Start at this position in the filtered events")
	endpointTracesShowCmd.Flags().IntVar(&endpointTraceOpts.aroundEvent, "around-event", 0, "Center output on this event number")
	endpointTracesShowCmd.Flags().IntVar(&endpointTraceOpts.before, "before", 3, "Events before --around-event")
	endpointTracesShowCmd.Flags().IntVar(&endpointTraceOpts.after, "after", 3, "Events after --around-event")

	endpointDiscoverCmd.Flags().BoolVar(&endpointOpts.jsonOutput, "json", false, "Print discovery as JSON")
	endpointDiscoverCmd.Flags().BoolVar(&endpointOpts.allTargets, "all", false, "Discover all supported runtime targets")
	endpointStatusCmd.Flags().BoolVar(&endpointOpts.jsonOutput, "json", false, "Print status as JSON")
	endpointDoctorCmd.Flags().BoolVar(&endpointOpts.jsonOutput, "json", false, "Print doctor results as JSON")
	endpointDoctorCmd.Flags().BoolVar(&endpointOpts.fix, "fix", false, "Apply safe endpoint doctor remediations")
	endpointInventoryCmd.Flags().BoolVar(&endpointOpts.jsonOutput, "json", false, "Print inventory as JSON")
	endpointInventoryCmd.Flags().BoolVar(&endpointOpts.allTargets, "all", false, "Include all supported targets")
	endpointInventoryCmd.Flags().BoolVar(&endpointOpts.inventoryMCP, "mcp", false, "Show only MCP server inventory and source configs")
	endpointInventoryCmd.Flags().BoolVar(&endpointOpts.inventorySkills, "skills", false, "Show only local agent skill inventory")
	endpointInventoryCmd.Flags().BoolVar(&endpointOpts.inventoryHooks, "hooks", false, "Show only hook integration and hook config inventory")
	endpointInventoryCmd.Flags().BoolVar(&endpointOpts.inventoryContents, "contents", false, "Include redacted, size-limited config/hook/skill file contents and full MCP server definitions")
	endpointInventoryCmd.Flags().BoolVar(&endpointOpts.writeInventoryEvent, "write-event", false, "Append inventory events to the endpoint runtime log")
	endpointInventoryHeartbeatCmd.Flags().BoolVar(&endpointOpts.inventoryHeartbeatForce, "force", false, "Write the heartbeat even when inventory_heartbeat.enabled is false")
	endpointInventoryHeartbeatCmd.Flags().BoolVar(&endpointOpts.inventoryScheduled, "scheduled", false, "Internal: run as the scheduled inventory job")
	endpointInventoryHeartbeatCmd.Flags().StringVar(&endpointOpts.inventoryHeartbeatConfig, "config", "", "Endpoint config path")
	// Hooks installed by older Beacon versions still invoke this command with these three flags on
	// every session start and prompt. They must keep parsing, and --trigger hook must stay a no-op,
	// or every prompt on an un-repaired machine would error or write a heartbeat.
	endpointInventoryHeartbeatCmd.Flags().StringVar(&endpointOpts.inventoryWorkingDir, "working-dir", "", "Ignored; kept for hook commands written by older versions")
	endpointInventoryHeartbeatCmd.Flags().StringVar(&endpointOpts.inventoryTrigger, "trigger", "", "Ignored; kept for hook commands written by older versions")
	endpointInventoryHeartbeatCmd.Flags().StringVar(&endpointOpts.inventoryTriggerHarness, "trigger-harness", "", "Ignored; kept for hook commands written by older versions")
	_ = endpointInventoryHeartbeatCmd.Flags().MarkHidden("scheduled")
	addJobEnvFlag(endpointInventoryHeartbeatCmd)
	_ = endpointInventoryHeartbeatCmd.Flags().MarkHidden("working-dir")
	_ = endpointInventoryHeartbeatCmd.Flags().MarkHidden("trigger")
	_ = endpointInventoryHeartbeatCmd.Flags().MarkHidden("trigger-harness")
	endpointInventoryHeartbeatCmd.Flags().BoolVar(&endpointOpts.jsonOutput, "json", false, "Print heartbeat result as JSON")
	topLevelDoctorCmd.Flags().BoolVar(&endpointOpts.jsonOutput, "json", false, "Print doctor results as JSON")
	topLevelDoctorCmd.Flags().BoolVar(&endpointOpts.fix, "fix", false, "Apply safe endpoint doctor remediations")
	topLevelStatusCmd.Flags().BoolVar(&endpointOpts.jsonOutput, "json", false, "Print status as JSON")
	topLevelInventoryCmd.Flags().BoolVar(&endpointOpts.jsonOutput, "json", false, "Print inventory as JSON")
	topLevelInventoryCmd.Flags().BoolVar(&endpointOpts.allTargets, "all", false, "Include all supported targets")
	topLevelInventoryCmd.Flags().BoolVar(&endpointOpts.inventoryMCP, "mcp", false, "Show only MCP server inventory and source configs")
	topLevelInventoryCmd.Flags().BoolVar(&endpointOpts.inventorySkills, "skills", false, "Show only local agent skill inventory")
	topLevelInventoryCmd.Flags().BoolVar(&endpointOpts.inventoryHooks, "hooks", false, "Show only hook integration and hook config inventory")
	topLevelInventoryCmd.Flags().BoolVar(&endpointOpts.inventoryContents, "contents", false, "Include redacted, size-limited config/hook/skill file contents and full MCP server definitions")
	topLevelInventoryCmd.Flags().BoolVar(&endpointOpts.writeInventoryEvent, "write-event", false, "Append inventory events to the endpoint runtime log")
	endpointTestEventCmd.Flags().BoolVar(&endpointOpts.jsonOutput, "json", false, "Print validation stages as JSON")
	endpointBundleDiagnosticsCmd.Flags().StringVar(&endpointOpts.outputDir, "output", "", "Output directory for diagnostics bundle")
	endpointBundleDiagnosticsCmd.Flags().BoolVar(&endpointOpts.includeEventSummaries, "include-event-summaries", false, "Include redacted event summaries")
	endpointBundleDiagnosticsCmd.Flags().BoolVar(&endpointOpts.includeRawEvents, "include-raw-events", false, "Include raw runtime JSONL events")
	endpointIntegrationsValidateCmd.Flags().BoolVar(&endpointOpts.allTargets, "all", false, "Validate all supported admin integrations")
	endpointIntegrationsValidateCmd.Flags().BoolVar(&endpointOpts.jsonOutput, "json", false, "Print validation as JSON")
	for _, c := range []*cobra.Command{endpointCoworkPrintConfigCmd, endpointCoworkSetupCmd, endpointCoworkStatusCmd, endpointCoworkValidateCmd} {
		c.Flags().BoolVar(&endpointOpts.userMode, "user", true, "Use per-user endpoint paths")
		c.Flags().BoolVar(&endpointOpts.systemMode, "system", false, "Use system endpoint paths and the system collector service")
		c.Flags().StringVar(&endpointOpts.logPath, "log-path", "", "Runtime JSONL log path")
	}
	endpointCoworkPrintConfigCmd.Flags().StringVar(&endpointOpts.coworkHeaders, "headers", "", "Optional OTLP headers to show in setup guidance")
	endpointCoworkPrintConfigCmd.Flags().StringVar(&endpointOpts.coworkEndpoint, "endpoint", "", "Public OTLP HTTPS endpoint to show in setup guidance")
	endpointCoworkPrintConfigCmd.Flags().StringVar(&endpointOpts.coworkResourceAttributes, "resource-attributes", "", "Optional Claude Cowork resource attributes")
	endpointCoworkSetupCmd.Flags().StringVar(&endpointOpts.coworkEndpoint, "endpoint", "", "Public OTLP HTTPS endpoint reachable by Claude Cowork")
	endpointCoworkSetupCmd.Flags().StringVar(&endpointOpts.coworkHeaders, "headers", "", "Optional OTLP headers for the Claude admin settings")
	endpointCoworkSetupCmd.Flags().StringVar(&endpointOpts.coworkResourceAttributes, "resource-attributes", "", "Optional Claude Cowork resource attributes")
	endpointCoworkSetupCmd.Flags().BoolVar(&endpointOpts.coworkNgrok, "ngrok", false, "Create a temporary authenticated ngrok tunnel to the local OTLP HTTP receiver")
	endpointCoworkSetupCmd.Flags().BoolVar(&endpointOpts.coworkOpen, "open", false, "Open Claude Cowork admin settings in a browser")
	endpointCoworkValidateCmd.Flags().StringVar(&endpointOpts.coworkHeaders, "headers", "", "Optional OTLP headers to show when validation fails")
	endpointCoworkValidateCmd.Flags().StringVar(&endpointOpts.coworkEndpoint, "endpoint", "", "Public OTLP HTTPS endpoint to show when validation fails")
	endpointCoworkValidateCmd.Flags().StringVar(&endpointOpts.coworkResourceAttributes, "resource-attributes", "", "Optional Claude Cowork resource attributes")
	endpointCoworkValidateCmd.Flags().StringVar(&endpointOpts.coworkSince, "since", "", "Require a Claude Cowork event within this duration, such as 10m")
	endpointCoworkStatusCmd.Flags().BoolVar(&endpointOpts.jsonOutput, "json", false, "Print status as JSON")
	for _, c := range []*cobra.Command{endpointOpenClawPrintConfigCmd, endpointOpenClawStatusCmd, endpointOpenClawValidateCmd} {
		c.Flags().BoolVar(&endpointOpts.userMode, "user", true, "Use per-user endpoint paths")
		c.Flags().BoolVar(&endpointOpts.systemMode, "system", false, "Use system endpoint paths and the system collector service")
		c.Flags().StringVar(&endpointOpts.logPath, "log-path", "", "Runtime JSONL log path")
	}
	endpointOpenClawPrintConfigCmd.Flags().StringVar(&endpointOpts.openClawEndpoint, "endpoint", "", "OTLP HTTP endpoint to show in setup guidance")
	endpointOpenClawValidateCmd.Flags().StringVar(&endpointOpts.openClawEndpoint, "endpoint", "", "OTLP HTTP endpoint to show when validation fails")
	endpointOpenClawValidateCmd.Flags().StringVar(&endpointOpts.openClawSince, "since", "", "Require an OpenClaw event within this duration, such as 10m")
	endpointOpenClawStatusCmd.Flags().BoolVar(&endpointOpts.jsonOutput, "json", false, "Print status as JSON")
	for _, c := range []*cobra.Command{endpointVSCodePrintConfigCmd, endpointVSCodeSetupCmd, endpointVSCodeStatusCmd, endpointVSCodeValidateCmd} {
		c.Flags().BoolVar(&endpointOpts.userMode, "user", true, "Use per-user endpoint paths")
		c.Flags().BoolVar(&endpointOpts.systemMode, "system", false, "Use system endpoint paths and the system collector service")
		c.Flags().StringVar(&endpointOpts.logPath, "log-path", "", "Runtime JSONL log path")
		c.Flags().StringVar(&endpointOpts.vscodeEndpoint, "endpoint", "", "OTLP HTTP endpoint for VS Code Copilot")
		c.Flags().StringVar(&endpointOpts.vscodeWorkspace, "workspace", "", "Workspace path for .vscode/settings.json")
		c.Flags().BoolVar(&endpointOpts.vscodeCaptureContent, "capture-content", false, "Enable full Copilot prompt, response, tool argument, and tool result capture")
	}
	endpointVSCodeSetupCmd.Flags().BoolVar(&endpointOpts.dryRun, "dry-run", false, "Print VS Code setup guidance without changing settings")
	endpointVSCodeValidateCmd.Flags().StringVar(&endpointOpts.vscodeSince, "since", "", "Require a VS Code event within this duration, such as 10m")
	endpointVSCodeStatusCmd.Flags().BoolVar(&endpointOpts.jsonOutput, "json", false, "Print status as JSON")
	for _, c := range []*cobra.Command{endpointHooksInstallCmd, endpointHooksUninstallCmd, endpointHooksStatusCmd} {
		c.Flags().BoolVar(&endpointOpts.userMode, "user", true, "Use per-user endpoint paths")
		c.Flags().BoolVar(&endpointOpts.systemMode, "system", false, "Use system endpoint paths and the system collector service")
		c.Flags().StringVar(&endpointOpts.logPath, "log-path", "", "Runtime JSONL log path")
		c.Flags().StringVar(&endpointOpts.hookHarnesses, "harness", "cursor", "Comma-separated hook harnesses")
		c.Flags().StringVar(&endpointOpts.hookLevel, "level", "user", "Hook install level: user or project")
	}
	endpointHooksRepairInstalledCmd.Flags().BoolVar(&endpointOpts.userMode, "user", true, "Use per-user endpoint paths")
	endpointHooksRepairInstalledCmd.Flags().BoolVar(&endpointOpts.systemMode, "system", false, "Use system endpoint paths and the system collector service")
	endpointHooksRepairInstalledCmd.Flags().StringVar(&endpointOpts.logPath, "log-path", "", "Runtime JSONL log path")
	endpointHooksRepairInstalledCmd.Flags().StringVar(&endpointOpts.repairHookHarnesses, "harness", "", "Comma-separated hook harnesses to refresh; empty refreshes already-installed Beacon hooks")
	endpointHooksRepairInstalledCmd.Flags().StringVar(&endpointOpts.hookLevel, "level", "user", "Hook install level: user or project")
	endpointHooksRepairInstalledCmd.Flags().BoolVar(&endpointOpts.jsonOutput, "json", false, "Print repair result as JSON")
	endpointUserConfigRepairInstalledCmd.Flags().StringVar(&endpointOpts.userConfigHarnesses, "harness", "", "User runtimes to set up: auto (each person's detected runtimes), all, off, or a comma-separated list; empty uses the endpoint's user_hooks setting (auto by default)")
	endpointUserConfigApplyAutoCmd.Flags().StringVar(&applyAutoOpts.logPath, "log-path", "", "Runtime JSONL log the hooks write to")
	endpointUserConfigApplyAutoCmd.Flags().IntVar(&applyAutoOpts.grpcPort, "grpc-port", 4317, "Local collector OTLP gRPC port")
	endpointUserConfigApplyAutoCmd.Flags().IntVar(&applyAutoOpts.httpPort, "http-port", 4318, "Local collector OTLP HTTP port")
	endpointUserConfigApplyAutoCmd.Flags().BoolVar(&applyAutoOpts.captureModelContext, "claude-capture-model-context", false, "Ask Claude Code for inline API bodies")
	endpointUserConfigApplyAutoCmd.Flags().StringVar(&applyAutoOpts.content, "runtime-telemetry-content", "", "full or metadata: whether Claude Code and Codex export prompt text and tool details")
	endpointUserConfigApplyAutoCmd.Flags().StringVar(&applyAutoOpts.metricsTemporality, "claude-metrics-temporality", "", "Metrics temporality to ask Claude Code for: delta or cumulative")
	endpointUserConfigApplyAutoCmd.Flags().StringVar(&applyAutoOpts.codexOTLPProtocol, "codex-otlp-protocol", "", "Exporter kind to write into Codex's config.toml: http (the default) or grpc")
	endpointUserConfigApplyAutoCmd.Flags().StringVar(&applyAutoOpts.selection, "harness", endpointconfig.UserHooksAuto, "Runtimes to set up: auto (detected here), all, or a comma-separated list")
	endpointUserConfigApplyAutoCmd.Flags().BoolVar(&applyAutoOpts.onlyMissing, "only-missing", false, "Leave alone what is already set up")
	endpointUserConfigRepairInstalledCmd.Flags().StringVar(&endpointOpts.hookLevel, "level", "user", "Hook install level: user or project")
	endpointUserConfigRepairInstalledCmd.Flags().BoolVar(&endpointOpts.jsonOutput, "json", false, "Print repair result as JSON")
	endpointUserConfigRepairInstalledCmd.Flags().StringArrayVar(&endpointOpts.configAccounts, "account", nil, "Configure this account instead of the logged-in users (repeatable; Linux and macOS only), for an account with no login session")
	endpointUserConfigApplyNativeCmd.Flags().StringVar(&applyNativeOpts.harnesses, "harness", "claude,codex", "Comma-separated native runtime configs to write: claude, codex, gemini, vscode, copilot")
	endpointUserConfigApplyNativeCmd.Flags().IntVar(&applyNativeOpts.grpcPort, "grpc-port", 4317, "Local collector OTLP gRPC port")
	endpointUserConfigApplyNativeCmd.Flags().IntVar(&applyNativeOpts.httpPort, "http-port", 4318, "Local collector OTLP HTTP port")
	endpointUserConfigApplyNativeCmd.Flags().BoolVar(&applyNativeOpts.captureModelContext, "claude-capture-model-context", false, "Ask Claude Code for inline API bodies")
	endpointUserConfigApplyNativeCmd.Flags().StringVar(&applyNativeOpts.content, "runtime-telemetry-content", "", "full or metadata: whether Claude Code and Codex export prompt text and tool details")
	endpointUserConfigApplyNativeCmd.Flags().StringVar(&applyNativeOpts.metricsTemporality, "claude-metrics-temporality", "", "Metrics temporality to ask Claude Code for: delta or cumulative")
	endpointUserConfigApplyNativeCmd.Flags().StringVar(&applyNativeOpts.codexOTLPProtocol, "codex-otlp-protocol", "", "Exporter kind to write into Codex's config.toml: http (the default) or grpc")
	endpointHooksInstallCmd.Flags().BoolVar(&endpointOpts.allTargets, "all", false, "Target all supported hook harnesses")
	endpointHooksInstallCmd.Flags().BoolVar(&endpointOpts.dryRun, "dry-run", false, "Print planned hook actions without changing files")
	endpointHooksUninstallCmd.Flags().BoolVar(&endpointOpts.allTargets, "all", false, "Target all supported hook harnesses")
	endpointHooksUninstallCmd.Flags().BoolVar(&endpointOpts.dryRun, "dry-run", false, "Print planned hook actions without changing files")
	endpointHooksUninstallCmd.Flags().StringVar(&endpointOpts.hooksOnlyLog, onlyLogFlag, "", "Remove, from every hook target, only Beacon hooks that write to this log")
	_ = endpointHooksUninstallCmd.Flags().MarkHidden(onlyLogFlag)
	endpointHooksStatusCmd.Flags().BoolVar(&endpointOpts.jsonOutput, "json", false, "Print status as JSON")
	endpointHooksStatusCmd.Flags().BoolVar(&endpointOpts.allTargets, "all", false, "Show all supported hook harnesses")
	endpointUninstallCmd.Flags().BoolVar(&endpointOpts.keepLogs, "keep-logs", false, "Keep runtime logs during uninstall")
	endpointUninstallCmd.Flags().BoolVar(&endpointOpts.keepConfig, "keep-config", false, "Keep harness telemetry configuration during uninstall")
	endpointUninstallCmd.Flags().BoolVar(&endpointOpts.dryRun, "dry-run", false, "Print planned actions without changing endpoint files or services")
}

func runEndpointOpenClawValidate() error {
	cfg := loadOrDefaultConfig()
	setup := func() {
		endpoint := endpointOpts.openClawEndpoint
		if endpoint == "" {
			endpoint = fmt.Sprintf("http://127.0.0.1:%d", cfg.Collector.HTTPPort)
		}
		fmt.Print(openclaw.PrintConfig(openclaw.Config{
			Endpoint:    endpoint,
			Protocol:    "http/protobuf",
			ServiceName: "openclaw-gateway",
		}))
	}
	if endpointOpts.openClawSince != "" {
		duration, err := time.ParseDuration(endpointOpts.openClawSince)
		if err != nil {
			return fmt.Errorf("--since must be a duration such as 10m: %w", err)
		}
		since := time.Now().Add(-duration)
		if !openclaw.HasOpenClawEventSince(cfg.LogPath, since) {
			setup()
			return fmt.Errorf("no OpenClaw OTLP-derived events observed in %s since %s", cfg.LogPath, since.UTC().Format(time.RFC3339))
		}
		fmt.Printf("OpenClaw OTLP-derived events observed in endpoint runtime log since %s.\n", since.UTC().Format(time.RFC3339))
		fmt.Println("Validation confirms at least one OpenClaw event reached Beacon; it does not prove logs, traces, and metrics are each flowing.")
		return nil
	}
	status := openclaw.GetStatus(cfg.LogPath)
	if !status.LastEventObserved {
		setup()
		return fmt.Errorf("no OpenClaw OTLP-derived events observed in %s", cfg.LogPath)
	}
	if status.LastEventObservedAt != "" {
		fmt.Printf("OpenClaw OTLP-derived events observed in endpoint runtime log. Last observed: %s.\n", status.LastEventObservedAt)
	} else {
		fmt.Println("OpenClaw OTLP-derived events observed in endpoint runtime log.")
	}
	fmt.Println("Validation confirms at least one OpenClaw event reached Beacon; it does not prove logs, traces, and metrics are each flowing.")
	return nil
}

func runEndpointVSCodeSetup() error {
	cfg := loadOrDefaultConfig()
	endpoint := endpointOpts.vscodeEndpoint
	if endpoint == "" {
		endpoint = fmt.Sprintf("http://127.0.0.1:%d", cfg.Collector.HTTPPort)
	}
	setup := vscode.Config{
		Endpoint:       endpoint,
		CaptureContent: endpointOpts.vscodeCaptureContent,
		WorkspacePath:  endpointOpts.vscodeWorkspace,
	}
	if endpointOpts.dryRun {
		fmt.Print(vscode.PrintConfig(setup))
		return nil
	}
	path, err := vscode.Setup(setup)
	if err != nil {
		return err
	}
	fmt.Printf("VS Code Copilot OTel settings written to %s\n", path)
	return nil
}

func runEndpointVSCodeValidate() error {
	cfg := loadOrDefaultConfig()
	endpoint := endpointOpts.vscodeEndpoint
	if endpoint == "" {
		endpoint = fmt.Sprintf("http://127.0.0.1:%d", cfg.Collector.HTTPPort)
	}
	setup := func() {
		fmt.Print(vscode.PrintConfig(vscode.Config{
			Endpoint:       endpoint,
			CaptureContent: endpointOpts.vscodeCaptureContent,
			WorkspacePath:  endpointOpts.vscodeWorkspace,
		}))
	}
	if endpointOpts.vscodeSince != "" {
		duration, err := time.ParseDuration(endpointOpts.vscodeSince)
		if err != nil {
			return fmt.Errorf("--since must be a duration such as 10m: %w", err)
		}
		since := time.Now().Add(-duration)
		if !vscode.HasVSCodeEventSince(cfg.LogPath, since) {
			setup()
			return fmt.Errorf("no VS Code events observed in %s since %s", cfg.LogPath, since.UTC().Format(time.RFC3339))
		}
		fmt.Printf("VS Code events observed in endpoint runtime log since %s.\n", since.UTC().Format(time.RFC3339))
		fmt.Println("Validation confirms at least one low-noise VS Code event reached Beacon.")
		return nil
	}
	status := vscode.GetStatusForConfig(cfg.LogPath, endpoint, vscode.Config{
		WorkspacePath: endpointOpts.vscodeWorkspace,
	})
	if !status.LastEventObserved {
		setup()
		return fmt.Errorf("no VS Code events observed in %s", cfg.LogPath)
	}
	if status.LastEventObservedAt != "" {
		fmt.Printf("VS Code events observed in endpoint runtime log. Last observed: %s.\n", status.LastEventObservedAt)
	} else {
		fmt.Println("VS Code events observed in endpoint runtime log.")
	}
	fmt.Println("Validation confirms at least one low-noise VS Code event reached Beacon.")
	return nil
}

func writeValidationEvent(cfg endpointconfig.Config, destination string) (string, error) {
	return writer.AppendEvent(syntheticEvent(destination), writer.Options{Path: cfg.LogPath, UserMode: cfg.UserMode, RequireWritten: true})
}

func loadOrDefaultConfig() endpointconfig.Config {
	userMode := endpointUserMode()
	if cfg, err := endpointconfig.Load(userMode); err == nil {
		if endpointOpts.logPath != "" {
			cfg.LogPath = endpointOpts.logPath
		}
		return cfg
	}
	logPath := endpointOpts.logPath
	if logPath == "" {
		logPath = writer.DefaultPath(userMode)
	}
	return endpointconfig.Default(userMode, logPath)
}

func loadConfigForMode(userMode bool, logPath string) endpointconfig.Config {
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

func endpointUserMode() bool {
	return flagsUserMode(endpointOpts.userMode, endpointOpts.systemMode)
}

// flagsUserMode is the mode a command's --user and --system flags select: user mode when --user
// is given and --system is not.
func flagsUserMode(user, system bool) bool {
	return user && !system
}

func splitCSV(value string) []string {
	parts := strings.Split(value, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func splitHarnessCSV(value string) []string {
	if strings.TrimSpace(value) == "" {
		return []string{}
	}
	return splitCSV(value)
}

func registerSplunkFlags(cmd *cobra.Command) {
	cmd.Flags().StringVar(&endpointOpts.splunkHECEndpoint, "splunk-hec-endpoint", "", "Splunk HEC endpoint URL")
	cmd.Flags().StringVar(&endpointOpts.splunkHECToken, "splunk-hec-token", "", "Splunk HEC token")
	cmd.Flags().StringVar(&endpointOpts.splunkIndex, "splunk-index", "", "Optional Splunk index")
	cmd.Flags().StringVar(&endpointOpts.splunkSource, "splunk-source", endpointconfig.DefaultSplunkSource, "Optional Splunk source")
	cmd.Flags().StringVar(&endpointOpts.splunkSourcetype, "splunk-sourcetype", endpointconfig.DefaultSplunkSourcetype, "Optional Splunk sourcetype")
	cmd.Flags().BoolVar(&endpointOpts.splunkInsecureSkipVerify, "splunk-insecure-skip-verify", false, "Skip Splunk HEC TLS certificate verification")
	cmd.Flags().StringVar(&endpointOpts.splunkCAFile, "splunk-ca-file", "", "Optional CA certificate path for Splunk HEC TLS verification")
}

func registerFalconFlags(cmd *cobra.Command) {
	cmd.Flags().StringVar(&endpointOpts.falconHECEndpoint, "falcon-hec-endpoint", "", "Falcon LogScale HEC endpoint URL")
	cmd.Flags().StringVar(&endpointOpts.falconHECToken, "falcon-hec-token", "", "Falcon LogScale ingest token")
	cmd.Flags().StringVar(&endpointOpts.falconIndex, "falcon-index", "", "Optional Falcon LogScale repository for multi-repository tokens")
	cmd.Flags().StringVar(&endpointOpts.falconSource, "falcon-source", endpointconfig.DefaultFalconSource, "Optional Falcon LogScale source")
	cmd.Flags().StringVar(&endpointOpts.falconSourcetype, "falcon-sourcetype", endpointconfig.DefaultFalconSourcetype, "Optional Falcon LogScale parser or sourcetype")
	cmd.Flags().BoolVar(&endpointOpts.falconInsecureSkipVerify, "falcon-insecure-skip-verify", false, "Skip Falcon LogScale HEC TLS certificate verification")
	cmd.Flags().StringVar(&endpointOpts.falconCAFile, "falcon-ca-file", "", "Optional CA certificate path for Falcon LogScale HEC TLS verification")
}

func registerSessionSyncFlags(cmd *cobra.Command) {
	cmd.Flags().BoolVar(&endpointOpts.sessionSync, "session-sync", false, "Turn on the scheduled session sync: every 15 minutes, read new records from the agent runtimes' local session stores into the runtime log (kept by repair and upgrades)")
	cmd.Flags().BoolVar(&endpointOpts.noSessionSync, "no-session-sync", false, "Turn off the scheduled session sync")
}

func registerOTLPForwardFlags(cmd *cobra.Command) {
	cmd.Flags().StringVar(&endpointOpts.otlpForwardEndpoint, "otlp-forward-endpoint", "", "Also forward Claude Code and Codex OTLP the local collector receives, with secrets redacted, to this OTLP endpoint (host:port or URL for grpc, base URL for http/protobuf)")
	cmd.Flags().StringVar(&endpointOpts.otlpForwardProtocol, "otlp-forward-protocol", endpointconfig.OTLPForwardProtocolGRPC, "OTLP forward protocol: grpc or http/protobuf")
	cmd.Flags().StringVar(&endpointOpts.otlpForwardHarnesses, "otlp-forward-harness", "", "Runtimes whose OTLP the forward carries, comma-separated (default claude,codex); other sources, such as the browser extension, stay local")
	cmd.Flags().StringArrayVar(&endpointOpts.otlpForwardHeaders, "otlp-forward-header", nil, "Header sent with every OTLP forward export, as name=value (repeatable)")
	cmd.Flags().StringVar(&endpointOpts.otlpForwardHeadersFile, "otlp-forward-headers-file", "", "File of headers sent with every OTLP forward export, one name=value per line; it must be owned by the account running the command and open to no other account (an --otlp-forward-header for the same name, in any case, wins)")
	cmd.Flags().BoolVar(&endpointOpts.otlpForwardInsecure, "otlp-forward-insecure", false, "Send the OTLP forward without TLS (gRPC plaintext)")
	cmd.Flags().BoolVar(&endpointOpts.otlpForwardSkipVerify, "otlp-forward-insecure-skip-verify", false, "Skip TLS certificate verification for the OTLP forward")
	cmd.Flags().StringVar(&endpointOpts.otlpForwardCAFile, "otlp-forward-ca-file", "", "Optional CA certificate path for OTLP forward TLS verification")
	cmd.Flags().StringVar(&endpointOpts.otlpForwardContent, "otlp-forward-content", "", "What the OTLP forward carries: full (the default) or metadata, which leaves out prompt and reply text, tool arguments, commands, file paths and tool results; the runtime log is unchanged")
	cmd.Flags().BoolVar(&endpointOpts.noOTLPForward, "no-otlp-forward", false, "Remove a configured OTLP forward")
}

// otlpForwardOptions returns nil when no OTLP forward flag was given, so install and repair keep
// what the existing config has; --no-otlp-forward returns an empty forward, which removes it.
func otlpForwardOptions() (*endpointconfig.OTLPForward, error) {
	if endpointOpts.noOTLPForward {
		if endpointOpts.otlpForwardEndpoint != "" {
			return nil, fmt.Errorf("--no-otlp-forward cannot be combined with --otlp-forward-endpoint")
		}
		return &endpointconfig.OTLPForward{}, nil
	}
	if endpointOpts.otlpForwardEndpoint == "" &&
		len(endpointOpts.otlpForwardHeaders) == 0 &&
		endpointOpts.otlpForwardHeadersFile == "" &&
		endpointOpts.otlpForwardHarnesses == "" &&
		(endpointOpts.otlpForwardProtocol == "" || endpointOpts.otlpForwardProtocol == endpointconfig.OTLPForwardProtocolGRPC) &&
		!endpointOpts.otlpForwardInsecure &&
		!endpointOpts.otlpForwardSkipVerify &&
		endpointOpts.otlpForwardCAFile == "" &&
		endpointOpts.otlpForwardContent == "" {
		return nil, nil
	}
	if strings.TrimSpace(endpointOpts.otlpForwardEndpoint) == "" {
		return nil, fmt.Errorf("--otlp-forward-endpoint is required with the other --otlp-forward flags")
	}
	headers := map[string]string{}
	if endpointOpts.otlpForwardHeadersFile != "" {
		fromFile, err := readOTLPForwardHeadersFile(endpointOpts.otlpForwardHeadersFile)
		if err != nil {
			return nil, err
		}
		headers = fromFile
	}
	for i, header := range endpointOpts.otlpForwardHeaders {
		name, value, ok := strings.Cut(header, "=")
		name = strings.TrimSpace(name)
		if !ok || !validOTLPForwardHeaderName(name) {
			// The header is not quoted: one written as "Authorization: Bearer <token>" has no =,
			// and this error reaches package logs.
			return nil, fmt.Errorf("--otlp-forward-header number %d must be name=value", i+1)
		}
		setOTLPForwardHeader(headers, name, value)
	}
	if len(headers) == 0 {
		headers = nil
	}
	harnesses, err := otlpForwardHarnesses(endpointOpts.otlpForwardHarnesses)
	if err != nil {
		return nil, err
	}
	content, err := endpointconfig.ParseOTLPForwardContent(endpointOpts.otlpForwardContent)
	if err != nil {
		return nil, err
	}
	return &endpointconfig.OTLPForward{
		Harnesses:          harnesses,
		Content:            content,
		Endpoint:           endpointOpts.otlpForwardEndpoint,
		Protocol:           endpointOpts.otlpForwardProtocol,
		Headers:            headers,
		Insecure:           endpointOpts.otlpForwardInsecure,
		InsecureSkipVerify: endpointOpts.otlpForwardSkipVerify,
		CAFile:             endpointOpts.otlpForwardCAFile,
	}, nil
}

// maxOTLPForwardHeadersFile bounds --otlp-forward-headers-file: a few headers, never a large file.
const maxOTLPForwardHeadersFile = 64 << 10

// readOTLPForwardHeadersFile reads --otlp-forward-headers-file: one name=value per line, split at
// the first =, so a value may hold commas, = and spaces; blank lines and lines starting with # are
// skipped, and the name and value are trimmed of surrounding blanks (a Windows line ending
// included). The file is UTF-8, or UTF-16 with a byte order mark (otlpForwardHeadersText). It is how a package install takes the forward's headers from a
// file a configuration manager writes without putting the values on a command line other accounts
// can read, so the file is refused unless only its owner, the account running the install, can open
// it (sysacl.ReadPrivateFile). Errors name the file and line, never a value.
func readOTLPForwardHeadersFile(path string) (map[string]string, error) {
	data, err := sysacl.ReadPrivateFile(path, maxOTLPForwardHeadersFile)
	if err != nil {
		return nil, fmt.Errorf("--otlp-forward-headers-file: %w", err)
	}
	headers := map[string]string{}
	for i, line := range strings.Split(otlpForwardHeadersText(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		name, value, ok := strings.Cut(line, "=")
		name = strings.TrimSpace(name)
		if !ok || !validOTLPForwardHeaderName(name) {
			return nil, fmt.Errorf("--otlp-forward-headers-file: %s line %d must be name=value", path, i+1)
		}
		setOTLPForwardHeader(headers, name, strings.TrimSpace(value))
	}
	return headers, nil
}

// otlpForwardHeadersText decodes a headers file by its byte order mark: UTF-16 (little or big
// endian), which Windows PowerShell 5.1's Out-File and > write by default, or UTF-8 with or without
// one. The Windows install script's check (Get-BeaconHeadersFileProblem) decodes it the same way.
func otlpForwardHeadersText(data []byte) string {
	var order binary.ByteOrder
	switch {
	case bytes.HasPrefix(data, []byte{0xff, 0xfe}):
		order = binary.LittleEndian
	case bytes.HasPrefix(data, []byte{0xfe, 0xff}):
		order = binary.BigEndian
	default:
		return strings.TrimPrefix(string(data), "\ufeff")
	}
	data = data[2:]
	units := make([]uint16, len(data)/2)
	for i := range units {
		units[i] = order.Uint16(data[2*i:])
	}
	return string(utf16.Decode(units))
}

// validOTLPForwardHeaderName is the rule for a header's name, from a flag or the headers file: not
// empty, no blanks (a line such as "Authorization: Bearer a=b" is not split at its =), and no colon,
// which the config refuses later (endpointconfig.ValidateDestinations) with an error that quotes the
// name, and with it a colon-style header's token ("x-api-key:abc123==" splits into the name
// "x-api-key:abc123"). The package scripts' checks apply the same rule.
func validOTLPForwardHeaderName(name string) bool {
	return name != "" && !strings.ContainsAny(name, " \t:\r\n")
}

// setOTLPForwardHeader sets a header, replacing one already there whatever the case of its name:
// HTTP headers and gRPC metadata ignore case, so two spellings of one name would both be sent and
// the backend would see either value. The later one wins, so a --otlp-forward-header replaces the
// headers file's entry and a later line or flag an earlier one.
func setOTLPForwardHeader(headers map[string]string, name, value string) {
	for existing := range headers {
		if strings.EqualFold(existing, name) {
			delete(headers, existing)
		}
	}
	headers[name] = value
}

// otlpForwardHarnesses turns --otlp-forward-harness into canonical harness names; empty keeps the
// default (Claude Code and Codex). Naming a runtime forwards every surface of it
// (asymptoteobserve.HarnessFamilyMembers): Codex CLI and the desktop app are one runtime, so
// naming either forwards both.
func otlpForwardHarnesses(value string) ([]string, error) {
	var names []string
	seen := map[string]bool{}
	for _, raw := range splitHarnessCSV(value) {
		members := asymptoteobserve.HarnessFamilyMembers(raw)
		if len(members) == 0 {
			return nil, fmt.Errorf("--otlp-forward-harness: unknown runtime %q", raw)
		}
		for _, name := range members {
			if !seen[name] {
				seen[name] = true
				names = append(names, name)
			}
		}
	}
	return names, nil
}

func splunkHECOptions() *endpointconfig.SplunkHEC {
	if endpointOpts.splunkHECEndpoint == "" &&
		endpointOpts.splunkHECToken == "" &&
		endpointOpts.splunkIndex == "" &&
		endpointOpts.splunkSource == endpointconfig.DefaultSplunkSource &&
		endpointOpts.splunkSourcetype == endpointconfig.DefaultSplunkSourcetype &&
		!endpointOpts.splunkInsecureSkipVerify &&
		endpointOpts.splunkCAFile == "" {
		return nil
	}
	return &endpointconfig.SplunkHEC{
		Endpoint:           endpointOpts.splunkHECEndpoint,
		Token:              endpointOpts.splunkHECToken,
		Index:              endpointOpts.splunkIndex,
		Source:             endpointOpts.splunkSource,
		Sourcetype:         endpointOpts.splunkSourcetype,
		InsecureSkipVerify: endpointOpts.splunkInsecureSkipVerify,
		CAFile:             endpointOpts.splunkCAFile,
	}
}

func falconHECOptions() *endpointconfig.FalconHEC {
	if endpointOpts.falconHECEndpoint == "" &&
		endpointOpts.falconHECToken == "" &&
		endpointOpts.falconIndex == "" &&
		endpointOpts.falconSource == endpointconfig.DefaultFalconSource &&
		endpointOpts.falconSourcetype == endpointconfig.DefaultFalconSourcetype &&
		!endpointOpts.falconInsecureSkipVerify &&
		endpointOpts.falconCAFile == "" {
		return nil
	}
	return &endpointconfig.FalconHEC{
		Endpoint:           endpointOpts.falconHECEndpoint,
		Token:              endpointOpts.falconHECToken,
		Index:              endpointOpts.falconIndex,
		Source:             endpointOpts.falconSource,
		Sourcetype:         endpointOpts.falconSourcetype,
		InsecureSkipVerify: endpointOpts.falconInsecureSkipVerify,
		CAFile:             endpointOpts.falconCAFile,
	}
}
