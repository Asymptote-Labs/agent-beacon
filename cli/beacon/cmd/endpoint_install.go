package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/auth"
	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/dashboard"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/diagnostics"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/harness"
	endpointhooks "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/hooks"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/lifecycle"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/service"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/writer"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/onboarding"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/telemetry"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/version"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/spf13/cobra"
)

var endpointInstallCmd = &cobra.Command{
	Use:          "install",
	Short:        "Install local endpoint telemetry configuration",
	SilenceUsage: true,
	RunE:         runEndpointInstall,
}

var endpointStatusCmd = &cobra.Command{
	Use:          "status",
	Short:        "Show local endpoint status",
	SilenceUsage: true,
	RunE:         runEndpointStatus,
}

var endpointDiscoverCmd = &cobra.Command{
	Use:          "discover",
	Short:        "Discover supported local AI agent runtimes",
	SilenceUsage: true,
	RunE:         runEndpointDiscover,
}

var endpointUninstallCmd = &cobra.Command{
	Use:          "uninstall",
	Short:        "Remove local endpoint service files",
	SilenceUsage: true,
	RunE:         runEndpointUninstall,
}

var endpointRepairCmd = &cobra.Command{
	Use:          "repair",
	Short:        "Repair local endpoint service and telemetry configuration",
	SilenceUsage: true,
	RunE:         runEndpointRepair,
}

var endpointDashboardCmd = &cobra.Command{
	Use:          "dashboard",
	Short:        "Run the local Beacon endpoint dashboard",
	SilenceUsage: true,
	RunE:         runEndpointDashboard,
}

var dashboardListenAndServe = dashboard.ListenAndServe

// openDashboardBrowser is dashboard.OpenBrowser. Tests replace it to see whether a launch opened one.
var openDashboardBrowser = dashboard.OpenBrowser

func runEndpointDashboard(cmd *cobra.Command, args []string) error {
	cfg := loadOrDefaultConfig()
	userMode := endpointUserMode()
	runtimeLog := lifecycle.ResolveRuntimeLog(userMode, endpointOpts.logPath)
	cfg.UserMode = runtimeLog.EffectiveUserMode
	cfg.LogPath = runtimeLog.EffectiveLogPath
	if endpointOpts.dashboardAddr == "" {
		endpointOpts.dashboardAddr = dashboard.DefaultAddr
	}
	if err := dashboard.ValidateLoopbackAddr(endpointOpts.dashboardAddr); err != nil {
		return err
	}
	if err := refuseDisabledDashboard(); err != nil {
		return err
	}
	// The launch secret lives only in memory and in the URL printed after the port binds, which is
	// the one way in: another account that reaches the loopback port without it is refused.
	token, err := dashboard.NewToken()
	if err != nil {
		return fmt.Errorf("create the dashboard launch secret: %w", err)
	}
	return dashboardListenAndServe(dashboard.Options{
		Addr:     endpointOpts.dashboardAddr,
		LogPath:  endpointOpts.logPath,
		UserMode: userMode,
		Token:    token,
		Ready: func(addr net.Addr) error {
			url := dashboard.LaunchURL(addr.String(), token, "/")
			fmt.Printf("Beacon endpoint dashboard: %s\n", url)
			fmt.Printf("Runtime log: %s\n", cfg.LogPath)
			if runtimeLog.Warning != "" {
				fmt.Printf("Runtime log source: %s\n", runtimeLog.Warning)
			}
			if !endpointOpts.dashboardOpen {
				return nil
			}
			if err := openDashboardBrowser(url); err != nil {
				// Over SSH the dashboard is still worth serving: forward its port and open it on
				// the client.
				if !errors.Is(err, auth.ErrNoDisplay) {
					return err
				}
				fmt.Printf("Not opening a browser (%v).\n", err)
			}
			return nil
		},
	})
}

// Seams for tests. Production always runs the lifecycle package.
var (
	endpointLifecycleInstall = lifecycle.Install
	endpointLifecycleRepair  = lifecycle.Repair
	// endpointLifecycleUninstall and uninstallPrivileged are seams for the uninstall command's tests.
	endpointLifecycleUninstall = lifecycle.Uninstall
	uninstallPrivileged        = lifecycle.HasSystemPrivileges
)

// endpointInstallOptions builds the lifecycle options shared by `endpoint install` and
// `endpoint repair` from the resolved target selection and flags.
//
// The selection is authoritative for OTLP runtimes: every --harness value (auto, all, an
// explicit list, or "" for collector-only) has been resolved by this point, so a selection with
// no OTLP targets means "configure none". lifecycle.InstallOptions reads a nil Harnesses as
// "unspecified" and substitutes the config default of Claude Code and Codex, which is how
// `--harness omp` came to rewrite ~/.claude/settings.json and ~/.codex/config.toml on every
// install and repair (#640). So the list is always handed over non-nil.
//
// otlpForward is the forward install and repair built once, up front, with otlpForwardOptions: it
// can read --otlp-forward-headers-file, so building it again here could give another answer, and a
// failed read would turn into nil, which keeps the existing forward behind the command's back.
func endpointInstallOptions(selection endpointTargetSelection, serviceKind service.Kind, otlpForward *endpointconfig.OTLPForward, vectorForwarder *lifecycle.VectorForwarderOptions) lifecycle.InstallOptions {
	harnesses := append([]string{}, selection.OTLP...)
	sessionSync, _ := sessionSyncOption()
	dashboardSwitch, _ := dashboardSwitchOption()
	codexHooks, _ := codexHooksOption()
	codexOTLPProtocol, _ := codexOTLPProtocolOption()
	runtimeTelemetry, _ := runtimeTelemetryOption()
	runtimeTelemetryContent, _ := runtimeTelemetryContentOption()
	claudeMetricsTemporality, _ := endpointconfig.ParseClaudeMetricsTemporality(endpointOpts.claudeMetricsTemporality)
	cliAccess, _ := cliAccessOption()
	userHooks, _ := userHooksOption()
	return lifecycle.InstallOptions{
		UserMode:                  endpointUserMode(),
		LogPath:                   endpointOpts.logPath,
		Harnesses:                 harnesses,
		GRPCPort:                  endpointOpts.grpcPort,
		HTTPPort:                  endpointOpts.httpPort,
		HealthPort:                endpointOpts.healthPort,
		CollectorPath:             endpointOpts.collectorPath,
		StartService:              !endpointOpts.noStart,
		IncludeRuntimeMetrics:     endpointOpts.includeRuntimeMetrics,
		IncludeCodexSpans:         endpointOpts.includeCodexSpans,
		ClaudeCaptureModelContext: endpointOpts.claudeCaptureModelContext,
		ClaudeMetricsTemporality:  claudeMetricsTemporality,
		SplunkHEC:                 splunkHECOptions(),
		FalconHEC:                 falconHECOptions(),
		OTLPForward:               otlpForward,
		VectorForwarder:           vectorForwarder,
		SessionSync:               sessionSync,
		ServiceKind:               serviceKind,
		LogAccess:                 strings.ToLower(strings.TrimSpace(endpointOpts.logAccess)),
		LogReaders:                endpointOpts.logReaders,
		Dashboard:                 dashboardSwitch,
		CodexHooks:                codexHooks,
		CodexOTLPProtocol:         codexOTLPProtocol,
		RuntimeTelemetry:          runtimeTelemetry,
		RuntimeTelemetryContent:   runtimeTelemetryContent,
		CLIAccess:                 cliAccess,
		UserHooks:                 userHooks,
	}
}

// warnMissingOTLPForwardHeaders says when the configured OTLP forward names headers whose values
// are gone -- a package removal or cleanup took otlp-forward-headers.json -- and this run does not
// set them again. The forward keeps running, so without this the backend would just start
// refusing it.
func warnMissingOTLPForwardHeaders(out io.Writer, given *endpointconfig.OTLPForward) {
	if given != nil {
		return
	}
	cfg, err := endpointconfig.Load(endpointUserMode())
	if err != nil || cfg.Destinations == nil || cfg.Destinations.OTLPForward == nil {
		return
	}
	if forward := cfg.Destinations.OTLPForward; forward.Enabled && forward.HeadersMissing {
		fmt.Fprintf(out, "Warning: the OTLP forward to %s names headers (%s) whose values are missing (%s was removed), so it sends without them. Set the forward again with all its flags:\n  %s\n",
			forward.Endpoint, strings.Join(forward.HeaderNames, ", "), endpointconfig.OTLPForwardSecretsPath(endpointUserMode()), otlpForwardFlags(forward))
	}
}

// otlpForwardFlags spells the flags that set forward again as it is configured, with a placeholder
// for each header value. Passing --otlp-forward-endpoint replaces the whole forward, so every
// setting is restated, not only the headers.
func otlpForwardFlags(forward *endpointconfig.OTLPForward) string {
	flags := []string{"--otlp-forward-endpoint " + shellQuote(forward.Endpoint)}
	if forward.Protocol != "" && forward.Protocol != endpointconfig.OTLPForwardProtocolGRPC {
		flags = append(flags, "--otlp-forward-protocol "+forward.Protocol)
	}
	if len(forward.Harnesses) > 0 && strings.Join(forward.Harnesses, ",") != strings.Join(endpointconfig.DefaultOTLPForwardHarnesses, ",") {
		flags = append(flags, "--otlp-forward-harness "+shellQuote(strings.Join(forward.Harnesses, ",")))
	}
	if forward.MetadataOnly() {
		flags = append(flags, "--otlp-forward-content "+endpointconfig.OTLPForwardContentMetadata)
	}
	if forward.Insecure {
		flags = append(flags, "--otlp-forward-insecure")
	}
	if forward.InsecureSkipVerify {
		flags = append(flags, "--otlp-forward-insecure-skip-verify")
	}
	if forward.CAFile != "" {
		flags = append(flags, "--otlp-forward-ca-file "+shellQuote(forward.CAFile))
	}
	for _, name := range forward.HeaderNames {
		flags = append(flags, "--otlp-forward-header "+shellQuote(name+"=<value>"))
	}
	return strings.Join(flags, " ")
}

// errSetupCancelled replaces the wizard's own "onboarding cancelled", which read as a failure
// and left the person to guess what state the machine was in. The wizard runs before anything is
// written, so the answer is always the same: nothing changed, and here is how to start again.
var errSetupCancelled = fmt.Errorf("setup cancelled; nothing was installed. Run `beacon endpoint install` again when you are ready, or set %s=0 to install without the guided setup", onboardingEnvEnabled)

func runEndpointInstall(cmd *cobra.Command, args []string) error {
	discovered := harness.DiscoverAll()
	selection, err := resolveEndpointTargets(endpointOpts.harnesses, discovered)
	if err != nil {
		return err
	}
	reportEndpointTargetSelection(cmd, selection)
	serviceKind, err := service.ParseKind(endpointOpts.serviceKind)
	if err != nil {
		return err
	}
	// Built once: it may read --otlp-forward-headers-file, and every later use takes this value.
	otlpForward, err := otlpForwardOptions()
	if err != nil {
		return err
	}
	vectorForwarder, err := vectorForwarderOptions()
	if err != nil {
		return err
	}
	if _, err := sessionSyncOption(); err != nil {
		return err
	}
	if _, err := dashboardSwitchOption(); err != nil {
		return err
	}
	if _, err := codexHooksOption(); err != nil {
		return err
	}
	if _, err := codexOTLPProtocolOption(); err != nil {
		return err
	}
	if _, err := runtimeTelemetryOption(); err != nil {
		return err
	}
	if _, err := runtimeTelemetryContentOption(); err != nil {
		return err
	}
	if _, err := endpointconfig.ParseClaudeMetricsTemporality(endpointOpts.claudeMetricsTemporality); err != nil {
		return err
	}
	if _, err := cliAccessOption(); err != nil {
		return err
	}
	if _, err := userHooksOption(); err != nil {
		return err
	}
	if err := validateInstallEmailFlag(); err != nil {
		return err
	}
	if _, err := asymptoteobserve.NormalizeMetadataHash(connectOpts.metadataHash); err != nil {
		return fmt.Errorf("--metadata-hash: %w", err)
	}
	warnMissingOTLPForwardHeaders(cmd.ErrOrStderr(), otlpForward)
	if endpointOpts.dryRun {
		return printPlannedActions(plannedInstallActions(false, serviceKind, selection.OTLP, selection.Hooks))
	}
	installEvents := startInstallTelemetry(discovered)
	// Before the wizard, which loads the profile this records the email in.
	submitInstallEmail(cmd.ErrOrStderr())
	// Asked once, on an interactive install, before anything is written to disk. Every
	// non-interactive path (package postinstall, MDM, CI) is gated out inside.
	onboarded, err := maybeRunOnboarding(cmd)
	if err != nil {
		if errors.Is(err, onboarding.ErrWizardCancelled) {
			return errSetupCancelled
		}
		return err
	}
	// Confirming Beacon Cloud connects this endpoint; --connect does the same for
	// the paths the wizard did not own.
	connectAfterInstall := onboarded.Connect || endpointOpts.connect
	if !connectAfterInstall && connectOpts.metadataHash != "" {
		fmt.Fprintln(cmd.ErrOrStderr(), "beacon: --metadata-hash applies to Beacon Cloud forwarding, which this install does not connect; pass it to `beacon endpoint connect`.")
	}
	// A wizard install that connects to Beacon Cloud closes on a short summary (cloudSummary)
	// instead of the paths and per-runtime lines below, which are for operators and scripts.
	// Warnings still go to stderr. With nothing else said, the install, the backfill and the
	// connect would pass in silence, so one line says what is happening first.
	var summary *cloudSummary
	details := io.Writer(os.Stdout)
	if onboarded.briefClose() {
		summary = &cloudSummary{}
		details = io.Discard
		fmt.Fprintln(cmd.OutOrStdout(), "Installing Beacon and connecting to Beacon Cloud...")
	}
	result, err := endpointLifecycleInstall(endpointInstallOptions(selection, serviceKind, otlpForward, vectorForwarder))
	if err != nil {
		return err
	}
	// Only now is the machine actually installed, so only now is it onboarded. The
	// record used to be written before this call, which meant a failed install left
	// a profile claiming otherwise and the retry silently skipped the wizard.
	if onboarded.Persist != nil {
		if err := onboarded.Persist(); err != nil {
			fmt.Fprintf(cmd.ErrOrStderr(), "beacon: %v\n", err)
		}
	}
	fmt.Fprintf(details, "Endpoint config written to %s\n", result.ConfigPath)
	fmt.Fprintf(details, "Collector config written to %s\n", result.CollectorConfigPath)
	fmt.Fprintf(details, "Service definition written to %s\n", result.PlistPath)
	fmt.Fprintf(details, "Install manifest written to %s\n", result.ManifestPath)
	fmt.Fprintf(details, "Runtime log: %s\n", result.LogPath)
	switch {
	case result.InventoryJobPath != "":
		fmt.Fprintf(details, "Scheduled inventory job: %s\n", result.InventoryJobPath)
	case result.InventoryJobDetail != "":
		fmt.Fprintf(details, "Scheduled inventory job not installed: %s\n", result.InventoryJobDetail)
	}
	reportSessionSyncJob(details, result)
	reportNotifyJob(details, result)
	reportLogAccess(details, result)
	reportManagedForwarder(details, cmd.ErrOrStderr(), result.ManagedForwarder)
	reportSentinelForwarder(details, cmd.ErrOrStderr(), result.SentinelForwarder)
	reportVectorForwarder(details, cmd.ErrOrStderr(), result)
	reportNetd(details, cmd.ErrOrStderr(), result.Netd)
	reportCLIAccess(details, cmd.ErrOrStderr(), result.CLIAccess)
	reconcileManagedTelemetry(details, cmd.ErrOrStderr())
	printLingerGap(cmd.ErrOrStderr(), result)
	reportExcerptPlanError(cmd.ErrOrStderr(), result)
	installEndpointHooks(details, cmd.ErrOrStderr(), selection)
	refreshAgentSkills(cmd.ErrOrStderr())
	installAgentSkillsFromOnboarding(cmd, onboarded)
	// Read recent history from the agents' own session stores so the dashboard has sessions
	// in it before any agent runs again. Local only, bounded, and never a reason to fail the
	// install; a connect below ships what it wrote rather than sweeping again.
	var backfill *endpointBackfillResult
	if endpointBackfillEnabled() {
		backfillOut := cmd.OutOrStdout()
		if summary != nil {
			backfillOut = &summary.backfill
		}
		swept := runEndpointBackfill(result.LogPath, endpointUserMode())
		reportEndpointBackfill(backfillOut, swept)
		backfill = &swept
	} else {
		recordSkippedBackfill(cmd.ErrOrStderr(), endpointUserMode())
	}
	connected := finishCloudSetup(cmd, onboarded, connectAfterInstall, summary, func() error {
		return connectEndpointFor(cmd, endpointUserMode(), result.LogPath, backfill != nil, summary)
	})
	if backfill != nil {
		// After the connect, which decides whether these sessions stay local.
		recordLocalTraces(telemetry.TraceSourceBackfill, endpointUserMode(), *backfill)
	}
	installEvents.completed(selection, backfill, connected)
	return nil
}

// cloudSummary is the closing of a wizard install that connects to Beacon Cloud, said in place of
// the full install, connect and Beacon Cloud MCP reports. Those are written for an operator reading
// a log. Someone who has just confirmed the wizard needs to know that it worked, what history is on
// its way, where to look, and what is left to do in their agents, in that order:
//
//	Beacon is installed and connected to Beacon Cloud as <account> (device <id>, <mode> privacy).
//	Session backfill: <n> events from the last 30 days (<runtime> <n>, ...).
//	Dashboard: <url> (...)
//	Beacon Cloud MCP added to <apps>; sign in to beacon-managed once in each app (...).
//
// Warnings, and the retry commands they name, still go to stderr. `beacon endpoint connect`,
// `beacon mcp connect` and `install --connect` without the wizard keep their full output.
type cloudSummary struct {
	// backfill holds the install's session backfill report until the connected line is said.
	backfill bytes.Buffer
	// dashboardURL is the hosted dashboard, set by a successful connect.
	dashboardURL string
	// uploading is how many events of session history the connect staged for upload.
	uploading int
}

// onboardingOpenDashboard is a seam for tests, which must never open a real browser.
var onboardingOpenDashboard = auth.OpenBrowser

// finishCloudSetup connects the endpoint when the wizard or --connect asked for it, and then
// registers Beacon Cloud MCP when the wizard kept it selected. MCP is registered only once the
// endpoint forwards to Beacon Cloud, since there is nothing for it to search otherwise. summary is
// non-nil when the install closes on the wizard's short summary; connect fills it in. It reports
// whether connect ran and succeeded.
func finishCloudSetup(cmd *cobra.Command, onboarded onboardingOutcome, connectAfterInstall bool, summary *cloudSummary, connect func() error) bool {
	if !connectAfterInstall {
		if onboarded.ConnectCloudMCP {
			// An endpoint that was already connected keeps its device key and is not
			// re-enrolled, but the person still asked for Beacon Cloud MCP.
			connectCloudMCPFromOnboarding(cmd, false)
		}
		return false
	}
	// The install is complete and stands on its own; a failed connect is reported with the
	// retry command rather than turning a working install into an error.
	out := cmd.OutOrStdout()
	fmt.Fprintln(out)
	if err := connect(); err != nil {
		if summary != nil {
			fmt.Fprintln(out, "Beacon is installed on this machine, but it is not connected to Beacon Cloud yet.")
			_, _ = summary.backfill.WriteTo(out)
		}
		fmt.Fprintf(cmd.ErrOrStderr(), "beacon: managed ingest was not connected (%v). Run `beacon endpoint connect` to try again.\n", err)
		if onboarded.ConnectCloudMCP {
			fmt.Fprintln(cmd.ErrOrStderr(), "beacon: Beacon Cloud MCP was not registered either; run `beacon mcp connect` once the endpoint is connected.")
		}
		return false
	}
	recordDestinationAsymptote(cmd)
	if summary != nil {
		showDashboard(cmd, summary)
	}
	if onboarded.ConnectCloudMCP {
		connectCloudMCPFromOnboarding(cmd, summary != nil)
		return true
	}
	suggestMCPConnect(out, onboarded.Connect)
	return true
}

// showDashboard names the hosted dashboard and opens it, since that is where someone who just
// finished the wizard goes next. The browser is opened only where the person can see it: not with
// --no-browser, not over SSH (a browser there would open on the remote machine's screen, if
// anywhere), and not on a Linux machine without a display. A browser that fails to open is not
// worth a warning, because the URL is on screen either way.
func showDashboard(cmd *cobra.Command, summary *cloudSummary) {
	url := summary.dashboardURL
	if url == "" {
		url = dashboardHomeURL("")
	}
	line := "Dashboard: " + url
	if summary.uploading > 0 {
		line += " (your recent sessions appear within a minute)"
	} else {
		line += " (sessions appear within about 15 seconds of agent activity)"
	}
	fmt.Fprintln(cmd.OutOrStdout(), line)
	if endpointOpts.noBrowser || os.Getenv("SSH_CONNECTION") != "" || os.Getenv("SSH_TTY") != "" {
		return
	}
	if onboardingDisplayCheck() != nil {
		return
	}
	_ = onboardingOpenDashboard(url)
}

// suggestMCPConnect points a person who chose Beacon Cloud in the wizard, but turned Beacon
// Cloud MCP off, at `beacon mcp connect`. It only prints, and the unattended install paths never
// reach the wizard at all.
func suggestMCPConnect(out io.Writer, chosenInWizard bool) {
	if !chosenInWizard {
		return
	}
	fmt.Fprintln(out, "To let your agents search this history through Beacon Cloud MCP, run `beacon mcp connect`.")
}

func runEndpointStatus(cmd *cobra.Command, args []string) error {
	status := lifecycle.GetStatus(endpointUserMode(), endpointOpts.logPath)
	if endpointOpts.jsonOutput {
		var refresh *userRuntimesRefresh
		if record, ok := loadUserRuntimesRefresh(endpointUserMode()); ok {
			refresh = &record
		}
		return json.NewEncoder(os.Stdout).Encode(struct {
			lifecycle.Status
			Enforcement         bool                 `json:"enforcement"`
			UserRuntimesRefresh *userRuntimesRefresh `json:"user_runtimes_refresh,omitempty"`
		}{status, enforcementOn(), refresh})
	}
	return writeEndpointStatus(os.Stdout, status)
}

func writeEndpointStatus(w io.Writer, status lifecycle.Status) error {
	fmt.Fprintf(w, "Beacon Endpoint Agent %s\n", status.Version)
	if statusHasUnknown(status) {
		fmt.Fprintln(w, unknownStatusHint(endpointUserMode()))
	}
	fmt.Fprintf(w, "Config: %s\n", status.ConfigPath)
	fmt.Fprintf(w, "Runtime log: %s\n", status.LogPath)
	if status.RuntimeLog.Warning != "" {
		fmt.Fprintf(w, "Runtime log source: %s\n", status.RuntimeLog.Warning)
	}
	fmt.Fprintf(w, "Collector: grpc=%t http=%t", status.Collector.GRPCReady, status.Collector.HTTPReady)
	if status.Collector.Message != "" {
		fmt.Fprintf(w, " (%s)", status.Collector.Message)
	}
	fmt.Fprintln(w)
	fmt.Fprintf(w, "Service: %s", loadedRunning(status.Service))
	if status.Service.Message != "" {
		fmt.Fprintf(w, " (%s)", status.Service.Message)
	}
	fmt.Fprintln(w)
	for _, h := range status.Harnesses {
		if h.Detected {
			fmt.Fprintf(w, "Harness: %s %s telemetry=%s\n", h.DisplayName, h.Version, h.TelemetryStatus)
		}
	}
	for _, check := range status.Diagnostics {
		if check.Status != "ok" {
			fmt.Fprintf(w, "Diagnostic: %s %s (%s)\n", check.Name, check.Status, check.Message)
			if action := strings.TrimSpace(check.Action); action != "" {
				fmt.Fprintf(w, "  -> %s\n", action)
			}
		}
	}
	if status.LogAccess != "" {
		fmt.Fprintf(w, "Runtime log access: %s\n", status.LogAccess)
	}
	fmt.Fprintln(w, dashboardStatusLine(status))
	if line := managedTelemetryStatusLine(status.ManagedTelemetry); line != "" {
		fmt.Fprintln(w, line)
	}
	if line := cliAccessStatusLine(status.CLIAccess); line != "" {
		fmt.Fprintln(w, line)
	}
	switch {
	case status.LastEvent != "":
		fmt.Fprintln(w, "Last event: "+lastEventSummary(status, time.Now()))
	case status.LogAccess == asymptoteobserve.LogAccessRestricted && !readable(status.LogPath):
		// A restricted log is unreadable to an account outside its readers group, which is not the
		// same as empty.
		fmt.Fprintf(w, "Last event: unknown (this account cannot read the restricted log; run %s)\n", elevatedRunHint())
	default:
		fmt.Fprintln(w, "Last event: none")
	}
	for _, forwarder := range status.ScriptForwarders {
		fmt.Fprintln(w, scriptForwarderStatusLine(forwarder))
	}
	if status.SentinelForwarder != nil {
		fmt.Fprintln(w, sentinelForwarderStatusLine(*status.SentinelForwarder))
	}
	if status.VectorForwarder != nil {
		fmt.Fprintln(w, vectorForwarderStatusLine(*status.VectorForwarder))
	}
	if status.Netd != nil {
		fmt.Fprintln(w, netdStatusLine(*status.Netd))
	}
	otherForwarders := len(status.ScriptForwarders) > 0 || status.SentinelForwarder != nil || status.VectorForwarder != nil
	if line := cloudStatusLine(status.ManagedIngest, endpointUserMode(), otherForwarders); line != "" {
		fmt.Fprintln(w, line)
	}
	if line := enforcementStatusLine(); line != "" {
		fmt.Fprintln(w, line)
	}
	fmt.Fprintln(w, inventoryHeartbeatStatusLine(status.InventoryHeartbeat))
	fmt.Fprintln(w, sessionSyncStatusLine(status.SessionSync))
	if runtime.GOOS != "windows" {
		if userRuntimesRefreshUnreadable(endpointUserMode()) {
			fmt.Fprintf(w, "People's runtimes refreshed: unknown (this account cannot read the record; run %s)\n", elevatedRunHint())
		} else {
			fmt.Fprintln(w, userRuntimesRefreshStatusLine(loadUserRuntimesRefresh(endpointUserMode())))
		}
	}
	if hint := statusNextStepHint(status); hint != "" {
		fmt.Fprintln(w, hint)
	}
	return nil
}

// statusNextStepHint returns a single next-step line when plain-text status shows a problem:
// `beacon endpoint install` when endpoint config is missing, or `beacon endpoint doctor` when the
// collector/service is down, a diagnostic is non-ok, or no event has been recorded yet.
func statusNextStepHint(status lifecycle.Status) string {
	hasNonOKDiagnostic := false
	for _, check := range status.Diagnostics {
		if check.Name == "config" && check.Status == diagnostics.StatusFail {
			return "Run beacon endpoint install to configure Beacon"
		}
		if check.Status != diagnostics.StatusOK && check.Status != diagnostics.StatusUnknown {
			hasNonOKDiagnostic = true
		}
	}
	collectorDown := !status.Collector.GRPCReady || !status.Collector.HTTPReady
	serviceDown := !status.Service.Unknown && (!status.Service.Loaded || !status.Service.Running)
	restrictedUnreadable := status.LogAccess == asymptoteobserve.LogAccessRestricted && !readable(status.LogPath)
	noLastEvent := status.LastEvent == "" && !restrictedUnreadable
	if hasNonOKDiagnostic || collectorDown || serviceDown || noLastEvent {
		return "Run beacon endpoint doctor for details"
	}
	return ""
}

// lastEventSummary says how long ago the runtime log's last event arrived and which harness sent it,
// such as "3h ago (claude_code)". It falls back to "present" when the event has no timestamp.
func lastEventSummary(status lifecycle.Status, now time.Time) string {
	at, err := time.Parse(time.RFC3339Nano, status.LastEventAt)
	if err != nil {
		return "present"
	}
	summary := eventAge(at, now)
	if name := printableHarnessName(status.LastEventHarness); name != "" {
		summary += " (" + name + ")"
	}
	return summary
}

// eventAge is how long before now an event arrived, in the largest whole unit up to days. A
// timestamp ahead of now, from clock skew, reads as just now.
func eventAge(at, now time.Time) string {
	d := now.Sub(at)
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh ago", int(d.Hours()))
	default:
		return fmt.Sprintf("%dd ago", int(d.Hours()/24))
	}
}

// printableHarnessName keeps a harness name read from the log from writing control characters to
// the terminal.
func printableHarnessName(name string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return -1
	}, strings.TrimSpace(name))
}

// loadedRunning is a service's state as a status line prints it: "unknown" when this account could
// not ask, rather than the false the zero values would read as.
func loadedRunning(st service.Status) string {
	if st.Unknown {
		return "unknown"
	}
	return fmt.Sprintf("loaded=%t running=%t", st.Loaded, st.Running)
}

// statusHasUnknown reports whether any part of status could not be read for want of permission.
func statusHasUnknown(status lifecycle.Status) bool {
	if status.Service.Unknown || status.ManagedIngest.Unknown || status.ManagedIngest.Forwarder.Unknown {
		return true
	}
	for _, check := range status.Diagnostics {
		if check.Status == diagnostics.StatusUnknown {
			return true
		}
	}
	return false
}

func unknownStatusHint(userMode bool) string {
	command := "beacon endpoint status"
	if !userMode {
		command += " --system"
	}
	return fmt.Sprintf("Some checks are unknown because this account cannot read them; run `%s` %s for a full status.", command, elevatedRunHint())
}

func runEndpointDiscover(cmd *cobra.Command, args []string) error {
	discovered := harness.DiscoverAll()
	if endpointOpts.jsonOutput {
		if !endpointOpts.allTargets {
			filtered := []harness.Harness{}
			for _, h := range discovered {
				if h.Detected {
					filtered = append(filtered, h)
				}
			}
			return json.NewEncoder(os.Stdout).Encode(filtered)
		}
		return json.NewEncoder(os.Stdout).Encode(discovered)
	}
	for _, h := range discovered {
		if !endpointOpts.allTargets && !h.Detected {
			continue
		}
		state := "not detected"
		if h.Detected {
			state = "detected"
		}
		fmt.Printf("%s: %s, telemetry=%s", h.DisplayName, state, h.TelemetryStatus)
		if h.ExecutablePath != "" {
			fmt.Printf(", path=%s", h.ExecutablePath)
		}
		fmt.Println()
	}
	cfg := loadOrDefaultConfig()
	for _, h := range discovered {
		if h.Detected {
			event := schema.NewEvent(schema.NewEventOptions{
				Action:       "agent.detected",
				Category:     "inventory",
				Severity:     schema.SeverityInfo,
				AgentVersion: version.GetVersion(),
				Harness: schema.HarnessInfo{
					Name:           h.Name,
					Version:        h.Version,
					ExecutablePath: h.ExecutablePath,
					ConfigPath:     h.ConfigPath,
				},
				Message: h.DisplayName + " detected",
			})
			if _, err := writer.AppendEvent(event, writer.Options{Path: cfg.LogPath, UserMode: cfg.UserMode}); err != nil {
				return err
			}
		}
	}
	return nil
}

func runEndpointUninstall(cmd *cobra.Command, args []string) error {
	if endpointOpts.dryRun {
		return printPlannedActions(plannedUninstallActions())
	}
	// The logs the per-person hooks write to, read before the uninstall removes config.json: the
	// endpoint's own, and any an earlier uninstall could not finish removing hooks for.
	var hookLogs []string
	if !endpointUserMode() && uninstallPrivileged() && systemHooksRemovalSupported() {
		hookLogs = systemHookLogs(loadConfigForMode(false, endpointOpts.logPath).LogPath)
	}
	err := endpointLifecycleUninstall(lifecycle.UninstallOptions{UserMode: endpointUserMode(), LogPath: endpointOpts.logPath, KeepLogs: endpointOpts.keepLogs, KeepConfig: endpointOpts.keepConfig})
	// Here rather than in lifecycle.Uninstall, which repair runs too: a repair must keep them. Every
	// system uninstall, --keep-config included, because the Linux package removal runs that and no
	// install follows; like the managed Codex hooks it removes.
	if len(hookLogs) > 0 {
		problems, incomplete := removeSystemHooksFromAccounts(os.Stderr, hookLogs)
		if recordErr := recordPendingHookRemoval(hookLogs, len(problems) > 0 || incomplete); recordErr != nil {
			problems = append(problems, fmt.Sprintf("record the logs whose hooks are left for the next uninstall: %v", recordErr))
		}
		if len(problems) > 0 && err == nil {
			err = fmt.Errorf("endpoint uninstall left %d item(s) behind; run it again to retry:\n  %s", len(problems), strings.Join(problems, "\n  "))
		}
	}
	if err != nil {
		return err
	}
	// Here rather than in lifecycle.Uninstall, which repair runs too: repairing must keep enforcement.
	if endpointUserMode() {
		if err := removeUserEnforcement(); err != nil {
			return fmt.Errorf("removing user-mode enforcement: %w", err)
		}
	}
	fmt.Println("Endpoint service, config, and managed files removed.")
	return nil
}

func runEndpointRepair(cmd *cobra.Command, args []string) error {
	discovered := harness.DiscoverAll()
	selection, err := resolveEndpointTargets(endpointOpts.harnesses, discovered)
	if err != nil {
		return err
	}
	reportEndpointTargetSelection(cmd, selection)
	serviceKind, err := service.ParseKind(endpointOpts.serviceKind)
	if err != nil {
		return err
	}
	// Built once: it may read --otlp-forward-headers-file, and every later use takes this value.
	otlpForward, err := otlpForwardOptions()
	if err != nil {
		return err
	}
	vectorForwarder, err := vectorForwarderOptions()
	if err != nil {
		return err
	}
	if _, err := sessionSyncOption(); err != nil {
		return err
	}
	if _, err := dashboardSwitchOption(); err != nil {
		return err
	}
	if _, err := codexHooksOption(); err != nil {
		return err
	}
	if _, err := codexOTLPProtocolOption(); err != nil {
		return err
	}
	if _, err := runtimeTelemetryOption(); err != nil {
		return err
	}
	if _, err := runtimeTelemetryContentOption(); err != nil {
		return err
	}
	if _, err := endpointconfig.ParseClaudeMetricsTemporality(endpointOpts.claudeMetricsTemporality); err != nil {
		return err
	}
	if _, err := cliAccessOption(); err != nil {
		return err
	}
	if _, err := userHooksOption(); err != nil {
		return err
	}
	if err := validateInstallEmailFlag(); err != nil {
		return err
	}
	warnMissingOTLPForwardHeaders(cmd.ErrOrStderr(), otlpForward)
	if endpointOpts.dryRun {
		return printPlannedActions(plannedInstallActions(true, serviceKind, selection.OTLP, selection.Hooks))
	}
	// Resend only. Repair is a maintenance command and never asks a question, but a
	// signup that failed on a flaky network deserves the retry the docs promise.
	retryPendingOnboarding()
	result, err := endpointLifecycleRepair(endpointInstallOptions(selection, serviceKind, otlpForward, vectorForwarder))
	if err != nil {
		return err
	}
	fmt.Printf("Endpoint repaired. Manifest: %s\n", result.ManifestPath)
	reportSessionSyncJob(os.Stdout, result)
	reportNotifyJob(os.Stdout, result)
	reportLogAccess(os.Stdout, result)
	reportManagedForwarder(os.Stdout, cmd.ErrOrStderr(), result.ManagedForwarder)
	reportSentinelForwarder(os.Stdout, cmd.ErrOrStderr(), result.SentinelForwarder)
	reportVectorForwarder(os.Stdout, cmd.ErrOrStderr(), result)
	reportNetd(os.Stdout, cmd.ErrOrStderr(), result.Netd)
	reportCLIAccess(os.Stdout, cmd.ErrOrStderr(), result.CLIAccess)
	reconcileManagedTelemetry(os.Stdout, cmd.ErrOrStderr())
	printLingerGap(cmd.ErrOrStderr(), result)
	reportExcerptPlanError(cmd.ErrOrStderr(), result)
	installEndpointHooks(os.Stdout, cmd.ErrOrStderr(), selection)
	refreshAgentSkills(cmd.ErrOrStderr())
	return nil
}

// reportSessionSyncJob says where the scheduled session sync job was installed, or why it was not,
// when the setting is on; with it off (the default) install and repair say nothing about it.
func reportSessionSyncJob(out io.Writer, result lifecycle.InstallResult) {
	switch {
	case result.SessionSyncJobPath != "":
		fmt.Fprintf(out, "Scheduled session sync job: %s\n", result.SessionSyncJobPath)
	case result.SessionSyncJobDetail != "":
		fmt.Fprintf(out, "Scheduled session sync job not installed: %s\n", result.SessionSyncJobDetail)
	}
}

// reportNotifyJob says where the user-mode notification watcher was installed, or why it was not,
// when `notify.enabled` is on; with it off (the default) install and repair say nothing about it.
func reportNotifyJob(out io.Writer, result lifecycle.InstallResult) {
	switch {
	case result.NotifyJobPath != "":
		fmt.Fprintf(out, "Notification watcher job: %s\n", result.NotifyJobPath)
	case result.NotifyJobDetail != "":
		fmt.Fprintf(out, "Notification watcher job not installed: %s\n", result.NotifyJobDetail)
	}
}

// reportExcerptPlanError warns that install or repair could not write the rules store's excerpt
// plan, which it never fails for.
func reportExcerptPlanError(errOut io.Writer, result lifecycle.InstallResult) {
	if result.ExcerptPlanError == "" {
		return
	}
	fmt.Fprintf(errOut, "warning: %s\n", result.ExcerptPlanError)
	fmt.Fprintln(errOut, "warning: past the first 4 KB of a prompt, tool description, tool result or command output, Beacon's writers keep only what an older plan, or the plan of the built-in rules, matches; fix the cause and run `beacon endpoint repair`.")
}

func reportEndpointTargetSelection(cmd *cobra.Command, selection endpointTargetSelection) {
	if !selection.Automatic {
		return
	}
	out := cmd.OutOrStdout()
	var targets []string
	seen := map[string]bool{}
	for _, target := range append(append([]string(nil), selection.OTLP...), selection.Hooks...) {
		if !seen[target] {
			targets = append(targets, target)
			seen[target] = true
		}
	}
	if len(targets) == 0 {
		fmt.Fprintln(out, "No automatically installable runtimes were detected; no runtime integrations will be configured.")
	} else {
		fmt.Fprintf(out, "Automatically configuring detected runtimes: %s\n", strings.Join(targets, ", "))
	}
	for _, skipped := range selection.Skipped {
		fmt.Fprintf(out, "Detected %s but skipped automatic configuration: %s.\n", skipped.Name, skipped.Reason)
	}
}

// printLingerGap says so when the collector is running but will not outlive this login session.
//
// Install used to print an unbroken run of success lines here even when the systemd --user unit
// had no linger, so the user learned about it at their next logout, with collection already
// stopped. The headline is chosen by whether a remediation is known rather than by inspecting
// the detail text: a known-off linger gets the fact and the exact command, and an unverifiable
// one is reported as unverified instead of asserted as broken.
func printLingerGap(out io.Writer, result lifecycle.InstallResult) {
	if !result.LingerApplicable || result.LingerEnabled {
		return
	}
	if result.LingerRemediation == "" {
		fmt.Fprintln(out, "Warning: could not verify that collection survives logout.")
	} else {
		fmt.Fprintln(out, "Warning: the collector is running, but collection will stop when this user logs out.")
	}
	if result.LingerDetail != "" {
		fmt.Fprintf(out, "Detail: %s\n", result.LingerDetail)
	}
	if result.LingerRemediation != "" {
		fmt.Fprintf(out, "To keep collecting after logout, run: %s\n", result.LingerRemediation)
	}
}

// endpointInstallHookTargets is which of a selection's hook targets an install or repair writes in
// its own process. A privileged system run that detected its runtimes (auto) writes Codex's managed
// hooks, and the hooks it detected only when its home is a person's own (an elevated Windows shell,
// sudo keeping HOME): in root's or SYSTEM's home, where nobody runs agents, what it detected is
// root's, and each person's runtimes are set up by the per-user step a package install runs next
// (`user-config repair-installed`), which detects them in that person's own home. The managed Codex
// hooks are written whether or not root found Codex: Codex is found only on PATH, which root's
// rarely shares with the people who use the machine, and the managed file is what serves them. An
// endpoint whose user_hooks setting is off sets up nobody's runtimes, so it writes none of these
// (installEndpointHooks also takes out the managed Codex hooks). A named list, a user-mode install
// and an unprivileged run are unchanged.
// userHooksIncludes reports whether cfg's user_hooks selection covers target: false for "off",
// true for "auto" or "all", and otherwise true only when the comma-separated list names target.
func userHooksIncludes(cfg endpointconfig.Config, target string) bool {
	switch selection := cfg.UserHooksSelection(); selection {
	case endpointconfig.UserHooksOff:
		return false
	case endpointconfig.UserHooksAuto, endpointconfig.UserHooksAll:
		return true
	default:
		for _, value := range splitCSV(selection) {
			if resolved, ok := normalizeEndpointTarget(value); ok && resolved.Name == target {
				return true
			}
		}
		return false
	}
}

func endpointInstallHookTargets(selection endpointTargetSelection) []string {
	if !selection.Automatic || endpointUserMode() || !codexHooksPrivileged() {
		return selection.Hooks
	}
	cfg := installedEndpointConfig()
	if cfg.UserHooksSelection() == endpointconfig.UserHooksOff {
		return nil
	}
	var targets []string
	if privilegedRunInPersonsHome() {
		targets = append(targets, selection.Hooks...)
	}
	if writesManagedCodexHooks(cfg) && !slices.Contains(targets, "codex") {
		targets = append(targets, "codex")
	}
	if writesManagedCopilotHooks(cfg) && userHooksIncludes(cfg, "copilot") && !slices.Contains(targets, "copilot") {
		targets = append(targets, "copilot")
	}
	if writesManagedCursorHooks(cfg) && userHooksIncludes(cfg, "cursor") && !slices.Contains(targets, "cursor") {
		targets = append(targets, "cursor")
	}
	if writesManagedGrokHooks(cfg) && userHooksIncludes(cfg, "grok") && !slices.Contains(targets, "grok") {
		targets = append(targets, "grok")
	}
	return targets
}

// installEndpointHooks writes an install's or repair's own hook targets (endpointInstallHookTargets)
// and, on a privileged automatic run, takes out managed hooks that the endpoint's user_hooks
// setting no longer includes: they record every account's sessions, which off or an excluding list
// says not to monitor.
func installEndpointHooks(report, out io.Writer, selection endpointTargetSelection) {
	installHookTargetsFromEndpointInstall(report, out, endpointInstallHookTargets(selection))
	if !selection.Automatic || endpointUserMode() {
		return
	}
	cfg := installedEndpointConfig()
	if cfg.UserHooksSelection() == endpointconfig.UserHooksOff && writesManagedCodexHooks(cfg) {
		status, err := uninstallCodexManagedHooks()
		if err != nil {
			fmt.Fprintf(out, "Warning: could not remove Beacon's managed Codex hooks (user_hooks is off): %v\n", err)
		} else if strings.HasSuffix(status.Message, "removed") {
			fmt.Fprintf(report, "%s: %s (user_hooks is off)\n", status.Message, status.HooksPath)
		}
	}
	if !userHooksIncludes(cfg, "copilot") && writesManagedCopilotHooks(cfg) {
		reason := "user_hooks is off"
		if cfg.UserHooksSelection() != endpointconfig.UserHooksOff {
			reason = "copilot is not in user_hooks"
		}
		status, err := uninstallCopilotManagedHooks()
		if err != nil {
			fmt.Fprintf(out, "Warning: could not remove Beacon's managed Copilot CLI hooks (%s): %v\n", reason, err)
		} else if strings.HasSuffix(status.Message, "removed") {
			fmt.Fprintf(report, "%s: %s (%s)\n", status.Message, status.HooksPath, reason)
		}
	}
	if !userHooksIncludes(cfg, "cursor") && writesManagedCursorHooks(cfg) {
		reason := "user_hooks is off"
		if cfg.UserHooksSelection() != endpointconfig.UserHooksOff {
			reason = "cursor is not in user_hooks"
		}
		status, err := uninstallCursorManagedHooks()
		if err != nil {
			fmt.Fprintf(out, "Warning: could not remove Beacon's managed Cursor hooks (%s): %v\n", reason, err)
		} else if strings.HasSuffix(status.Message, "removed") {
			fmt.Fprintf(report, "%s: %s (%s)\n", status.Message, status.HooksJSONPath, reason)
		}
	}
	if !userHooksIncludes(cfg, "grok") && writesManagedGrokHooks(cfg) {
		reason := "user_hooks is off"
		if cfg.UserHooksSelection() != endpointconfig.UserHooksOff {
			reason = "grok is not in user_hooks"
		}
		status, err := uninstallGrokManagedHooks()
		if err != nil {
			fmt.Fprintf(out, "Warning: could not remove Beacon's managed Grok hooks (%s): %v\n", reason, err)
		} else if strings.HasSuffix(status.Message, "removed") {
			fmt.Fprintf(report, "%s: %s (%s)\n", status.Message, status.HooksPath, reason)
		}
	}
}

// installedEndpointConfig is the config the install or repair just saved. A seam for tests.
var installedEndpointConfig = loadOrDefaultConfig

// uninstallCodexManagedHooks is endpointhooks.UninstallCodexManaged. A seam for tests.
var uninstallCodexManagedHooks = endpointhooks.UninstallCodexManaged

// uninstallCopilotManagedHooks is endpointhooks.UninstallCopilotManaged. A seam for tests.
var uninstallCopilotManagedHooks = endpointhooks.UninstallCopilotManaged

// uninstallCursorManagedHooks is endpointhooks.UninstallCursorManaged. A seam for tests.
var uninstallCursorManagedHooks = endpointhooks.UninstallCursorManaged

// uninstallGrokManagedHooks is endpointhooks.UninstallGrokManaged. A seam for tests.
var uninstallGrokManagedHooks = endpointhooks.UninstallGrokManaged

// privilegedRunInPersonsHome reports whether a privileged run's home is a person's own rather than
// root's, or, on Windows, whether its account is signed in to the machine. A seam for tests.
var privilegedRunInPersonsHome = defaultPrivilegedRunInPersonsHome

func defaultPrivilegedRunInPersonsHome() bool {
	if runtime.GOOS == "windows" {
		// Elevation does not say whose home this is: a separate administrator account ("Run as
		// different user") or a remote PowerShell session has a profile nobody runs agents in. Only
		// an account signed in to the machine, such as an administrator elevating in their own
		// session, is a person here; LocalSystem and the service accounts never are.
		return windowsRunsAsSignedInPerson()
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" || filepath.Clean(home) == "/" {
		return false
	}
	rootHomes := []string{"/root", "/var/root"}
	if root, err := user.LookupId("0"); err == nil && root.HomeDir != "" {
		rootHomes = append(rootHomes, root.HomeDir)
	}
	for _, rootHome := range rootHomes {
		if filepath.Clean(home) == filepath.Clean(rootHome) {
			return false
		}
	}
	return true
}

// installHookTargetsFromEndpointInstall installs the hook targets that ride an endpoint
// install or repair, says what it wrote on report, and reports the ones it could not write as
// warnings on out. What a runtime still needs from the person (a restart, a trust prompt) goes to
// stdout whatever report is, because that runtime collects nothing until it is done.
//
// By the time this runs the collector, its config, the service unit, and the OTLP settings
// are all in place, so the endpoint works. A hook that could not be written, most often a
// runtime settings file with a shape the merge does not understand, is one command away
// from being retried, and it used to turn that complete install into a non-zero exit that
// read as a broken endpoint. Every target is still attempted, so one runtime's settings
// file cannot stop another runtime's hooks from being installed.
func installHookTargetsFromEndpointInstall(report, out io.Writer, targets []string) {
	if len(targets) == 0 {
		return
	}
	cfg := loadOrDefaultConfig()
	if endpointOpts.logPath != "" {
		cfg.LogPath = endpointOpts.logPath
	}
	install := func(target string) error { return installEndpointHookTargetTo(report, os.Stdout, target, cfg) }
	if bin, ok := enforcedHookBeacon(context.Background(), out, cfg); ok {
		install = func(target string) error {
			return installHooksWithEnterpriseBeacon(context.Background(), bin, cfg, "--harness", target)
		}
	}
	var failed []string
	for _, target := range targets {
		if err := install(target); err != nil {
			failed = append(failed, target)
			fmt.Fprintf(out, "Warning: %s hooks were not installed: %v\n", target, err)
		}
	}
	if len(failed) > 0 {
		fmt.Fprintf(out, "The endpoint is installed without them. Retry with: beacon endpoint hooks install --harness %s\n", strings.Join(failed, ","))
	}
}
