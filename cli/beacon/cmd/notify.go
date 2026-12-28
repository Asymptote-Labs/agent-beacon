package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/spf13/cobra"

	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/detect"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/lifecycle"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/notify"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/threatrules"
)

var notifyOpts struct {
	userMode          bool
	systemMode        bool
	logPath           string
	rulesDir          string
	dashboardURL      string
	approvalWait      time.Duration
	longTaskThreshold time.Duration
	rateLimit         time.Duration
	jsonOutput        bool
}

var notifyCmd = &cobra.Command{
	Use:   "notify",
	Short: "Manage local desktop notifications for agent activity",
	Long: "Follow local Beacon agent telemetry and display desktop notifications when an approval is " +
		"waiting, a long task finishes, a session goes idle, or a high/critical security finding fires. " +
		"Notifications are local-only, user-mode only, and never include prompt text.",
}

var notifyWatchCmd = &cobra.Command{
	Use:          "watch",
	Short:        "Follow the runtime log and emit local desktop notifications",
	SilenceUsage: true,
	Args:         cobra.NoArgs,
	RunE:         runNotifyWatch,
}

var notifyEnableCmd = &cobra.Command{
	Use:   "enable",
	Short: "Turn local desktop notifications on and install the user-mode watcher",
	Long: "Records `notify.enabled: true` in the user endpoint config (leaving all other settings " +
		"unchanged) and installs and starts the user-mode watcher service (macOS LaunchAgent, " +
		"Linux systemd --user service, or Windows logon Task Scheduler task). System-mode installs " +
		"never enable desktop notifications.",
	SilenceUsage: true,
	Args:         cobra.NoArgs,
	RunE:         func(cmd *cobra.Command, args []string) error { return runNotifySet(cmd, true) },
}

var notifyDisableCmd = &cobra.Command{
	Use:   "disable",
	Short: "Turn local desktop notifications off and remove the user-mode watcher",
	Long: "Records `notify.enabled: false` in the user endpoint config (preserving any custom " +
		"`notify.events` settings) and stops and removes the user-mode watcher service.",
	SilenceUsage: true,
	Args:         cobra.NoArgs,
	RunE:         func(cmd *cobra.Command, args []string) error { return runNotifySet(cmd, false) },
}

var notifyStatusCmd = &cobra.Command{
	Use:          "status",
	Short:        "Show local desktop notification settings and watcher status",
	SilenceUsage: true,
	Args:         cobra.NoArgs,
	RunE:         runNotifyStatus,
}

// setNotify, getNotifyStatus, newNotifySender, and notifyWatchAfterRead are indirected so command
// tests do not touch real service managers or rely on wall-clock sleeps.
var (
	setNotify       = lifecycle.SetNotify
	getNotifyStatus = lifecycle.GetNotifyStatus
	newNotifySender = func(cmd *cobra.Command) notify.Notifier {
		return &notify.PlatformNotifier{WarnOut: cmd.ErrOrStderr()}
	}
	notifyWatchAfterRead func()
)

func runNotifyWatch(cmd *cobra.Command, args []string) error {
	userMode := flagsUserMode(notifyOpts.userMode, notifyOpts.systemMode)
	if !userMode {
		return fmt.Errorf("local desktop notifications are user-mode only; system-mode installs never enable them")
	}

	cfg := loadConfigForMode(true, notifyOpts.logPath)
	events := endpointconfig.NotifyEventsConfig(cfg)
	runtimeLog := lifecycle.ResolveRuntimeLog(true, notifyOpts.logPath)
	if runtimeLog.Warning != "" {
		fmt.Fprintf(cmd.ErrOrStderr(), "warning: %s\n", runtimeLog.Warning)
	}

	var compiledRules []*threatrules.CompiledRule
	if events.Finding {
		loaded, err := detect.LoadScanRules(true, notifyOpts.rulesDir)
		if err != nil {
			var noRules *detect.NoRulesError
			if !errors.As(err, &noRules) {
				fmt.Fprintf(cmd.ErrOrStderr(), "warning: could not load threat rules for notifications: %v\n", err)
			}
		} else {
			detect.WarnSkipped(cmd.ErrOrStderr(), loaded.Skipped, loaded.Invalid)
			compiledRules = loaded.Rules
		}
	}

	dashboardURL := strings.TrimSpace(notifyOpts.dashboardURL)
	if dashboardURL == "" && cfg.Notify != nil {
		dashboardURL = strings.TrimSpace(cfg.Notify.DashboardURL)
	}

	engine, err := notify.NewEngine(notify.Options{
		Events:            events,
		ApprovalWait:      notifyOpts.approvalWait,
		LongTaskThreshold: notifyOpts.longTaskThreshold,
		RateLimit:         notifyOpts.rateLimit,
		DashboardURL:      dashboardURL,
		Rules:             compiledRules,
		Notifier:          newNotifySender(cmd),
		WarnOut:           cmd.ErrOrStderr(),
	})
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt)
	defer stop()

	opts := tailOptions{
		path:         runtimeLog.EffectiveLogPath,
		pollInterval: tailDefaultPollInterval,
		wait:         tailPollWait,
		afterRead:    notifyWatchAfterRead,
	}
	return followLogStream(ctx, opts, func(record tailRecord) error {
		if err := engine.ProcessEvent(ctx, record.event, time.Now()); err != nil {
			fmt.Fprintf(cmd.ErrOrStderr(), "warning: notification delivery failed: %v\n", err)
		}
		return nil
	}, func(ctx context.Context) error {
		if err := engine.Tick(ctx, time.Now()); err != nil {
			fmt.Fprintf(cmd.ErrOrStderr(), "warning: notification delivery failed: %v\n", err)
		}
		return nil
	})
}

func runNotifySet(cmd *cobra.Command, enabled bool) error {
	userMode := flagsUserMode(notifyOpts.userMode, notifyOpts.systemMode)
	if !userMode {
		return fmt.Errorf("local desktop notifications are user-mode only; system-mode installs never enable them")
	}
	result, err := setNotify(lifecycle.NotifyJobOptions{
		UserMode: true,
		Program:  lifecycle.DefaultInventoryJobProgram(true),
		LogPath:  notifyOpts.logPath,
		Load:     true,
	}, enabled)
	if err != nil {
		return err
	}
	fmt.Fprintln(cmd.OutOrStdout(), notifyReconcileMessage(result))
	return nil
}

func runNotifyStatus(cmd *cobra.Command, args []string) error {
	userMode := flagsUserMode(notifyOpts.userMode, notifyOpts.systemMode)
	if !userMode {
		return fmt.Errorf("local desktop notifications are user-mode only; system-mode installs never enable them")
	}
	status := getNotifyStatus(notifyOpts.logPath)
	if notifyOpts.jsonOutput {
		enc := json.NewEncoder(cmd.OutOrStdout())
		enc.SetIndent("", "  ")
		return enc.Encode(status)
	}
	out := cmd.OutOrStdout()
	if !status.Enabled {
		fmt.Fprintln(out, "Desktop notifications: off (turn on with `beacon notify enable`)")
	} else {
		line := fmt.Sprintf("Desktop notifications: on (watcher loaded=%t, running=%t)", status.Job.Loaded, status.Job.Running)
		if !status.Job.Loaded && status.Job.Message != "" {
			line += " (" + status.Job.Message + ")"
		}
		fmt.Fprintln(out, line)
	}
	fmt.Fprintf(out, "Events: approval=%t, long_task=%t, session_idle=%t, finding=%t\n",
		status.Events.Approval, status.Events.LongTask, status.Events.SessionIdle, status.Events.Finding)
	return nil
}

func notifyReconcileMessage(result lifecycle.NotifyJobResult) string {
	switch {
	case !result.Enabled:
		return "Local desktop notifications are off (turn them on with `beacon notify enable`); watcher removed."
	case result.Skipped != "":
		return "Local desktop notifications enabled in config, but watcher was not installed: " + result.Skipped
	default:
		return "Local desktop notifications enabled and watcher installed (" + result.UnitPath + ")."
	}
}

func init() {
	rootCmd.AddCommand(notifyCmd)
	notifyCmd.AddCommand(notifyWatchCmd)
	notifyCmd.AddCommand(notifyEnableCmd)
	notifyCmd.AddCommand(notifyDisableCmd)
	notifyCmd.AddCommand(notifyStatusCmd)

	for _, c := range []*cobra.Command{notifyWatchCmd, notifyEnableCmd, notifyDisableCmd, notifyStatusCmd} {
		c.Flags().BoolVar(&notifyOpts.userMode, "user", true, "Use per-user endpoint paths")
		c.Flags().BoolVar(&notifyOpts.systemMode, "system", false, "System endpoint paths (not supported for desktop notifications)")
		c.Flags().StringVar(&notifyOpts.logPath, "log-path", "", "Runtime JSONL log path (default: resolved from config)")
	}
	notifyWatchCmd.Flags().StringVar(&notifyOpts.rulesDir, "rules", "", "Rule directory to evaluate findings with, instead of the store and baseline")
	notifyWatchCmd.Flags().StringVar(&notifyOpts.dashboardURL, "dashboard-url", "", "Loopback http:// base URL for click-to-open session links (requires dashboard running with a fixed --addr and active browser cookie)")
	notifyWatchCmd.Flags().DurationVar(&notifyOpts.approvalWait, "approval-wait", notify.DefaultApprovalWait, "Wait time before notifying on an unresolved approval")
	notifyWatchCmd.Flags().DurationVar(&notifyOpts.longTaskThreshold, "long-task", notify.DefaultLongTaskThreshold, "Minimum turn duration before notifying on a completed response")
	notifyWatchCmd.Flags().DurationVar(&notifyOpts.rateLimit, "rate-limit", notify.DefaultRateLimit, "Minimum interval between notifications per session and trigger")
	addJobEnvFlag(notifyWatchCmd)

	notifyStatusCmd.Flags().BoolVar(&notifyOpts.jsonOutput, "json", false, "Output notification status as JSON")
}
