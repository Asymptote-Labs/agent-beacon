package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/lifecycle"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/opencodesession"
	"github.com/spf13/cobra"
)

var endpointKiloCmd = &cobra.Command{
	Use:   "kilo",
	Short: "Collect telemetry from Kilo Code local sessions",
	Long: `Collect endpoint telemetry from Kilo Code's local session store.

Beacon's normal Kilo Code integration uses a managed plugin for live capture.
This command reads Kilo's committed local kilo.db or legacy storage tree
so historical sessions and sessions that ran without Beacon's plugin can still be
represented in the local endpoint log. Every emitted event is marked
harness.collection_method=poll: Beacon sees what Kilo already wrote, so
nothing here can hold or deny a tool call.`,
}

var endpointKiloSyncCmd = &cobra.Command{
	Use:          "sync",
	Short:        "Read new Kilo Code session records into the runtime log",
	SilenceUsage: true,
	RunE:         runEndpointKiloSync,
}

var endpointKiloStatusCmd = &cobra.Command{
	Use:          "status",
	Short:        "Show Kilo Code local sessions and collection progress",
	SilenceUsage: true,
	RunE:         runEndpointKiloStatus,
}

var endpointKiloOpts struct {
	dataDir     string
	statePath   string
	logPath     string
	print       bool
	watch       bool
	interval    time.Duration
	rotateBytes int64
}

func init() {
	endpointCmd.AddCommand(endpointKiloCmd)
	endpointKiloCmd.AddCommand(endpointKiloSyncCmd)
	endpointKiloCmd.AddCommand(endpointKiloStatusCmd)

	for _, c := range []*cobra.Command{endpointKiloSyncCmd, endpointKiloStatusCmd} {
		f := c.Flags()
		f.StringVar(&endpointKiloOpts.dataDir, "data-dir", "", "Kilo data directory or kilo.db path (default $XDG_DATA_HOME/kilo or ~/.local/share/kilo, honoring KILO_DB)")
		f.StringVar(&endpointKiloOpts.statePath, "state", "", "Collector cursor file (default ~/.beacon/endpoint/state/kilo-sessions.json)")
		f.BoolVar(&endpointOpts.jsonOutput, "json", false, "Print the result as JSON")
		f.BoolVar(&endpointOpts.userMode, "user", true, "Use per-user endpoint paths")
		f.BoolVar(&endpointOpts.systemMode, "system", false, "Use system endpoint paths")
	}

	sync := endpointKiloSyncCmd.Flags()
	sync.StringVar(&endpointKiloOpts.logPath, "log-path", "", "Runtime JSONL log path (default resolved endpoint log)")
	sync.BoolVar(&endpointKiloOpts.print, "print", false, "Print mapped events as JSON without writing them or advancing the cursor (dry run)")
	sync.BoolVar(&endpointKiloOpts.watch, "watch", false, "Sweep continuously on --interval (default: one sweep then exit)")
	sync.DurationVar(&endpointKiloOpts.interval, "interval", time.Minute, "Sweep interval for --watch")
	addSyncRotateBytesFlag(sync, &endpointKiloOpts.rotateBytes)
}

func runEndpointKiloSync(cmd *cobra.Command, args []string) error {
	if err := checkSyncRotateBytes(endpointKiloOpts.rotateBytes); err != nil {
		return err
	}
	userMode := endpointUserMode()
	opts := opencodesession.CollectOptions{
		Harness:     opencodesession.HarnessKilo,
		RotateBytes: endpointKiloOpts.rotateBytes,
		DataDir:     endpointKiloOpts.dataDir,
		Print:       endpointKiloOpts.print,
		Out:         cmd.OutOrStdout(),
		Write:       !endpointKiloOpts.print,
		UserMode:    userMode,
	}
	if !endpointKiloOpts.print {
		opts.StatePath = resolveKiloStatePath(endpointKiloOpts.statePath, userMode)
		opts.LogPath = lifecycle.ResolveRuntimeLog(userMode, endpointKiloOpts.logPath).EffectiveLogPath
	}
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	if endpointKiloOpts.watch && !endpointKiloOpts.print {
		return watchKilo(ctx, cmd, opts)
	}
	summary, err := collectUnderSweepLock(opts.Write, opts.UserMode, endpointSweepLockWait, opencodesession.CollectOnce, opts)
	if sweepDidNotRun(err) {
		return err
	}
	reportKiloSweep(cmd, summary)
	return err
}

func watchKilo(ctx context.Context, cmd *cobra.Command, opts opencodesession.CollectOptions) error {
	interval := endpointKiloOpts.interval
	if interval < 5*time.Second {
		interval = 5 * time.Second
	}
	for {
		summary, err := collectUnderSweepLock(opts.Write, opts.UserMode, 0, opencodesession.CollectOnce, opts)
		if err != nil {
			fmt.Fprintf(cmd.ErrOrStderr(), "kilo sync error: %v\n", err)
		}
		reportKiloSweep(cmd, summary)
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(interval):
		}
	}
}

func reportKiloSweep(cmd *cobra.Command, summary opencodesession.Summary) {
	if endpointKiloOpts.print {
		return
	}
	if endpointOpts.jsonOutput {
		_ = json.NewEncoder(cmd.OutOrStdout()).Encode(summary)
		return
	}
	fmt.Fprintf(cmd.OutOrStdout(), "kilo sync: %d traces, %d changed, %d events, %d errors\n",
		summary.Traces, summary.TracesChanged, summary.EventsEmitted, summary.Errors)
	reportSyncRetention(cmd.OutOrStdout(), summary.Retention)
}

func runEndpointKiloStatus(cmd *cobra.Command, args []string) error {
	store, err := opencodesession.NewStoreForHarness(endpointKiloOpts.dataDir, opencodesession.HarnessKilo)
	if err != nil {
		return err
	}
	statePath := resolveKiloStatePath(endpointKiloOpts.statePath, endpointUserMode())
	state, err := opencodesession.LoadStateFor(statePath, opencodesession.HarnessKilo)
	if err != nil {
		return err
	}
	refs, listErr := store.List()
	if listErr != nil && len(refs) == 0 {
		return listErr
	}
	report := openCodeStatusReport{
		DataDir:    store.DataDir,
		SQLitePath: store.SQLitePath,
		LegacyDir:  store.LegacyStorageDir,
		Present:    store.Exists(),
		StatePath:  statePath,
		Traces:     make([]openCodeStatusRef, 0, len(refs)),
	}
	for _, ref := range refs {
		cursor := state.Traces[string(ref.Kind)+":"+ref.ID]
		status := openCodeStatusRef{
			ID:         ref.ID,
			Source:     string(ref.Kind),
			Workspace:  ref.Directory,
			Collected:  cursor != nil && cursor.UpdatedAtMS >= ref.UpdatedAtUnixMS,
			SizeBytes:  ref.SizeBytes,
			SourcePath: ref.SourcePath,
		}
		if ref.UpdatedAtUnixMS > 0 {
			status.UpdatedAt = time.UnixMilli(ref.UpdatedAtUnixMS).UTC().Format(time.RFC3339)
		}
		if cursor != nil {
			status.EventsRead = cursor.LastOrder
		}
		report.Traces = append(report.Traces, status)
	}
	if endpointOpts.jsonOutput {
		return json.NewEncoder(cmd.OutOrStdout()).Encode(report)
	}
	if !report.Present {
		fmt.Fprintf(cmd.OutOrStdout(), "Kilo Code session store not found at %s\n", report.DataDir)
		return listErr
	}
	fmt.Fprintf(cmd.OutOrStdout(), "Kilo Code session store: %s\n", report.DataDir)
	fmt.Fprintf(cmd.OutOrStdout(), "State: %s\n", report.StatePath)
	for _, trace := range report.Traces {
		collected := "pending"
		if trace.Collected {
			collected = "collected"
		}
		updated := trace.UpdatedAt
		if updated == "" {
			updated = "unknown"
		}
		fmt.Fprintf(cmd.OutOrStdout(), "  %s [%s] %s events=%d updated=%s", trace.ID, trace.Source, collected, trace.EventsRead, updated)
		if trace.Workspace != "" {
			fmt.Fprintf(cmd.OutOrStdout(), " workspace=%s", trace.Workspace)
		}
		fmt.Fprintln(cmd.OutOrStdout())
	}
	return listErr
}

func resolveKiloStatePath(path string, userMode bool) string {
	if strings.TrimSpace(path) != "" {
		return path
	}
	if !userMode {
		if dir := filepath.Dir(lifecycle.ResolveRuntimeLog(false, "").EffectiveLogPath); dir != "" && dir != "." {
			return filepath.Join(dir, "kilo-sessions.json")
		}
	}
	return opencodesession.DefaultStatePathFor(opencodesession.HarnessKilo)
}
