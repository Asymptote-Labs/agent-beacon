package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/lifecycle"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/zedsession"
	"github.com/spf13/cobra"
)

// `beacon endpoint zed` collects telemetry from Zed's built-in agent.
//
// It is a command rather than an install step because Zed's built-in agent has nothing to install
// into: it exposes no hook, plugin, or OpenTelemetry surface. What it has is a durable thread store,
// so collecting from it means reading that store, which is an action rather than a configuration.
// External agents Zed runs over the Agent Client Protocol are recorded by their own integrations.
//
// Everything it reads is already on this machine and nothing it does reaches the network.
var endpointZedCmd = &cobra.Command{
	Use:     "zed",
	Aliases: []string{"zed-agent"},
	Short:   "Collect telemetry from Zed's built-in agent",
	Long: `Collect endpoint telemetry from Zed's built-in agent.

Zed's built-in agent exposes no hook, plugin, or OpenTelemetry surface for third
parties, so Beacon reads the conversation threads Zed commits to its local thread
store (threads.db) and converts them into endpoint events marked
harness.collection_method=poll: Beacon sees what a turn did once Zed committed it,
rather than observing the agent as it works, so nothing here can hold or deny a
tool call. Agents Zed runs over the Agent Client Protocol (Claude Code, Codex,
Gemini CLI, and the like) are recorded by their own Beacon integrations.

Zed records no per-message timestamps, so each message event is stamped with the
thread's modification time at the sweep that first reads it; event times are per
sweep, not per action.

Reading is local and offline. Run 'sync' on a schedule, or with --watch, to keep
the runtime log current.`,
}

var endpointZedSyncCmd = &cobra.Command{
	Use:          "sync",
	Short:        "Read new Zed Agent thread messages into the runtime log",
	SilenceUsage: true,
	RunE:         runEndpointZedSync,
}

var endpointZedStatusCmd = &cobra.Command{
	Use:          "status",
	Short:        "Show Zed Agent threads on this machine and how much has been collected",
	SilenceUsage: true,
	RunE:         runEndpointZedStatus,
}

var endpointZedOpts struct {
	dataDir     string
	statePath   string
	logPath     string
	print       bool
	watch       bool
	interval    time.Duration
	rotateBytes int64
}

func init() {
	endpointCmd.AddCommand(endpointZedCmd)
	endpointZedCmd.AddCommand(endpointZedSyncCmd)
	endpointZedCmd.AddCommand(endpointZedStatusCmd)

	for _, c := range []*cobra.Command{endpointZedSyncCmd, endpointZedStatusCmd} {
		f := c.Flags()
		f.StringVar(&endpointZedOpts.dataDir, "data-dir", "", "Zed data directory; threads/threads.db is read from inside it (default the platform Zed data directory)")
		f.StringVar(&endpointZedOpts.statePath, "state", "", "Collector cursor file (default ~/.beacon/endpoint/state/zed-sessions.json)")
		f.BoolVar(&endpointOpts.jsonOutput, "json", false, "Print the result as JSON")
		f.BoolVar(&endpointOpts.userMode, "user", true, "Use per-user endpoint paths")
		f.BoolVar(&endpointOpts.systemMode, "system", false, "Use system endpoint paths")
	}

	sync := endpointZedSyncCmd.Flags()
	sync.StringVar(&endpointZedOpts.logPath, "log-path", "", "Runtime JSONL log path (default resolved endpoint log)")
	sync.BoolVar(&endpointZedOpts.print, "print", false, "Print mapped events as JSON without writing them or advancing the cursor (dry run)")
	sync.BoolVar(&endpointZedOpts.watch, "watch", false, "Sweep continuously on --interval (default: one sweep then exit)")
	sync.DurationVar(&endpointZedOpts.interval, "interval", time.Minute, "Sweep interval for --watch")
	addSyncRotateBytesFlag(sync, &endpointZedOpts.rotateBytes)
}

func runEndpointZedSync(cmd *cobra.Command, args []string) error {
	if err := checkSyncRotateBytes(endpointZedOpts.rotateBytes); err != nil {
		return err
	}
	userMode := endpointUserMode()
	opts := zedsession.CollectOptions{
		RotateBytes: endpointZedOpts.rotateBytes,
		DataDir:     endpointZedOpts.dataDir,
		Print:       endpointZedOpts.print,
		Out:         cmd.OutOrStdout(),
		Write:       !endpointZedOpts.print,
		UserMode:    userMode,
	}
	// --print is a dry run in both directions: it neither writes the runtime log nor advances the
	// cursor, so running it twice shows the same events.
	if !endpointZedOpts.print {
		opts.StatePath = resolveZedStatePath(endpointZedOpts.statePath, userMode)
		opts.LogPath = lifecycle.ResolveRuntimeLog(userMode, endpointZedOpts.logPath).EffectiveLogPath
	}

	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	if endpointZedOpts.watch && !endpointZedOpts.print {
		return watchZed(ctx, cmd, opts)
	}

	summary, err := collectUnderSweepLock(opts.Write, opts.UserMode, endpointSweepLockWait, zedsession.CollectOnce, opts)
	if sweepDidNotRun(err) {
		return err
	}
	reportZedSweep(cmd, summary)
	return err
}

func watchZed(ctx context.Context, cmd *cobra.Command, opts zedsession.CollectOptions) error {
	interval := endpointZedOpts.interval
	if interval < 5*time.Second {
		interval = 5 * time.Second
	}
	for {
		summary, err := collectUnderSweepLock(opts.Write, opts.UserMode, 0, zedsession.CollectOnce, opts)
		if err != nil {
			fmt.Fprintf(cmd.ErrOrStderr(), "zed sync error: %v\n", err)
		}
		reportZedSweep(cmd, summary)
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(interval):
		}
	}
}

func reportZedSweep(cmd *cobra.Command, summary zedsession.SummaryResult) {
	if endpointZedOpts.print {
		return
	}
	if endpointOpts.jsonOutput {
		_ = json.NewEncoder(cmd.OutOrStdout()).Encode(summary)
		return
	}
	fmt.Fprintf(cmd.OutOrStdout(), "zed sync: %d threads, %d changed, %d events, %d errors",
		summary.Sessions, summary.SessionsChanged, summary.EventsEmitted, summary.Errors)
	if summary.Skipped > 0 {
		fmt.Fprintf(cmd.OutOrStdout(), ", %d skipped (legacy format)", summary.Skipped)
	}
	fmt.Fprintln(cmd.OutOrStdout())
	reportSyncRetention(cmd.OutOrStdout(), summary.Retention)
}

func runEndpointZedStatus(cmd *cobra.Command, args []string) error {
	store := zedsession.NewStore(endpointZedOpts.dataDir)
	refs, err := store.List()
	if err != nil {
		return err
	}
	statePath := resolveZedStatePath(endpointZedOpts.statePath, endpointUserMode())
	state, err := zedsession.LoadState(statePath)
	if err != nil {
		return err
	}
	type status struct {
		DataDir   string `json:"data_dir"`
		DBPath    string `json:"db_path"`
		Present   bool   `json:"present"`
		StatePath string `json:"state_path"`
		Threads   int    `json:"threads"`
		Collected int    `json:"collected"`
	}
	out := status{DataDir: store.DataDir, DBPath: store.DBPath, Present: store.Exists(), StatePath: statePath, Threads: len(refs)}
	for _, ref := range refs {
		if cursor := state.Sessions[ref.ID]; cursor != nil && cursor.Started && cursor.UpdatedAtMS >= ref.ModTimeUnixMS {
			out.Collected++
		}
	}
	if endpointOpts.jsonOutput {
		return json.NewEncoder(cmd.OutOrStdout()).Encode(out)
	}
	if !out.Present {
		fmt.Fprintf(cmd.OutOrStdout(), "zed threads: none (%s does not exist)\n", out.DBPath)
		return nil
	}
	fmt.Fprintf(cmd.OutOrStdout(), "zed threads: %d found, %d collected (%s)\n", out.Threads, out.Collected, out.DBPath)
	if out.Collected < out.Threads {
		fmt.Fprintln(cmd.OutOrStdout(), "  run `beacon endpoint zed sync` to collect new committed threads")
	}
	return nil
}

// resolveZedStatePath picks the cursor file for the mode the sweep runs in: a system sweep keeps its
// cursor beside the system state rather than in one operator's home.
func resolveZedStatePath(path string, userMode bool) string {
	if strings.TrimSpace(path) != "" {
		return path
	}
	if userMode {
		return zedsession.DefaultStatePath()
	}
	return filepath.Join(endpointconfig.BaseDir(false), "state", "zed-sessions.json")
}
