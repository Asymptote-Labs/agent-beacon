package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/crushsession"
	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	endpointintegrations "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/integrations"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/lifecycle"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionsync"
	"github.com/spf13/cobra"
)

var endpointCrushCmd = &cobra.Command{
	Use:     "crush",
	Aliases: []string{"charm-crush"},
	Short:   "Collect telemetry from Charm Crush sessions",
	Long: `Collect endpoint telemetry from Charm Crush's local session stores.

The live Crush hook integration remains available through
'beacon endpoint hooks install --harness crush'. Crush keeps one SQLite
database per project, <project>/.crush/crush.db, and lists the projects in
projects.json in its data directory ($CRUSH_GLOBAL_DATA, $XDG_DATA_HOME/crush,
or ~/.local/share/crush). This command reads those databases and converts them
into endpoint events marked harness.collection_method=poll: prompts, agent
replies, reasoning and session cost, which the hook payloads do not carry. It
cannot hold, allow or deny tool calls, and it records no token counts, because
Crush keeps only the latest model call's. Sessions the live hooks already cover
get only what the hooks cannot carry.`,
}

var endpointCrushSyncCmd = &cobra.Command{
	Use:          "sync",
	Short:        "Read new Crush session records into the runtime log",
	SilenceUsage: true,
	RunE:         runEndpointCrushSync,
}

var endpointCrushStatusCmd = &cobra.Command{
	Use:          "status",
	Short:        "Show Crush sessions on this machine and how much has been collected",
	SilenceUsage: true,
	RunE:         runEndpointCrushStatus,
}

var endpointCrushOpts struct {
	dataDir     string
	database    string
	statePath   string
	logPath     string
	print       bool
	watch       bool
	interval    time.Duration
	rotateBytes int64
}

func init() {
	endpointCmd.AddCommand(endpointCrushCmd)
	endpointCrushCmd.AddCommand(endpointCrushSyncCmd)
	endpointCrushCmd.AddCommand(endpointCrushStatusCmd)

	for _, c := range []*cobra.Command{endpointCrushSyncCmd, endpointCrushStatusCmd} {
		f := c.Flags()
		f.StringVar(&endpointCrushOpts.dataDir, "data-dir", "", "Crush data directory holding projects.json (default $CRUSH_GLOBAL_DATA, $XDG_DATA_HOME/crush, or ~/.local/share/crush)")
		f.StringVar(&endpointCrushOpts.database, "db", "", "Read only this crush.db instead of every project in projects.json")
		f.StringVar(&endpointCrushOpts.statePath, "state", "", "Collector cursor file (default ~/.beacon/endpoint/state/crush-sessions.json)")
		f.BoolVar(&endpointOpts.jsonOutput, "json", false, "Print the result as JSON")
		f.BoolVar(&endpointOpts.userMode, "user", true, "Use per-user endpoint paths")
		f.BoolVar(&endpointOpts.systemMode, "system", false, "Use system endpoint paths")
	}

	sync := endpointCrushSyncCmd.Flags()
	sync.StringVar(&endpointCrushOpts.logPath, "log-path", "", "Runtime JSONL log path (default resolved endpoint log)")
	sync.BoolVar(&endpointCrushOpts.print, "print", false, "Print mapped events as JSON without writing them or advancing the cursor (dry run)")
	sync.BoolVar(&endpointCrushOpts.watch, "watch", false, "Sweep continuously on --interval (default: one sweep then exit)")
	sync.DurationVar(&endpointCrushOpts.interval, "interval", time.Minute, "Sweep interval for --watch")
	addSyncRotateBytesFlag(sync, &endpointCrushOpts.rotateBytes)
}

func runEndpointCrushSync(cmd *cobra.Command, args []string) error {
	if err := checkSyncRotateBytes(endpointCrushOpts.rotateBytes); err != nil {
		return err
	}
	userMode := endpointUserMode()
	logPath := lifecycle.ResolveRuntimeLog(userMode, endpointCrushOpts.logPath).EffectiveLogPath
	opts := crushsession.CollectOptions{
		Options: sessionsync.Options{
			RotateBytes: endpointCrushOpts.rotateBytes,
			Print:       endpointCrushOpts.print,
			Out:         cmd.OutOrStdout(),
			Write:       !endpointCrushOpts.print,
			UserMode:    userMode,
		},
		DataDir:  endpointCrushOpts.dataDir,
		Database: endpointCrushOpts.database,
		// Coverage comes from the log this sweep writes to in print mode too, so a dry run
		// shows exactly what a real sweep would write.
		LiveCoverage: endpointCrushLiveCoverage(logPath),
	}
	if !endpointCrushOpts.print {
		opts.StatePath = resolveCrushStatePath(endpointCrushOpts.statePath, userMode)
		opts.LogPath = logPath
	}

	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	if endpointCrushOpts.watch && !endpointCrushOpts.print {
		return watchCrush(ctx, cmd, opts)
	}
	summary, err := collectUnderSweepLock(opts.Write, opts.UserMode, endpointSweepLockWait, crushsession.CollectOnce, opts)
	if sweepDidNotRun(err) {
		return err
	}
	reportCrushSweep(cmd, summary, crushsession.NewStore(opts.DataDir, opts.Database))
	return err
}

func watchCrush(ctx context.Context, cmd *cobra.Command, opts crushsession.CollectOptions) error {
	interval := endpointCrushOpts.interval
	if interval < 5*time.Second {
		interval = 5 * time.Second
	}
	for {
		// Rebuilt every tick: a session the hooks start covering after the watch began would
		// otherwise be recorded twice.
		opts.LiveCoverage = endpointCrushLiveCoverage(opts.LogPath)
		summary, err := collectUnderSweepLock(opts.Write, opts.UserMode, 0, crushsession.CollectOnce, opts)
		if err != nil {
			fmt.Fprintf(cmd.ErrOrStderr(), "crush sync error: %v\n", err)
		}
		reportCrushSweep(cmd, summary, crushsession.NewStore(opts.DataDir, opts.Database))
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(interval):
		}
	}
}

// crushStoreSource names what a store reads, for a report that found nothing.
func crushStoreSource(store crushsession.Store) string {
	if store.Database != "" {
		return store.Database
	}
	return store.ProjectsPath()
}

func reportCrushSweep(cmd *cobra.Command, summary crushsession.SummaryResult, store crushsession.Store) {
	if endpointCrushOpts.print {
		return
	}
	if endpointOpts.jsonOutput {
		_ = json.NewEncoder(cmd.OutOrStdout()).Encode(summary)
		return
	}
	fmt.Fprintf(cmd.OutOrStdout(), "crush sync: %d sessions, %d changed, %d events, %d errors\n",
		summary.Sessions, summary.SessionsChanged, summary.EventsEmitted, summary.Errors)
	if summary.Sessions == 0 {
		fmt.Fprintf(cmd.OutOrStdout(), "  checked: %s\n", crushStoreSource(store))
	}
	reportSyncRetention(cmd.OutOrStdout(), summary.Retention)
	if summary.MalformedParts > 0 {
		fmt.Fprintf(cmd.OutOrStdout(), "  %d unreadable message part(s) in Crush databases\n", summary.MalformedParts)
	}
	if summary.EventsSuppressedLive > 0 {
		fmt.Fprintf(cmd.OutOrStdout(), "  %d event(s) skipped as already recorded by the live Crush hooks\n", summary.EventsSuppressedLive)
	}
}

func runEndpointCrushStatus(cmd *cobra.Command, args []string) error {
	store := crushsession.NewStore(endpointCrushOpts.dataDir, endpointCrushOpts.database)
	refs, listErr := store.List()
	if listErr != nil && len(refs) == 0 {
		return listErr
	}
	if listErr != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "warning: %v\n", listErr)
	}
	statePath := resolveCrushStatePath(endpointCrushOpts.statePath, endpointUserMode())
	state, err := crushsession.LoadState(statePath)
	if err != nil {
		return err
	}
	type status struct {
		Sessions  int      `json:"sessions"`
		Collected int      `json:"collected"`
		Databases []string `json:"databases"`
		StatePath string   `json:"state_path"`
		Source    string   `json:"source"`
	}
	out := status{Sessions: len(refs), StatePath: statePath, Source: crushStoreSource(store), Databases: []string{}}
	seen := map[string]bool{}
	for _, ref := range refs {
		if !seen[ref.Database.Path] {
			seen[ref.Database.Path] = true
			out.Databases = append(out.Databases, ref.Database.Path)
		}
		if state.Cursor(ref).Collected(ref) {
			out.Collected++
		}
	}
	if endpointOpts.jsonOutput {
		return json.NewEncoder(cmd.OutOrStdout()).Encode(out)
	}
	fmt.Fprintf(cmd.OutOrStdout(), "crush sessions: %d found in %d database(s), %d collected\n", out.Sessions, len(out.Databases), out.Collected)
	if out.Sessions == 0 {
		fmt.Fprintf(cmd.OutOrStdout(), "  checked: %s\n", out.Source)
	}
	if out.Collected < out.Sessions {
		fmt.Fprintln(cmd.OutOrStdout(), "  run `beacon endpoint crush sync` to collect new session records")
	}
	return nil
}

// resolveCrushStatePath picks the cursor file for the mode the sweep runs in: a system sweep
// collects for the machine, so its cursor sits beside the system state.
func resolveCrushStatePath(path string, userMode bool) string {
	if strings.TrimSpace(path) != "" {
		return path
	}
	if userMode {
		return crushsession.DefaultStatePath()
	}
	return filepath.Join(endpointconfig.BaseDir(false), "state", "crush-sessions.json")
}

// endpointCrushLiveCoverage is what the live Crush hooks recorded in the retained runtime log, for
// the sync command and the backfill runner alike.
func endpointCrushLiveCoverage(logPath string) sessionsync.LiveCoverage {
	return endpointintegrations.HookCoverage(logPath, "crush", crushsession.Harness)
}
