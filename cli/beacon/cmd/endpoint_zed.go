package cmd

import (
	"encoding/json"
	"fmt"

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
	dataDir string
	sessionSyncFlags
}

func init() {
	endpointCmd.AddCommand(endpointZedCmd)
	endpointZedCmd.AddCommand(endpointZedSyncCmd)
	endpointZedCmd.AddCommand(endpointZedStatusCmd)

	for _, c := range []*cobra.Command{endpointZedSyncCmd, endpointZedStatusCmd} {
		f := c.Flags()
		f.StringVar(&endpointZedOpts.dataDir, "data-dir", "", "Zed data directory; threads/threads.db is read from inside it (default the platform Zed data directory)")
	}
	endpointZedOpts.register(endpointZedSyncCmd, endpointZedStatusCmd, zedsession.CursorFile.StateLocation)
}

func runEndpointZedSync(cmd *cobra.Command, args []string) error {
	base, err := endpointZedOpts.options(cmd, zedsession.CursorFile.Resolve)
	if err != nil {
		return err
	}
	return sessionSync[zedsession.CollectOptions, zedsession.SummaryResult]{
		flags:   &endpointZedOpts.sessionSyncFlags,
		options: zedsession.CollectOptions{Options: base, DataDir: endpointZedOpts.dataDir},
		collect: zedsession.CollectOnce,
		report:  reportZedSweep,
	}.run(cmd)
}

func reportZedSweep(cmd *cobra.Command, summary zedsession.SummaryResult) {
	if sweepReported(cmd, &endpointZedOpts.sessionSyncFlags, summary) {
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
	statePath := zedsession.CursorFile.Resolve(endpointZedOpts.statePath, endpointUserMode())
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
