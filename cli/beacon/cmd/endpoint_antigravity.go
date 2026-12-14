package cmd

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/antigravitysession"
	endpointintegrations "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/integrations"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionsync"
	"github.com/spf13/cobra"
)

var endpointAntigravityCmd = &cobra.Command{
	Use:     "antigravity",
	Aliases: []string{"antigravity-cli"},
	Short:   "Collect telemetry from Antigravity CLI conversations",
	Long: `Collect endpoint telemetry from Antigravity CLI's local conversation store.

The live Antigravity hook integration remains available through
'beacon endpoint hooks install --harness antigravity'. This command reads the
transcripts Antigravity commits under ~/.gemini/antigravity-cli/brain,
~/.gemini/antigravity/brain and the per-chat agy slots of Orca's native chat
(<Orca userData>/agy-sessions/*/brain), with each conversation's working directory from
conversation_summaries.db beside its brain directory, and
converts them into endpoint events marked harness.collection_method=poll, so it
can backfill historical conversations and the agent messages, reasoning and
token usage the hook payloads do not carry, but cannot hold, allow, or deny
tool calls. Conversations the live hooks already cover, from the first hook
event in the runtime log, get only what the hook payload cannot carry: agent
messages, reasoning and token usage.`,
}

var endpointAntigravitySyncCmd = &cobra.Command{
	Use:          "sync",
	Short:        "Read new Antigravity CLI conversation steps into the runtime log",
	SilenceUsage: true,
	RunE:         runEndpointAntigravitySync,
}

var endpointAntigravityStatusCmd = &cobra.Command{
	Use:          "status",
	Short:        "Show Antigravity CLI conversations on this machine and how much has been collected",
	SilenceUsage: true,
	RunE:         runEndpointAntigravityStatus,
}

var endpointAntigravityOpts struct {
	brainDir string
	sessionSyncFlags
}

func init() {
	endpointCmd.AddCommand(endpointAntigravityCmd)
	endpointAntigravityCmd.AddCommand(endpointAntigravitySyncCmd)
	endpointAntigravityCmd.AddCommand(endpointAntigravityStatusCmd)

	for _, c := range []*cobra.Command{endpointAntigravitySyncCmd, endpointAntigravityStatusCmd} {
		f := c.Flags()
		f.StringVar(&endpointAntigravityOpts.brainDir, "brain-dir", "", "Antigravity CLI brain directory; conversation_summaries.db is read from beside it (default ~/.gemini/antigravity-cli/brain, ~/.gemini/antigravity/brain and Orca's agy slots)")
	}
	endpointAntigravityOpts.register(endpointAntigravitySyncCmd, endpointAntigravityStatusCmd, antigravitysession.CursorFile.StateLocation)
}

func runEndpointAntigravitySync(cmd *cobra.Command, args []string) error {
	// Live coverage comes from the log this sweep writes to, in print and write modes alike: a dry
	// run should show exactly what a real sweep would emit.
	base, err := endpointAntigravityOpts.options(cmd, antigravitysession.CursorFile.Resolve)
	if err != nil {
		return err
	}
	return sessionSync[antigravitysession.CollectOptions, antigravitysession.SummaryResult]{
		flags: &endpointAntigravityOpts.sessionSyncFlags,
		options: antigravitysession.CollectOptions{
			Options:      base,
			BrainDir:     endpointAntigravityOpts.brainDir,
			LiveCoverage: endpointAntigravityLiveCoverage(endpointAntigravityOpts.runtimeLog(base.UserMode)),
		},
		tick: func(opts *antigravitysession.CollectOptions) {
			// Coverage is rebuilt every tick: a conversation the hooks start recording after the
			// watch began would otherwise be missing from it, and every tick would record it again.
			opts.LiveCoverage = endpointAntigravityLiveCoverage(opts.LogPath)
		},
		collect: antigravitysession.CollectOnce,
		report: func(cmd *cobra.Command, summary antigravitysession.SummaryResult) {
			reportAntigravitySweep(cmd, summary, antigravitysession.NewStores(endpointAntigravityOpts.brainDir).Dirs())
		},
	}.run(cmd)
}

func reportAntigravitySweep(cmd *cobra.Command, summary antigravitysession.SummaryResult, dirs []string) {
	if sweepReported(cmd, &endpointAntigravityOpts.sessionSyncFlags, summary) {
		return
	}
	fmt.Fprintf(cmd.OutOrStdout(), "antigravity sync: %d conversations, %d changed, %d events, %d errors\n",
		summary.Sessions, summary.SessionsChanged, summary.EventsEmitted, summary.Errors)
	if summary.Sessions == 0 {
		fmt.Fprintf(cmd.OutOrStdout(), "  checked: %s\n", strings.Join(dirs, ", "))
	}
	reportSyncRetention(cmd.OutOrStdout(), summary.Retention)
	if summary.MalformedLines > 0 {
		fmt.Fprintf(cmd.OutOrStdout(), "  %d unreadable line(s) in Antigravity CLI transcripts\n", summary.MalformedLines)
	}
	if summary.EventsSuppressedLive > 0 {
		fmt.Fprintf(cmd.OutOrStdout(), "  %d event(s) skipped as already recorded by the live Antigravity hooks\n", summary.EventsSuppressedLive)
	}
}

func runEndpointAntigravityStatus(cmd *cobra.Command, args []string) error {
	// The conversations come back even when the summaries database could not be read; the status
	// is still right about them, so the error is a warning here.
	stores := antigravitysession.NewStores(endpointAntigravityOpts.brainDir)
	refs, listErr := stores.List()
	if listErr != nil && len(refs) == 0 {
		return listErr
	}
	if listErr != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "warning: %v\n", listErr)
	}
	statePath := antigravitysession.CursorFile.Resolve(endpointAntigravityOpts.statePath, endpointUserMode())
	state, err := antigravitysession.LoadState(statePath)
	if err != nil {
		return err
	}
	type status struct {
		Sessions  int      `json:"sessions"`
		Collected int      `json:"collected"`
		StatePath string   `json:"state_path"`
		BrainDirs []string `json:"brain_dirs"`
	}
	out := status{Sessions: len(refs), StatePath: statePath, BrainDirs: stores.Dirs()}
	for _, ref := range refs {
		if state.Collected(ref) {
			out.Collected++
		}
	}
	if endpointOpts.jsonOutput {
		return json.NewEncoder(cmd.OutOrStdout()).Encode(out)
	}
	fmt.Fprintf(cmd.OutOrStdout(), "antigravity conversations: %d found, %d collected\n", out.Sessions, out.Collected)
	if out.Sessions == 0 {
		fmt.Fprintf(cmd.OutOrStdout(), "  checked: %s\n", strings.Join(out.BrainDirs, ", "))
	}
	if out.Collected < out.Sessions {
		fmt.Fprintln(cmd.OutOrStdout(), "  run `beacon endpoint antigravity sync` to collect new committed conversations")
	}
	return nil
}

// endpointAntigravityLiveCoverage is the live hook coverage of each Antigravity conversation in the
// retained runtime log, for the sync command and the backfill runner alike.
func endpointAntigravityLiveCoverage(logPath string) sessionsync.LiveCoverage {
	return endpointintegrations.HookCoverage(logPath, "antigravity", antigravitysession.Harness)
}
