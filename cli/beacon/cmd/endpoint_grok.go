package cmd

import (
	"encoding/json"
	"fmt"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/groksession"
	"github.com/spf13/cobra"
)

var endpointGrokCmd = &cobra.Command{
	Use:   "grok",
	Short: "Collect telemetry from Grok Build sessions",
	Long: `Collect endpoint telemetry from Grok Build's local session store.

The live Grok hook integration remains available through
'beacon endpoint hooks install --harness grok'. This command reads committed
session records -- Grok Build 2.x sessions under ~/.grok/agent-host, and the
older layout under ~/.grok/sessions -- and converts them into endpoint events
marked harness.collection_method=poll, so it can backfill historical sessions
but cannot hold, allow, or deny tool calls.`,
}

var endpointGrokSyncCmd = &cobra.Command{
	Use:          "sync",
	Short:        "Read new Grok Build session records into the runtime log",
	SilenceUsage: true,
	RunE:         runEndpointGrokSync,
}

var endpointGrokStatusCmd = &cobra.Command{
	Use:          "status",
	Short:        "Show Grok Build sessions on this machine and how much has been collected",
	SilenceUsage: true,
	RunE:         runEndpointGrokStatus,
}

var endpointGrokOpts struct {
	sessionsDir  string
	agentHostDir string
	sessionSyncFlags
}

func init() {
	endpointCmd.AddCommand(endpointGrokCmd)
	endpointGrokCmd.AddCommand(endpointGrokSyncCmd)
	endpointGrokCmd.AddCommand(endpointGrokStatusCmd)

	for _, c := range []*cobra.Command{endpointGrokSyncCmd, endpointGrokStatusCmd} {
		f := c.Flags()
		f.StringVar(&endpointGrokOpts.sessionsDir, "sessions-dir", "", "Grok session directory of the pre-2.0 layout (default ~/.grok/sessions)")
		f.StringVar(&endpointGrokOpts.agentHostDir, "agent-host-dir", "", "Grok Build 2.x agent-host directory (default ~/.grok/agent-host)")
	}
	endpointGrokOpts.register(endpointGrokSyncCmd, endpointGrokStatusCmd, groksession.CursorFile.StateLocation)
}

func runEndpointGrokSync(cmd *cobra.Command, args []string) error {
	base, err := endpointGrokOpts.options(cmd, groksession.CursorFile.Resolve)
	if err != nil {
		return err
	}
	return sessionSync[groksession.CollectOptions, groksession.SummaryResult]{
		flags: &endpointGrokOpts.sessionSyncFlags,
		options: groksession.CollectOptions{
			Options:      base,
			SessionsDir:  endpointGrokOpts.sessionsDir,
			AgentHostDir: endpointGrokOpts.agentHostDir,
		},
		collect: groksession.CollectOnce,
		report:  reportGrokSweep,
	}.run(cmd)
}

func reportGrokSweep(cmd *cobra.Command, summary groksession.SummaryResult) {
	if sweepReported(cmd, &endpointGrokOpts.sessionSyncFlags, summary) {
		return
	}
	fmt.Fprintf(cmd.OutOrStdout(), "grok sync: %d sessions, %d changed, %d events, %d errors\n",
		summary.Sessions, summary.SessionsChanged, summary.EventsEmitted, summary.Errors)
	reportSyncRetention(cmd.OutOrStdout(), summary.Retention)
	if summary.MalformedLines > 0 {
		fmt.Fprintf(cmd.OutOrStdout(), "  %d unreadable line(s) in Grok session logs\n", summary.MalformedLines)
	}
}

func runEndpointGrokStatus(cmd *cobra.Command, args []string) error {
	statePath := groksession.CursorFile.Resolve(endpointGrokOpts.statePath, endpointUserMode())
	collected, total, err := groksession.Progress(endpointGrokOpts.sessionsDir, endpointGrokOpts.agentHostDir, statePath)
	if err != nil {
		return err
	}
	type status struct {
		Sessions  int    `json:"sessions"`
		Collected int    `json:"collected"`
		StatePath string `json:"state_path"`
	}
	out := status{Sessions: total, Collected: collected, StatePath: statePath}
	if endpointOpts.jsonOutput {
		return json.NewEncoder(cmd.OutOrStdout()).Encode(out)
	}
	fmt.Fprintf(cmd.OutOrStdout(), "grok sessions: %d found, %d collected\n", out.Sessions, out.Collected)
	if out.Collected < out.Sessions {
		fmt.Fprintln(cmd.OutOrStdout(), "  run `beacon endpoint grok sync` to collect new committed sessions")
	}
	return nil
}
