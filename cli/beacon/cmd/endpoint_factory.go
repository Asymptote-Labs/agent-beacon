package cmd

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/factorysession"
	"github.com/spf13/cobra"
)

var endpointFactoryCmd = &cobra.Command{
	Use:   "factory",
	Short: "Collect telemetry from Factory Droid sessions",
	Long: `Collect endpoint telemetry from Factory Droid's local session store.

Factory already supports live OTLP and hook telemetry. This command adds an
after-the-fact local reader for records Factory commits under ~/.factory/sessions.
Every event is marked harness.collection_method=poll: Beacon sees committed
session records rather than observing or controlling the agent as it works.

Reading is local and offline. Run 'sync' on a schedule, or with --watch, to keep
the runtime log current.`,
}

var endpointFactorySyncCmd = &cobra.Command{
	Use:          "sync",
	Short:        "Read new Factory session records into the runtime log",
	SilenceUsage: true,
	RunE:         runEndpointFactorySync,
}

var endpointFactoryStatusCmd = &cobra.Command{
	Use:          "status",
	Short:        "Show Factory sessions on this machine and how much has been collected",
	SilenceUsage: true,
	RunE:         runEndpointFactoryStatus,
}

var endpointFactoryOpts struct {
	sessionsDir string
	sessionSyncFlags
}

func init() {
	endpointCmd.AddCommand(endpointFactoryCmd)
	endpointFactoryCmd.AddCommand(endpointFactorySyncCmd)
	endpointFactoryCmd.AddCommand(endpointFactoryStatusCmd)

	for _, c := range []*cobra.Command{endpointFactorySyncCmd, endpointFactoryStatusCmd} {
		f := c.Flags()
		f.StringVar(&endpointFactoryOpts.sessionsDir, "sessions-dir", "", "Factory session directory (default ~/.factory/sessions)")
	}
	endpointFactoryOpts.register(endpointFactorySyncCmd, endpointFactoryStatusCmd, factorysession.CursorFile.StateLocation)
}

func runEndpointFactorySync(cmd *cobra.Command, args []string) error {
	base, err := endpointFactoryOpts.options(cmd, factorysession.CursorFile.Resolve)
	if err != nil {
		return err
	}
	return sessionSync[factorysession.CollectOptions, factorysession.Summary]{
		flags: &endpointFactoryOpts.sessionSyncFlags,
		options: factorysession.CollectOptions{
			Options:     base,
			SessionsDir: endpointFactoryOpts.sessionsDir,
		},
		collect: factorysession.CollectOnce,
		report:  reportFactorySweep,
	}.run(cmd)
}

func reportFactorySweep(cmd *cobra.Command, summary factorysession.Summary) {
	if sweepReported(cmd, &endpointFactoryOpts.sessionSyncFlags, summary) {
		return
	}
	fmt.Fprintf(cmd.OutOrStdout(), "Factory sync: %d sessions, %d changed, %d events, %d errors\n",
		summary.Sessions, summary.SessionsChanged, summary.EventsEmitted, summary.Errors)
	reportSyncRetention(cmd.OutOrStdout(), summary.Retention)
	if summary.MalformedLines > 0 {
		fmt.Fprintf(cmd.OutOrStdout(), "  %d unreadable line(s) in Factory session logs\n", summary.MalformedLines)
	}
	if summary.PartialSessions > 0 {
		fmt.Fprintf(cmd.OutOrStdout(), "  %d session(s) had a partly written record; it will be read on the next sweep\n", summary.PartialSessions)
	}
}

type factorySessionStatus struct {
	SessionID     string `json:"session_id"`
	Workspace     string `json:"workspace,omitempty"`
	UpdatedAt     string `json:"updated_at,omitempty"`
	CollectedLine int    `json:"collected_line"`
	Lines         int    `json:"lines"`
	Collected     bool   `json:"collected"`
	SizeBytes     int64  `json:"size_bytes"`
	Model         string `json:"model,omitempty"`
}

type factoryStatusReport struct {
	SessionsDir string                 `json:"sessions_dir"`
	Present     bool                   `json:"present"`
	StatePath   string                 `json:"state_path,omitempty"`
	Sessions    []factorySessionStatus `json:"sessions"`
}

func runEndpointFactoryStatus(cmd *cobra.Command, args []string) error {
	store, err := factorysession.NewStore(endpointFactoryOpts.sessionsDir)
	if err != nil {
		return err
	}
	statePath := factorysession.CursorFile.Resolve(endpointFactoryOpts.statePath, endpointUserMode())
	state, err := factorysession.LoadState(statePath)
	if err != nil {
		return err
	}
	refs, err := store.List()
	if err != nil {
		return err
	}
	report := factoryStatusReport{
		SessionsDir: store.Dir,
		Present:     store.Exists(),
		StatePath:   statePath,
		Sessions:    make([]factorySessionStatus, 0, len(refs)),
	}
	for _, ref := range refs {
		records, stats, _ := store.Read(ref)
		_ = records
		status := factorySessionStatus{
			SessionID: ref.ID,
			Workspace: strings.TrimSpace(ref.CWD),
			Lines:     stats.Lines,
			SizeBytes: ref.SizeBytes,
			Model:     ref.Model,
		}
		if ref.ModTimeUnixMS > 0 {
			status.UpdatedAt = time.UnixMilli(ref.ModTimeUnixMS).UTC().Format(time.RFC3339)
		}
		if cursor := state.Sessions[ref.ID]; cursor != nil {
			status.CollectedLine = cursor.LastLine
		}
		status.Collected = state.Collected(ref)
		report.Sessions = append(report.Sessions, status)
	}
	if endpointOpts.jsonOutput {
		return json.NewEncoder(cmd.OutOrStdout()).Encode(report)
	}
	out := cmd.OutOrStdout()
	if !report.Present {
		fmt.Fprintf(out, "Factory sessions: none (%s does not exist)\n", report.SessionsDir)
		return nil
	}
	fmt.Fprintf(out, "Factory sessions: %d in %s\n", len(report.Sessions), report.SessionsDir)
	for _, session := range report.Sessions {
		state := "pending"
		if session.Collected {
			state = "collected"
		}
		fmt.Fprintf(out, "  %s  %s  lines %d/%d  %s\n",
			session.SessionID, state, session.CollectedLine, session.Lines, session.Workspace)
	}
	return nil
}
