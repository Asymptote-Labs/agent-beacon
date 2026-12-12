package cmd

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/piformat"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/pisession"
	"github.com/spf13/cobra"
)

var endpointPiCmd = &cobra.Command{
	Use:   "pi",
	Short: "Collect telemetry from Pi session files",
	Long: `Collect endpoint telemetry from Pi's local session store.

Pi has a live Beacon extension for plugin-time telemetry. This command is the
complementary poll path: it reads committed JSONL transcripts under
~/.pi/agent/sessions and converts records that were not already synced into
endpoint events. Every event is marked harness.collection_method=poll, because
Beacon is reading what Pi wrote after the fact rather than observing the agent
as it works.`,
}

var endpointPiSyncCmd = &cobra.Command{
	Use:          "sync",
	Short:        "Read new Pi session records into the runtime log",
	SilenceUsage: true,
	RunE:         runEndpointPiSync,
}

var endpointPiStatusCmd = &cobra.Command{
	Use:          "status",
	Short:        "Show Pi sessions and how much Beacon has collected",
	SilenceUsage: true,
	RunE:         runEndpointPiStatus,
}

var endpointPiOpts struct {
	sessionsDir string
	sessionSyncFlags
}

func init() {
	endpointCmd.AddCommand(endpointPiCmd)
	endpointPiCmd.AddCommand(endpointPiSyncCmd)
	endpointPiCmd.AddCommand(endpointPiStatusCmd)

	for _, c := range []*cobra.Command{endpointPiSyncCmd, endpointPiStatusCmd} {
		f := c.Flags()
		f.StringVar(&endpointPiOpts.sessionsDir, "sessions-dir", "", "Pi sessions directory (default ~/.pi/agent/sessions)")
	}
	endpointPiOpts.register(endpointPiSyncCmd, endpointPiStatusCmd, pisession.Runtime.State)
}

func runEndpointPiSync(cmd *cobra.Command, args []string) error {
	base, err := endpointPiOpts.options(cmd, pisession.Runtime.State.Resolve)
	if err != nil {
		return err
	}
	return sessionSync[piformat.CollectOptions, piformat.Summary]{
		flags: &endpointPiOpts.sessionSyncFlags,
		options: piformat.CollectOptions{
			Options:     base,
			SessionsDir: endpointPiOpts.sessionsDir,
		},
		collect: pisession.Runtime.CollectOnce,
		report:  reportPiSweep,
	}.run(cmd)
}

func reportPiSweep(cmd *cobra.Command, summary piformat.Summary) {
	if sweepReported(cmd, &endpointPiOpts.sessionSyncFlags, summary) {
		return
	}
	fmt.Fprintf(cmd.OutOrStdout(), "Pi sync: %d sessions, %d changed, %d events, %d errors\n",
		summary.Sessions, summary.SessionsChanged, summary.EventsEmitted, summary.Errors)
	reportSyncRetention(cmd.OutOrStdout(), summary.Retention)
	if summary.MalformedLines > 0 {
		fmt.Fprintf(cmd.OutOrStdout(), "  %d unreadable line(s) in Pi session logs\n", summary.MalformedLines)
	}
}

type piSessionStatus struct {
	SessionID     string `json:"session_id"`
	SourcePath    string `json:"source_path"`
	Workspace     string `json:"workspace,omitempty"`
	CollectedLine int    `json:"collected_line"`
	Collected     bool   `json:"collected"`
	SizeBytes     int64  `json:"size_bytes"`
	UpdatedAt     string `json:"updated_at,omitempty"`
}

type piStatusReport struct {
	SessionsDir string            `json:"sessions_dir"`
	Present     bool              `json:"present"`
	StatePath   string            `json:"state_path,omitempty"`
	Sessions    []piSessionStatus `json:"sessions"`
}

func runEndpointPiStatus(cmd *cobra.Command, args []string) error {
	store, err := pisession.Runtime.NewStore(endpointPiOpts.sessionsDir, "")
	if err != nil {
		return err
	}
	statePath := pisession.Runtime.State.Resolve(endpointPiOpts.statePath, endpointUserMode())
	state, err := pisession.Runtime.LoadState(statePath)
	if err != nil {
		return err
	}
	refs, err := store.List()
	if err != nil {
		return err
	}
	report := piStatusReport{
		SessionsDir: store.SessionsDir,
		Present:     store.Exists(),
		StatePath:   statePath,
		Sessions:    make([]piSessionStatus, 0, len(refs)),
	}
	for _, ref := range refs {
		cursor := state.Files[piformat.StateKey(ref.Path)]
		status := piSessionStatus{
			SessionID:  ref.ID,
			SourcePath: ref.Path,
			Workspace:  strings.TrimSpace(ref.Workspace),
			SizeBytes:  ref.SizeBytes,
		}
		if ref.ModTimeMS > 0 {
			status.UpdatedAt = time.UnixMilli(ref.ModTimeMS).UTC().Format(time.RFC3339)
		}
		if cursor != nil {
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
		fmt.Fprintf(out, "Pi sessions: none (%s does not exist)\n", report.SessionsDir)
		return nil
	}
	fmt.Fprintf(out, "Pi sessions: %d in %s\n", len(report.Sessions), report.SessionsDir)
	for _, session := range report.Sessions {
		state := "pending"
		if session.Collected {
			state = "collected"
		}
		fmt.Fprintf(out, "  %s  %s  line %d  %s\n",
			session.SessionID, state, session.CollectedLine, strings.TrimSpace(session.Workspace))
	}
	return nil
}
