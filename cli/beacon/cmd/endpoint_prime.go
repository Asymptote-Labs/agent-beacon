package cmd

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/piformat"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/primesession"
	"github.com/spf13/cobra"
)

var endpointPrimeCmd = &cobra.Command{
	Use:   "prime",
	Short: "Collect telemetry from Prime Agent session files",
	Long: `Collect endpoint telemetry from Prime Agent's local session store.

Prime Agent has a live Beacon extension for hook-time telemetry. This command is
the complementary poll path: it reads committed JSONL transcripts under
~/.prime/agent/sessions and converts records that were not already synced into
endpoint events. Every event is marked harness.collection_method=poll, because
Beacon is reading what Prime Agent wrote after the fact rather than observing the
agent as it works.`,
}

var endpointPrimeSyncCmd = &cobra.Command{
	Use:          "sync",
	Short:        "Read new Prime Agent session records into the runtime log",
	SilenceUsage: true,
	RunE:         runEndpointPrimeSync,
}

var endpointPrimeStatusCmd = &cobra.Command{
	Use:          "status",
	Short:        "Show Prime Agent sessions and how much Beacon has collected",
	SilenceUsage: true,
	RunE:         runEndpointPrimeStatus,
}

var endpointPrimeOpts struct {
	sessionsDir  string
	artifactsDir string
	sessionSyncFlags
}

func init() {
	endpointCmd.AddCommand(endpointPrimeCmd)
	endpointPrimeCmd.AddCommand(endpointPrimeSyncCmd)
	endpointPrimeCmd.AddCommand(endpointPrimeStatusCmd)

	for _, c := range []*cobra.Command{endpointPrimeSyncCmd, endpointPrimeStatusCmd} {
		f := c.Flags()
		f.StringVar(&endpointPrimeOpts.sessionsDir, "sessions-dir", "", "Prime Agent sessions directory (default ~/.prime/agent/sessions)")
		f.StringVar(&endpointPrimeOpts.artifactsDir, "artifacts-dir", "", "Prime Agent session artifacts directory (default ~/.prime/agent/session-artifacts)")
	}
	endpointPrimeOpts.register(endpointPrimeSyncCmd, endpointPrimeStatusCmd, primesession.Runtime.State)
}

func runEndpointPrimeSync(cmd *cobra.Command, args []string) error {
	base, err := endpointPrimeOpts.options(cmd, primesession.Runtime.State.Resolve)
	if err != nil {
		return err
	}
	return sessionSync[piformat.CollectOptions, piformat.Summary]{
		flags: &endpointPrimeOpts.sessionSyncFlags,
		options: piformat.CollectOptions{
			Options:      base,
			SessionsDir:  endpointPrimeOpts.sessionsDir,
			ArtifactsDir: endpointPrimeOpts.artifactsDir,
		},
		collect: primesession.Runtime.CollectOnce,
		report:  reportPrimeSweep,
	}.run(cmd)
}

func reportPrimeSweep(cmd *cobra.Command, summary piformat.Summary) {
	if sweepReported(cmd, &endpointPrimeOpts.sessionSyncFlags, summary) {
		return
	}
	fmt.Fprintf(cmd.OutOrStdout(), "Prime Agent sync: %d sessions, %d changed, %d events, %d errors\n",
		summary.Sessions, summary.SessionsChanged, summary.EventsEmitted, summary.Errors)
	reportSyncRetention(cmd.OutOrStdout(), summary.Retention)
	if summary.MalformedLines > 0 {
		fmt.Fprintf(cmd.OutOrStdout(), "  %d unreadable line(s) in Prime Agent session logs\n", summary.MalformedLines)
	}
}

type primeSessionStatus struct {
	SessionID     string `json:"session_id"`
	SourcePath    string `json:"source_path"`
	Kind          string `json:"kind"`
	Workspace     string `json:"workspace,omitempty"`
	CollectedLine int    `json:"collected_line"`
	Collected     bool   `json:"collected"`
	SizeBytes     int64  `json:"size_bytes"`
	UpdatedAt     string `json:"updated_at,omitempty"`
}

type primeStatusReport struct {
	SessionsDir  string               `json:"sessions_dir"`
	ArtifactsDir string               `json:"artifacts_dir"`
	Present      bool                 `json:"present"`
	StatePath    string               `json:"state_path,omitempty"`
	Sessions     []primeSessionStatus `json:"sessions"`
}

func runEndpointPrimeStatus(cmd *cobra.Command, args []string) error {
	store, err := primesession.Runtime.NewStore(endpointPrimeOpts.sessionsDir, endpointPrimeOpts.artifactsDir)
	if err != nil {
		return err
	}
	statePath := primesession.Runtime.State.Resolve(endpointPrimeOpts.statePath, endpointUserMode())
	state, err := primesession.Runtime.LoadState(statePath)
	if err != nil {
		return err
	}
	refs, err := store.List()
	if err != nil {
		return err
	}
	report := primeStatusReport{
		SessionsDir:  store.SessionsDir,
		ArtifactsDir: store.ArtifactsDir,
		Present:      store.Exists(),
		StatePath:    statePath,
		Sessions:     make([]primeSessionStatus, 0, len(refs)),
	}
	for _, ref := range refs {
		cursor := state.Files[piformat.StateKey(ref.Path)]
		status := primeSessionStatus{
			SessionID:  ref.ID,
			SourcePath: ref.Path,
			Kind:       ref.Kind,
			Workspace:  ref.Workspace,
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
		fmt.Fprintf(out, "Prime Agent sessions: none (%s does not exist)\n", report.SessionsDir)
		return nil
	}
	fmt.Fprintf(out, "Prime Agent sessions: %d in %s\n", len(report.Sessions), report.SessionsDir)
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
