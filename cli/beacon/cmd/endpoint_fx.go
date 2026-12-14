package cmd

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/fxsession"
	"github.com/spf13/cobra"
)

// `beacon endpoint fx` collects telemetry from fx (vercel-labs/fx).
//
// It is a command rather than an install step because fx has nothing to install into. Every other
// supported runtime exposes a hook config, a plugin directory, or an OTLP endpoint, so Beacon
// writes something once and the runtime calls it. fx has none of those: what it has is a durable
// session log, so collecting from it means reading that log, which is an action rather than a
// configuration.
//
// Everything it reads is already on this machine and nothing it does reaches the network.
var endpointFxCmd = &cobra.Command{
	Use:   "fx",
	Short: "Collect telemetry from fx (vercel-labs/fx) sessions",
	Long: `Collect endpoint telemetry from fx, Vercel Labs' native coding agent.

fx exposes no hook, plugin, or OpenTelemetry surface for third parties, so Beacon
reads the session records fx commits under ~/.fx/sessions and converts them into
endpoint events. Every event is marked harness.collection_method=poll: Beacon sees
what a turn did once fx committed it, rather than observing the agent as it works,
so nothing here can hold or deny a tool call.

Reading is local and offline. Run 'sync' on a schedule, or with --watch, to keep the
runtime log current.`,
}

var endpointFxSyncCmd = &cobra.Command{
	Use:          "sync",
	Short:        "Read new fx session records into the runtime log",
	SilenceUsage: true,
	RunE:         runEndpointFxSync,
}

var endpointFxStatusCmd = &cobra.Command{
	Use:          "status",
	Short:        "Show fx sessions on this machine and how much of each has been collected",
	SilenceUsage: true,
	RunE:         runEndpointFxStatus,
}

var endpointFxOpts struct {
	sessionsDir string
	sessionSyncFlags
}

func init() {
	endpointCmd.AddCommand(endpointFxCmd)
	endpointFxCmd.AddCommand(endpointFxSyncCmd)
	endpointFxCmd.AddCommand(endpointFxStatusCmd)

	for _, c := range []*cobra.Command{endpointFxSyncCmd, endpointFxStatusCmd} {
		f := c.Flags()
		f.StringVar(&endpointFxOpts.sessionsDir, "sessions-dir", "", "fx session directory (default ~/.fx/sessions)")
	}
	endpointFxOpts.register(endpointFxSyncCmd, endpointFxStatusCmd, fxsession.CursorFile.StateLocation)
}

func runEndpointFxSync(cmd *cobra.Command, args []string) error {
	base, err := endpointFxOpts.options(cmd, fxsession.CursorFile.Resolve)
	if err != nil {
		return err
	}
	return sessionSync[fxsession.CollectOptions, fxsession.Summary]{
		flags: &endpointFxOpts.sessionSyncFlags,
		options: fxsession.CollectOptions{
			Options:     base,
			SessionsDir: endpointFxOpts.sessionsDir,
		},
		collect: fxsession.CollectOnce,
		report:  reportFxSweep,
	}.run(cmd)
}

func reportFxSweep(cmd *cobra.Command, summary fxsession.Summary) {
	if sweepReported(cmd, &endpointFxOpts.sessionSyncFlags, summary) {
		return
	}
	fmt.Fprintf(cmd.OutOrStdout(), "fx sync: %d sessions, %d changed, %d events, %d errors\n",
		summary.Sessions, summary.SessionsChanged, summary.EventsEmitted, summary.Errors)
	reportSyncRetention(cmd.OutOrStdout(), summary.Retention)
	// Said out loud rather than left in a counter: a damaged session log and an empty one produce
	// the same event count, and only one of them is a reason to look at the machine.
	if summary.MalformedLines > 0 {
		fmt.Fprintf(cmd.OutOrStdout(), "  %d unreadable line(s) in fx session logs\n", summary.MalformedLines)
	}
	if summary.PartialSessions > 0 {
		fmt.Fprintf(cmd.OutOrStdout(), "  %d session(s) had a partly written record; it will be read on the next sweep\n", summary.PartialSessions)
	}
}

// fxSessionStatus is one session as `status` reports it: what fx has, and how much of it Beacon has
// collected.
type fxSessionStatus struct {
	SessionID     string `json:"session_id"`
	Workspace     string `json:"workspace,omitempty"`
	UpdatedAt     string `json:"updated_at,omitempty"`
	Turns         int    `json:"turns,omitempty"`
	LastEventSeq  uint64 `json:"last_event_seq,omitempty"`
	CollectedSeq  uint64 `json:"collected_seq"`
	Collected     bool   `json:"collected"`
	SizeBytes     int64  `json:"size_bytes"`
	ManifestFound bool   `json:"manifest_found"`
}

type fxStatusReport struct {
	SessionsDir string            `json:"sessions_dir"`
	Present     bool              `json:"present"`
	StatePath   string            `json:"state_path,omitempty"`
	Sessions    []fxSessionStatus `json:"sessions"`
}

func runEndpointFxStatus(cmd *cobra.Command, args []string) error {
	store, err := fxsession.NewStore(endpointFxOpts.sessionsDir)
	if err != nil {
		return err
	}
	statePath := fxsession.CursorFile.Resolve(endpointFxOpts.statePath, endpointUserMode())
	state, err := fxsession.LoadState(statePath)
	if err != nil {
		return err
	}
	refs, err := store.List()
	if err != nil {
		return err
	}

	report := fxStatusReport{
		SessionsDir: store.Dir,
		Present:     store.Exists(),
		StatePath:   statePath,
		Sessions:    make([]fxSessionStatus, 0, len(refs)),
	}
	for _, ref := range refs {
		status := fxSessionStatus{
			SessionID:     ref.ID,
			SizeBytes:     ref.SizeBytes,
			ManifestFound: ref.Manifest != nil,
		}
		if ref.Manifest != nil {
			status.Workspace = ref.Manifest.WorkspaceRoot
			status.Turns = ref.Manifest.HistoryLen
			status.LastEventSeq = ref.Manifest.LastEventSeq
			if ref.Manifest.UpdatedAtMS > 0 {
				status.UpdatedAt = time.UnixMilli(ref.Manifest.UpdatedAtMS).UTC().Format(time.RFC3339)
			}
		}
		if cursor := state.Sessions[ref.ID]; cursor != nil {
			status.CollectedSeq = cursor.LastSeq
		}
		// "Collected" means caught up with what fx says it has committed. A session with no manifest
		// cannot answer that, so it is reported as not caught up rather than assumed to be.
		status.Collected = state.Collected(ref)
		report.Sessions = append(report.Sessions, status)
	}

	if endpointOpts.jsonOutput {
		return json.NewEncoder(cmd.OutOrStdout()).Encode(report)
	}
	out := cmd.OutOrStdout()
	if !report.Present {
		fmt.Fprintf(out, "fx sessions: none (%s does not exist)\n", report.SessionsDir)
		return nil
	}
	fmt.Fprintf(out, "fx sessions: %d in %s\n", len(report.Sessions), report.SessionsDir)
	for _, session := range report.Sessions {
		state := "pending"
		if session.Collected {
			state = "collected"
		}
		fmt.Fprintf(out, "  %s  %s  seq %d/%d  %s\n",
			session.SessionID, state, session.CollectedSeq, session.LastEventSeq,
			strings.TrimSpace(session.Workspace))
	}
	return nil
}
