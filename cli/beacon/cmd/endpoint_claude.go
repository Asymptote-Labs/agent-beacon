package cmd

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/claudesession"
	"github.com/spf13/cobra"
)

var endpointClaudeCmd = &cobra.Command{
	Use:   "claude",
	Short: "Collect telemetry from Claude Code session files",
	Long: `Collect endpoint telemetry from Claude Code's local session transcripts.

Beacon's normal Claude Code integration uses hooks and OpenTelemetry for live capture.
This command reads Claude's committed JSONL session files under $CLAUDE_CONFIG_DIR/projects (default ~/.claude/projects) so
historical sessions and sessions that ran without Beacon hooks can still be represented
in the local endpoint log. It also reads the transcripts Beacon's hooks saw Claude Code write
outside that directory (a session resumed from a transcript elsewhere writes its own beside it),
unless --projects-dir names a directory. Every emitted event is marked harness.collection_method=poll:
Beacon sees what Claude already wrote, so nothing here can hold or deny a tool call.`,
}

var endpointClaudeSyncCmd = &cobra.Command{
	Use:   "sync",
	Short: "Read new Claude Code session records into the runtime log",
	Long: `Read new Claude Code session records into the runtime log.

The runtime log keeps the live file plus 50 archives, 10 MiB each by default, and Beacon's local
views (the dashboard, traces, scan, token usage) read the live file and its five newest archives.
A sweep never rotates its own output out of that view: when writing more would move a log file
holding the sweep's output past it, it stops, reports how many sessions are still pending, and
leaves their cursors where they were, so the next sweep picks them up. Later sweeps and live
telemetry push earlier output out of the view; the older archives still hold it for forwarding
and the local history. To keep a large history in view, backfill it in one sweep with a larger
--rotate-bytes.`,
	SilenceUsage: true,
	RunE:         runEndpointClaudeSync,
}

var endpointClaudeStatusCmd = &cobra.Command{
	Use:          "status",
	Short:        "Show Claude Code sessions on this machine and how much Beacon collected",
	SilenceUsage: true,
	RunE:         runEndpointClaudeStatus,
}

var endpointClaudeOpts struct {
	projectsDir string
	sessionSyncFlags
}

func init() {
	endpointCmd.AddCommand(endpointClaudeCmd)
	endpointClaudeCmd.AddCommand(endpointClaudeSyncCmd)
	endpointClaudeCmd.AddCommand(endpointClaudeStatusCmd)

	for _, c := range []*cobra.Command{endpointClaudeSyncCmd, endpointClaudeStatusCmd} {
		f := c.Flags()
		f.StringVar(&endpointClaudeOpts.projectsDir, "projects-dir", "", "Claude projects directory (default $CLAUDE_CONFIG_DIR/projects, else ~/.claude/projects)")
	}
	endpointClaudeOpts.register(endpointClaudeSyncCmd, endpointClaudeStatusCmd, claudesession.CursorFile.StateLocation)
}

func runEndpointClaudeSync(cmd *cobra.Command, args []string) error {
	base, err := endpointClaudeOpts.options(cmd, claudesession.CursorFile.Resolve)
	if err != nil {
		return err
	}
	return sessionSync[claudesession.CollectOptions, claudesession.Summary]{
		flags: &endpointClaudeOpts.sessionSyncFlags,
		options: claudesession.CollectOptions{
			Options:     base,
			ProjectsDir: endpointClaudeOpts.projectsDir,
		},
		collect: claudesession.CollectOnce,
		report:  reportClaudeSweep,
	}.run(cmd)
}

func reportClaudeSweep(cmd *cobra.Command, summary claudesession.Summary) {
	if sweepReported(cmd, &endpointClaudeOpts.sessionSyncFlags, summary) {
		return
	}
	fmt.Fprintf(cmd.OutOrStdout(), "claude sync: %d sessions, %d changed, %d events (%d retained), %d errors\n",
		summary.Sessions, summary.SessionsChanged, summary.EventsEmitted, summary.EventsRetained, summary.Errors)
	if summary.RetentionLimited {
		fmt.Fprintf(cmd.OutOrStdout(), "  stopped before log rotation would move this sweep's own events out of the local view; %d session(s) left pending for the next sweep.\n"+
			syncRetentionAdvice,
			summary.SessionsPending)
	}
	if summary.EventsRotatedOut > 0 {
		fmt.Fprintf(cmd.OutOrStdout(), syncRotatedOutReport, summary.EventsRotatedOut)
	}
	if summary.MalformedLines > 0 {
		fmt.Fprintf(cmd.OutOrStdout(), "  %d unreadable line(s) in Claude session logs\n", summary.MalformedLines)
	}
	if summary.PartialSessions > 0 {
		fmt.Fprintf(cmd.OutOrStdout(), "  %d session(s) had a partly written record; it will be read on the next sweep\n", summary.PartialSessions)
	}
}

type claudeSessionStatus struct {
	SessionID     string `json:"session_id"`
	Path          string `json:"path"`
	Workspace     string `json:"workspace,omitempty"`
	UpdatedAt     string `json:"updated_at,omitempty"`
	CollectedLine int    `json:"collected_line"`
	Collected     bool   `json:"collected"`
	SizeBytes     int64  `json:"size_bytes"`
	IsSidechain   bool   `json:"is_sidechain,omitempty"`
	ParentSession string `json:"parent_session_id,omitempty"`
}

type claudeStatusReport struct {
	ProjectsDir string                `json:"projects_dir"`
	Present     bool                  `json:"present"`
	StatePath   string                `json:"state_path,omitempty"`
	Sessions    []claudeSessionStatus `json:"sessions"`
}

func runEndpointClaudeStatus(cmd *cobra.Command, args []string) error {
	store, err := claudesession.NewStore(endpointClaudeOpts.projectsDir)
	if err != nil {
		return err
	}
	statePath := claudesession.CursorFile.Resolve(endpointClaudeOpts.statePath, endpointUserMode())
	state, err := claudesession.LoadState(statePath)
	if err != nil {
		return err
	}
	refs, err := store.List()
	if err != nil {
		return err
	}
	report := claudeStatusReport{
		ProjectsDir: store.ProjectsDir,
		Present:     store.Exists(),
		StatePath:   statePath,
		Sessions:    make([]claudeSessionStatus, 0, len(refs)),
	}
	for _, ref := range refs {
		status := claudeSessionStatus{
			SessionID:     ref.ID,
			Path:          ref.Path,
			Workspace:     ref.ProjectPath,
			SizeBytes:     ref.SizeBytes,
			IsSidechain:   ref.IsSidechain,
			ParentSession: ref.ParentSessionID,
		}
		if ref.ModTimeUnixMS > 0 {
			status.UpdatedAt = time.UnixMilli(ref.ModTimeUnixMS).UTC().Format(time.RFC3339)
		}
		if cursor := state.Files[ref.Path]; cursor != nil {
			status.CollectedLine = cursor.LastLine
		}
		status.Collected = state.Collected(ref)
		report.Sessions = append(report.Sessions, status)
	}
	if endpointOpts.jsonOutput {
		return json.NewEncoder(cmd.OutOrStdout()).Encode(report)
	}
	fmt.Fprintf(cmd.OutOrStdout(), "Claude projects: %s\n", report.ProjectsDir)
	if !report.Present {
		fmt.Fprintln(cmd.OutOrStdout(), "No Claude Code session directory found.")
		return nil
	}
	fmt.Fprintf(cmd.OutOrStdout(), "Collector state: %s\n", report.StatePath)
	fmt.Fprintf(cmd.OutOrStdout(), "Sessions: %d\n", len(report.Sessions))
	for _, session := range report.Sessions {
		marker := "pending"
		if session.Collected {
			marker = "collected"
		}
		sidechain := ""
		if session.IsSidechain {
			sidechain = " sidechain"
		}
		fmt.Fprintf(cmd.OutOrStdout(), "  %s %s%s line=%d size=%d workspace=%s\n",
			marker, session.SessionID, sidechain, session.CollectedLine, session.SizeBytes, session.Workspace)
	}
	return nil
}
