package cmd

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/codexsession"
	"github.com/spf13/cobra"
)

var endpointCodexCmd = &cobra.Command{
	Use:   "codex",
	Short: "Collect telemetry from Codex session files",
	Long: `Collect endpoint telemetry from Codex CLI's local rollout session files.

Beacon's normal Codex integration uses local OpenTelemetry logs and traces for live
capture. This command reads Codex's committed JSONL session files under $CODEX_HOME/sessions
when set, otherwise ~/.codex/sessions
so historical sessions and sessions that ran without Beacon OTLP can still be represented
in the local endpoint log. Every emitted event is marked harness.collection_method=poll:
Beacon sees what Codex already wrote, so nothing here can hold or deny a tool call.`,
}

var endpointCodexSyncCmd = &cobra.Command{
	Use:          "sync",
	Short:        "Read new Codex session records into the runtime log",
	SilenceUsage: true,
	RunE:         runEndpointCodexSync,
}

var endpointCodexStatusCmd = &cobra.Command{
	Use:          "status",
	Short:        "Show Codex sessions on this machine and how much Beacon collected",
	SilenceUsage: true,
	RunE:         runEndpointCodexStatus,
}

var endpointCodexOpts struct {
	codexDir string
	sessionSyncFlags
}

func init() {
	endpointCmd.AddCommand(endpointCodexCmd)
	endpointCodexCmd.AddCommand(endpointCodexSyncCmd)
	endpointCodexCmd.AddCommand(endpointCodexStatusCmd)

	for _, c := range []*cobra.Command{endpointCodexSyncCmd, endpointCodexStatusCmd} {
		f := c.Flags()
		f.StringVar(&endpointCodexOpts.codexDir, "codex-dir", "", "Codex directory (default $CODEX_HOME when nonempty, otherwise ~/.codex)")
	}
	endpointCodexOpts.register(endpointCodexSyncCmd, endpointCodexStatusCmd, codexsession.CursorFile.StateLocation)
}

func runEndpointCodexSync(cmd *cobra.Command, args []string) error {
	base, err := endpointCodexOpts.options(cmd, codexsession.CursorFile.Resolve)
	if err != nil {
		return err
	}
	return sessionSync[codexsession.CollectOptions, codexsession.Summary]{
		flags: &endpointCodexOpts.sessionSyncFlags,
		options: codexsession.CollectOptions{
			Options:  base,
			CodexDir: endpointCodexOpts.codexDir,
		},
		collect: codexsession.CollectOnce,
		report:  reportCodexSweep,
	}.run(cmd)
}

func reportCodexSweep(cmd *cobra.Command, summary codexsession.Summary) {
	if sweepReported(cmd, &endpointCodexOpts.sessionSyncFlags, summary) {
		return
	}
	fmt.Fprintf(cmd.OutOrStdout(), "codex sync: %d sessions, %d changed, %d events, %d errors\n",
		summary.Sessions, summary.SessionsChanged, summary.EventsEmitted, summary.Errors)
	reportSyncRetention(cmd.OutOrStdout(), summary.Retention)
	if summary.MalformedLines > 0 {
		fmt.Fprintf(cmd.OutOrStdout(), "  %d unreadable line(s) in Codex session logs\n", summary.MalformedLines)
	}
	if summary.PartialSessions > 0 {
		fmt.Fprintf(cmd.OutOrStdout(), "  %d session(s) had a partly written record; it will be read on the next sweep\n", summary.PartialSessions)
	}
}

type codexSessionStatus struct {
	SessionID     string `json:"session_id"`
	Path          string `json:"path"`
	Workspace     string `json:"workspace,omitempty"`
	UpdatedAt     string `json:"updated_at,omitempty"`
	CollectedLine int    `json:"collected_line"`
	Collected     bool   `json:"collected"`
	SizeBytes     int64  `json:"size_bytes"`
	Title         string `json:"title,omitempty"`
}

type codexStatusReport struct {
	CodexDir    string               `json:"codex_dir"`
	SessionsDir string               `json:"sessions_dir"`
	Present     bool                 `json:"present"`
	StatePath   string               `json:"state_path,omitempty"`
	Sessions    []codexSessionStatus `json:"sessions"`
}

func runEndpointCodexStatus(cmd *cobra.Command, args []string) error {
	store, err := codexsession.NewStore(endpointCodexOpts.codexDir)
	if err != nil {
		return err
	}
	statePath := codexsession.CursorFile.Resolve(endpointCodexOpts.statePath, endpointUserMode())
	state, err := codexsession.LoadState(statePath)
	if err != nil {
		return err
	}
	refs, err := store.List()
	if err != nil {
		return err
	}
	report := codexStatusReport{
		CodexDir:    store.CodexDir,
		SessionsDir: store.SessionsDir,
		Present:     store.Exists(),
		StatePath:   statePath,
		Sessions:    make([]codexSessionStatus, 0, len(refs)),
	}
	for _, ref := range refs {
		status := codexSessionStatus{
			SessionID: ref.ID,
			Path:      ref.Path,
			Workspace: ref.Workspace,
			SizeBytes: ref.SizeBytes,
		}
		if ref.ModTimeUnixMS > 0 {
			status.UpdatedAt = time.UnixMilli(ref.ModTimeUnixMS).UTC().Format(time.RFC3339)
		}
		if ref.Index != nil {
			status.Title = ref.Index.ThreadName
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
	fmt.Fprintf(cmd.OutOrStdout(), "Codex sessions: %s\n", report.SessionsDir)
	if !report.Present {
		fmt.Fprintln(cmd.OutOrStdout(), "No Codex session directory found.")
		return nil
	}
	fmt.Fprintf(cmd.OutOrStdout(), "Collector state: %s\n", report.StatePath)
	fmt.Fprintf(cmd.OutOrStdout(), "Sessions: %d\n", len(report.Sessions))
	for _, session := range report.Sessions {
		marker := "pending"
		if session.Collected {
			marker = "collected"
		}
		fmt.Fprintf(cmd.OutOrStdout(), "  %s %s line=%d size=%d workspace=%s\n",
			marker, session.SessionID, session.CollectedLine, session.SizeBytes, session.Workspace)
	}
	return nil
}
