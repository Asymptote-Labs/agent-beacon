package cmd

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/clinesession"
	"github.com/spf13/cobra"
)

var endpointClineCmd = &cobra.Command{
	Use:   "cline",
	Short: "Collect telemetry from Cline local sessions",
	Long: `Collect endpoint telemetry from Cline's local session store.

Beacon's normal Cline integration uses a managed plugin for live capture. This
command reads Cline's committed local history files under ~/.cline and the VS
Code extension task store so historical sessions and sessions that ran without
Beacon's plugin can still be represented in the local endpoint log. Every emitted
event is marked harness.collection_method=poll: Beacon sees what Cline already
wrote, so nothing here can hold or deny a tool call.`,
}

var endpointClineSyncCmd = &cobra.Command{
	Use:          "sync",
	Short:        "Read new Cline session records into the runtime log",
	SilenceUsage: true,
	RunE:         runEndpointClineSync,
}

var endpointClineStatusCmd = &cobra.Command{
	Use:          "status",
	Short:        "Show Cline local sessions and collection progress",
	SilenceUsage: true,
	RunE:         runEndpointClineStatus,
}

var endpointClineOpts struct {
	clineDir string
	sessionSyncFlags
}

func init() {
	endpointCmd.AddCommand(endpointClineCmd)
	endpointClineCmd.AddCommand(endpointClineSyncCmd)
	endpointClineCmd.AddCommand(endpointClineStatusCmd)

	for _, c := range []*cobra.Command{endpointClineSyncCmd, endpointClineStatusCmd} {
		f := c.Flags()
		f.StringVar(&endpointClineOpts.clineDir, "cline-dir", "", "Cline directory (default ~/.cline)")
	}
	endpointClineOpts.register(endpointClineSyncCmd, endpointClineStatusCmd, clinesession.CursorFile.StateLocation)
}

func runEndpointClineSync(cmd *cobra.Command, args []string) error {
	base, err := endpointClineOpts.options(cmd, clinesession.CursorFile.Resolve)
	if err != nil {
		return err
	}
	return sessionSync[clinesession.CollectOptions, clinesession.Summary]{
		flags: &endpointClineOpts.sessionSyncFlags,
		options: clinesession.CollectOptions{
			Options:  base,
			ClineDir: endpointClineOpts.clineDir,
		},
		collect: clinesession.CollectOnce,
		report:  reportClineSweep,
	}.run(cmd)
}

func reportClineSweep(cmd *cobra.Command, summary clinesession.Summary) {
	if sweepReported(cmd, &endpointClineOpts.sessionSyncFlags, summary) {
		return
	}
	fmt.Fprintf(cmd.OutOrStdout(), "cline sync: %d traces, %d changed, %d events, %d errors\n",
		summary.Traces, summary.TracesChanged, summary.EventsEmitted, summary.Errors)
	reportSyncRetention(cmd.OutOrStdout(), summary.Retention)
}

type clineStatusRef struct {
	ID         string `json:"id"`
	Source     string `json:"source"`
	Workspace  string `json:"workspace,omitempty"`
	UpdatedAt  string `json:"updated_at,omitempty"`
	Collected  bool   `json:"collected"`
	EventsRead int    `json:"events_read"`
	SizeBytes  int64  `json:"size_bytes"`
	SourcePath string `json:"source_path,omitempty"`
}

type clineStatusReport struct {
	ClineDir    string           `json:"cline_dir"`
	SessionsDir string           `json:"sessions_dir"`
	KanbanDir   string           `json:"kanban_workspaces_dir"`
	TasksDirs   []string         `json:"tasks_dirs"`
	Present     bool             `json:"present"`
	StatePath   string           `json:"state_path,omitempty"`
	Traces      []clineStatusRef `json:"traces"`
}

func runEndpointClineStatus(cmd *cobra.Command, args []string) error {
	store, err := clinesession.NewStore(endpointClineOpts.clineDir)
	if err != nil {
		return err
	}
	statePath := clinesession.CursorFile.Resolve(endpointClineOpts.statePath, endpointUserMode())
	state, err := clinesession.LoadState(statePath)
	if err != nil {
		return err
	}
	refs, err := store.List()
	if err != nil {
		return err
	}
	report := clineStatusReport{
		ClineDir:    store.ClineDir,
		SessionsDir: store.SessionsDir,
		KanbanDir:   store.KanbanWorkspacesDir,
		TasksDirs:   store.TasksDirs,
		Present:     store.Exists(),
		StatePath:   statePath,
		Traces:      make([]clineStatusRef, 0, len(refs)),
	}
	for _, ref := range refs {
		cursor := state.Traces[clinesession.StateKey(ref)]
		status := clineStatusRef{
			ID:         ref.ID,
			Source:     ref.Kind,
			Workspace:  ref.Directory,
			Collected:  state.Collected(ref),
			SizeBytes:  ref.SizeBytes,
			SourcePath: ref.SourcePath,
		}
		if ref.UpdatedAtUnixMS > 0 {
			status.UpdatedAt = time.UnixMilli(ref.UpdatedAtUnixMS).UTC().Format(time.RFC3339)
		}
		if cursor != nil {
			status.EventsRead = cursor.LastOrder
		}
		report.Traces = append(report.Traces, status)
	}
	if endpointOpts.jsonOutput {
		return json.NewEncoder(cmd.OutOrStdout()).Encode(report)
	}
	if !report.Present {
		fmt.Fprintf(cmd.OutOrStdout(), "Cline session store not found at %s\n", report.ClineDir)
		return nil
	}
	fmt.Fprintf(cmd.OutOrStdout(), "Cline session store: %s\n", report.ClineDir)
	fmt.Fprintf(cmd.OutOrStdout(), "State: %s\n", report.StatePath)
	for _, trace := range report.Traces {
		collected := "pending"
		if trace.Collected {
			collected = "collected"
		}
		updated := trace.UpdatedAt
		if updated == "" {
			updated = "unknown"
		}
		fmt.Fprintf(cmd.OutOrStdout(), "  %s [%s] %s events=%d updated=%s", trace.ID, trace.Source, collected, trace.EventsRead, updated)
		if trace.Workspace != "" {
			fmt.Fprintf(cmd.OutOrStdout(), " workspace=%s", trace.Workspace)
		}
		fmt.Fprintln(cmd.OutOrStdout())
	}
	return nil
}
