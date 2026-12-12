package cmd

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/cursorsession"
	"github.com/spf13/cobra"
)

// `beacon endpoint cursor` collects telemetry from Cursor's own durable local
// session stores. This supplements Cursor hooks: it can recover sessions that
// happened before Beacon hooks were installed, but it is poll-based and cannot
// hold or deny tool calls.
var endpointCursorCmd = &cobra.Command{
	Use:   "cursor",
	Short: "Collect telemetry from Cursor local sessions",
	Long: `Collect endpoint telemetry from Cursor's local session stores.

Cursor keeps Composer conversations in its global VS Code storage database and
agent transcripts under ~/.cursor/projects. Beacon reads those committed local
records and converts them into endpoint events marked harness.collection_method=poll.

Reading is local and offline. Run 'sync' on a schedule, or with --watch, to keep
the runtime log current.

Cursor's local records carry no token counts. 'usage sync' collects Cursor's token
usage and charges from the Cursor Admin API instead; it is the one Cursor command
that uses the network, and only when you run it.`,
}

var endpointCursorSyncCmd = &cobra.Command{
	Use:          "sync",
	Short:        "Read new Cursor session records into the runtime log",
	SilenceUsage: true,
	RunE:         runEndpointCursorSync,
}

var endpointCursorStatusCmd = &cobra.Command{
	Use:          "status",
	Short:        "Show Cursor local session stores and collection progress",
	SilenceUsage: true,
	RunE:         runEndpointCursorStatus,
}

var endpointCursorOpts struct {
	globalDBPath string
	projectsDir  string
	sessionSyncFlags
}

func init() {
	endpointCmd.AddCommand(endpointCursorCmd)
	endpointCursorCmd.AddCommand(endpointCursorSyncCmd)
	endpointCursorCmd.AddCommand(endpointCursorStatusCmd)

	for _, c := range []*cobra.Command{endpointCursorSyncCmd, endpointCursorStatusCmd} {
		f := c.Flags()
		f.StringVar(&endpointCursorOpts.globalDBPath, "global-db", "", "Cursor global storage DB path (default OS-specific Cursor state.vscdb)")
		f.StringVar(&endpointCursorOpts.projectsDir, "projects-dir", "", "Cursor projects directory (default ~/.cursor/projects)")
	}
	endpointCursorOpts.register(endpointCursorSyncCmd, endpointCursorStatusCmd, cursorsession.CursorFile.StateLocation)
}

func runEndpointCursorSync(cmd *cobra.Command, args []string) error {
	base, err := endpointCursorOpts.options(cmd, cursorsession.CursorFile.Resolve)
	if err != nil {
		return err
	}
	return sessionSync[cursorsession.CollectOptions, cursorsession.Summary]{
		flags: &endpointCursorOpts.sessionSyncFlags,
		options: cursorsession.CollectOptions{
			Options:      base,
			GlobalDBPath: endpointCursorOpts.globalDBPath,
			ProjectsDir:  endpointCursorOpts.projectsDir,
		},
		collect: cursorsession.CollectOnce,
		report:  reportCursorSweep,
	}.run(cmd)
}

func reportCursorSweep(cmd *cobra.Command, summary cursorsession.Summary) {
	if sweepReported(cmd, &endpointCursorOpts.sessionSyncFlags, summary) {
		return
	}
	fmt.Fprintf(cmd.OutOrStdout(), "cursor sync: %d traces, %d changed, %d events, %d errors\n",
		summary.Traces, summary.TracesChanged, summary.EventsEmitted, summary.Errors)
	reportSyncRetention(cmd.OutOrStdout(), summary.Retention)
}

type cursorStatusRef struct {
	ID         string `json:"id"`
	Source     string `json:"source"`
	Workspace  string `json:"workspace,omitempty"`
	UpdatedAt  string `json:"updated_at,omitempty"`
	Collected  bool   `json:"collected"`
	EventsRead int    `json:"events_read"`
	SizeBytes  int64  `json:"size_bytes"`
	SourcePath string `json:"source_path,omitempty"`
}

type cursorStatusReport struct {
	GlobalDBPath string            `json:"global_db_path"`
	ProjectsDir  string            `json:"projects_dir"`
	Present      bool              `json:"present"`
	StatePath    string            `json:"state_path,omitempty"`
	Traces       []cursorStatusRef `json:"traces"`
}

func runEndpointCursorStatus(cmd *cobra.Command, args []string) error {
	store, err := cursorsession.NewStore(endpointCursorOpts.globalDBPath, endpointCursorOpts.projectsDir)
	if err != nil {
		return err
	}
	statePath := cursorsession.CursorFile.Resolve(endpointCursorOpts.statePath, endpointUserMode())
	state, err := cursorsession.LoadState(statePath)
	if err != nil {
		return err
	}
	refs, listErr := store.ListCollected()
	if listErr != nil && len(refs) == 0 {
		return listErr
	}
	report := cursorStatusReport{
		GlobalDBPath: store.GlobalDBPath,
		ProjectsDir:  store.ProjectsDir,
		Present:      store.Exists(),
		StatePath:    statePath,
		Traces:       make([]cursorStatusRef, 0, len(refs)),
	}
	for _, ref := range refs {
		status := cursorStatusRef{
			ID:         ref.ID,
			Source:     string(ref.Kind),
			Workspace:  ref.Workspace,
			SizeBytes:  ref.SizeBytes,
			SourcePath: ref.SourcePath,
		}
		if ref.UpdatedAtUnixMS > 0 {
			status.UpdatedAt = time.UnixMilli(ref.UpdatedAtUnixMS).UTC().Format(time.RFC3339)
		}
		records, _ := store.Read(ref)
		status.EventsRead = len(records)
		status.Collected = state.UpToDate(ref, len(records))
		report.Traces = append(report.Traces, status)
	}
	if endpointOpts.jsonOutput {
		if encErr := json.NewEncoder(cmd.OutOrStdout()).Encode(report); encErr != nil {
			return encErr
		}
		return listErr
	}
	out := cmd.OutOrStdout()
	if !report.Present {
		fmt.Fprintf(out, "cursor sessions: none (%s and %s do not exist)\n", report.GlobalDBPath, report.ProjectsDir)
		return listErr
	}
	fmt.Fprintf(out, "cursor sessions: %d traces\n", len(report.Traces))
	for _, trace := range report.Traces {
		state := "pending"
		if trace.Collected {
			state = "collected"
		}
		fmt.Fprintf(out, "  %s  %s  %s  %s\n", trace.ID, trace.Source, state, strings.TrimSpace(trace.Workspace))
	}
	return listErr
}
