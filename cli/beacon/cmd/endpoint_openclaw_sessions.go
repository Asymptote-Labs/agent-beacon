package cmd

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/openclawsession"
	"github.com/spf13/cobra"
)

var endpointOpenClawSessionsCmd = &cobra.Command{
	Use:   "sessions",
	Short: "Collect telemetry from OpenClaw committed session files",
	Long: `Collect endpoint telemetry from OpenClaw Gateway's local session store.

Beacon's normal OpenClaw support uses a managed plugin for live agent activity
and OpenClaw's diagnostics-otel plugin for gateway traces. This command reads
OpenClaw's committed JSONL session files under ~/.openclaw/agents/*/sessions
so historical sessions and sessions that ran without Beacon's plugin can still
be represented in the local endpoint log.

Every emitted event is marked harness.collection_method=poll: Beacon sees what
OpenClaw already wrote, so nothing here can hold or deny a tool call.`,
}

var endpointOpenClawSessionsSyncCmd = &cobra.Command{
	Use:          "sync",
	Short:        "Read new OpenClaw session records into the runtime log",
	SilenceUsage: true,
	RunE:         runEndpointOpenClawSessionsSync,
}

var endpointOpenClawSessionsStatusCmd = &cobra.Command{
	Use:          "status",
	Short:        "Show OpenClaw session files and collection progress",
	SilenceUsage: true,
	RunE:         runEndpointOpenClawSessionsStatus,
}

var endpointOpenClawSessionsOpts struct {
	openClawDir string
	sessionSyncFlags
}

func init() {
	endpointOpenClawCmd.AddCommand(endpointOpenClawSessionsCmd)
	endpointOpenClawSessionsCmd.AddCommand(endpointOpenClawSessionsSyncCmd)
	endpointOpenClawSessionsCmd.AddCommand(endpointOpenClawSessionsStatusCmd)

	for _, c := range []*cobra.Command{endpointOpenClawSessionsSyncCmd, endpointOpenClawSessionsStatusCmd} {
		f := c.Flags()
		f.StringVar(&endpointOpenClawSessionsOpts.openClawDir, "openclaw-dir", "", "OpenClaw state directory (default $OPENCLAW_STATE_DIR or ~/.openclaw)")
	}
	endpointOpenClawSessionsOpts.register(endpointOpenClawSessionsSyncCmd, endpointOpenClawSessionsStatusCmd, openclawsession.CursorFile.StateLocation)
}

func runEndpointOpenClawSessionsSync(cmd *cobra.Command, args []string) error {
	base, err := endpointOpenClawSessionsOpts.options(cmd, openclawsession.CursorFile.Resolve)
	if err != nil {
		return err
	}
	return sessionSync[openclawsession.CollectOptions, openclawsession.Summary]{
		flags: &endpointOpenClawSessionsOpts.sessionSyncFlags,
		options: openclawsession.CollectOptions{
			Options:     base,
			OpenClawDir: endpointOpenClawSessionsOpts.openClawDir,
		},
		collect: openclawsession.CollectOnce,
		report:  reportOpenClawSessionsSweep,
	}.run(cmd)
}

func reportOpenClawSessionsSweep(cmd *cobra.Command, summary openclawsession.Summary) {
	if sweepReported(cmd, &endpointOpenClawSessionsOpts.sessionSyncFlags, summary) {
		return
	}
	fmt.Fprintf(cmd.OutOrStdout(), "openclaw sessions sync: %d traces, %d changed, %d events, %d errors\n",
		summary.Traces, summary.TracesChanged, summary.EventsEmitted, summary.Errors)
	reportSyncRetention(cmd.OutOrStdout(), summary.Retention)
}

type openClawSessionStatusRef struct {
	ID         string `json:"id"`
	Profile    string `json:"profile"`
	Workspace  string `json:"workspace,omitempty"`
	UpdatedAt  string `json:"updated_at,omitempty"`
	Collected  bool   `json:"collected"`
	EventsRead int    `json:"events_read"`
	SizeBytes  int64  `json:"size_bytes"`
	SourcePath string `json:"source_path,omitempty"`
}

type openClawSessionsStatusReport struct {
	OpenClawDir string                     `json:"openclaw_dir"`
	Present     bool                       `json:"present"`
	StatePath   string                     `json:"state_path,omitempty"`
	Traces      []openClawSessionStatusRef `json:"traces"`
}

func runEndpointOpenClawSessionsStatus(cmd *cobra.Command, args []string) error {
	store, err := openclawsession.NewStore(endpointOpenClawSessionsOpts.openClawDir)
	if err != nil {
		return err
	}
	statePath := openclawsession.CursorFile.Resolve(endpointOpenClawSessionsOpts.statePath, endpointUserMode())
	state, err := openclawsession.LoadState(statePath)
	if err != nil {
		return err
	}
	refs, err := store.List()
	if err != nil {
		return err
	}
	report := openClawSessionsStatusReport{
		OpenClawDir: store.OpenClawDir,
		Present:     store.Exists(),
		StatePath:   statePath,
		Traces:      make([]openClawSessionStatusRef, 0, len(refs)),
	}
	for _, ref := range refs {
		status := openClawSessionStatusRef{
			ID:         ref.ID,
			Profile:    ref.Profile,
			Workspace:  ref.Directory,
			Collected:  state.Collected(ref),
			SizeBytes:  ref.SizeBytes,
			SourcePath: ref.SourcePath,
		}
		if ref.UpdatedAtUnixMS > 0 {
			status.UpdatedAt = time.UnixMilli(ref.UpdatedAtUnixMS).UTC().Format(time.RFC3339)
		}
		if cursor := state.Traces[openclawsession.StateKey(ref)]; cursor != nil {
			status.EventsRead = cursor.LastOrder
		}
		report.Traces = append(report.Traces, status)
	}
	if endpointOpts.jsonOutput {
		return json.NewEncoder(cmd.OutOrStdout()).Encode(report)
	}
	if !report.Present {
		fmt.Fprintf(cmd.OutOrStdout(), "OpenClaw session store not found at %s\n", report.OpenClawDir)
		return nil
	}
	fmt.Fprintf(cmd.OutOrStdout(), "OpenClaw session store: %s\n", report.OpenClawDir)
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
		fmt.Fprintf(cmd.OutOrStdout(), "  %s [%s] %s events=%d updated=%s", trace.ID, trace.Profile, collected, trace.EventsRead, updated)
		if trace.Workspace != "" {
			fmt.Fprintf(cmd.OutOrStdout(), " workspace=%s", trace.Workspace)
		}
		fmt.Fprintln(cmd.OutOrStdout())
	}
	return nil
}
