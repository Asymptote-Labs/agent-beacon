package cmd

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/opencodesession"
	"github.com/spf13/cobra"
)

var endpointKiloCmd = &cobra.Command{
	Use:   "kilo",
	Short: "Collect telemetry from Kilo Code local sessions",
	Long: `Collect endpoint telemetry from Kilo Code's local session store.

Beacon's normal Kilo Code integration uses a managed plugin for live capture.
This command reads Kilo's committed local kilo.db or legacy storage tree
so historical sessions and sessions that ran without Beacon's plugin can still be
represented in the local endpoint log. Every emitted event is marked
harness.collection_method=poll: Beacon sees what Kilo already wrote, so
nothing here can hold or deny a tool call.`,
}

var endpointKiloSyncCmd = &cobra.Command{
	Use:          "sync",
	Short:        "Read new Kilo Code session records into the runtime log",
	SilenceUsage: true,
	RunE:         runEndpointKiloSync,
}

var endpointKiloStatusCmd = &cobra.Command{
	Use:          "status",
	Short:        "Show Kilo Code local sessions and collection progress",
	SilenceUsage: true,
	RunE:         runEndpointKiloStatus,
}

var endpointKiloOpts struct {
	dataDir string
	sessionSyncFlags
}

func init() {
	endpointCmd.AddCommand(endpointKiloCmd)
	endpointKiloCmd.AddCommand(endpointKiloSyncCmd)
	endpointKiloCmd.AddCommand(endpointKiloStatusCmd)

	for _, c := range []*cobra.Command{endpointKiloSyncCmd, endpointKiloStatusCmd} {
		f := c.Flags()
		f.StringVar(&endpointKiloOpts.dataDir, "data-dir", "", "Kilo data directory or kilo.db path (default $XDG_DATA_HOME/kilo or ~/.local/share/kilo, honoring KILO_DB)")
	}
	endpointKiloOpts.register(endpointKiloSyncCmd, endpointKiloStatusCmd, opencodesession.KiloCursorFile.StateLocation)
}

// runEndpointKiloSync is OpenCode's sync over Kilo's store and Kilo's own cursor file: Kilo is
// built on OpenCode, so one collector reads both, told apart by Harness.
func runEndpointKiloSync(cmd *cobra.Command, args []string) error {
	base, err := endpointKiloOpts.options(cmd, opencodesession.KiloCursorFile.Resolve)
	if err != nil {
		return err
	}
	return sessionSync[opencodesession.CollectOptions, opencodesession.Summary]{
		flags: &endpointKiloOpts.sessionSyncFlags,
		options: opencodesession.CollectOptions{
			Options: base,
			DataDir: endpointKiloOpts.dataDir,
			Harness: opencodesession.HarnessKilo,
		},
		collect: opencodesession.CollectOnce,
		report:  reportKiloSweep,
	}.run(cmd)
}

func reportKiloSweep(cmd *cobra.Command, summary opencodesession.Summary) {
	if sweepReported(cmd, &endpointKiloOpts.sessionSyncFlags, summary) {
		return
	}
	fmt.Fprintf(cmd.OutOrStdout(), "kilo sync: %d traces, %d changed, %d events, %d errors\n",
		summary.Traces, summary.TracesChanged, summary.EventsEmitted, summary.Errors)
	reportSyncRetention(cmd.OutOrStdout(), summary.Retention)
}

func runEndpointKiloStatus(cmd *cobra.Command, args []string) error {
	store, err := opencodesession.NewStoreForHarness(endpointKiloOpts.dataDir, opencodesession.HarnessKilo)
	if err != nil {
		return err
	}
	statePath := opencodesession.KiloCursorFile.Resolve(endpointKiloOpts.statePath, endpointUserMode())
	state, err := opencodesession.KiloCursorFile.Load(statePath)
	if err != nil {
		return err
	}
	refs, listErr := store.List()
	if listErr != nil && len(refs) == 0 {
		return listErr
	}
	report := openCodeStatusReport{
		DataDir:    store.DataDir,
		SQLitePath: store.SQLitePath,
		LegacyDir:  store.LegacyStorageDir,
		Present:    store.Exists(),
		StatePath:  statePath,
		Traces:     make([]openCodeStatusRef, 0, len(refs)),
	}
	for _, ref := range refs {
		status := openCodeStatusRef{
			ID:         ref.ID,
			Source:     string(ref.Kind),
			Workspace:  ref.Directory,
			Collected:  state.Collected(ref),
			SizeBytes:  ref.SizeBytes,
			SourcePath: ref.SourcePath,
		}
		if ref.UpdatedAtUnixMS > 0 {
			status.UpdatedAt = time.UnixMilli(ref.UpdatedAtUnixMS).UTC().Format(time.RFC3339)
		}
		if cursor := state.Traces[opencodesession.StateKey(ref)]; cursor != nil {
			status.EventsRead = cursor.LastOrder
		}
		report.Traces = append(report.Traces, status)
	}
	if endpointOpts.jsonOutput {
		return json.NewEncoder(cmd.OutOrStdout()).Encode(report)
	}
	if !report.Present {
		fmt.Fprintf(cmd.OutOrStdout(), "Kilo Code session store not found at %s\n", report.DataDir)
		return listErr
	}
	fmt.Fprintf(cmd.OutOrStdout(), "Kilo Code session store: %s\n", report.DataDir)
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
	return listErr
}
