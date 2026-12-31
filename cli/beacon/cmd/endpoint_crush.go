package cmd

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/crushsession"
	endpointintegrations "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/integrations"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionsync"
	"github.com/spf13/cobra"
)

// `beacon endpoint crush` collects session-store backfill telemetry from Crush
// (charmbracelet/crush). Crush's live hooks carry no prompt text, reasoning, or token/cost usage;
// those live in each project's .crush/crush.db listed in projects.json.
var endpointCrushCmd = &cobra.Command{
	Use:   "crush",
	Short: "Collect session-store telemetry from Crush (charmbracelet/crush)",
	Long: `Collect endpoint telemetry from Crush's per-project SQLite session stores.

Crush's live hooks record tool, file, command, MCP, and permission events in real time,
but carry no user prompts, agent reasoning, or token/cost totals. This command reads each
project's crush.db listed in projects.json (read-only) to backfill prompts, replies,
reasoning, usage, and pre-install history, deduplicated against live hook events.

Reading is local and offline. Run 'sync' on a schedule, or with --watch, to keep the
runtime log current.`,
}

var endpointCrushSyncCmd = &cobra.Command{
	Use:          "sync",
	Short:        "Read new Crush session records into the runtime log",
	SilenceUsage: true,
	RunE:         runEndpointCrushSync,
}

var endpointCrushStatusCmd = &cobra.Command{
	Use:          "status",
	Short:        "Show Crush sessions on this machine and how much of each has been collected",
	SilenceUsage: true,
	RunE:         runEndpointCrushStatus,
}

var endpointCrushOpts struct {
	projectsFile string
	dataDir      string
	sessionSyncFlags
}

func init() {
	endpointCmd.AddCommand(endpointCrushCmd)
	endpointCrushCmd.AddCommand(endpointCrushSyncCmd)
	endpointCrushCmd.AddCommand(endpointCrushStatusCmd)

	for _, c := range []*cobra.Command{endpointCrushSyncCmd, endpointCrushStatusCmd} {
		f := c.Flags()
		f.StringVar(&endpointCrushOpts.projectsFile, "projects-file", "", "Crush projects.json index path (default ~/.local/share/crush/projects.json)")
		f.StringVar(&endpointCrushOpts.dataDir, "data-dir", "", "Single Crush data directory holding crush.db (overrides --projects-file)")
	}
	endpointCrushOpts.register(endpointCrushSyncCmd, endpointCrushStatusCmd, crushsession.CursorFile.StateLocation)
}

func endpointCrushLiveCoverage(logPath string) sessionsync.LiveCoverage {
	return endpointintegrations.HookCoverage(logPath, "crush", crushsession.Harness)
}

func runEndpointCrushSync(cmd *cobra.Command, args []string) error {
	base, err := endpointCrushOpts.options(cmd, crushsession.CursorFile.Resolve)
	if err != nil {
		return err
	}
	return sessionSync[crushsession.CollectOptions, crushsession.SummaryResult]{
		flags: &endpointCrushOpts.sessionSyncFlags,
		options: crushsession.CollectOptions{
			Options:      base,
			ProjectsFile: endpointCrushOpts.projectsFile,
			DataDir:      endpointCrushOpts.dataDir,
			LiveCoverage: endpointCrushLiveCoverage(endpointCrushOpts.runtimeLog(base.UserMode)),
		},
		tick: func(opts *crushsession.CollectOptions) {
			opts.LiveCoverage = endpointCrushLiveCoverage(endpointCrushOpts.runtimeLog(opts.UserMode))
		},
		collect: crushsession.CollectOnce,
		report:  reportCrushSweep,
	}.run(cmd)
}

func reportCrushSweep(cmd *cobra.Command, summary crushsession.SummaryResult) {
	if sweepReported(cmd, &endpointCrushOpts.sessionSyncFlags, summary) {
		return
	}
	fmt.Fprintf(cmd.OutOrStdout(), "crush sync: %d sessions, %d changed, %d events, %d errors\n",
		summary.Sessions, summary.SessionsChanged, summary.EventsEmitted, summary.Errors)
	reportSyncRetention(cmd.OutOrStdout(), summary.Retention)
	if summary.EventsSuppressedLive > 0 {
		fmt.Fprintf(cmd.OutOrStdout(), "  %d event(s) already recorded by live Crush hooks\n", summary.EventsSuppressedLive)
	}
	if summary.SkippedDatabases > 0 {
		fmt.Fprintf(cmd.OutOrStdout(), "  %d project database(s) skipped (missing or outside home confinement)\n", summary.SkippedDatabases)
	}
}

type crushSessionStatus struct {
	SessionID   string `json:"session_id"`
	ProjectPath string `json:"project_path,omitempty"`
	Database    string `json:"database"`
	Title       string `json:"title,omitempty"`
	UpdatedAt   string `json:"updated_at,omitempty"`
	Collected   bool   `json:"collected"`
	Events      int    `json:"events"`
}

type crushStatusReport struct {
	ProjectsFile     string               `json:"projects_file,omitempty"`
	DataDir          string               `json:"data_dir,omitempty"`
	Databases        int                  `json:"databases"`
	SkippedDatabases int                  `json:"skipped_databases,omitempty"`
	StatePath        string               `json:"state_path,omitempty"`
	Sessions         []crushSessionStatus `json:"sessions"`
}

func runEndpointCrushStatus(cmd *cobra.Command, args []string) error {
	store := crushsession.NewStore(endpointCrushOpts.projectsFile, endpointCrushOpts.dataDir)
	statePath := crushsession.CursorFile.Resolve(endpointCrushOpts.statePath, endpointUserMode())
	state, err := crushsession.LoadState(statePath)
	if err != nil {
		return err
	}
	listed, err := store.List()
	if err != nil && len(listed.Sessions) == 0 {
		return err
	}

	report := crushStatusReport{
		ProjectsFile:     store.ProjectsFile,
		DataDir:          store.DataDir,
		Databases:        len(listed.Databases),
		SkippedDatabases: listed.SkippedDatabases,
		StatePath:        statePath,
		Sessions:         make([]crushSessionStatus, 0, len(listed.Sessions)),
	}
	for _, ref := range listed.Sessions {
		status := crushSessionStatus{
			SessionID:   ref.ID,
			ProjectPath: ref.Database.ProjectPath,
			Database:    ref.Database.Path,
			Title:       ref.Title,
			Collected:   state.Collected(ref),
		}
		if ref.UpdatedAtMS() > 0 {
			status.UpdatedAt = time.UnixMilli(ref.UpdatedAtMS()).UTC().Format(time.RFC3339)
		}
		if cursor := state.Sessions[ref.CursorKey()]; cursor != nil {
			status.Events = cursor.Events
		}
		report.Sessions = append(report.Sessions, status)
	}

	if endpointOpts.jsonOutput {
		return json.NewEncoder(cmd.OutOrStdout()).Encode(report)
	}
	out := cmd.OutOrStdout()
	if len(report.Sessions) == 0 {
		fmt.Fprintf(out, "crush sessions: none (%d database(s) inspected)\n", report.Databases)
		return nil
	}
	fmt.Fprintf(out, "crush sessions: %d across %d database(s)\n", len(report.Sessions), report.Databases)
	for _, session := range report.Sessions {
		label := "pending"
		if session.Collected {
			label = "collected"
		}
		fmt.Fprintf(out, "  %s  %s  %d events  %s\n",
			session.SessionID, label, session.Events, strings.TrimSpace(session.ProjectPath))
	}
	return nil
}
