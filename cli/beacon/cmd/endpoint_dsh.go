package cmd

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/dshsession"
	"github.com/spf13/cobra"
)

var endpointDshCmd = &cobra.Command{
	Use:   "dsh",
	Short: "Collect telemetry from DeepSeek Harness sessions",
	Long: `Collect endpoint telemetry from DeepSeek Harness' native session store.

DeepSeek Harness already persists local session records under $DSH_HOME/sessions
(default ~/.dsh/sessions). Beacon reads those records after the fact and maps
them to endpoint events with harness.collection_method=poll. This complements
the live hook integration: hooks observe current tool activity and optional
policy decisions, while session sync backfills assistant text, reasoning, tool
failure status, and token usage that the hook bridge does not expose.`,
}

var endpointDshSyncCmd = &cobra.Command{
	Use:          "sync",
	Short:        "Read new DeepSeek Harness session records into the runtime log",
	SilenceUsage: true,
	RunE:         runEndpointDshSync,
}

var endpointDshStatusCmd = &cobra.Command{
	Use:          "status",
	Short:        "Show DeepSeek Harness sessions and collection progress",
	SilenceUsage: true,
	RunE:         runEndpointDshStatus,
}

var endpointDshOpts struct {
	dshHome   string
	workspace string
	sessionID string
	sessionSyncFlags
}

func init() {
	endpointCmd.AddCommand(endpointDshCmd)
	endpointDshCmd.AddCommand(endpointDshSyncCmd)
	endpointDshCmd.AddCommand(endpointDshStatusCmd)

	for _, c := range []*cobra.Command{endpointDshSyncCmd, endpointDshStatusCmd} {
		f := c.Flags()
		f.StringVar(&endpointDshOpts.dshHome, "dsh-home", "", "DeepSeek Harness home (default $DSH_HOME or ~/.dsh)")
		f.StringVar(&endpointDshOpts.workspace, "workspace", "", "Only include sessions whose cwd matches this workspace")
		f.StringVar(&endpointDshOpts.sessionID, "session-id", "", "Only include one DeepSeek session id")
	}
	endpointDshOpts.register(endpointDshSyncCmd, endpointDshStatusCmd, dshsession.CursorFile.StateLocation)
}

func runEndpointDshSync(cmd *cobra.Command, args []string) error {
	base, err := endpointDshOpts.options(cmd, dshsession.CursorFile.Resolve)
	if err != nil {
		return err
	}
	return sessionSync[dshsession.CollectOptions, dshsession.Summary]{
		flags: &endpointDshOpts.sessionSyncFlags,
		options: dshsession.CollectOptions{
			Options:   base,
			DSHHome:   endpointDshOpts.dshHome,
			Workspace: endpointDshOpts.workspace,
			SessionID: endpointDshOpts.sessionID,
		},
		collect: dshsession.CollectOnce,
		report:  reportDshSweep,
	}.run(cmd)
}

func reportDshSweep(cmd *cobra.Command, summary dshsession.Summary) {
	if sweepReported(cmd, &endpointDshOpts.sessionSyncFlags, summary) {
		return
	}
	fmt.Fprintf(cmd.OutOrStdout(), "dsh sync: %d sessions, %d changed, %d events, %d errors\n",
		summary.Sessions, summary.SessionsChanged, summary.EventsEmitted, summary.Errors)
	reportSyncRetention(cmd.OutOrStdout(), summary.Retention)
	if summary.SpoolEvents > 0 {
		fmt.Fprintf(cmd.OutOrStdout(), "  %d spooled hook event(s) drained from workspace spools\n", summary.SpoolEvents)
	}
	if summary.SpoolRejected > 0 {
		fmt.Fprintf(cmd.OutOrStdout(), "  %d spooled line(s) rejected: unreadable, or not a hook event of the session whose workspace held them\n", summary.SpoolRejected)
	}
	if summary.MalformedLines > 0 {
		fmt.Fprintf(cmd.OutOrStdout(), "  %d unreadable line(s) in DeepSeek session logs\n", summary.MalformedLines)
	}
	if summary.PartialSessions > 0 {
		fmt.Fprintf(cmd.OutOrStdout(), "  %d session(s) had a partly written record; it will be read on the next sweep\n", summary.PartialSessions)
	}
}

type dshSessionStatus struct {
	SessionID     string `json:"session_id"`
	Workspace     string `json:"workspace,omitempty"`
	ParentSession string `json:"parent_session,omitempty"`
	Model         string `json:"model,omitempty"`
	Title         string `json:"title,omitempty"`
	Path          string `json:"path"`
	CollectedLine int    `json:"collected_line"`
	LastLine      int    `json:"last_line"`
	Collected     bool   `json:"collected"`
	SizeBytes     int64  `json:"size_bytes"`
	// SpoolBytes is hook-captured event data staged in the session's workspace spool,
	// waiting for a sweep to drain it into the runtime log (#605). Zero is the healthy
	// steady state; anything else means capture worked but the last sync has not run yet.
	SpoolBytes int64 `json:"spool_bytes,omitempty"`
}

type dshStatusReport struct {
	DSHHome     string             `json:"dsh_home"`
	SessionsDir string             `json:"sessions_dir"`
	Present     bool               `json:"present"`
	StatePath   string             `json:"state_path,omitempty"`
	Sessions    []dshSessionStatus `json:"sessions"`
}

func runEndpointDshStatus(cmd *cobra.Command, args []string) error {
	store, err := dshsession.NewStore(endpointDshOpts.dshHome)
	if err != nil {
		return err
	}
	statePath := dshsession.CursorFile.Resolve(endpointDshOpts.statePath, endpointUserMode())
	state, err := dshsession.LoadState(statePath)
	if err != nil {
		return err
	}
	refs, err := store.List()
	if err != nil {
		return err
	}
	refs = filterDshStatusRefs(refs)
	report := dshStatusReport{
		DSHHome:     store.DSHHome,
		SessionsDir: store.SessionsDir,
		Present:     store.Exists(),
		StatePath:   statePath,
		Sessions:    make([]dshSessionStatus, 0, len(refs)),
	}
	for _, ref := range refs {
		records, _, _ := store.Read(ref)
		status := dshSessionStatus{
			SessionID: ref.ID,
			Path:      ref.Path,
			LastLine:  lastDshLine(records),
			SizeBytes: ref.SizeBytes,
		}
		if ref.Meta != nil {
			status.Workspace = ref.Meta.CWD
			status.ParentSession = ref.Meta.ParentSessionID
			status.Model = ref.Meta.Model
			status.Title = ref.Meta.Title
			status.SpoolBytes = dshsession.SpoolPendingBytes(ref)
		}
		if cursor := state.Sources[ref.Path]; cursor != nil {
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
		fmt.Fprintf(out, "DeepSeek Harness sessions: none (%s does not exist)\n", report.SessionsDir)
		return nil
	}
	fmt.Fprintf(out, "DeepSeek Harness sessions: %d in %s\n", len(report.Sessions), report.SessionsDir)
	for _, session := range report.Sessions {
		state := "pending"
		if session.Collected {
			state = "collected"
		}
		fmt.Fprintf(out, "  %s  %s  line %d/%d  %s",
			session.SessionID, state, session.CollectedLine, session.LastLine, strings.TrimSpace(session.Workspace))
		if session.SpoolBytes > 0 {
			fmt.Fprintf(out, "  (spool %dB awaiting drain)", session.SpoolBytes)
		}
		fmt.Fprintln(out)
	}
	return nil
}

func filterDshStatusRefs(refs []dshsession.SessionRef) []dshsession.SessionRef {
	opts := dshsession.CollectOptions{Workspace: endpointDshOpts.workspace, SessionID: endpointDshOpts.sessionID}
	out := refs[:0]
	sessionID := strings.TrimSpace(opts.SessionID)
	workspace := strings.TrimSpace(opts.Workspace)
	if workspace != "" {
		if abs, err := filepath.Abs(workspace); err == nil {
			workspace = filepath.Clean(abs)
		}
	}
	for _, ref := range refs {
		if sessionID != "" && ref.ID != sessionID {
			continue
		}
		if workspace != "" {
			cwd := ""
			if ref.Meta != nil {
				cwd = strings.TrimSpace(ref.Meta.CWD)
				if abs, err := filepath.Abs(cwd); err == nil {
					cwd = filepath.Clean(abs)
				}
			}
			if cwd != workspace {
				continue
			}
		}
		out = append(out, ref)
	}
	return out
}

func lastDshLine(records []dshsession.Record) int {
	if len(records) == 0 {
		return 0
	}
	return records[len(records)-1].Line
}
