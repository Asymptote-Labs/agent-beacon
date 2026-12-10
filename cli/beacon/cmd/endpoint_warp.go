package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/lifecycle"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/warpsession"
	"github.com/spf13/cobra"
)

// `beacon endpoint warp` collects telemetry from the agent in Warp (warp.dev).
//
// Warp has no hook, plugin or OpenTelemetry surface for its agent, so like fx it is a command that
// reads what Warp keeps on the machine rather than an install step. Everything it reads is local
// and nothing it does reaches the network.
var endpointWarpCmd = &cobra.Command{
	Use:   "warp",
	Short: "Collect telemetry from Warp's agent conversations",
	Long: `Collect endpoint telemetry from the agent built into Warp (warp.dev), in the
Warp app and in its agent CLI.

Warp exposes no hook, plugin, or OpenTelemetry surface for its agent, so Beacon reads
the agent conversations Warp keeps in its local warp.sqlite and converts them into
endpoint events. Every event is marked harness.collection_method=poll: Beacon sees
what the agent did once Warp saved it, rather than observing the agent as it works,
so nothing here can hold or deny a tool call.

A reply Warp is still streaming is held back until the request finishes or the
conversation has been quiet for two minutes, so a partly written message is never
recorded. Conversations Warp delegated to another agent's CLI (Claude Code, Codex,
Gemini CLI, OpenCode) are skipped: that agent records its own telemetry.

Reading is local and offline. Run 'sync' on a schedule, or with --watch, to keep the
runtime log current.`,
}

var endpointWarpSyncCmd = &cobra.Command{
	Use:          "sync",
	Short:        "Read new Warp agent activity into the runtime log",
	SilenceUsage: true,
	RunE:         runEndpointWarpSync,
}

var endpointWarpStatusCmd = &cobra.Command{
	Use:          "status",
	Short:        "Show Warp agent conversations on this machine and whether each has been collected",
	SilenceUsage: true,
	RunE:         runEndpointWarpStatus,
}

var endpointWarpOpts struct {
	dbPaths     []string
	statePath   string
	logPath     string
	print       bool
	watch       bool
	interval    time.Duration
	rotateBytes int64
}

func init() {
	endpointCmd.AddCommand(endpointWarpCmd)
	endpointWarpCmd.AddCommand(endpointWarpSyncCmd)
	endpointWarpCmd.AddCommand(endpointWarpStatusCmd)

	for _, c := range []*cobra.Command{endpointWarpSyncCmd, endpointWarpStatusCmd} {
		f := c.Flags()
		f.StringArrayVar(&endpointWarpOpts.dbPaths, "db", nil, "Warp warp.sqlite to read; repeatable (default every Warp channel and the agent CLI found for this user)")
		f.StringVar(&endpointWarpOpts.statePath, "state", "", "Collector cursor file (default ~/.beacon/endpoint/state/warp-sessions.json)")
		f.BoolVar(&endpointOpts.jsonOutput, "json", false, "Print the result as JSON")
		f.BoolVar(&endpointOpts.userMode, "user", true, "Use per-user endpoint paths")
		f.BoolVar(&endpointOpts.systemMode, "system", false, "Use system endpoint paths")
	}

	sync := endpointWarpSyncCmd.Flags()
	sync.StringVar(&endpointWarpOpts.logPath, "log-path", "", "Runtime JSONL log path (default resolved endpoint log)")
	sync.BoolVar(&endpointWarpOpts.print, "print", false, "Print mapped events as JSON without writing them or advancing the cursor (dry run)")
	sync.BoolVar(&endpointWarpOpts.watch, "watch", false, "Sweep continuously on --interval (default: one sweep then exit)")
	sync.DurationVar(&endpointWarpOpts.interval, "interval", time.Minute, "Sweep interval for --watch")
	addSyncRotateBytesFlag(sync, &endpointWarpOpts.rotateBytes)
}

func runEndpointWarpSync(cmd *cobra.Command, args []string) error {
	if err := checkSyncRotateBytes(endpointWarpOpts.rotateBytes); err != nil {
		return err
	}
	userMode := endpointUserMode()
	opts := warpsession.CollectOptions{
		DBPaths:     endpointWarpOpts.dbPaths,
		RotateBytes: endpointWarpOpts.rotateBytes,
		Print:       endpointWarpOpts.print,
		Out:         cmd.OutOrStdout(),
		Write:       !endpointWarpOpts.print,
		UserMode:    userMode,
	}
	// --print is a dry run in both directions: it neither writes the runtime log nor advances the
	// cursor.
	if !endpointWarpOpts.print {
		opts.StatePath = resolveWarpStatePath(endpointWarpOpts.statePath, userMode)
		opts.LogPath = lifecycle.ResolveRuntimeLog(userMode, endpointWarpOpts.logPath).EffectiveLogPath
	}

	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	if endpointWarpOpts.watch && !endpointWarpOpts.print {
		return watchWarp(ctx, cmd, opts)
	}

	summary, err := collectUnderSweepLock(opts.Write, opts.UserMode, endpointSweepLockWait, warpsession.CollectOnce, opts)
	if sweepDidNotRun(err) {
		return err
	}
	reportWarpSweep(cmd, summary)
	return err
}

func watchWarp(ctx context.Context, cmd *cobra.Command, opts warpsession.CollectOptions) error {
	interval := endpointWarpOpts.interval
	if interval < 5*time.Second {
		interval = 5 * time.Second
	}
	for {
		summary, err := collectUnderSweepLock(opts.Write, opts.UserMode, 0, warpsession.CollectOnce, opts)
		if err != nil {
			fmt.Fprintf(cmd.ErrOrStderr(), "Warp sync error: %v\n", err)
		}
		reportWarpSweep(cmd, summary)
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(interval):
		}
	}
}

func reportWarpSweep(cmd *cobra.Command, summary warpsession.Summary) {
	if endpointWarpOpts.print {
		return
	}
	if endpointOpts.jsonOutput {
		_ = json.NewEncoder(cmd.OutOrStdout()).Encode(summary)
		return
	}
	out := cmd.OutOrStdout()
	fmt.Fprintf(out, "Warp sync: %d conversations, %d changed, %d events, %d errors\n",
		summary.Sessions, summary.SessionsChanged, summary.EventsEmitted, summary.Errors)
	reportSyncRetention(out, summary.Retention)
	if summary.Databases == 0 {
		fmt.Fprintln(out, "  no Warp database found for this user")
	}
	if summary.DelegatedSessions > 0 {
		fmt.Fprintf(out, "  %d conversation(s) delegated to another agent's CLI were skipped; that agent records its own telemetry\n", summary.DelegatedSessions)
	}
	if summary.PendingSessions > 0 {
		fmt.Fprintf(out, "  %d conversation(s) are still being written; the rest of each is read once it settles\n", summary.PendingSessions)
	}
	if n := summary.MalformedTasks + summary.OversizedTasks; n > 0 {
		fmt.Fprintf(out, "  %d task(s) could not be read (%d malformed, %d over the size limit)\n", n, summary.MalformedTasks, summary.OversizedTasks)
	}
}

// warpConversationStatus is one conversation as `status` reports it.
type warpConversationStatus struct {
	ConversationID   string `json:"conversation_id"`
	Database         string `json:"database"`
	Title            string `json:"title,omitempty"`
	WorkingDirectory string `json:"working_directory,omitempty"`
	UpdatedAt        string `json:"updated_at,omitempty"`
	Tasks            int    `json:"tasks"`
	// Skipped names why the collector does not read the conversation: "delegated:<agent>" or
	// "remote".
	Skipped         string `json:"skipped,omitempty"`
	EventsCollected int    `json:"events_collected"`
	Collected       bool   `json:"collected"`
}

type warpStatusReport struct {
	Databases     []string                 `json:"databases"`
	StatePath     string                   `json:"state_path,omitempty"`
	Conversations []warpConversationStatus `json:"conversations"`
}

func runEndpointWarpStatus(cmd *cobra.Command, args []string) error {
	stores := warpsession.NewStores(endpointWarpOpts.dbPaths...)
	statePath := resolveWarpStatePath(endpointWarpOpts.statePath, endpointUserMode())
	state, err := warpsession.LoadState(statePath)
	if err != nil {
		return err
	}
	refs, err := stores.List()
	if err != nil && len(refs) == 0 {
		return err
	}
	report := warpStatusReport{
		Databases:     stores.Paths(),
		StatePath:     statePath,
		Conversations: make([]warpConversationStatus, 0, len(refs)),
	}
	for _, ref := range refs {
		status := warpConversationStatus{
			ConversationID:   ref.ID,
			Database:         ref.DBPath,
			Title:            ref.Summary.Title,
			WorkingDirectory: ref.WorkingDirectory,
			Tasks:            ref.Tasks,
		}
		if ref.ModTimeUnixMS > 0 {
			status.UpdatedAt = time.UnixMilli(ref.ModTimeUnixMS).UTC().Format(time.RFC3339)
		}
		switch {
		case ref.DelegatedHarness() != "":
			status.Skipped = "delegated:" + ref.DelegatedHarness()
		case ref.Data.IsRemoteChild:
			status.Skipped = "remote"
		}
		if cursor := state.Sessions[ref.ID]; cursor != nil {
			status.EventsCollected = len(cursor.Emitted)
			// Caught up: the cursor has seen the conversation as it is now, and held nothing back.
			status.Collected = !cursor.Pending && len(cursor.Emitted) > 0 && ref.ModTimeUnixMS > 0 && ref.ModTimeUnixMS <= cursor.UpdatedAtMS
		}
		report.Conversations = append(report.Conversations, status)
	}

	if endpointOpts.jsonOutput {
		return json.NewEncoder(cmd.OutOrStdout()).Encode(report)
	}
	out := cmd.OutOrStdout()
	if len(report.Databases) == 0 {
		fmt.Fprintln(out, "Warp: no warp.sqlite found for this user (pass --db to name one)")
		return nil
	}
	fmt.Fprintf(out, "Warp conversations: %d in %s\n", len(report.Conversations), strings.Join(report.Databases, ", "))
	for _, c := range report.Conversations {
		state := "pending"
		switch {
		case c.Skipped != "":
			state = "skipped (" + c.Skipped + ")"
		case c.Collected:
			state = "collected"
		}
		label := c.Title
		if label == "" {
			label = c.WorkingDirectory
		}
		fmt.Fprintf(out, "  %s  %s  %d events  %s\n", c.ConversationID, state, c.EventsCollected, strings.TrimSpace(label))
	}
	return nil
}

// resolveWarpStatePath always returns a path so the cursor survives between runs. A system-mode
// sweep keeps its cursor beside the system runtime log; everything else uses the per-user default.
func resolveWarpStatePath(override string, userMode bool) string {
	if strings.TrimSpace(override) != "" {
		return override
	}
	if !userMode {
		if dir := filepath.Dir(lifecycle.ResolveRuntimeLog(false, "").EffectiveLogPath); dir != "" && dir != "." {
			return filepath.Join(dir, "warp-state.json")
		}
	}
	return warpsession.DefaultStatePath()
}
