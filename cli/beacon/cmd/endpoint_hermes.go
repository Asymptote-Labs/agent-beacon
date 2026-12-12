package cmd

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/hermessession"
	"github.com/spf13/cobra"
)

// `beacon endpoint hermes` complements the live Hermes hook integration.
//
// Hermes also keeps committed session history in ~/.hermes/state.db. Reading that store is a local,
// offline poll path: useful for backfill and transcript coverage, but unable to approve, deny, or
// delay tool calls. Live hooks remain the real-time path.
var endpointHermesCmd = &cobra.Command{
	Use:   "hermes",
	Short: "Collect telemetry from Hermes Agent sessions",
	Long: `Collect endpoint telemetry from Hermes Agent's local session database.

Hermes hooks remain the real-time integration. This command reads the committed
SQLite session store at ~/.hermes/state.db and converts historical or missed rows
into endpoint events marked harness.collection_method=poll.`,
}

var endpointHermesSyncCmd = &cobra.Command{
	Use:          "sync",
	Short:        "Read new Hermes session rows into the runtime log",
	SilenceUsage: true,
	RunE:         runEndpointHermesSync,
}

var endpointHermesStatusCmd = &cobra.Command{
	Use:          "status",
	Short:        "Show Hermes sessions on this machine and how much has been collected",
	SilenceUsage: true,
	RunE:         runEndpointHermesStatus,
}

var endpointHermesOpts struct {
	dbPath string
	sessionSyncFlags
}

func init() {
	endpointCmd.AddCommand(endpointHermesCmd)
	endpointHermesCmd.AddCommand(endpointHermesSyncCmd)
	endpointHermesCmd.AddCommand(endpointHermesStatusCmd)

	for _, c := range []*cobra.Command{endpointHermesSyncCmd, endpointHermesStatusCmd} {
		f := c.Flags()
		f.StringVar(&endpointHermesOpts.dbPath, "db", "", "Hermes state database (default $HERMES_HOME/state.db when set, otherwise the native Hermes data root)")
	}
	endpointHermesOpts.registerState(endpointHermesSyncCmd, endpointHermesStatusCmd, "Collector cursor file (default ~/.beacon/endpoint/state/hermes.json for the native Hermes root, hermes-<profile>-<id>.json for any other home); hermes-session-homes.json beside it records which home keeps each session's original event ids")
}

func runEndpointHermesSync(cmd *cobra.Command, args []string) error {
	dbPath := resolveHermesDBPath(endpointHermesOpts.dbPath)
	base, err := endpointHermesOpts.options(cmd, func(override string, userMode bool) string {
		return resolveHermesStatePath(override, dbPath, userMode)
	})
	if err != nil {
		return err
	}
	opts := hermessession.CollectOptions{Options: base, DBPath: dbPath}
	if !endpointHermesOpts.print {
		opts.LegacyStatePath = legacyHermesStatePath(endpointHermesOpts.statePath, dbPath, base.UserMode)
	}
	return sessionSync[hermessession.CollectOptions, hermessession.Summary]{
		flags:   &endpointHermesOpts.sessionSyncFlags,
		options: opts,
		collect: hermessession.CollectOnce,
		report:  reportHermesSweep,
	}.run(cmd)
}

func reportHermesSweep(cmd *cobra.Command, summary hermessession.Summary) {
	if sweepReported(cmd, &endpointHermesOpts.sessionSyncFlags, summary) {
		return
	}
	fmt.Fprintf(cmd.OutOrStdout(), "Hermes sync: %d sessions, %d changed, %d events, %d errors\n",
		summary.Sessions, summary.SessionsChanged, summary.EventsEmitted, summary.Errors)
	reportSyncRetention(cmd.OutOrStdout(), summary.Retention)
}

type hermesSessionStatus struct {
	SessionID          string `json:"session_id"`
	Title              string `json:"title,omitempty"`
	WorkingDirectory   string `json:"working_directory,omitempty"`
	StartedAt          string `json:"started_at,omitempty"`
	EndedAt            string `json:"ended_at,omitempty"`
	LastMessageID      int64  `json:"last_message_id"`
	CollectedMessageID int64  `json:"collected_message_id"`
	Collected          bool   `json:"collected"`
	// IDsKeyedByHome is set when this home keys the session's event ids by its own path, because
	// another home, such as the profile it was cloned from, had already collected the same session id.
	IDsKeyedByHome bool `json:"ids_keyed_by_home,omitempty"`
}

type hermesStatusReport struct {
	DBPath    string                `json:"db_path"`
	Present   bool                  `json:"present"`
	StatePath string                `json:"state_path,omitempty"`
	Sessions  []hermesSessionStatus `json:"sessions"`
}

func runEndpointHermesStatus(cmd *cobra.Command, args []string) error {
	dbPath := resolveHermesDBPath(endpointHermesOpts.dbPath)
	statePath := resolveHermesStatePath(endpointHermesOpts.statePath, dbPath, endpointUserMode())
	legacyStatePath := legacyHermesStatePath(endpointHermesOpts.statePath, dbPath, endpointUserMode())
	report := hermesStatusReport{DBPath: dbPath, StatePath: statePath}

	store, err := hermessession.OpenStore(dbPath)
	if err != nil {
		if endpointOpts.jsonOutput {
			_ = json.NewEncoder(cmd.OutOrStdout()).Encode(report)
			return nil
		}
		fmt.Fprintf(cmd.OutOrStdout(), "Hermes state database not found or unreadable: %s\n", dbPath)
		return nil
	}
	defer store.Close()
	report.Present = true

	state, err := hermessession.LoadStateSeeded(statePath, legacyStatePath)
	if err != nil {
		return err
	}
	sessions, err := store.ListSessions()
	if err != nil {
		return err
	}
	for _, session := range sessions {
		lastID, err := store.LastMessageID(session.ID)
		if err != nil {
			return err
		}
		status := hermesSessionStatus{
			SessionID:        session.ID,
			Title:            session.Title,
			WorkingDirectory: session.CWD,
			LastMessageID:    lastID,
		}
		if session.StartedAtMS > 0 {
			status.StartedAt = time.UnixMilli(session.StartedAtMS).UTC().Format(time.RFC3339)
		}
		if session.EndedAtMS > 0 {
			status.EndedAt = time.UnixMilli(session.EndedAtMS).UTC().Format(time.RFC3339)
		}
		if cursor := state.Sessions[session.ID]; cursor != nil {
			status.CollectedMessageID = cursor.LastMessageID
			status.IDsKeyedByHome = cursor.KeyedByHome
		}
		status.Collected = state.Collected(session, lastID)
		report.Sessions = append(report.Sessions, status)
	}
	if endpointOpts.jsonOutput {
		return json.NewEncoder(cmd.OutOrStdout()).Encode(report)
	}
	fmt.Fprintf(cmd.OutOrStdout(), "Hermes state database: %s\n", report.DBPath)
	fmt.Fprintf(cmd.OutOrStdout(), "Collector state: %s\n", report.StatePath)
	if len(report.Sessions) == 0 {
		fmt.Fprintln(cmd.OutOrStdout(), "No Hermes sessions found.")
		return nil
	}
	for _, session := range report.Sessions {
		mark := "pending"
		if session.Collected {
			mark = "collected"
		}
		if session.IDsKeyedByHome {
			mark += ", ids keyed by home"
		}
		fmt.Fprintf(cmd.OutOrStdout(), "- %s [%s] messages %d/%d %s\n",
			session.SessionID, mark, session.CollectedMessageID, session.LastMessageID, session.Title)
	}
	return nil
}

// resolveHermesDBPath fixes the database a command reads once, before anything is derived from it.
// The default is resolved here rather than per sweep, so a --watch that outlives `hermes profile use`
// keeps reading the store its cursor belongs to, and a relative --db is made absolute so the home,
// profile and cursor name come from the real directory rather than ".".
func resolveHermesDBPath(path string) string {
	if strings.TrimSpace(path) == "" {
		return hermessession.DefaultDBPath()
	}
	if abs, err := filepath.Abs(path); err == nil {
		return abs
	}
	return path
}

// resolveHermesStatePath is the cursor file of a sweep over the Hermes home dbPath is in
// (hermessession.StatePath), so syncing one profile or store never moves another's cursor.
func resolveHermesStatePath(path, dbPath string, userMode bool) string {
	if strings.TrimSpace(path) != "" {
		return path
	}
	if dbPath == "" {
		dbPath = hermessession.DefaultDBPath()
	}
	return hermessession.StatePath(filepath.Dir(dbPath), userMode)
}

// legacyHermesStatePath is the unkeyed cursor a default sweep advanced before cursors were keyed by
// home: hermes.json, or hermes-state.json beside the system log. Every default sweep used it, so it
// belongs to whatever home DefaultDBPath() resolves to, which need not be the native root when
// HERMES_HOME or a sticky profile is set. It is empty for an explicit --state, for any other home,
// and when the keyed cursor already is the legacy file.
func legacyHermesStatePath(path, dbPath string, userMode bool) string {
	if strings.TrimSpace(path) != "" {
		return ""
	}
	if dbPath == "" {
		dbPath = hermessession.DefaultDBPath()
	}
	if !hermessession.SameHome(filepath.Dir(dbPath), filepath.Dir(hermessession.DefaultDBPath())) {
		return ""
	}
	keyed := resolveHermesStatePath("", dbPath, userMode)
	if legacy := filepath.Join(filepath.Dir(keyed), hermessession.CursorFile.FileName(userMode)); legacy != keyed {
		return legacy
	}
	return ""
}
