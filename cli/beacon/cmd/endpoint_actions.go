package cmd

import (
	"encoding/json"
	"fmt"
	"hash/fnv"
	"io"
	"slices"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/dashboard"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// `beacon endpoint actions` reads the runtime log as actions rather than lines: every report of
// one real action, from any capture path, grouped and merged (asymptoteobserve.Project). Its job is
// to show how the log's reports collapse, per runtime and kind, before the counts Beacon reports
// move onto actions; readers that list lines list each phase once, the report that starts it
// (asymptoteobserve.PhaseProjector).
var endpointActionsCmd = &cobra.Command{
	Use:   "actions",
	Short: "Experimental: read the runtime log as actions, every capture path's report of one action merged",
	Long: "Groups the runtime log's lines into the actions they report, using the runtime's own prompt, tool call " +
		"and model request ids (see the action block on each line), and prints how many reports each runtime " +
		"wrote against how many actions they describe. With --session, lists that session's actions with the " +
		"capture paths that reported each.",
	Args:         cobra.NoArgs,
	SilenceUsage: true,
	RunE:         runEndpointActions,
}

var endpointActionsOpts struct {
	session string
	json    bool
}

func init() {
	endpointCmd.AddCommand(endpointActionsCmd)
	endpointActionsCmd.Flags().BoolVar(&endpointOpts.userMode, "user", true, "Use per-user endpoint paths")
	endpointActionsCmd.Flags().BoolVar(&endpointOpts.systemMode, "system", false, "Use system endpoint paths")
	endpointActionsCmd.Flags().StringVar(&endpointOpts.logPath, "log-path", "", "Runtime JSONL log path")
	endpointActionsCmd.Flags().StringVar(&endpointActionsOpts.session, "session", "", "List the actions of this session")
	endpointActionsCmd.Flags().BoolVar(&endpointActionsOpts.json, "json", false, "Print JSON")
}

func runEndpointActions(cmd *cobra.Command, _ []string) error {
	out := cmd.OutOrStdout()
	if session := endpointActionsOpts.session; session != "" {
		var events []schema.Event
		err := dashboard.StreamReports(endpointTraceLogPath(), func(event schema.Event) error {
			if event.Session != nil && event.Session.ID == session {
				events = append(events, event)
			}
			return nil
		})
		if err != nil {
			return err
		}
		return printSessionActions(out, asymptoteobserve.Project(events), endpointActionsOpts.json)
	}
	summary, err := summarizeActions(endpointTraceLogPath())
	if err != nil {
		return err
	}
	if endpointActionsOpts.json {
		return json.NewEncoder(out).Encode(summary)
	}
	printActionSummary(out, summary)
	return nil
}

// actionSummaryRow is one runtime's, or one runtime and kind's, reports against actions.
type actionSummaryRow struct {
	Harness string `json:"harness"`
	Kind    string `json:"kind"`
	Reports int    `json:"reports"`
	Actions int    `json:"actions"`
	// Merged is the actions more than one distinct report describes; MultiPath, those more than
	// one capture path reported.
	Merged    int `json:"merged"`
	MultiPath int `json:"multi_path"`
}

// actionTally is what the summary keeps of one action while it reads the log: a hash of each
// distinct report (addReport), never the reports, so a log of any size is summarized in the memory
// its actions' ids and report hashes take.
type actionTally struct {
	harness string
	kind    string
	reports []uint64
	methods []string
}

// addReport adds event's report hash to reports unless a report of the same identity is in it
// already (asymptoteobserve.ReportIdentity: a redelivered line is one report).
func addReport(reports []uint64, event schema.Event) []uint64 {
	hash := fnv.New64a()
	_, _ = io.WriteString(hash, asymptoteobserve.ReportIdentity(event))
	if sum := hash.Sum64(); !slices.Contains(reports, sum) {
		reports = append(reports, sum)
	}
	return reports
}

func summarizeActions(logPath string) ([]actionSummaryRow, error) {
	grouper := asymptoteobserve.NewActionGrouper()
	tallies := map[string]*actionTally{}
	err := dashboard.StreamReports(logPath, func(event schema.Event) error {
		id, kind := grouper.Add(event)
		tally := tallies[id]
		if tally == nil {
			if kind == "" {
				kind = "(report)"
			}
			tally = &actionTally{harness: asymptoteobserve.EventHarness(&event), kind: kind}
			tallies[id] = tally
		}
		tally.reports = addReport(tally.reports, event)
		if method := event.Harness.CollectionMethod; !slices.Contains(tally.methods, method) {
			tally.methods = append(tally.methods, method)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	rows := map[[2]string]*actionSummaryRow{}
	for _, tally := range tallies {
		key := [2]string{tally.harness, tally.kind}
		row := rows[key]
		if row == nil {
			row = &actionSummaryRow{Harness: tally.harness, Kind: tally.kind}
			rows[key] = row
		}
		row.Reports += len(tally.reports)
		row.Actions++
		if len(tally.reports) > 1 {
			row.Merged++
		}
		if len(asymptoteobserve.CanonicalMethods(tally.methods)) > 1 {
			row.MultiPath++
		}
	}
	out := make([]actionSummaryRow, 0, len(rows))
	for _, row := range rows {
		out = append(out, *row)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Harness != out[j].Harness {
			return out[i].Harness < out[j].Harness
		}
		return out[i].Kind < out[j].Kind
	})
	return out, nil
}

func printActionSummary(out io.Writer, rows []actionSummaryRow) {
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "HARNESS\tKIND\tREPORTS\tACTIONS\tMERGED\tMULTI-PATH")
	var reports, actions int
	for _, row := range rows {
		fmt.Fprintf(w, "%s\t%s\t%d\t%d\t%d\t%d\n", row.Harness, row.Kind, row.Reports, row.Actions, row.Merged, row.MultiPath)
		reports += row.Reports
		actions += row.Actions
	}
	fmt.Fprintf(w, "TOTAL\t\t%d\t%d\t\t\n", reports, actions)
	_ = w.Flush()
}

// sessionAction is one action of a session as --session lists it.
type sessionAction struct {
	ID        string `json:"id"`
	Kind      string `json:"kind,omitempty"`
	Timestamp string `json:"timestamp"`
	Action    string `json:"action"`
	// Outcome is how a tool call ended (asymptoteobserve.Outcome): failed when any path said so.
	Outcome string   `json:"outcome,omitempty"`
	Methods []string `json:"methods"`
	Reports int      `json:"reports"`
	Summary string   `json:"summary,omitempty"`
}

func printSessionActions(out io.Writer, views []asymptoteobserve.ActionView, asJSON bool) error {
	rows := make([]sessionAction, 0, len(views))
	for _, view := range views {
		var reports []uint64
		for _, report := range view.Reports {
			reports = addReport(reports, report)
		}
		rows = append(rows, sessionAction{
			ID:        view.ID,
			Kind:      view.Kind,
			Timestamp: view.Event.Timestamp,
			Action:    view.Event.Event.Action,
			Outcome:   view.Outcome,
			Methods:   view.Methods(),
			Reports:   len(reports),
			Summary:   actionSummaryText(view.Event),
		})
	}
	if asJSON {
		return json.NewEncoder(out).Encode(rows)
	}
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "TIME\tACTION\tKIND\tOUTCOME\tREPORTS\tPATHS\tSUMMARY")
	for _, row := range rows {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%d\t%s\t%s\n", row.Timestamp, row.Action, row.Kind, row.Outcome, row.Reports, strings.Join(row.Methods, ","), row.Summary)
	}
	return w.Flush()
}

// actionSummaryText is an action's one-line subject (asymptoteobserve.EventLabel), or its message
// when it names none, cut to a table column.
func actionSummaryText(event schema.Event) string {
	text := asymptoteobserve.FirstNonEmpty(asymptoteobserve.EventLabel(event), event.Message)
	text = strings.Join(strings.Fields(text), " ")
	if len(text) > 80 {
		// Cut on a character boundary: a byte cut can split a path's or command's
		// multi-byte character and print invalid UTF-8 in the table.
		text = asymptoteobserve.TruncateUTF8(text, 77) + "..."
	}
	return text
}
