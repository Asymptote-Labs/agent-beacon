package cmd

import (
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/dashboard"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/lifecycle"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/supplychain"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/socketapi"
)

// maxScanPackages is the most distinct package URLs one scan sends to Socket: the most recently
// installed ones, in one request of the organization route (socketapi.MaxCheckBatch).
const maxScanPackages = socketapi.MaxCheckBatch

var packagesScanOpts struct {
	logPath    string
	userMode   bool
	systemMode bool
	since      string
	until      string
	harness    string
	session    string
}

// packagesScanNow is the time --since and --until durations count back from; tests replace it.
var packagesScanNow = time.Now

var packagesScanCmd = &cobra.Command{
	Use:   "scan",
	Short: "Check the packages recorded agent commands installed",
	Long: `Check every package the commands in the runtime log installed: what agents (and anything
else Beacon records) actually ran, after the fact. Each distinct package is checked once, with
how many recorded commands installed it and when, where and in which session it was last
installed.

The log is the local runtime log, or --log-path, with the archives Beacon's local views read.
--since and --until take a duration back from now (24h, 7d), a date (YYYY-MM-DD) or RFC3339.
A tool call that was denied, by you or by a policy, ran nothing and is left out. At most 1024
distinct package URLs are sent per run, the most recently installed first (without a token only
exact npm releases are sent, so only they count); the rest are listed as unchecked (limit), so
narrow the window to check them.

Levels, the Socket token and --fail-on, --fail-on-vuln and --strict are as for check.`,
	Args:         cobra.NoArgs,
	SilenceUsage: true,
	RunE:         runPackagesScan,
}

func init() {
	packagesCmd.AddCommand(packagesScanCmd)
	f := packagesScanCmd.Flags()
	f.StringVar(&packagesScanOpts.logPath, "log-path", "", "Runtime JSONL log path (defaults to the local runtime log)")
	f.BoolVar(&packagesScanOpts.userMode, "user", true, "Use per-user endpoint paths")
	f.BoolVar(&packagesScanOpts.systemMode, "system", false, "Use the system runtime log")
	f.StringVar(&packagesScanOpts.since, "since", "", "Only read commands at or after this time: a duration back from now such as 24h or 7d, a date YYYY-MM-DD (local midnight), or RFC3339")
	f.StringVar(&packagesScanOpts.until, "until", "", "Only read commands at or before this time: a duration back from now such as 24h or 7d, a date YYYY-MM-DD (local midnight), or RFC3339")
	f.StringVar(&packagesScanOpts.harness, "harness", "", "Only read commands of this runtime")
	f.StringVar(&packagesScanOpts.session, "session", "", "Only read commands of this session")
	f.StringVar(&packagesOpts.failOn, "fail-on", supplychain.LevelMalware, "Exit non-zero when a package is at or above this level (malware, error, warn or none)")
	f.StringVar(&packagesOpts.failOnVuln, "fail-on-vuln", "", "Exit non-zero when a package has a vulnerability at or above this severity (critical, high, medium or low)")
	f.BoolVar(&packagesOpts.strict, "strict", false, "Also exit non-zero when a package could not be checked")
	f.BoolVar(&packagesOpts.json, "json", false, "Print the result as JSON")
}

// scannedPackage is one package of a scan's JSON: its check result and where it was installed.
type scannedPackage struct {
	supplychain.Result
	Installs  int                  `json:"installs"`
	FirstSeen supplychain.Sighting `json:"first_seen"`
	LastSeen  supplychain.Sighting `json:"last_seen"`
}

func runPackagesScan(cmd *cobra.Command, _ []string) error {
	gate, err := packagesGate()
	if err != nil {
		return err
	}
	query := dashboard.EventQuery{NoLimit: true, Harness: packagesScanOpts.harness, Session: packagesScanOpts.session}
	now := packagesScanNow()
	if query.Since, err = parseTimeFlag("--since", packagesScanOpts.since, now); err != nil {
		return err
	}
	if query.Until, err = parseTimeFlag("--until", packagesScanOpts.until, now); err != nil {
		return err
	}
	logPath := lifecycle.ResolveRuntimeLog(flagsUserMode(packagesScanOpts.userMode, packagesScanOpts.systemMode), packagesScanOpts.logPath).EffectiveLogPath
	events, err := dashboard.ReadEvents(logPath, query)
	if err != nil {
		return err
	}
	recorder := supplychain.NewRecorder(packagesEnvironment())
	runs := packagesScanRuns(events.Events)
	// ReadEvents returns the newest first; read oldest first so first and last are in order
	// even where timestamps tie.
	for i := len(runs) - 1; i >= 0; i-- {
		r := runs[i]
		recorder.Add(r.command, r.workingDir, r.seen, r.call)
	}
	recorded := recorder.Recorded()
	out := cmd.OutOrStdout()
	// With --strict a recorded command not read to its end fails: a package named past that point
	// was never checked.
	var incomplete error
	if gate.Strict && recorder.Incomplete > 0 {
		incomplete = fmt.Errorf("%w: %d recorded commands were not read to their end, so a package they name may not have been checked", errPackagesCheckFailed, recorder.Incomplete)
	}
	if len(recorded) == 0 {
		if packagesOpts.json {
			if err := writePackagesScanJSON(out, "", recorder, []scannedPackage{}); err != nil {
				return err
			}
			return incomplete
		}
		fmt.Fprintf(out, "No recorded command installed a package by name (%d commands read).\n", recorder.Commands)
		fmt.Fprintln(out, "An install from a manifest or lockfile (npm ci, pip install -r) names none and is not checked.")
		return incomplete
	}
	client, err := newSocketClient()
	if err != nil {
		return err
	}
	if err := refuseAnonymousGate(client, gate); err != nil {
		return err
	}
	pkgs := limitScanPackages(recorded, client.HasToken())
	report, err := supplychain.Check(cmd.Context(), client, pkgs)
	if err != nil {
		return err
	}
	scanned := make([]scannedPackage, len(recorded))
	for i, rec := range recorded {
		scanned[i] = scannedPackage{Result: report.Results[i], Installs: rec.Installs, FirstSeen: rec.First, LastSeen: rec.Last}
	}
	if packagesOpts.json {
		if err := writePackagesScanJSON(out, report.Route, recorder, scanned); err != nil {
			return err
		}
	} else {
		err := printPackagesTable(out, report.Results, []string{"INSTALLS", "LAST INSTALLED", "HARNESS", "SESSION"}, func(i int) []string {
			last := scanned[i].LastSeen
			when := "-"
			if !last.Time.IsZero() {
				when = last.Time.Local().Format("2006-01-02 15:04")
			}
			return []string{strconv.Itoa(scanned[i].Installs), when, termLine(orDash(last.Harness), 24), termLine(orDash(last.Session), 40)}
		})
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "%d distinct packages from %d recorded commands in %s.\n", len(recorded), recorder.Commands, termLine(logPath, 200))
		if over := len(recorded) - countNotSkipped(pkgs, supplychain.SkipLimit); over > 0 {
			fmt.Fprintf(out, "%d packages past the %d this scan sends are unchecked (limit); narrow --since or --until to check them.\n", over, maxScanPackages)
		}
		if recorder.Incomplete > 0 {
			fmt.Fprintf(out, "%d recorded commands were not read to their end, so a package they name past that point may be missing.\n", recorder.Incomplete)
		}
		printPackagesFooter(out, report.Route, false)
	}
	if err := packagesGateError(gate, report.Results); err != nil {
		return err
	}
	return incomplete
}

// packagesScanRun is one recorded command that ran.
type packagesScanRun struct {
	command, workingDir, call string
	seen                      supplychain.Sighting
}

// packagesScanRuns are the events of records (newest first, as ReadEvents returns them) that
// show a command ran. A record of a decision (approval.*, policy.*) is not a run, and a tool call
// that was denied, by the person or by a policy, ran nothing: every record of it is left out.
// Where the runtime names no call, a denial leaves out the records of the same command in the
// same session in the minute before it, which is where its pre-tool record is.
func packagesScanRuns(records []dashboard.EventRecord) []packagesScanRun {
	type deniedCommand struct{ session, command string }
	deniedCalls := map[string]bool{}
	deniedAt := map[deniedCommand][]time.Time{}
	var runs []packagesScanRun
	for _, record := range records {
		e := record.Event
		if e.Command == nil || e.Command.Command == "" {
			continue
		}
		run := packagesScanRun{command: e.Command.Command, seen: supplychain.Sighting{Time: record.Parsed, Harness: asymptoteobserve.EventHarness(&e)}}
		if e.Session != nil {
			run.seen.Session, run.workingDir = e.Session.ID, e.Session.WorkingDirectory
		}
		// One call is named the one way every reader names it (CallKey): the runtime's call id where its
		// key contract trusts it, apart from a reused id's other calls.
		if key, _ := asymptoteobserve.CallKey(&e); key != "" {
			run.call = run.seen.Session + "\x00" + key
		}
		if eventDenied(e) {
			if run.call != "" {
				deniedCalls[run.call] = true
			} else {
				key := deniedCommand{run.seen.Session, run.command}
				deniedAt[key] = append(deniedAt[key], record.Parsed)
			}
			continue
		}
		action := e.Event.Action
		if strings.HasPrefix(action, "approval.") || strings.HasPrefix(action, "policy.") {
			continue
		}
		runs = append(runs, run)
	}
	kept := runs[:0]
	for _, run := range runs {
		if run.call != "" && deniedCalls[run.call] {
			continue
		}
		if run.call == "" && deniedSoonAfter(deniedAt[deniedCommand{run.seen.Session, run.command}], run.seen.Time) {
			continue
		}
		kept = append(kept, run)
	}
	return kept
}

// deniedSoonAfter reports whether one of denials is at t or in the minute after it.
func deniedSoonAfter(denials []time.Time, t time.Time) bool {
	for _, d := range denials {
		if !d.Before(t) && d.Sub(t) <= time.Minute {
			return true
		}
	}
	return false
}

// eventDenied reports whether e records a tool call being denied: by the person, by the runtime's
// permission rules, or by an enforcing policy.
func eventDenied(e asymptoteobserve.Event) bool {
	switch e.Event.Action {
	case "approval.denied", "policy.blocked":
		return true
	}
	// Every spelling of a refusal, read through the one approval table (ApprovalOutcome).
	if e.Approval != nil && asymptoteobserve.ApprovalOutcome(e.Approval.Decision) == asymptoteobserve.ApprovalOutcomeDenied {
		return true
	}
	return e.Policy != nil && strings.EqualFold(e.Policy.Decision, "deny") && strings.EqualFold(e.Policy.Enforcement, "enforce")
}

// limitScanPackages are recorded's packages with every package URL past the first
// maxScanPackages distinct ones the route sends marked SkipLimit, most recently installed first.
// The anonymous route sends only exact npm releases, so nothing else counts toward the limit there.
func limitScanPackages(recorded []supplychain.Recorded, organization bool) []supplychain.Package {
	pkgs := make([]supplychain.Package, len(recorded))
	sent := map[string]bool{}
	for i, rec := range recorded {
		pkgs[i] = rec.Package
		p := pkgs[i]
		if p.PURL == "" || p.Skipped != "" || sent[p.PURL] || !organization && !(p.Ecosystem == "npm" && p.Exact) {
			continue
		}
		if len(sent) == maxScanPackages {
			pkgs[i].Skipped = supplychain.SkipLimit
			continue
		}
		sent[p.PURL] = true
	}
	return pkgs
}

// countNotSkipped is how many pkgs are not skipped for reason.
func countNotSkipped(pkgs []supplychain.Package, reason string) int {
	n := 0
	for _, p := range pkgs {
		if p.Skipped != reason {
			n++
		}
	}
	return n
}

func writePackagesScanJSON(out io.Writer, route string, recorder *supplychain.Recorder, pkgs []scannedPackage) error {
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return enc.Encode(struct {
		Route              string           `json:"route,omitempty"`
		Commands           int              `json:"commands"`
		IncompleteCommands int              `json:"incomplete_commands"`
		Packages           []scannedPackage `json:"packages"`
	}{route, recorder.Commands, recorder.Incomplete, pkgs})
}
