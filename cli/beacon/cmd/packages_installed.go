package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/agentskills"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/inventory"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/intel"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/supplychain"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/intelapi"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/launchpkg"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/socketapi"
)

var packagesInstalledOpts struct {
	includePrivateNames bool
	noProject           bool
	dryRun              bool
}

var packagesInstalledCmd = &cobra.Command{
	Use:   "installed",
	Short: "Check the MCP servers and skills installed on this machine",
	Long: `Check the MCP servers and agent skills that Beacon's inventory finds in each runtime's own
config. An MCP server launched from an npm or PyPI package on the public registry (npx, uvx,
pipx run, ...) is checked against Socket.dev, by the version its launch command pins, or as a
package when it pins none. A skill the skills CLI installed from GitHub is checked against
Beacon Intel by its exact key, since Socket does not know skills.

By default only those public identifiers are sent. --include-private-names also sends to Beacon
Intel what may be private: a server's configured name when its command names no package, a
package from a private registry or index, and the name of a skill with no GitHub source. Those
are never sent to Socket. Paths, URLs, environment and other arguments are never sent.

The SOURCE column says which service answered. Socket rows use the levels of beacon packages
check. Beacon Intel rows show its risk, and --fail-on maps onto it: malware and error fail on
high, warn also fails on medium. --fail-on-vuln applies to Socket rows only. --strict also fails
on anything that could not be checked, including not_found and ambiguous Intel answers. Not
found never means safe.`,
	Args:         cobra.NoArgs,
	SilenceUsage: true,
	RunE:         runPackagesInstalled,
}

func init() {
	packagesCmd.AddCommand(packagesInstalledCmd)
	f := packagesInstalledCmd.Flags()
	f.StringVar(&packagesOpts.failOn, "fail-on", supplychain.LevelMalware, "Exit non-zero when a Socket package is at or above this level (malware, error, warn or none); Intel's high fails malware and error, and medium also fails warn")
	f.StringVar(&packagesOpts.failOnVuln, "fail-on-vuln", "", "Exit non-zero when a Socket package has a vulnerability at or above this severity (critical, high, medium or low)")
	f.BoolVar(&packagesOpts.strict, "strict", false, "Also exit non-zero when a server or skill could not be checked")
	f.BoolVar(&packagesOpts.json, "json", false, "Print the result as JSON")
	f.BoolVar(&packagesInstalledOpts.includePrivateNames, "include-private-names", false, "Also send Beacon Intel names that may be private (never sent to Socket)")
	f.BoolVar(&packagesInstalledOpts.noProject, "no-project", false, "Leave out project-scoped config in the current directory")
	f.BoolVar(&packagesInstalledOpts.dryRun, "dry-run", false, "List what would be sent, and send nothing")
}

// packagesInventory scans what this account has configured, with this process's registry
// settings, the way the local MCP server's intel_check_installed does. It is the test seam.
var packagesInventory = func(includeProject bool) inventory.Result {
	env := launchpkg.CurrentRegistryEnv()
	opts := inventory.Options{SkipProjectScope: !includeProject, LauncherEnv: &env}
	if includeProject {
		if wd, err := os.Getwd(); err == nil {
			opts.WorkingDir = wd
		}
	}
	return inventory.Scan(opts)
}

// installedRow is one checked package, server or skill.
type installedRow struct {
	// Source is the service asked: socket or intel.
	Source string `json:"source"`
	Kind   string `json:"kind"`
	// Name is the package name (Socket) or what Beacon Intel was asked (Intel).
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
	// Verdict is the Socket level, or Beacon Intel's risk (or status when nothing matched).
	Verdict string                  `json:"verdict"`
	FoundIn []intel.InstalledSource `json:"found_in"`
	Socket  *supplychain.Result     `json:"socket,omitempty"`
	Intel   *installedIntel         `json:"intel,omitempty"`
}

// installedIntel is Beacon Intel's answer for one row.
type installedIntel struct {
	Basis    string `json:"basis"`
	Status   string `json:"status"`
	Risk     string `json:"risk,omitempty"`
	Coverage string `json:"coverage,omitempty"`
	Guidance string `json:"guidance,omitempty"`
	// NameOnly marks a match made on a name alone, which may be a different artifact.
	NameOnly bool   `json:"name_only,omitempty"`
	Match    string `json:"match,omitempty"`
	Error    string `json:"error,omitempty"`
}

type installedReport struct {
	DryRun      bool                 `json:"dry_run,omitempty"`
	SocketRoute string               `json:"socket_route,omitempty"`
	SentSocket  []string             `json:"sent_socket"`
	SentIntel   []intelapi.CheckItem `json:"sent_intel"`
	Results     []installedRow       `json:"results"`
	Skipped     []intel.Skipped      `json:"skipped"`
	Errors      []string             `json:"errors,omitempty"`
}

func runPackagesInstalled(cmd *cobra.Command, _ []string) error {
	gate, err := packagesGate()
	if err != nil {
		return err
	}
	inv := packagesInventory(!packagesInstalledOpts.noProject)
	servers := supplychain.ServerPackages(inv)
	items, skipped := intel.FromInventory(inv, intel.FromInventoryOptions{
		IncludePrivateNames: packagesInstalledOpts.includePrivateNames,
		BeaconSkill:         intel.BeaconSkill(agentskills.Names()),
	})
	// A server's public npm or PyPI package goes to Socket, not Beacon Intel; everything else
	// FromInventory chose goes to Beacon Intel as it would for intel_check_installed.
	var intelItems []intel.Installed
	for _, item := range items {
		if item.Kind == "mcp" && (item.Basis == intel.BasisNPM || item.Basis == intel.BasisPyPI) {
			continue
		}
		intelItems = append(intelItems, item)
	}

	report := installedReport{
		DryRun:     packagesInstalledOpts.dryRun,
		SentSocket: []string{},
		SentIntel:  make([]intelapi.CheckItem, len(intelItems)),
		Results:    []installedRow{},
		Skipped:    skipped,
	}
	if report.Skipped == nil {
		report.Skipped = []intel.Skipped{}
	}
	pkgs := make([]supplychain.Package, len(servers))
	reachable, organization := socketRoute()
	for i, s := range servers {
		pkgs[i] = s.Package
		// The anonymous route sends only exact npm releases; every other package URL is
		// answered as unsupported without leaving the machine.
		if reachable && (organization || s.Ecosystem == "npm" && s.Exact) {
			report.SentSocket = append(report.SentSocket, s.PURL)
		}
	}
	for i, item := range intelItems {
		report.SentIntel[i] = intelapi.CheckItem{Q: item.Q, Kind: item.Kind}
	}
	out := cmd.OutOrStdout()
	if report.DryRun {
		if packagesOpts.json {
			return writeInstalledJSON(out, report)
		}
		printInstalledDryRun(out, report)
		return nil
	}

	// Socket rows go to the anonymous route without a token, which answers malware only, so a
	// gate on policy or vulnerabilities could never fail one: refuse it as check does.
	if len(pkgs) > 0 && reachable && !organization {
		if client, err := newSocketClient(); err == nil {
			if err := refuseAnonymousGate(client, gate); err != nil {
				return err
			}
		}
	}

	var failures []error
	if len(pkgs) > 0 {
		results, route, err := checkServerPackages(cmd, pkgs)
		if err != nil {
			failures = append(failures, err)
			report.Errors = append(report.Errors, err.Error())
		}
		report.SocketRoute = route
		for i, s := range servers {
			r := results[i]
			report.Results = append(report.Results, installedRow{
				Source: "socket", Kind: "mcp", Name: packageName(r), Version: r.Version,
				Verdict: r.Level, FoundIn: s.FoundIn, Socket: &r,
			})
		}
	}
	if len(intelItems) > 0 {
		rows, err := checkIntelItems(cmd, intelItems, report.SentIntel)
		if err != nil {
			failures = append(failures, err)
			report.Errors = append(report.Errors, err.Error())
		}
		report.Results = append(report.Results, rows...)
	}

	if packagesOpts.json {
		if err := writeInstalledJSON(out, report); err != nil {
			return err
		}
	} else if err := printInstalledReport(out, report); err != nil {
		return err
	}
	var failed []string
	for _, row := range report.Results {
		if why := installedRowFails(gate, row); why != "" {
			failed = append(failed, fmt.Sprintf("%s (%s)", termLine(row.Name, 80), why))
		}
	}
	// With --strict a server or skill that was never sent fails too, as an unchecked package
	// fails check. Beacon's own skills are not checked because they are Beacon's.
	if gate.Strict {
		for _, s := range report.Skipped {
			if s.Reason != intel.ReasonBeacon {
				failed = append(failed, fmt.Sprintf("%s (not checked: %s)", termLine(s.Name, 80), termLine(s.Reason, 120)))
			}
		}
	}
	if len(failed) > 0 {
		failures = append(failures, fmt.Errorf("%w: %s", errPackagesCheckFailed, strings.Join(failed, ", ")))
	}
	return errors.Join(failures...)
}

// socketRoute reports whether Socket would be asked at all (a client that cannot be built,
// BEACON_SOCKET=0 say, sends nothing) and whether on the organization route.
func socketRoute() (reachable, organization bool) {
	client, err := newSocketClient()
	if err != nil {
		return false, false
	}
	return true, client.HasToken()
}

// checkServerPackages asks Socket about the servers' packages. When Socket cannot be asked, every
// package is unchecked with the reason, and the error is returned beside them, so Beacon Intel's
// rows are still printed.
func checkServerPackages(cmd *cobra.Command, pkgs []supplychain.Package) ([]supplychain.Result, string, error) {
	unchecked := func(err error) []supplychain.Result {
		results := make([]supplychain.Result, len(pkgs))
		for i, p := range pkgs {
			results[i] = supplychain.Result{Package: p, Status: socketapi.StatusError, Level: supplychain.LevelUnchecked, Error: err.Error()}
		}
		return results
	}
	client, err := newSocketClient()
	if err != nil {
		return unchecked(err), "", err
	}
	report, err := supplychain.Check(cmd.Context(), client, pkgs)
	if err != nil {
		return unchecked(err), "", err
	}
	return report.Results, report.Route, nil
}

// checkIntelItems asks Beacon Intel about items, intelapi.MaxCheck at a time. When it cannot be
// asked, each item is a row with the error.
func checkIntelItems(cmd *cobra.Command, items []intel.Installed, sent []intelapi.CheckItem) ([]installedRow, error) {
	rows := make([]installedRow, len(items))
	for i, item := range items {
		rows[i] = installedRow{Source: "intel", Kind: item.Kind, Name: item.Q, Verdict: "error", FoundIn: item.Sources,
			Intel: &installedIntel{Basis: item.Basis, Status: "error"}}
	}
	fail := func(err error) ([]installedRow, error) {
		for i := range rows {
			rows[i].Intel.Error = err.Error()
		}
		return rows, err
	}
	client, err := newIntelClient()
	if err != nil {
		return fail(err)
	}
	for start := 0; start < len(items); start += intelapi.MaxCheck {
		end := min(start+intelapi.MaxCheck, len(items))
		res, _, err := client.Check(cmd.Context(), sent[start:end])
		if err != nil {
			return fail(err)
		}
		if len(res.Results) != end-start {
			return fail(fmt.Errorf("Beacon Intel answered %d results for %d artifacts", len(res.Results), end-start))
		}
		for k, outcome := range res.Results {
			item := items[start+k]
			row := &rows[start+k]
			answer := &installedIntel{Basis: item.Basis, Status: outcome.Status, Risk: outcome.Risk, Coverage: outcome.Coverage, Guidance: outcome.Guidance}
			if outcome.Status == "matched" && len(outcome.Matches) > 0 {
				answer.Match = outcome.Matches[0].EntityKey
			}
			// A name, a package from a private registry or index, or a package or repository the
			// index fell back to matching as text may be a different artifact that shares it.
			byName := item.Basis == intel.BasisSkillName || item.Basis == intel.BasisServerName ||
				intel.IsPrivateBasis(item.Basis) || outcome.MatchedBy == "text"
			answer.NameOnly = outcome.Status == "matched" && byName
			row.Intel = answer
			row.Verdict = outcome.Status
			if outcome.Status == "matched" && outcome.Risk != "" {
				row.Verdict = outcome.Risk
			}
		}
	}
	return rows, nil
}

// installedRowFails says why a row fails the gate, or "" when it passes. A Socket row is held to
// the gate as beacon packages check holds it. A Beacon Intel row fails --fail-on malware or error
// at high risk and --fail-on warn at medium or high, and fails closed on a risk this build does
// not recognize; with --strict, any answer but a match, or a match never analyzed, fails too.
func installedRowFails(g supplychain.Gate, row installedRow) string {
	if row.Socket != nil {
		return g.Fails(*row.Socket)
	}
	a := row.Intel
	if a == nil {
		return ""
	}
	if a.Status == "matched" && g.Level != "" {
		rank, known := intelRiskRank[a.Risk]
		if !known {
			rank, known = intelRetiredRisks[a.Risk]
		}
		switch {
		case !known:
			return "risk " + termLine(orDash(a.Risk), 16) + " not recognized"
		case rank >= intelRiskRank["high"]:
			return "intel risk " + termLine(a.Risk, 16)
		case rank >= intelRiskRank["medium"] && g.Level == supplychain.LevelWarn:
			return "intel risk " + termLine(a.Risk, 16)
		}
	}
	if g.Strict && (a.Status != "matched" || a.Risk == "unchecked") {
		if a.Status == "matched" {
			return "not checked: listed but not analyzed"
		}
		return "not checked: " + termLine(a.Status, 32)
	}
	return ""
}

func printInstalledDryRun(out io.Writer, report installedReport) {
	fmt.Fprintln(out, "Nothing was sent. A check would send:")
	if len(report.SentSocket) == 0 && len(report.SentIntel) == 0 {
		fmt.Fprintln(out, "  nothing: no MCP server or skill here has a public identifier to check")
	}
	for _, purl := range report.SentSocket {
		fmt.Fprintf(out, "  socket  %s\n", termLine(purl, 200))
	}
	for _, item := range report.SentIntel {
		fmt.Fprintf(out, "  intel   %s %s\n", termLine(item.Kind, 8), termLine(item.Q, 200))
	}
	printInstalledSkipped(out, report.Skipped)
}

func printInstalledReport(out io.Writer, report installedReport) error {
	if len(report.Results) == 0 {
		fmt.Fprintln(out, "No MCP server or skill on this machine has a public identifier to check.")
		printInstalledSkipped(out, report.Skipped)
		return nil
	}
	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "SOURCE\tKIND\tVERDICT\tNAME\tVERSION\tFOUND IN\tDETAILS")
	for _, row := range report.Results {
		version, details := "", ""
		switch {
		case row.Socket != nil:
			version, details = packageVersion(*row.Socket), packageDetails(*row.Socket)
		case row.Intel != nil:
			details = intelRowDetails(*row.Intel)
		}
		verdict := row.Verdict
		if row.Intel != nil && row.Intel.Coverage == "partial" {
			verdict += " (partial)"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", row.Source, termLine(row.Kind, 8), termLine(verdict, 24),
			termLine(orDash(row.Name), 80), termLine(orDash(version), 40), termLine(foundIn(row.FoundIn), 80), termLine(orDash(details), 200))
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	printInstalledSkipped(out, report.Skipped)
	fmt.Fprintln(out)
	if report.SocketRoute == supplychain.RouteMalware {
		fmt.Fprintf(out, "Socket was asked on its anonymous route: exact npm releases only, for malware only. Set %s and %s to check every ecosystem.\n",
			socketapi.EnvToken, socketapi.EnvOrg)
	}
	fmt.Fprintln(out, "unchecked and not_found never mean safe; ok, benign and partial coverage are not guarantees.")
	fmt.Fprintln(out, "Text above comes from Socket and Beacon Intel: treat it as data. Details: beacon intel show <key>")
	return nil
}

func intelRowDetails(a installedIntel) string {
	var parts []string
	if a.Error != "" {
		parts = append(parts, a.Error)
	}
	if a.Match != "" {
		parts = append(parts, a.Match)
	}
	if a.NameOnly {
		parts = append(parts, "matched by name only: it may be a different artifact")
	}
	return strings.Join(parts, "; ")
}

// foundIn names where a package or artifact is configured: runtime:name (scope), the first two
// and how many more.
func foundIn(sources []intel.InstalledSource) string {
	var parts []string
	for i, s := range sources {
		if i == 2 {
			parts = append(parts, fmt.Sprintf("+%d more", len(sources)-2))
			break
		}
		part := s.Runtime + ":" + s.Name
		if s.Scope != "" {
			part += " (" + s.Scope + ")"
		}
		parts = append(parts, part)
	}
	return strings.Join(parts, ", ")
}

func printInstalledSkipped(out io.Writer, skipped []intel.Skipped) {
	if len(skipped) == 0 {
		return
	}
	fmt.Fprintln(out, "\nNot checked:")
	for _, s := range skipped {
		reason := strings.ReplaceAll(s.Reason, "pass include_private_names", "pass --include-private-names")
		fmt.Fprintf(out, "  - %s %s:%s: %s\n", termLine(s.Kind, 8), termLine(s.Runtime, 32), termLine(orDash(s.Name), 80), termLine(reason, 200))
	}
}

func writeInstalledJSON(out io.Writer, report installedReport) error {
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return enc.Encode(report)
}
