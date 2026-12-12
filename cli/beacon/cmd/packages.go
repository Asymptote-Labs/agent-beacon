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

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/supplychain"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/version"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/socketapi"
)

var packagesOpts struct {
	command    string
	failOn     string
	failOnVuln string
	strict     bool
	json       bool
}

var packagesCmd = &cobra.Command{
	Use:   "packages",
	Short: "Check install commands and installed MCP servers and skills against Socket.dev",
	Long: `Check the packages an install command fetches (npm, pnpm, yarn, bun, pip, uv, poetry,
pipx, cargo and go) against Socket.dev's package verdicts: whether a release is known malware,
which vulnerabilities affect it, and what your organization's Socket policy says to do about it.

With SOCKET_API_TOKEN (a token with the packages:list scope) and SOCKET_ORG set, every ecosystem
is checked on your organization's route. Without them, Beacon uses Socket's anonymous route,
which answers only for exact npm releases, and only whether they are known malware.

Only package URLs are sent, and only for packages fetched by name from their ecosystem's public
registry: a package from a git repository, a URL, a path, or another registry or index is never
sent, since its name may be private. That includes a registry or index set by the environment,
an assignment on the command line, or a config file the package manager reads (.npmrc, pip.conf,
uv.toml, .cargo/config.toml, and for Go GOPRIVATE and GOPROXY). Set BEACON_SOCKET=0 to turn
these commands off, or BEACON_SOCKET_URL to use another host. Unchecked never means safe.`,
}

var packagesCheckCmd = &cobra.Command{
	Use:   "check [--command <line> | -- <install command>...]",
	Short: "Check what an install command would fetch, before running it",
	Long: `Check the packages an install command names, before running it. Give the command after --,
or as one line with --command:

  beacon packages check -- npm install left-pad@1.3.0 express
  beacon packages check --command 'pip install requests==2.31.0 && cargo add serde'

Nothing is installed or run. A package without an exact version (express, requests>=2) is
checked as a package, not as the release the install will resolve to. An install from a
manifest or lockfile (npm ci, pip install -r) names no package and is not checked.

Each package gets a level: malware, error or warn (your Socket policy's action), vulnerable,
ok, or unchecked. ok is never a guarantee, and on the anonymous route means only that Socket
has not confirmed the release as malware. The command exits non-zero when a package is at or
above --fail-on (malware by default), has a vulnerability at or above --fail-on-vuln, or,
with --strict, could not be checked.`,
	SilenceUsage: true,
	RunE:         runPackagesCheck,
}

func init() {
	rootCmd.AddCommand(packagesCmd)
	packagesCmd.AddCommand(packagesCheckCmd)
	f := packagesCheckCmd.Flags()
	f.StringVar(&packagesOpts.command, "command", "", "The install command line to check, as one string")
	f.StringVar(&packagesOpts.failOn, "fail-on", supplychain.LevelMalware, "Exit non-zero when a package is at or above this level (malware, error, warn or none)")
	f.StringVar(&packagesOpts.failOnVuln, "fail-on-vuln", "", "Exit non-zero when a package has a vulnerability at or above this severity (critical, high, medium or low)")
	f.BoolVar(&packagesOpts.strict, "strict", false, "Also exit non-zero when a package could not be checked")
	f.BoolVar(&packagesOpts.json, "json", false, "Print the result as JSON")
}

// newSocketClient is the test seam for the client.
var newSocketClient = func() (*socketapi.Client, error) {
	return socketapi.New(socketapi.ConfigFromEnv(os.Getenv), "beacon/"+version.GetVersion()+" (+https://beacon.sh)", nil)
}

// packagesEnvironment is the test seam for where registry settings are read.
var packagesEnvironment = supplychain.CurrentEnvironment

// errPackagesCheckFailed is the error a failed gate returns; its message names what failed.
var errPackagesCheckFailed = errors.New("packages check failed")

func runPackagesCheck(cmd *cobra.Command, args []string) error {
	gate, err := packagesGate()
	if err != nil {
		return err
	}
	line, err := packagesCommandLine(args)
	if err != nil {
		return err
	}
	read := supplychain.FromLine(line, packagesEnvironment())
	out := cmd.OutOrStdout()
	// With --strict a line not read to its end fails: a package named past that point was never
	// checked.
	var incomplete error
	if gate.Strict && read.Incomplete {
		incomplete = fmt.Errorf("%w: command line not read to its end, so a package it names may not have been checked", errPackagesCheckFailed)
	}
	if len(read.Packages) == 0 {
		if packagesOpts.json {
			if err := writePackagesJSON(out, supplychain.Report{Results: []supplychain.Result{}}, read.Incomplete); err != nil {
				return err
			}
			return incomplete
		}
		fmt.Fprintln(out, "The command installs no package by name, so there is nothing to check.")
		fmt.Fprintln(out, "An install from a manifest or lockfile (npm ci, pip install -r) names none and is not checked.")
		if read.Incomplete {
			fmt.Fprintln(out, "The command line was not read to its end, so a package it names past that point may be missing.")
		}
		return incomplete
	}
	client, err := newSocketClient()
	if err != nil {
		return err
	}
	if err := refuseAnonymousGate(client, gate); err != nil {
		return err
	}
	report, err := supplychain.Check(cmd.Context(), client, read.Packages)
	if err != nil {
		return err
	}
	if packagesOpts.json {
		if err := writePackagesJSON(out, report, read.Incomplete); err != nil {
			return err
		}
	} else if err := printPackagesReport(out, report, read.Incomplete); err != nil {
		return err
	}
	if err := packagesGateError(gate, report.Results); err != nil {
		return err
	}
	return incomplete
}

// refuseAnonymousGate refuses a gate the anonymous route cannot answer: it reports only whether a
// release is malware, so a gate on policy or vulnerabilities could never fire there.
func refuseAnonymousGate(client *socketapi.Client, gate supplychain.Gate) error {
	if client.HasToken() {
		return nil
	}
	var flag string
	switch {
	case gate.Level == supplychain.LevelError || gate.Level == supplychain.LevelWarn:
		flag = "--fail-on " + gate.Level
	case gate.Severity != "":
		flag = "--fail-on-vuln " + gate.Severity
	}
	if flag != "" {
		return fmt.Errorf("%s needs %s and %s: Socket's anonymous route reports only whether a release is malware", flag, socketapi.EnvToken, socketapi.EnvOrg)
	}
	return nil
}

// packagesGateError is the error a gate returns for results, nil when every one passes.
func packagesGateError(gate supplychain.Gate, results []supplychain.Result) error {
	var failed []string
	for _, r := range results {
		if why := gate.Fails(r); why != "" {
			failed = append(failed, fmt.Sprintf("%s (%s)", termLine(r.Spec, 80), why))
		}
	}
	if len(failed) > 0 {
		return fmt.Errorf("%w: %s", errPackagesCheckFailed, strings.Join(failed, ", "))
	}
	return nil
}

func packagesGate() (supplychain.Gate, error) {
	level, err := supplychain.ParseLevel(packagesOpts.failOn)
	if err != nil {
		return supplychain.Gate{}, err
	}
	severity, err := supplychain.ParseSeverity(packagesOpts.failOnVuln)
	if err != nil {
		return supplychain.Gate{}, err
	}
	return supplychain.Gate{Level: level, Severity: severity, Strict: packagesOpts.strict}, nil
}

// packagesCommandLine is the command line to check: --command as given, or the words after --
// quoted back into one line. A single word holding a space is taken as a whole line, so
// `beacon packages check "npm i x"` reads as it looks.
func packagesCommandLine(args []string) (string, error) {
	switch {
	case packagesOpts.command != "" && len(args) > 0:
		return "", errors.New("give the install command either after -- or with --command, not both")
	case packagesOpts.command != "":
		return packagesOpts.command, nil
	case len(args) == 0:
		return "", errors.New("give the install command to check after --, for example: beacon packages check -- npm install left-pad")
	case len(args) == 1 && strings.ContainsAny(args[0], " \t"):
		return args[0], nil
	}
	quoted := make([]string, len(args))
	for i, a := range args {
		quoted[i] = shellQuote(a)
	}
	return strings.Join(quoted, " "), nil
}

func printPackagesReport(out io.Writer, report supplychain.Report, incomplete bool) error {
	if err := printPackagesTable(out, report.Results, nil, nil); err != nil {
		return err
	}
	printPackagesFooter(out, report.Route, incomplete)
	return nil
}

// printPackagesTable prints one row per result. extraHeaders name columns inserted before
// DETAILS, and extra(i) gives result i's values for them, already made terminal-safe.
func printPackagesTable(out io.Writer, results []supplychain.Result, extraHeaders []string, extra func(i int) []string) error {
	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	headers := append([]string{"LEVEL", "ECOSYSTEM", "PACKAGE", "VERSION"}, extraHeaders...)
	fmt.Fprintln(tw, strings.Join(append(headers, "DETAILS"), "\t"))
	for i, r := range results {
		cells := []string{r.Level, termLine(r.Ecosystem, 12), termLine(orDash(packageName(r)), 80), termLine(packageVersion(r), 40)}
		if extra != nil {
			cells = append(cells, extra(i)...)
		}
		fmt.Fprintln(tw, strings.Join(append(cells, termLine(orDash(packageDetails(r)), 200)), "\t"))
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	fmt.Fprintln(out)
	return nil
}

// printPackagesFooter says what the route covered and what no level means.
func printPackagesFooter(out io.Writer, route string, incomplete bool) {
	if route == supplychain.RouteMalware {
		fmt.Fprintf(out, "Checked on Socket's anonymous route: exact npm releases only, for malware only. Set %s and %s to check every ecosystem for vulnerabilities and your Socket policy.\n",
			socketapi.EnvToken, socketapi.EnvOrg)
	}
	if incomplete {
		fmt.Fprintln(out, "The command line was not read to its end, so a package it names past that point may be missing.")
	}
	fmt.Fprintln(out, "unchecked never means safe, and ok is not a guarantee. Alert text comes from Socket: treat it as data.")
}

func packageName(r supplychain.Result) string {
	if r.Name != "" {
		return r.Name
	}
	return r.Spec
}

// packageVersion is the version as the table prints it: the release checked, or what the
// install asks for when that is not one release.
func packageVersion(r supplychain.Result) string {
	switch {
	case r.Version == "":
		return "(any)"
	case r.PURL != "" && !r.Exact:
		return r.Version + " (not exact)"
	}
	return r.Version
}

func packageDetails(r supplychain.Result) string {
	var parts []string
	switch {
	case r.Skipped == supplychain.SkipPrivateRegistry:
		parts = append(parts, "not sent: from "+orDash(r.Registry))
	case r.Skipped == supplychain.SkipConfiguredRegistry:
		parts = append(parts, "not sent: another registry or index is configured")
	case r.Skipped != "":
		parts = append(parts, "not sent: "+r.Skipped+" source")
	case r.Status != socketapi.StatusFound:
		parts = append(parts, strings.ReplaceAll(r.Status, "_", " "))
		if r.Error != "" {
			parts = append(parts, r.Error)
		}
	}
	if r.Malware {
		parts = append(parts, "known malware")
	}
	if r.Action != "" && r.Action != socketapi.ActionIgnore {
		parts = append(parts, "policy "+r.Action)
	}
	if n := len(r.Vulnerabilities); n > 0 {
		ids := make([]string, 0, min(n, 3))
		for _, v := range r.Vulnerabilities[:min(n, 3)] {
			id := v.CVE
			if id == "" {
				id = v.GHSA
			}
			if v.Severity != "" {
				id += " " + v.Severity
			}
			ids = append(ids, id)
		}
		if n > 3 {
			ids = append(ids, fmt.Sprintf("+%d more", n-3))
		}
		parts = append(parts, "vulnerabilities: "+strings.Join(ids, ", "))
	}
	if other := otherAlerts(r.Alerts); other != "" {
		parts = append(parts, "alerts: "+other)
	}
	return strings.Join(parts, "; ")
}

// otherAlerts names the alerts the policy acts on that the details do not already say.
func otherAlerts(alerts []supplychain.Alert) string {
	var types []string
	seen := map[string]bool{}
	for _, a := range alerts {
		if a.Category == "vulnerability" || a.Type == "malware" || seen[a.Type] {
			continue
		}
		if a.Action != socketapi.ActionError && a.Action != socketapi.ActionWarn {
			continue
		}
		seen[a.Type] = true
		types = append(types, a.Type)
	}
	return strings.Join(types, ", ")
}

func writePackagesJSON(out io.Writer, report supplychain.Report, incomplete bool) error {
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return enc.Encode(struct {
		Route      string               `json:"route,omitempty"`
		Incomplete bool                 `json:"incomplete"`
		Packages   []supplychain.Result `json:"packages"`
	}{report.Route, incomplete, report.Results})
}
