// Package supplychain checks the packages a command line installs against Socket.dev's package
// verdicts: whether a release is known malware, which vulnerabilities affect it, and what the
// organization's Socket policy says to do about it.
//
// It is the shared core of the `beacon packages` commands. Only an explicit command a person or
// agent runs may call it: hooks, plugins and background jobs never do, because a hook must not
// touch the network. What reaches Socket is only the package URLs socketapi.PURL builds, which
// leaves out every package fetched from a git repository, a URL, a path, or a registry or index
// other than the public one, since a private registry's names may themselves be private; and
// FromLine also leaves out every package the environment, an assignment on the line, a config
// file or an option says may come from another registry (sources).
package supplychain

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/shellcmd"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/socketapi"
)

// Reasons a package is not sent to Socket.
const (
	SkipPrivateRegistry = "private_registry"
	SkipGit             = "git"
	SkipURL             = "url"
	SkipPath            = "path"
	SkipUnnamed         = "unnamed"
	// SkipConfiguredRegistry is a package the command line names no registry for, but whose
	// package manager may fetch it from another one: its environment, an assignment on the line,
	// a config file it reads, an option, or for Go GOPRIVATE, GONOPROXY, GONOSUMDB, GOINSECURE
	// or GOPROXY says so.
	SkipConfiguredRegistry = "configured_registry"
	// SkipLimit is a package past the most a scan sends in one run (cmd's packages scan).
	SkipLimit = "limit"
)

// Levels of a Result, from worst to best. Every Result has exactly one.
const (
	// LevelMalware is a release Socket has confirmed as malware.
	LevelMalware = "malware"
	// LevelError is a release the organization's Socket policy sets to error (block).
	LevelError = "error"
	// LevelWarn is a release the organization's Socket policy sets to warn.
	LevelWarn = "warn"
	// LevelVulnerable is a release with at least one vulnerability alert whose policy action is
	// neither error nor warn.
	LevelVulnerable = "vulnerable"
	// LevelOK is a release Socket has analyzed with nothing above. On the anonymous route it
	// means only that Socket has not confirmed it as malware. It is never a guarantee.
	LevelOK = "ok"
	// LevelUnchecked is a package that was not sent (Skipped) or that Socket has no answer for
	// (not found, pending, unknown, unsupported, error). It never means safe.
	LevelUnchecked = "unchecked"
)

// Routes a check used.
const (
	// RouteOrganization is Socket's organization route: every ecosystem, every alert, the
	// organization's policy actions. It needs SOCKET_API_TOKEN and SOCKET_ORG.
	RouteOrganization = "organization"
	// RouteMalware is Socket's anonymous malware route: exact npm releases, malware only.
	RouteMalware = "malware"
)

// ErrMalwareRouteUnavailable is Check's error when Socket answers its anonymous malware route
// with 404. The route is in Socket's published API but has not always been served.
var ErrMalwareRouteUnavailable = errors.New("Socket's anonymous malware route is not available")

// Package is one package a command line installs.
type Package struct {
	// Command is the index, among the command line's commands, of the command that installs it.
	Command   int    `json:"command"`
	Ecosystem string `json:"ecosystem"`
	Spec      string `json:"spec"`
	Name      string `json:"name,omitempty"`
	Version   string `json:"version,omitempty"`
	Source    string `json:"source"`
	Registry  string `json:"registry,omitempty"`
	// PURL is the package URL sent to Socket, "" when the package is not sent.
	PURL string `json:"purl,omitempty"`
	// Exact reports whether PURL names one release. Without it Socket is asked about the
	// package, not about what the install will resolve to.
	Exact bool `json:"exact"`
	// Skipped says why the package is not sent to Socket, "" when it is.
	Skipped string `json:"skipped,omitempty"`
}

// Line is what FromLine reads from one command line.
type Line struct {
	Packages []Package
	// Incomplete is set when the line was not read to its end (shellcmd.Line.Incomplete):
	// packages it names past that point are not listed.
	Incomplete bool
}

// FromLine returns every package the command line installs by name, in order, with the package
// URL Socket identifies each one by. An install from a manifest or lockfile names no package
// and lists none. env is where the package managers would read registry settings the line does
// not name (CurrentEnvironment for a command run here).
func FromLine(command string, env Environment) Line {
	read := shellcmd.Read(command)
	out := Line{Incomplete: read.Incomplete}
	var src *sources
	for i, installs := range read.Installs {
		for _, p := range installs {
			pkg := Package{
				Command:   i,
				Ecosystem: p.Ecosystem,
				Spec:      p.Spec,
				Name:      p.Name,
				Version:   p.Version,
				Source:    p.Source,
				Registry:  p.Registry,
			}
			purl, exact, ok := socketapi.PURL(p)
			if ok && src == nil {
				src = newSources(env, read)
			}
			switch {
			case ok && src.private(read.Commands[i], p):
				pkg.Skipped = SkipConfiguredRegistry
			case ok:
				pkg.PURL, pkg.Exact = purl, exact
			default:
				pkg.Skipped = skipReason(p)
			}
			out.Packages = append(out.Packages, pkg)
		}
	}
	return out
}

func skipReason(p shellcmd.PackageInstall) string {
	switch p.Source {
	case "git":
		return SkipGit
	case "url":
		return SkipURL
	case "path":
		return SkipPath
	}
	if p.Name == "" {
		return SkipUnnamed
	}
	return SkipPrivateRegistry
}

// Result is what Socket says about one Package.
type Result struct {
	Package
	// Status is Socket's (socketapi.Status*), or "skipped" for a package that was not sent.
	Status string `json:"status"`
	Level  string `json:"level"`
	// Action is the strongest action the organization's policy sets for any alert.
	Action          string          `json:"action,omitempty"`
	Malware         bool            `json:"malware"`
	Vulnerabilities []Vulnerability `json:"vulnerabilities,omitempty"`
	Alerts          []Alert         `json:"alerts,omitempty"`
	PublishedAt     *time.Time      `json:"published_at,omitempty"`
	Error           string          `json:"error,omitempty"`
}

// Vulnerability is one vulnerability alert's identifiers and severity (socketapi.Vulnerability).
type Vulnerability struct {
	CVE      string `json:"cve,omitempty"`
	GHSA     string `json:"ghsa,omitempty"`
	Severity string `json:"severity,omitempty"`
}

// Alert is one alert Socket raises on a release (socketapi.Alert).
type Alert struct {
	Type     string `json:"type"`
	Severity string `json:"severity,omitempty"`
	Category string `json:"category,omitempty"`
	Action   string `json:"action,omitempty"`
}

// StatusSkipped is the Status of a package that was not sent to Socket.
const StatusSkipped = "skipped"

// Report is the answer for a list of packages.
type Report struct {
	// Route is the Socket route asked, "" when no package was sent.
	Route   string   `json:"route,omitempty"`
	Results []Result `json:"packages"`
}

// Check asks Socket about every package that has a package URL and is not Skipped, each distinct package URL once,
// and returns one Result per package in the order given. With a token it uses the organization
// route; without one, the anonymous malware route, which answers only for exact npm releases.
func Check(ctx context.Context, client *socketapi.Client, pkgs []Package) (Report, error) {
	report := Report{Results: make([]Result, len(pkgs))}
	var purls []string
	seen := map[string]bool{}
	for i, p := range pkgs {
		report.Results[i] = Result{Package: p, Status: StatusSkipped, Level: LevelUnchecked}
		if p.PURL != "" && p.Skipped == "" && !seen[p.PURL] {
			seen[p.PURL] = true
			purls = append(purls, p.PURL)
		}
	}
	if len(purls) == 0 {
		return report, nil
	}
	var (
		verdicts []socketapi.Verdict
		err      error
	)
	if client.HasToken() {
		report.Route = RouteOrganization
		verdicts, err = client.Check(ctx, purls)
	} else {
		report.Route = RouteMalware
		verdicts, err = client.CheckMalware(ctx, purls)
	}
	if err != nil {
		var apiErr *socketapi.APIError
		if report.Route == RouteMalware && errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound {
			return Report{}, fmt.Errorf("%w; set %s and %s to check on your organization's route (%v)", ErrMalwareRouteUnavailable, socketapi.EnvToken, socketapi.EnvOrg, err)
		}
		return Report{}, err
	}
	byPURL := make(map[string]socketapi.Verdict, len(verdicts))
	for _, v := range verdicts {
		byPURL[v.PURL] = v
	}
	for i := range report.Results {
		r := &report.Results[i]
		if r.PURL == "" || r.Skipped != "" {
			continue
		}
		v, ok := byPURL[r.PURL]
		if !ok {
			v = socketapi.Verdict{PURL: r.PURL, Status: socketapi.StatusNotFound}
		}
		r.Status, r.Action, r.Malware, r.Error = v.Status, v.Action, v.Malware, v.Error
		for _, x := range v.Vulnerabilities {
			r.Vulnerabilities = append(r.Vulnerabilities, Vulnerability{CVE: x.CVE, GHSA: x.GHSA, Severity: x.Severity})
		}
		for _, x := range v.Alerts {
			r.Alerts = append(r.Alerts, Alert{Type: x.Type, Severity: x.Severity, Category: x.Category, Action: x.Action})
		}
		if !v.PublishedAt.IsZero() {
			t := v.PublishedAt
			r.PublishedAt = &t
		}
		r.Level = level(v)
	}
	return report, nil
}

func level(v socketapi.Verdict) string {
	switch {
	case v.Malware:
		return LevelMalware
	case v.Status != socketapi.StatusFound:
		return LevelUnchecked
	case v.Action == socketapi.ActionError:
		return LevelError
	case v.Action == socketapi.ActionWarn:
		return LevelWarn
	case len(v.Vulnerabilities) > 0:
		return LevelVulnerable
	}
	return LevelOK
}

// levelRank orders the levels a --fail-on threshold names: a result fails at or above it.
var levelRank = map[string]int{LevelWarn: 1, LevelError: 2, LevelMalware: 3}

// severityRank orders vulnerability severities. Socket says middle for medium.
var severityRank = map[string]int{"low": 1, "medium": 2, "middle": 2, "high": 3, "critical": 4}

// Gate is what fails a check: a result at or above a level, a vulnerability at or above a
// severity, and with Strict, a package that was not checked.
type Gate struct {
	// Level is malware, error or warn, or "" for none. Malware fails every level and error
	// fails warn.
	Level string
	// Severity is critical, high, medium or low, or "" for none.
	Severity string
	Strict   bool
}

// ParseLevel reads a --fail-on value: malware, error, warn or none.
func ParseLevel(value string) (string, error) {
	switch value {
	case "none", "":
		return "", nil
	case LevelMalware, LevelError, LevelWarn:
		return value, nil
	}
	return "", fmt.Errorf("--fail-on must be malware, error, warn or none, not %q", value)
}

// ParseSeverity reads a --fail-on-vuln value: critical, high, medium, low or none.
func ParseSeverity(value string) (string, error) {
	switch value {
	case "none", "":
		return "", nil
	case "critical", "high", "medium", "low":
		return value, nil
	}
	return "", fmt.Errorf("--fail-on-vuln must be critical, high, medium, low or none, not %q", value)
}

// Fails says why r fails the gate, or "" when it passes. A vulnerability whose severity this
// build does not recognize fails any severity threshold rather than ranking lowest.
func (g Gate) Fails(r Result) string {
	if g.Level != "" {
		if rank, ok := levelRank[r.Level]; ok && rank >= levelRank[g.Level] {
			return r.Level
		}
	}
	if g.Severity != "" {
		for _, v := range r.Vulnerabilities {
			rank, known := severityRank[strings.ToLower(v.Severity)]
			if !known || rank >= severityRank[g.Severity] {
				id := v.CVE
				if id == "" {
					id = v.GHSA
				}
				if id == "" {
					id = "a vulnerability"
				}
				sev := v.Severity
				if sev == "" {
					sev = "unrated"
				}
				return id + " (" + sev + ")"
			}
		}
	}
	if g.Strict && r.Level == LevelUnchecked {
		if r.Skipped != "" {
			return "not checked: " + r.Skipped
		}
		return "not checked: " + r.Status
	}
	return ""
}
