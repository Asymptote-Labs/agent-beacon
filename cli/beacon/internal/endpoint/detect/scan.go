package detect

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/version"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/threatrules"
)

// ScanReport is one scan of a log with the active rules: what they found, and what they did not
// judge. A scan is complete only when Skipped, Invalid and Failed are all empty; every surface
// that shows findings shows those as well, or it would call an unjudged event clean.
type ScanReport struct {
	// Rules are the compiled active rules, in load order.
	Rules []*threatrules.CompiledRule
	// Skipped are the rules set aside because they need a newer spec than this binary supports.
	Skipped []threatrules.SkippedRule
	// Invalid are the store rules set aside because they do not load.
	Invalid []threatrules.InvalidRule
	// Scanned is how many events the rules ran over: the log's phases (asymptoteobserve.PhaseView),
	// each every capture path's report of one prompt, or of one phase of a tool call or an
	// approval, merged.
	Scanned int
	// Reports is how many reports those were: the log's lines that parsed.
	Reports int
	// Findings are highest severity first, then by rule id.
	Findings []threatrules.Finding
	// Failed are the rules the scan could not evaluate on some events, in the order each first
	// failed. Their verdict on those events is unknown.
	Failed []threatrules.RuleFailures
	// ExcerptPlan is the digest (textscan.Plan.Short) of the excerpt plan of the rules, and
	// OtherPlans counts the events whose writer searched the text it cut with another plan
	// (content.excerpt_scan.plan): past that cut, those events hold only what the other plan's
	// rules matched, so a rule this one adds can miss there. ExcerptPlanError says why the plan of
	// the rules could not be made, when it could not, so the events cannot be compared with it.
	ExcerptPlan      string
	OtherPlans       int
	ExcerptPlanError error
}

// Scan is the scan `beacon scan`, the dashboard's findings page and a lens's findings run: it
// loads and compiles the active rules, then reads the log's reports with read and runs the rules
// over its phases. The rules are compiled first, so a broken store is reported before a large log
// is read. It returns a *NoRulesError when no rule is active.
//
// read returns every report, in the order the lines were written: every line every capture path
// wrote. The rules judge each phase once (asymptoteobserve.ProjectPhases): a prompt, or one phase of
// a tool call or an approval for each file it touched, with what every path reported of it
// merged. A rule sees the hook's output beside the export's duration whichever was written first,
// and two paths' reports of one command are one event, never the two distinct events a
// correlation rule needs. Each finding names the action and the reports behind each evidence
// event (ActionIDs, Reports), and an ID derived from its rule, its session and its evidence phases,
// the same in every scan of the log as it grows.
//
// An event is judged and reported under the event.id of its phase's first report; Scan gives none
// to an event without one. A caller whose output cites events by another handle (a lens, whose
// evidence refers to trace.events[].id) sets that handle on the reports read returns.
func Scan(userMode bool, rulesDir string, read func() ([]asymptoteobserve.Event, error)) (ScanReport, error) {
	rules, err := LoadScanRules(userMode, rulesDir)
	if err != nil {
		return ScanReport{}, err
	}
	reports, err := read()
	if err != nil {
		return ScanReport{}, err
	}
	return rules.Judge(reports), nil
}

// ScanRules are the active rules of a scan, loaded and compiled once, so that one load can judge
// many batches of reports: the history scan (`beacon scan --history`) judges each session apart and
// keeps what it found until the session changes.
type ScanRules struct {
	// Rules are the compiled active rules, in load order.
	Rules []*threatrules.CompiledRule
	// Skipped and Invalid are the rules set aside, as ScanReport has them.
	Skipped []threatrules.SkippedRule
	Invalid []threatrules.InvalidRule

	loaded []LoadedRule
	// dir is the directory the non-baseline rules were read from: the --rules directory, or the
	// store.
	dir    string
	plan   func() (string, error)
	digest func() (string, error)
}

// LoadScanRules loads and compiles the active rules (LoadActiveSkipping) for Judge. It returns a
// *NoRulesError when no rule is active.
func LoadScanRules(userMode bool, rulesDir string) (*ScanRules, error) {
	rulesDir = strings.TrimSpace(rulesDir)
	loaded, skipped, invalid, err := LoadActiveSkipping(userMode, rulesDir)
	if err != nil {
		return nil, fmt.Errorf("load rules: %w", err)
	}
	if len(loaded) == 0 {
		return nil, &NoRulesError{Skipped: skipped, Invalid: invalid}
	}
	compiled := make([]*threatrules.CompiledRule, 0, len(loaded))
	for _, lr := range loaded {
		c, err := threatrules.Compile(lr.Rule)
		if err != nil {
			return nil, fmt.Errorf("compile rule %q: %w", lr.Rule.ID, err)
		}
		compiled = append(compiled, c)
	}
	dir := rulesDir
	if dir == "" {
		dir = StoreDir(userMode)
	}
	r := &ScanRules{Rules: compiled, Skipped: skipped, Invalid: invalid, loaded: loaded, dir: dir}
	r.plan = sync.OnceValues(r.excerptPlan)
	r.digest = sync.OnceValues(r.computeDigest)
	return r, nil
}

// Judge runs the rules over reports, every report of a log or of the part of it judged on its own
// (a session), in the order the lines were written (Scan).
func (r *ScanRules) Judge(reports []asymptoteobserve.Event) ScanReport {
	phases, events, at := JudgedEvents(reports)
	result := threatrules.Scan(r.Rules, events)
	for k := range result.Findings {
		describeFinding(&result.Findings[k], phases, at)
	}
	threatrules.SortFindings(result.Findings)
	report := ScanReport{
		Rules:    r.Rules,
		Skipped:  r.Skipped,
		Invalid:  r.Invalid,
		Scanned:  len(events),
		Reports:  len(reports),
		Findings: result.Findings,
		Failed:   threatrules.FailuresByRule(result.Failures),
	}
	report.ExcerptPlan, report.OtherPlans, report.ExcerptPlanError = r.excerptPlanOf(events)
	return report
}

// Digest names what the rules would find in any reports: a scan judged under the same digest
// finds the same in the same reports, so what it found can be kept and not judged again. It covers
// each active rule as loaded (its id, version, origin and every field), every file of the
// directory the non-baseline rules came from (their source bytes and the definitions their
// expressions call), and the Beacon build, which carries the engine and the baseline with its
// definitions.
func (r *ScanRules) Digest() (string, error) {
	return r.digest()
}

func (r *ScanRules) computeDigest() (string, error) {
	h := sha256.New()
	fmt.Fprintf(h, "beacon %s %s\x00spec %s\x00", version.Version, version.GitCommit, threatrules.SupportedSpec)
	for _, lr := range r.loaded {
		data, err := json.Marshal(lr.Rule)
		if err != nil {
			return "", fmt.Errorf("digest rule %q: %w", lr.Rule.ID, err)
		}
		fmt.Fprintf(h, "rule %s %d %s %d\x00", lr.Rule.ID, lr.Rule.Version, lr.Source, len(data))
		h.Write(data)
	}
	err := filepath.WalkDir(r.dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if path == r.dir && errors.Is(err, fs.ErrNotExist) {
				// An absent store is an empty one.
				return nil
			}
			return err
		}
		if !d.Type().IsRegular() {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(r.dir, path)
		if err != nil {
			return err
		}
		fmt.Fprintf(h, "file %s %d\x00", filepath.ToSlash(rel), len(data))
		h.Write(data)
		return nil
	})
	if err != nil {
		return "", fmt.Errorf("digest rules %s: %w", r.dir, err)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// JudgedEvents is what the rules judge of a log's reports (Scan), in the order they judge it: each
// phase once (asymptoteobserve.ProjectPhases), merged from every path's report of it, sorted by
// when it happened. at[i] is the phase the i-th event is, nil when the phases were already in that
// order. The rules engine evaluates the sequence it is handed, and the log is in append order,
// which is not the order the events happened: a hook writes the instant it intercepts a tool call
// while the exporter writes on its export interval. Ordered correlation rules silently miss
// without the sort.
func JudgedEvents(reports []asymptoteobserve.Event) (phases []asymptoteobserve.PhaseView, events []asymptoteobserve.Event, at []int) {
	phases = asymptoteobserve.ProjectPhases(reports)
	events = make([]asymptoteobserve.Event, len(phases))
	for i := range phases {
		ev := phases[i].Event
		// A shell command whose tool call failed (PostToolUseFailure, is_error, non-zero exit on a
		// runtime that reports it as a failure) is recorded as tool.failed while keeping its
		// command block. The rule corpus matches command rules on event.action == "command.executed",
		// so a command that actually ran and failed would be invisible to every command rule unless
		// it is judged as a command. The phase itself keeps tool.failed, and describeFinding puts
		// the phase's own event back as evidence.
		if ev.Event.Action == "tool.failed" && ev.Command != nil && strings.TrimSpace(ev.Command.Command) != "" {
			ev.Event.Action = "command.executed"
		}
		events[i] = ev
	}
	at = threatrules.SortOrder(events)
	if at != nil {
		sorted := make([]asymptoteobserve.Event, len(events))
		for i, k := range at {
			sorted[i] = events[k]
		}
		events = sorted
	}
	return phases, events, at
}

// describeFinding names f's evidence phases, the i-th judged event being phases[at[i]] (phases[i]
// when at is nil): the action and the reports of each, and f's ID, derived from its rule, its
// session and those phases.
func describeFinding(f *threatrules.Finding, phases []asymptoteobserve.PhaseView, at []int) {
	name := f.RuleID + "\x00" + f.SessionID
	f.ActionIDs = make([]string, len(f.Indexes))
	f.Reports = make([][]asymptoteobserve.ReportRef, len(f.Indexes))
	for n, i := range f.Indexes {
		if at != nil {
			i = at[i]
		}
		phase := &phases[i]
		// Restore the phase's recorded event (e.g. tool.failed for a failed shell command) so
		// finding evidence reports what the log holds rather than the action it was judged under.
		if n < len(f.Events) {
			f.Events[n] = phase.Event
		}
		name += "\x00" + phase.ID
		if phase.Kind != "" {
			f.ActionIDs[n] = phase.ActionID
		}
		refs := make([]asymptoteobserve.ReportRef, len(phase.Reports))
		for r, report := range phase.Reports {
			refs[r] = asymptoteobserve.RefOf(report)
		}
		f.Reports[n] = refs
	}
	f.ID = asymptoteobserve.DerivedUUID("finding", name)
}

// excerptPlanOf returns the digest of the excerpt plan of the rules and how many events were
// searched with another one. The plan is made only for a log holding a searched event; the error
// says why it could not be made.
func (r *ScanRules) excerptPlanOf(events []asymptoteobserve.Event) (string, int, error) {
	var plans []string
	for i := range events {
		if c := events[i].Content; c != nil && c.ExcerptScan != nil {
			plans = append(plans, c.ExcerptScan.Plan)
		}
	}
	if len(plans) == 0 {
		return "", 0, nil
	}
	digest, err := r.plan()
	if err != nil {
		return "", 0, err
	}
	other := 0
	for _, p := range plans {
		if p != digest {
			other++
		}
	}
	return digest, other, nil
}

// excerptPlan is the digest of the excerpt plan of the rules, made once for every batch Judge is
// given.
func (r *ScanRules) excerptPlan() (string, error) {
	rules := make([]*threatrules.Rule, len(r.loaded))
	for i, lr := range r.loaded {
		rules[i] = lr.Rule
	}
	plan, _, err := threatrules.ExcerptPlan(rules)
	if err != nil {
		return "", fmt.Errorf("the excerpt plan of these rules: %w", err)
	}
	return plan.Short(), nil
}

// ParseSeverity reads a severity threshold (--min-severity, --fail-on, min_severity) as a rank
// comparable with threatrules.SeverityRank. ok is false for anything but the five severities.
func ParseSeverity(s string) (rank int, ok bool) {
	switch sev := asymptoteobserve.Severity(strings.TrimSpace(s)); sev {
	case asymptoteobserve.SeverityInfo, asymptoteobserve.SeverityLow, asymptoteobserve.SeverityMedium,
		asymptoteobserve.SeverityHigh, asymptoteobserve.SeverityCritical:
		return threatrules.SeverityRank(sev), true
	}
	return 0, false
}
