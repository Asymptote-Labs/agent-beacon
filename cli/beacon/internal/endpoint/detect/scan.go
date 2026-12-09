package detect

import (
	"fmt"
	"strings"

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
	loaded, skipped, invalid, err := LoadActiveSkipping(userMode, strings.TrimSpace(rulesDir))
	if err != nil {
		return ScanReport{}, fmt.Errorf("load rules: %w", err)
	}
	if len(loaded) == 0 {
		return ScanReport{}, &NoRulesError{Skipped: skipped, Invalid: invalid}
	}
	rules := make([]*threatrules.CompiledRule, 0, len(loaded))
	for _, lr := range loaded {
		c, err := threatrules.Compile(lr.Rule)
		if err != nil {
			return ScanReport{}, fmt.Errorf("compile rule %q: %w", lr.Rule.ID, err)
		}
		rules = append(rules, c)
	}
	reports, err := read()
	if err != nil {
		return ScanReport{}, err
	}
	phases, events, at := JudgedEvents(reports)
	result := threatrules.Scan(rules, events)
	for k := range result.Findings {
		describeFinding(&result.Findings[k], phases, at)
	}
	threatrules.SortFindings(result.Findings)
	report := ScanReport{
		Rules:    rules,
		Skipped:  skipped,
		Invalid:  invalid,
		Scanned:  len(events),
		Reports:  len(reports),
		Findings: result.Findings,
		Failed:   threatrules.FailuresByRule(result.Failures),
	}
	report.ExcerptPlan, report.OtherPlans, report.ExcerptPlanError = excerptPlanOf(loaded, events)
	return report, nil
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
		events[i] = phases[i].Event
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
func excerptPlanOf(loaded []LoadedRule, events []asymptoteobserve.Event) (string, int, error) {
	var plans []string
	for i := range events {
		if c := events[i].Content; c != nil && c.ExcerptScan != nil {
			plans = append(plans, c.ExcerptScan.Plan)
		}
	}
	if len(plans) == 0 {
		return "", 0, nil
	}
	rules := make([]*threatrules.Rule, len(loaded))
	for i, lr := range loaded {
		rules[i] = lr.Rule
	}
	plan, _, err := threatrules.ExcerptPlan(rules)
	if err != nil {
		return "", 0, fmt.Errorf("the excerpt plan of these rules: %w", err)
	}
	digest, other := plan.Short(), 0
	for _, p := range plans {
		if p != digest {
			other++
		}
	}
	return digest, other, nil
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
