package tokens

import (
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/pricing"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

const (
	// Below half means the selected input was more often uncached/written than read.
	lowCacheHitRatio = 0.50
	// Don't flag a tiny cold-start prompt as a cache reuse problem.
	minCacheInputTokens = 10_000
	// Compaction is supporting evidence only. Don't attach one hours after the pressure sample.
	maxPressureToCompaction = 15 * time.Minute
)

// Insight is derived from observations, with an optional conditional list-price estimate.
// ImpactUSD is nil when there is no defensible estimate, not a zero-dollar finding.
type Insight struct {
	ID               string              `json:"id"`
	Title            string              `json:"title"`
	Harness          string              `json:"harness"`
	Detail           string              `json:"detail"`
	Recommendation   string              `json:"recommendation"`
	ImpactUSD        *float64            `json:"impact_usd"`
	ImpactAssumption string              `json:"impact_assumption,omitempty"`
	Sessions         []string            `json:"sessions"`
	Compaction       *CompactionEvidence `json:"compaction,omitempty"`
	Context          *ContextEvidence    `json:"context,omitempty"`
}

// ContextEvidence describes only samples that reached the rule's threshold.
// A reported sample has both occupancy and window size from the runtime.
type ContextEvidence struct {
	ReportedSamples  int     `json:"reported_samples"`
	EstimatedSamples int     `json:"estimated_samples"`
	PeakRatio        float64 `json:"peak_ratio"`
	PeakEstimated    bool    `json:"peak_estimated"`
}

func (c *ContextEvidence) add(other ContextEvidence) {
	c.ReportedSamples += other.ReportedSamples
	c.EstimatedSamples += other.EstimatedSamples
	if other.PeakRatio > c.PeakRatio || (other.PeakRatio == c.PeakRatio && !other.PeakEstimated) {
		c.PeakRatio = other.PeakRatio
		c.PeakEstimated = other.PeakEstimated
	}
}

// CompactionEvidence counts sessions with each observed marker independently. A session can
// appear in both counts; the events do not identify which start goes with which completion.
type CompactionEvidence struct {
	StartSessions      int `json:"start_sessions"`
	CompletionSessions int `json:"completion_sessions"`
	WindowSeconds      int `json:"window_seconds"`
}

type InsightCoverage struct {
	Rule   string `json:"rule"`
	Title  string `json:"title"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}

const (
	InsightFound                 = "found"
	InsightNotTriggered          = "not_triggered"
	InsightInsufficientTelemetry = "insufficient_telemetry"
	InsightBelowSampleMinimum    = "below_sample_minimum"
)

type insightSession struct{ endpoint, harness, session, run string }

func insightSessionKey(endpoint, harness, session, run string) insightSession {
	return insightSession{strings.ToLower(strings.TrimSpace(endpoint)), asymptoteobserve.NormalizeHarnessName(harness), strings.ToLower(strings.TrimSpace(session)), run}
}

type cacheCohort struct {
	input, reads float64
	known, total int
	measured     []*usageEvent
}

func (c *cacheCohort) add(ue *usageEvent) {
	u := ue.usage
	prompt := float64(u.InputTokens) + float64(u.CacheReadInputTokens) + float64(u.CacheCreationInputTokens)
	if prompt <= 0 {
		return
	}
	c.total++
	// Cumulative metric points each describe one counter, not a complete prompt delta.
	if !ue.cacheAccounting || ue.cumulative || u.InputTokens < 0 || u.CacheReadInputTokens < 0 || u.CacheCreationInputTokens < 0 {
		return
	}
	c.input += prompt
	c.reads += float64(u.CacheReadInputTokens)
	c.known++
	c.measured = append(c.measured, ue)
}

func (c *cacheCohort) low() bool {
	return c.input >= minCacheInputTokens && c.reads/c.input < lowCacheHitRatio
}

func (c *cacheCohort) merge(other *cacheCohort) {
	c.input += other.input
	c.reads += other.reads
	c.known += other.known
	c.total += other.total
	c.measured = append(c.measured, other.measured...)
}

type pressureSession struct {
	at                 []time.Time
	context            ContextEvidence
	started, completed bool
	outOfOrder         bool
}

func buildInsights(usage []*usageEvent, events, contexts []schema.Event, opts Options, pricer *pricing.Pricer) ([]Insight, []InsightCoverage) {
	cache := map[string]*cacheCohort{}
	bySession := map[insightSession]*cacheCohort{}
	pressure := map[insightSession]*pressureSession{}
	catalogWindows := map[string]int64{}
	contextMeasured := false
	for _, ue := range usage {
		key := insightSessionKey(ue.endpoint, ue.harness, ue.session, ue.run)
		if key.harness == "" {
			continue
		}
		if !ue.contextOnly {
			if cache[key.harness] == nil {
				cache[key.harness] = &cacheCohort{}
			}
			cache[key.harness].add(ue)
			if key.session != "" {
				if bySession[key] == nil {
					bySession[key] = &cacheCohort{}
				}
				bySession[key].add(ue)
			}
		}
		if key.session == "" || ue.ts.IsZero() {
			continue
		}
		if sample, ok := contextSampleForInsight(ue, catalogWindows); ok {
			contextMeasured = true
			if sample.PeakRatio < opts.NearLimitRatio {
				continue
			}
			if pressure[key] == nil {
				pressure[key] = &pressureSession{}
			}
			p := pressure[key]
			if n := len(p.at); n > 0 && ue.ts.Before(p.at[n-1]) {
				p.outOfOrder = true
			}
			p.at = append(p.at, ue.ts)
			p.context.add(sample)
		}
	}

	for _, set := range [][]schema.Event{events, contexts} {
		for _, event := range set {
			if event.Session == nil || !IsCompactionEvent(event.Event.Action) {
				continue
			}
			run := ""
			if event.Run != nil {
				run = RunKey(event.Run.Provider, event.Run.RunID)
			}
			key := insightSessionKey(event.Endpoint.Hostname, event.Harness.Name, event.Session.ID, run)
			p := pressure[key]
			if p == nil {
				continue
			}
			at, err := schema.ParseTimestamp(event.Timestamp)
			if err != nil || at.Before(opts.Since) {
				continue
			}
			if p.outOfOrder {
				sort.Slice(p.at, func(i, j int) bool { return p.at[i].Before(p.at[j]) })
				p.outOfOrder = false
			}
			i := sort.Search(len(p.at), func(i int) bool { return p.at[i].After(at) })
			if i == 0 || at.Sub(p.at[i-1]) > maxPressureToCompaction {
				continue
			}
			p.started = p.started || event.Event.Action == "session.compacting"
			p.completed = p.completed || event.Event.Action == "session.compacted"
		}
	}

	findings := []Insight{}
	lowByHarness := map[string]*cacheCohort{}
	lowSessions := map[string]map[string]bool{}
	for key, cohort := range bySession {
		if !cohort.low() {
			continue
		}
		if lowByHarness[key.harness] == nil {
			lowByHarness[key.harness] = &cacheCohort{}
			lowSessions[key.harness] = map[string]bool{}
		}
		lowByHarness[key.harness].merge(cohort)
		lowSessions[key.harness][key.session] = true
	}
	cacheMeasured, cacheEligible, cacheFound := false, false, false
	for harness, cohort := range cache {
		cacheMeasured = cacheMeasured || cohort.known > 0
		cacheEligible = cacheEligible || cohort.input >= minCacheInputTokens
		scope := "across the agent"
		if !cohort.low() {
			cohort = lowByHarness[harness]
			if cohort == nil {
				continue
			}
			scope = "in the flagged sessions"
		}
		finding := Insight{
			ID: "low-cache-hit:" + harness, Title: "Low cache reuse", Harness: harness,
			Detail:         fmt.Sprintf("%.0f%% of input tokens were cache reads %s, based on %d of %d input-bearing records with known cache accounting.", 100*cohort.reads/cohort.input, scope, cohort.known, cohort.total),
			Recommendation: "Check whether repeated requests keep the same model and prompt prefix. Leave stable instructions and tool definitions unchanged where possible.",
			Sessions:       sortedKeys(lowSessions[harness]),
		}
		if saving, ok := cacheImpact(cohort.measured, pricer); ok && saving > 0 {
			usd := saving.USD()
			finding.ImpactUSD = &usd
			finding.ImpactAssumption = "Difference at the selected rates if all measured uncached input tokens were cache hits; excludes the cost of warming the cache."
		}
		findings = append(findings, finding)
		cacheFound = true
	}

	type pressureGroup struct {
		sessions                  map[string]bool
		context                   ContextEvidence
		count, started, completed int
	}
	groups := map[string]*pressureGroup{}
	for key, p := range pressure {
		if groups[key.harness] == nil {
			groups[key.harness] = &pressureGroup{sessions: map[string]bool{}}
		}
		g := groups[key.harness]
		g.sessions[key.session] = true
		g.count++
		g.context.add(p.context)
		if p.completed {
			g.completed++
		}
		if p.started {
			g.started++
		}
	}
	for harness, g := range groups {
		peakSource := "reported by the runtime"
		if g.context.PeakEstimated {
			peakSource = "estimated from request usage or the model catalog window"
		}
		detail := fmt.Sprintf("%d session(s) were at or above %.0f%% context occupancy; peak %.1f%% (%s). Near-limit samples: %d reported, %d estimated.", g.count, opts.NearLimitRatio*100, g.context.PeakRatio*100, peakSource, g.context.ReportedSamples, g.context.EstimatedSamples)
		finding := Insight{
			ID: "context-pressure:" + harness, Title: "Context pressure", Harness: harness, Detail: detail,
			Recommendation: "Check the flagged sessions. For long tasks, split the work at a task boundary and carry forward a short summary.",
			Sessions:       sortedKeys(g.sessions), Context: &g.context,
		}
		if g.started+g.completed > 0 {
			finding.Compaction = &CompactionEvidence{
				StartSessions: g.started, CompletionSessions: g.completed, WindowSeconds: int(maxPressureToCompaction.Seconds()),
			}
			finding.Detail += fmt.Sprintf(" Within %.0f minutes of a pressure sample, compaction starts were observed in %d session(s) and completions in %d. These counts can overlap; markers are not paired.", maxPressureToCompaction.Minutes(), g.started, g.completed)
		}
		findings = append(findings, finding)
	}
	sort.Slice(findings, func(i, j int) bool {
		a, b := findings[i], findings[j]
		if (a.ImpactUSD != nil) != (b.ImpactUSD != nil) {
			return a.ImpactUSD != nil
		}
		if a.ImpactUSD != nil && *a.ImpactUSD != *b.ImpactUSD {
			return *a.ImpactUSD > *b.ImpactUSD
		}
		return a.ID < b.ID
	})
	return findings, insightCoverage(cacheMeasured, cacheEligible, cacheFound, contextMeasured, len(groups) > 0, opts.NearLimitRatio)
}

func insightCoverage(cacheMeasured, cacheEligible, cacheFound, contextMeasured, contextFound bool, nearLimit float64) []InsightCoverage {
	cache := InsightCoverage{Rule: "low-cache-hit", Title: "Low cache reuse"}
	switch {
	case cacheFound:
		cache.Status = InsightFound
	case !cacheMeasured:
		cache.Status = InsightInsufficientTelemetry
		cache.Detail = "No input records reported all three cache accounting counters."
	case !cacheEligible:
		cache.Status = InsightBelowSampleMinimum
		cache.Detail = fmt.Sprintf("No agent reached the minimum of %d input tokens with known cache accounting.", minCacheInputTokens)
	default:
		cache.Status = InsightNotTriggered
		cache.Detail = fmt.Sprintf("No measured agent or session with enough input had a cache-hit rate below %.0f%%.", lowCacheHitRatio*100)
	}
	context := InsightCoverage{Rule: "context-pressure", Title: "Context pressure"}
	switch {
	case contextFound:
		context.Status = InsightFound
	case !contextMeasured:
		context.Status = InsightInsufficientTelemetry
		context.Detail = "No session had a usable context occupancy sample and a known window."
	default:
		context.Status = InsightNotTriggered
		context.Detail = fmt.Sprintf("No usable context sample reached %.0f%% of its window.", nearLimit*100)
	}
	return []InsightCoverage{cache, context}
}

func IsCompactionEvent(action string) bool {
	return action == "session.compacting" || action == "session.compacted"
}

func contextSampleForInsight(ue *usageEvent, catalogWindows map[string]int64) (ContextEvidence, bool) {
	used, limit := float64(ue.contextUsed), ue.contextLimit
	estimated := used <= 0 || limit <= 0
	if used <= 0 {
		if !requestScoped(ue) {
			return ContextEvidence{}, false
		}
		used = float64(ue.usage.InputTokens) + float64(ue.usage.CacheReadInputTokens) + float64(ue.usage.CacheCreationInputTokens)
	}
	if limit <= 0 {
		var seen bool
		if limit, seen = catalogWindows[ue.model]; !seen {
			limit, _ = ContextWindow(ue.model)
			catalogWindows[ue.model] = limit
		}
	}
	if used <= 0 || limit <= 0 {
		return ContextEvidence{}, false
	}
	sample := ContextEvidence{PeakRatio: used / float64(limit), PeakEstimated: estimated}
	if estimated {
		sample.EstimatedSamples = 1
	} else {
		sample.ReportedSamples = 1
	}
	return sample, true
}

func cacheImpact(events []*usageEvent, pricer *pricing.Pricer) (pricing.Microdollars, bool) {
	var total pricing.Microdollars
	lookups := map[string]resolvedModel{}
	for _, ue := range events {
		u := ue.usage
		if u.InputTokens == 0 {
			continue
		}
		resolved, seen := lookups[ue.model]
		if !seen {
			resolved.res, resolved.priced = pricer.Lookup(ue.model)
			lookups[ue.model] = resolved
		}
		if !resolved.priced {
			return 0, false
		}
		diff, ok := pricing.CacheHitSavings(resolved.res.Rates, pricing.Tokens{
			Input: u.InputTokens, CacheRead: u.CacheReadInputTokens, CacheCreation: u.CacheCreationInputTokens,
		}, requestScoped(ue))
		if !ok || diff > pricing.Microdollars(math.MaxInt64)-total {
			return 0, false
		}
		total += diff
	}
	return total, true
}

func RenderInsights(w io.Writer, findings []Insight, coverage []InsightCoverage) {
	if len(findings) == 0 && len(coverage) == 0 {
		fmt.Fprintln(w, "No findings from the available cache and context telemetry in this window.")
		return
	}
	for i, finding := range findings {
		if i != 0 {
			fmt.Fprintln(w)
		}
		fmt.Fprintf(w, "%s (%s)\n  %s\n  Try: %s\n", finding.Title, terminalInsightLabel(finding.Harness), finding.Detail, finding.Recommendation)
		if finding.ImpactUSD != nil {
			fmt.Fprintf(w, "  Estimated savings: $%.6f. %s\n", *finding.ImpactUSD, finding.ImpactAssumption)
		}
		if len(finding.Sessions) > 0 {
			fmt.Fprintf(w, "  Sessions: %q\n", finding.Sessions)
		}
	}
	if len(findings) > 0 && hasCoverageNotes(coverage) {
		fmt.Fprintln(w)
	}
	RenderInsightCoverage(w, coverage)
}

// Unknown runtime names come from the log. Keep normal names readable while escaping
// control characters, bidirectional formatting codes, and Unicode line separators.
func terminalInsightLabel(name string) string {
	if strings.ContainsFunc(name, func(r rune) bool {
		return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r)
	}) {
		return strconv.Quote(name)
	}
	return name
}

func hasCoverageNotes(coverage []InsightCoverage) bool {
	for _, rule := range coverage {
		if rule.Detail != "" {
			return true
		}
	}
	return false
}

func RenderInsightCoverage(w io.Writer, coverage []InsightCoverage) {
	for _, rule := range coverage {
		if rule.Detail != "" {
			fmt.Fprintf(w, "%s: %s\n", rule.Title, rule.Detail)
		}
	}
}
