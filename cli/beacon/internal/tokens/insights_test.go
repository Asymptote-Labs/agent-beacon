package tokens

import (
	"bytes"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/pricing"
)

func insightUsage(at, harness, session, model string, input, reads, writes int64) schema.Event {
	return usageEventFixture(at, harness, session, model, func(e *schema.Event) {
		e.GenAI = &schema.GenAIInfo{Usage: &schema.GenAIUsageInfo{
			InputTokens:   &input,
			CacheRead:     &schema.GenAIUsageCacheReadInfo{InputTokens: &reads},
			CacheCreation: &schema.GenAIUsageCacheCreationInfo{InputTokens: &writes},
		}}
	})
}

func TestTokenInsightsCacheUsesExplicitZerosAndPricesInMicrodollars(t *testing.T) {
	known := insightUsage("2026-06-11T10:00:00Z", "claude_code", "one", "claude-sonnet-4-5", 20_000, 0, 0)
	known.Message = "claude_code.api_request"
	unknown := insightUsage("2026-06-11T10:01:00Z", "claude_code", "one", "claude-sonnet-4-5", 30_000, 0, 0)
	unknown.GenAI.Usage.CacheRead = nil
	plain := Aggregate([]schema.Event{known, unknown}, Options{})
	got := Aggregate([]schema.Event{known, unknown}, Options{IncludeInsights: true})
	if plain.Insights != nil || got.Totals.InputTokens != plain.Totals.InputTokens || len(*got.Insights) != 1 {
		t.Fatalf("default: %+v; with insights: %+v", plain.Insights, got.Insights)
	}
	finding := (*got.Insights)[0]
	if !strings.Contains(finding.Detail, "0%") || !strings.Contains(finding.Detail, "1 of 2") || !slices.Equal(finding.Sessions, []string{"one"}) {
		t.Fatalf("finding = %+v", finding)
	}
	// 20,000 x ($3.00 - $0.30) per million tokens; the unmeasured row must not contribute.
	if finding.ImpactUSD == nil || *finding.ImpactUSD != pricing.Microdollars(54_000).USD() {
		t.Fatalf("estimate = %+v", finding.ImpactUSD)
	}
	if report := Aggregate([]schema.Event{unknown}, Options{IncludeInsights: true}); len(*report.Insights) != 0 {
		t.Fatalf("missing reads looked like zero: %+v", *report.Insights)
	}
}

func TestTokenInsightsCacheNearMissesAndUnpricedFindings(t *testing.T) {
	const at = "2026-06-11T10:00:00Z"
	for _, test := range []struct{ in, read, write int64 }{{9_999, 0, 0}, {5_000, 5_000, 0}, {400, 9_000, 1_000}} {
		report := Aggregate([]schema.Event{insightUsage(at, "cursor", "s", "unknown-model", test.in, test.read, test.write)}, Options{IncludeInsights: true})
		if len(*report.Insights) != 0 {
			t.Fatalf("near-miss %+v: %+v", test, *report.Insights)
		}
	}
	// The healthy agent-wide rate must not hide a bad session. A lack of price leaves it visible.
	low := insightUsage(at, "cursor", "low", "unknown-model", 20_000, 0, 0)
	high := insightUsage(at, "cursor", "high", "unknown-model", 0, 60_000, 0)
	report := Aggregate([]schema.Event{low, high}, Options{IncludeInsights: true})
	if len(*report.Insights) != 1 {
		t.Fatalf("findings = %+v", *report.Insights)
	}
	finding := (*report.Insights)[0]
	if finding.ImpactUSD != nil || !slices.Equal(finding.Sessions, []string{"low"}) || !strings.Contains(finding.Detail, "flagged sessions") {
		t.Fatalf("finding = %+v", finding)
	}
}

func TestTokenInsightsCacheMissingRateAndLongContextBand(t *testing.T) {
	catalog := pricing.Default()
	overrides, err := pricing.LoadOverrides([]byte(`{"schema":"beacon.pricing.overrides/v1","models":{
		"test-band":{"provider":"test","input_usd_per_mtok":1,"output_usd_per_mtok":1,"cache_read_usd_per_mtok":0.1,"bands":[{"above_tokens":200000,"input_usd_per_mtok":2,"output_usd_per_mtok":1,"cache_read_usd_per_mtok":0.2}]},
		"no-read":{"provider":"test","input_usd_per_mtok":1,"output_usd_per_mtok":1}}}`), catalog)
	if err != nil {
		t.Fatal(err)
	}
	pricer := pricing.NewPricer(catalog, overrides)
	for _, tc := range []struct {
		model, harness string
		want           pricing.Microdollars
	}{
		{"test-band", "opencode", 450_000}, {"test-band", "cursor", 0}, {"no-read", "opencode", 0},
	} {
		e := insightUsage("2026-06-11T10:00:00Z", tc.harness, "one", tc.model, 250_000, 0, 0)
		report := Aggregate([]schema.Event{e}, Options{IncludeInsights: true, Pricer: pricer})
		if len(*report.Insights) != 1 {
			t.Fatalf("%+v: %+v", tc, *report.Insights)
		}
		impact := (*report.Insights)[0].ImpactUSD
		if tc.want == 0 && impact != nil || tc.want > 0 && (impact == nil || *impact != tc.want.USD()) {
			t.Fatalf("%+v: impact = %v", tc, impact)
		}
	}
}

func TestTokenInsightsContextLabelsEstimatedPeak(t *testing.T) {
	at := "2026-06-11T10:00:00Z"
	model := "claude-sonnet-4-5"
	measured := usageEventFixture(at, "claude_code", "reported", model, func(e *schema.Event) {
		e.GenAI = &schema.GenAIInfo{Context: &schema.GenAIContextInfo{UsedTokens: int64Ptr(90_000), LimitTokens: int64Ptr(100_000)}}
	})
	catalogWindow := usageEventFixture(at, "claude_code", "catalog", "claude-haiku-4-5", func(e *schema.Event) {
		e.GenAI = &schema.GenAIInfo{Context: &schema.GenAIContextInfo{UsedTokens: int64Ptr(196_000)}}
	})
	requestUsage := usageEventFixture(at, "claude_code", "usage", model, func(e *schema.Event) {
		e.Message = "claude_code.api_request"
		e.GenAI = &schema.GenAIInfo{
			Usage:   &schema.GenAIUsageInfo{InputTokens: int64Ptr(85_000)},
			Context: &schema.GenAIContextInfo{LimitTokens: int64Ptr(100_000)},
		}
	})
	r := Aggregate([]schema.Event{measured, catalogWindow, requestUsage}, Options{IncludeInsights: true})
	if len(*r.Insights) != 1 {
		t.Fatalf("findings: %+v", *r.Insights)
	}
	f := (*r.Insights)[0]
	want := ContextEvidence{ReportedSamples: 1, EstimatedSamples: 2, PeakRatio: .98, PeakEstimated: true}
	if f.Context == nil || *f.Context != want || !strings.Contains(f.Detail, "peak 98.0% (estimated") {
		t.Fatalf("finding = %+v, evidence = %+v", f, f.Context)
	}
}

func TestTokenInsightsPreferReportedTierToCatalog(t *testing.T) {
	model := "claude-sonnet-4-5"
	context := usageEventFixture("2026-06-11T10:00:00Z", "claude_code", "tier", model, func(e *schema.Event) {
		e.GenAI = &schema.GenAIInfo{Context: &schema.GenAIContextInfo{UsedTokens: int64Ptr(100_000), LimitTokens: int64Ptr(1_000_000)}}
	})
	request := usageEventFixture("2026-06-11T10:01:00Z", "claude_code", "tier", model, func(e *schema.Event) {
		e.Message = "claude_code.api_request"
		e.GenAI = &schema.GenAIInfo{Usage: &schema.GenAIUsageInfo{InputTokens: int64Ptr(300_000)}}
	})
	r := Aggregate([]schema.Event{request, context}, Options{IncludeInsights: true})
	if len(*r.Insights) != 0 || r.InsightCoverage[1].Status != InsightNotTriggered {
		t.Fatalf("unexpected pressure finding: %+v, coverage: %+v", *r.Insights, r.InsightCoverage)
	}
	if len(r.Utilization) != 1 || r.Utilization[0].ContextWindow != 1_000_000 || r.Utilization[0].MaxRatio != .3 {
		t.Fatalf("utilization = %+v", r.Utilization)
	}
}

// A compaction's usage is spend, but it can add up two model calls and does not ask for caching, so
// it is no sample of how full the context was or how well the session reused its cache.
func TestCompactionUsageIsNoContextOrCacheSample(t *testing.T) {
	model := "claude-sonnet-4-5"
	message := insightUsage("2026-06-11T10:00:00Z", "pi_cli", "s", model, 1_000, 20_000, 0)
	compaction := insightUsage("2026-06-11T10:01:00Z", "pi_cli", "s", model, 190_000, 0, 0)
	compaction.Raw = map[string]interface{}{"token_source": "compaction"}
	for _, e := range []*schema.Event{&message, &compaction} {
		e.Harness.CollectionMethod = schema.CollectionMethodPoll
	}
	r := Aggregate([]schema.Event{message, compaction}, Options{IncludeInsights: true})
	if r.Totals.InputTokens != 191_000 {
		t.Fatalf("totals = %+v, want both events", r.Totals)
	}
	if len(r.Utilization) != 1 || r.Utilization[0].Calls != 1 || r.Utilization[0].MaxInputTokens != 21_000 || r.Utilization[0].NearLimitCalls != 0 {
		t.Fatalf("utilization = %+v, want the message only", r.Utilization)
	}
	if len(*r.Insights) != 0 {
		t.Fatalf("insights = %+v, want none", *r.Insights)
	}
}

func TestTokenInsightsEscapesLogDerivedTerminalLabels(t *testing.T) {
	name := "custom\x1b[31m\r\n\u202e\u2028"
	var out bytes.Buffer
	RenderInsights(&out, []Insight{{Title: "Test", Harness: name, Sessions: []string{name}}}, nil)
	for _, raw := range []string{"\x1b", "\r", "\u202e", "\u2028"} {
		if strings.Contains(out.String(), raw) {
			t.Fatalf("unescaped %q in %q", raw, out.String())
		}
	}
	if !strings.Contains(out.String(), `custom\x1b[31m\r\n\u202e\u2028`) {
		t.Fatalf("label should remain readable as escaped text: %q", out.String())
	}
	if got := terminalInsightLabel("claude_code"); got != "claude_code" {
		t.Fatalf("normal name changed: %q", got)
	}
}

func TestTokenInsightsCoverageDistinguishesMissingFromMeasured(t *testing.T) {
	at := "2026-06-11T10:00:00Z"
	small := insightUsage(at, "cursor", "small", "test", 100, 0, 0)
	healthy := insightUsage(at, "cursor", "healthy", "test", 5_000, 15_000, 0)
	healthy.GenAI.Context = &schema.GenAIContextInfo{UsedTokens: int64Ptr(500), LimitTokens: int64Ptr(1_000)}
	for _, tc := range []struct {
		name           string
		events         []schema.Event
		cache, context string
	}{
		{"no telemetry", nil, InsightInsufficientTelemetry, InsightInsufficientTelemetry},
		{"small sample", []schema.Event{small}, InsightBelowSampleMinimum, InsightInsufficientTelemetry},
		{"measured below both thresholds", []schema.Event{healthy}, InsightNotTriggered, InsightNotTriggered},
	} {
		t.Run(tc.name, func(t *testing.T) {
			report := Aggregate(tc.events, Options{IncludeInsights: true})
			if len(*report.Insights) != 0 || len(report.InsightCoverage) != 2 || report.InsightCoverage[0].Status != tc.cache || report.InsightCoverage[1].Status != tc.context {
				t.Fatalf("insights = %+v; coverage = %+v", *report.Insights, report.InsightCoverage)
			}
		})
	}
}

func TestTokenInsightsContextMatchesCompactionsBySessionAndTime(t *testing.T) {
	contextEvent := func(session string, used int64, at string) schema.Event {
		return usageEventFixture(at, "cursor", session, "claude-sonnet-4-5", func(e *schema.Event) {
			e.GenAI = &schema.GenAIInfo{Context: &schema.GenAIContextInfo{UsedTokens: &used, LimitTokens: int64Ptr(100_000)}}
		})
	}
	marker := func(session, at, action string) schema.Event {
		e := contextEvent(session, 0, at)
		e.Event.Action, e.Model, e.GenAI = action, "", nil
		return e
	}
	started := "session.compacting"
	finished := "session.compacted"
	wrongEndpoint := marker("started", "2026-06-11T10:02:00Z", finished)
	wrongEndpoint.Endpoint.Hostname = "different-host"
	markers := []schema.Event{
		marker("started", "2026-06-11T10:01:00Z", started), wrongEndpoint,
		marker("completed", "2026-06-11T10:02:00Z", finished),
		// A later start in the same session is still evidence, even with an earlier completion.
		marker("completed", "2026-06-11T10:03:00Z", started),
		marker("late", "2026-06-11T10:16:00Z", finished),
		marker("late", "2026-06-11T09:59:00Z", started),
	}
	usage := []schema.Event{
		// Log append order can differ from capture time. The later samples must not hide
		// the 10:00 sample when matching the 10:01 marker.
		contextEvent("started", 90_000, "2026-06-11T10:06:00Z"),
		contextEvent("started", 90_000, "2026-06-11T10:04:00Z"),
		contextEvent("started", 93_000, "2026-06-11T10:00:00Z"),
		contextEvent("completed", 80_000, "2026-06-11T10:00:00Z"),
		contextEvent("late", 88_000, "2026-06-11T10:00:00Z"),
		contextEvent("under", 79_999, "2026-06-11T10:00:00Z"),
		usageEventFixture("2026-06-11T10:00:00Z", "cursor", "turn-total", "claude-sonnet-4-5", withUsage(600_000, 1, 0, 0, 0, 0)),
	}
	got := AggregateScopedWithContexts(usage, markers, "", Options{IncludeInsights: true, Since: time.Date(2026, 6, 11, 10, 0, 0, 0, time.UTC)})
	if len(*got.Insights) != 1 {
		t.Fatalf("findings = %+v", *got.Insights)
	}
	finding := (*got.Insights)[0]
	if finding.Title != "Context pressure" || finding.ImpactUSD != nil || !strings.Contains(finding.Detail, "peak 93.0%") ||
		finding.Compaction == nil || *finding.Compaction != (CompactionEvidence{StartSessions: 2, CompletionSessions: 1, WindowSeconds: 900}) ||
		!strings.Contains(finding.Detail, "markers are not paired") ||
		!slices.Equal(finding.Sessions, []string{"completed", "late", "started"}) {
		t.Fatalf("finding = %+v", finding)
	}
}
