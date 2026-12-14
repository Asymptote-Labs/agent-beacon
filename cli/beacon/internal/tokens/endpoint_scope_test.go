package tokens

import (
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
)

func TestAggregateUtilizationSeparatesSessionlessEndpoints(t *testing.T) {
	event := func(host string, input int64) schema.Event {
		return usageEventFixture("2026-06-11T10:00:00Z", "claude_code", "", "claude-sonnet-4-5", func(e *schema.Event) {
			e.Endpoint.Hostname = host
			e.GenAI.Usage.InputTokens = int64Ptr(input)
		})
	}
	report := Aggregate([]schema.Event{
		event("desktop", 90000),
		usageEventFixture("2026-06-11T10:00:00Z", "claude_code", "", "claude-sonnet-4-5", func(e *schema.Event) {
			e.Endpoint.Hostname = "DESKTOP"
			e.GenAI.Usage.CacheRead = &schema.GenAIUsageCacheReadInfo{InputTokens: int64Ptr(10000)}
		}),
		event("runner", 90000),
	}, Options{})
	if len(report.Utilization) != 1 {
		t.Fatalf("utilization = %#v", report.Utilization)
	}
	got := report.Utilization[0]
	if got.Calls != 2 || got.MaxInputTokens != 100000 || got.NearLimitCalls != 0 {
		t.Fatalf("utilization = %#v, want separate 100k and 90k samples", got)
	}
	if total := report.Totals.TotalTokens(); total != 190000 {
		t.Fatalf("total tokens = %d, want 190000", total)
	}
}

func TestAggregateDedupesChannelUsageWithinEndpoint(t *testing.T) {
	event := func(host, channel string, value int64) schema.Event {
		return usageEventFixture("2026-06-11T10:00:00Z", "claude_code", "", "claude-sonnet-4-5", func(e *schema.Event) {
			e.Endpoint.Hostname = host
			e.GenAI.Usage.InputTokens = int64Ptr(value)
			if channel == "metric" {
				e.Raw = map[string]interface{}{
					"metric_name":        "claude_code.token.usage",
					"metric_temporality": "Delta",
				}
			}
		})
	}
	report := Aggregate([]schema.Event{
		event("desktop", "log", 11),
		event("DESKTOP", "metric", 11), // Same endpoint: the duplicate is still suppressed.
		event("runner", "metric", 40),  // Another endpoint: these are its only tokens.
	}, Options{})
	if got := report.Totals.InputTokens; got != 51 {
		t.Fatalf("input tokens = %d, want 51 (11 desktop and 40 runner)", got)
	}
}

func TestAggregateDifferencesCumulativeUsageWithinEndpoint(t *testing.T) {
	point := func(host, ts string, value int64) schema.Event {
		return usageEventFixture(ts, "claude_code", "", "claude-sonnet-4-5", func(e *schema.Event) {
			e.Endpoint.Hostname = host
			e.GenAI.Usage.InputTokens = int64Ptr(value)
			e.Raw = map[string]interface{}{
				"metric_name":        "claude_code.token.usage",
				"metric_temporality": "Cumulative",
			}
		})
	}
	events := []schema.Event{
		point("desktop", "2026-06-11T10:00:00Z", 100),
		point("runner", "2026-06-11T10:01:00Z", 120),
		point("DESKTOP", "2026-06-11T10:02:00Z", 150),
		point("runner", "2026-06-11T10:03:00Z", 190),
	}
	for _, tt := range []struct {
		name  string
		since time.Time
		want  int64
	}{
		{name: "all data", want: 340},
		{name: "window with earlier samples", since: time.Date(2026, 6, 11, 10, 2, 0, 0, time.UTC), want: 120},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := Aggregate(events, Options{Since: tt.since}).Totals.InputTokens; got != tt.want {
				t.Fatalf("cumulative input tokens = %d, want %d", got, tt.want)
			}
		})
	}
}

func TestAggregateKeepsASessionsCounterAcrossAHostnameChange(t *testing.T) {
	point := func(host, ts string, value int64) schema.Event {
		return usageEventFixture(ts, "gemini_cli", "gem-1", "gemini-2.5-pro", func(e *schema.Event) {
			e.Endpoint.Hostname = host
			e.GenAI.Usage.InputTokens = int64Ptr(value)
			e.Raw = map[string]interface{}{
				"metric_name":        "gemini_cli.token.usage",
				"metric_temporality": "Cumulative",
			}
		})
	}
	report := Aggregate([]schema.Event{
		point("laptop", "2026-06-11T10:00:00Z", 100),
		point("laptop", "2026-06-11T10:01:00Z", 150),
		point("laptop-2.local", "2026-06-11T10:02:00Z", 190), // Renamed by the network mid-session.
	}, Options{})
	if got := report.Totals.InputTokens; got != 190 {
		t.Fatalf("cumulative input tokens = %d, want 190 (the running total, counted once)", got)
	}
}
