// Package stats summarizes agent activity, token use, spend, and reliability over
// adjacent reporting periods.
package stats

import (
	"sort"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/pricing"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/tokens"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

const SchemaVersion = "beacon.stats/v1"

type Period struct {
	Start time.Time `json:"start"`
	End   time.Time `json:"end"`
}

// CalendarDay returns the local calendar day containing now and the day before it.
func CalendarDay(now time.Time) (Period, Period) {
	start := localMidnight(now, 0)
	current := Period{Start: start, End: localMidnight(now, 1)}
	return current, Period{Start: localMidnight(now, -1), End: start}
}

// CalendarWeek returns the local Monday-through-Sunday week containing now and the week before it.
func CalendarWeek(now time.Time) (Period, Period) {
	daysSinceMonday := (int(now.Weekday()) + 6) % 7
	start := localMidnight(now, -daysSinceMonday)
	current := Period{Start: start, End: localMidnight(now, 7-daysSinceMonday)}
	return current, Period{Start: localMidnight(now, -7-daysSinceMonday), End: start}
}

// localMidnight constructs each boundary from its calendar date. Advancing a normalized
// midnight with AddDate can preserve 01:00 after a daylight-saving transition that skipped 00:00.
func localMidnight(now time.Time, days int) time.Time {
	return time.Date(now.Year(), now.Month(), now.Day()+days, 0, 0, 0, 0, now.Location())
}

// Rolling returns a duration ending at now and the adjacent duration before it.
func Rolling(now time.Time, duration time.Duration) (Period, Period) {
	current := Period{Start: now.Add(-duration), End: now}
	return current, Period{Start: current.Start.Add(-duration), End: current.Start}
}

type Options struct {
	Period         Period
	PreviousPeriod Period
	GeneratedAt    time.Time
	Pricer         *pricing.Pricer
	TokenContexts  []schema.Event
	TopLimit       int
}

type Report struct {
	SchemaVersion  string     `json:"schema_version"`
	GeneratedAt    time.Time  `json:"generated_at"`
	Period         Period     `json:"period"`
	PreviousPeriod Period     `json:"previous_period"`
	Current        Summary    `json:"current"`
	Previous       Summary    `json:"previous"`
	Comparison     Comparison `json:"comparison"`
}

type Summary struct {
	Sessions           int         `json:"sessions"`
	Tokens             TokenTotals `json:"tokens"`
	CacheHitRate       *float64    `json:"cache_hit_rate"`
	ToolFailureRate    *float64    `json:"tool_failure_rate"`
	ToolEvents         int         `json:"tool_events"`
	ToolFailures       int         `json:"tool_failures"`
	CommitsLinked      int         `json:"commits_linked"`
	ApprovalsRequested int         `json:"approvals_requested"`
	ApprovalsDenied    int         `json:"approvals_denied"`
	ByHarness          []Group     `json:"by_harness"`
	ByRepository       []Group     `json:"by_repository"`
	TopRepositories    []Group     `json:"top_repositories"`
	BusiestDay         *Day        `json:"busiest_day"`
}

type TokenTotals struct {
	InputTokens              int64   `json:"input_tokens"`
	OutputTokens             int64   `json:"output_tokens"`
	CacheReadInputTokens     int64   `json:"cache_read_input_tokens"`
	CacheCreationInputTokens int64   `json:"cache_creation_input_tokens"`
	TotalTokens              int64   `json:"total_tokens"`
	EffectiveSpendUSD        float64 `json:"effective_spend_usd"`
	EstimatedSpendUSD        float64 `json:"estimated_spend_usd"`
	EstimatedSpendShare      float64 `json:"estimated_spend_share"`
	UnpricedEvents           int     `json:"unpriced_events"`
	UnpricedTokens           int64   `json:"unpriced_tokens"`
}

type Group struct {
	Name              string   `json:"name"`
	Sessions          int      `json:"sessions"`
	Tokens            int64    `json:"tokens"`
	EffectiveSpendUSD float64  `json:"effective_spend_usd"`
	ToolEvents        int      `json:"tool_events"`
	ToolFailures      int      `json:"tool_failures"`
	ToolFailureRate   *float64 `json:"tool_failure_rate"`
}

type Day struct {
	Date     string `json:"date"`
	Sessions int    `json:"sessions"`
}

type Comparison struct {
	Sessions              int      `json:"sessions"`
	EffectiveSpendPct     *float64 `json:"effective_spend_pct"`
	TokensPct             *float64 `json:"tokens_pct"`
	CacheHitRatePoints    *float64 `json:"cache_hit_rate_points"`
	ToolFailureRatePoints *float64 `json:"tool_failure_rate_points"`
	CommitsLinked         int      `json:"commits_linked"`
	ApprovalsRequested    int      `json:"approvals_requested"`
	ApprovalsDenied       int      `json:"approvals_denied"`
}

// Aggregate produces the current and previous summaries from one append-ordered event slice.
// Periods are half-open: start is included and end is excluded.
func Aggregate(events []schema.Event, opts Options) Report {
	limit := opts.TopLimit
	if limit <= 0 {
		limit = 5
	}
	contexts := opts.TokenContexts
	if contexts == nil {
		contexts = events
	}
	current := summarizeWithContexts(events, contexts, opts.Period, opts.Pricer, limit)
	previous := summarizeWithContexts(events, contexts, opts.PreviousPeriod, opts.Pricer, limit)
	return Report{
		SchemaVersion: SchemaVersion, GeneratedAt: opts.GeneratedAt,
		Period: opts.Period, PreviousPeriod: opts.PreviousPeriod,
		Current: current, Previous: previous, Comparison: compare(current, previous),
	}
}

type groupAccumulator struct {
	sessions map[string]struct{}
	tools    int
	failures int
}

func summarizeWithContexts(events, tokenContexts []schema.Event, period Period, pricer *pricing.Pricer, topLimit int) Summary {
	summary := Summary{ByHarness: []Group{}, ByRepository: []Group{}, TopRepositories: []Group{}}
	sessions := map[string]struct{}{}
	harnesses := map[string]*groupAccumulator{}
	repositories := map[string]*groupAccumulator{}
	days := map[string]map[string]struct{}{}
	var toolReports []schema.Event
	commits := map[string]struct{}{}
	projector := asymptoteobserve.NewPhaseProjector(nil)

	for _, event := range events {
		repeat := event.Event.Repeat || projector.Place(event).Repeat
		at, err := asymptoteobserve.ParseTimestamp(event.Timestamp)
		if err != nil || at.Before(period.Start) || !at.Before(period.End) {
			continue
		}
		action := strings.ToLower(strings.TrimSpace(event.Event.Action))
		session := ""
		if event.Session != nil {
			session = strings.TrimSpace(event.Session.ID)
		}
		harness := asymptoteobserve.EventHarness(&event)
		repository := strings.TrimSpace(event.Repository)
		if session != "" && !sessionBookkeeping(action) {
			sessions[session] = struct{}{}
			addSession(harnesses, harness, session)
			addSession(repositories, repository, session)
			date := at.In(period.Start.Location()).Format("2006-01-02")
			if days[date] == nil {
				days[date] = map[string]struct{}{}
			}
			days[date][session] = struct{}{}
		}

		if action != "tool.completed" || !asymptoteobserve.IsPayloadlessTurnEnd(event) {
			toolReports = append(toolReports, event)
		}
		switch action {
		case "session.commit_linked":
			if event.VCS != nil && event.VCS.Ref != nil && event.VCS.Ref.Head != nil {
				if revision := strings.TrimSpace(event.VCS.Ref.Head.Revision); revision != "" {
					commits[revision] = struct{}{}
				}
			}
		case "approval.requested":
			if !repeat {
				summary.ApprovalsRequested++
			}
		case "approval.denied":
			if !repeat {
				summary.ApprovalsDenied++
			}
		}
	}
	// The action layer is the shared definition of a terminal tool result and its outcome. It
	// groups every report of one runtime call before deciding that the call succeeded or failed,
	// so file.*, mcp.tool_invoked, tool.invoked post-tool reports, commands, and tool.failed all
	// enter the same denominator and a failure reported on any path wins.
	for _, action := range asymptoteobserve.Project(toolReports) {
		if action.Outcome == "" {
			continue
		}
		event := action.Event
		result := toolResult{
			harness:    asymptoteobserve.EventHarness(&event),
			repository: strings.TrimSpace(event.Repository),
			failed:     action.Outcome == asymptoteobserve.OutcomeFailed,
		}
		countToolResult(&summary, harnesses, repositories, result)
	}
	summary.CommitsLinked = len(commits)

	usage := tokens.AggregateScopedWithContexts(events, tokenContexts, "", tokens.Options{Since: period.Start, Until: period.End.Add(-time.Nanosecond), Pricer: pricer})
	summary.Sessions = len(sessions)
	summary.Tokens = tokenTotals(usage.Totals)
	summary.CacheHitRate = ratio(usage.Totals.CacheReadInputTokens, usage.Totals.InputTokens+usage.Totals.CacheReadInputTokens+usage.Totals.CacheCreationInputTokens)
	summary.ToolFailureRate = ratio(int64(summary.ToolFailures), int64(summary.ToolEvents))
	summary.ByHarness = buildGroups(harnesses, usage.ByHarness, func(value string) string {
		return asymptoteobserve.NormalizeHarnessName(strings.TrimSpace(value))
	})
	summary.ByRepository = buildGroups(repositories, usage.ByRepository, strings.TrimSpace)
	summary.TopRepositories = append(summary.TopRepositories, summary.ByRepository...)
	sort.SliceStable(summary.TopRepositories, func(i, j int) bool {
		if summary.TopRepositories[i].EffectiveSpendUSD != summary.TopRepositories[j].EffectiveSpendUSD {
			return summary.TopRepositories[i].EffectiveSpendUSD > summary.TopRepositories[j].EffectiveSpendUSD
		}
		if summary.TopRepositories[i].Sessions != summary.TopRepositories[j].Sessions {
			return summary.TopRepositories[i].Sessions > summary.TopRepositories[j].Sessions
		}
		return summary.TopRepositories[i].Name < summary.TopRepositories[j].Name
	})
	if len(summary.TopRepositories) > topLimit {
		summary.TopRepositories = summary.TopRepositories[:topLimit]
	}
	for date, daySessions := range days {
		if summary.BusiestDay == nil || len(daySessions) > summary.BusiestDay.Sessions || len(daySessions) == summary.BusiestDay.Sessions && date < summary.BusiestDay.Date {
			summary.BusiestDay = &Day{Date: date, Sessions: len(daySessions)}
		}
	}
	return summary
}

type toolResult struct {
	harness    string
	repository string
	failed     bool
}

func countToolResult(summary *Summary, harnesses, repositories map[string]*groupAccumulator, result toolResult) {
	summary.ToolEvents++
	addTool(harnesses, result.harness, result.failed)
	addTool(repositories, result.repository, result.failed)
	if result.failed {
		summary.ToolFailures++
	}
}

func sessionBookkeeping(action string) bool {
	return action == "session.shared" || action == "session.share_requested" || action == "session.commit_linked"
}

func accumulator(groups map[string]*groupAccumulator, name string) *groupAccumulator {
	if strings.TrimSpace(name) == "" {
		return nil
	}
	if groups[name] == nil {
		groups[name] = &groupAccumulator{sessions: map[string]struct{}{}}
	}
	return groups[name]
}

func addSession(groups map[string]*groupAccumulator, name, session string) {
	if group := accumulator(groups, name); group != nil {
		group.sessions[session] = struct{}{}
	}
}

func addTool(groups map[string]*groupAccumulator, name string, failed bool) {
	if group := accumulator(groups, name); group != nil {
		group.tools++
		if failed {
			group.failures++
		}
	}
}

func buildGroups(counts map[string]*groupAccumulator, usage []tokens.Group, normalize func(string) string) []Group {
	byName := map[string]Group{}
	for name, count := range counts {
		byName[name] = Group{Name: name, Sessions: len(count.sessions), ToolEvents: count.tools, ToolFailures: count.failures, ToolFailureRate: ratio(int64(count.failures), int64(count.tools))}
	}
	for _, tokenGroup := range usage {
		name := normalize(tokenGroup.Key)
		if name == "" {
			continue
		}
		group := byName[name]
		group.Name = name
		group.Tokens += tokenGroup.Usage.TotalTokens()
		group.EffectiveSpendUSD += tokenGroup.Usage.EffectiveCostUSD
		byName[name] = group
	}
	groups := make([]Group, 0, len(byName))
	for _, group := range byName {
		groups = append(groups, group)
	}
	sort.Slice(groups, func(i, j int) bool {
		if groups[i].Sessions != groups[j].Sessions {
			return groups[i].Sessions > groups[j].Sessions
		}
		return groups[i].Name < groups[j].Name
	})
	return groups
}

func tokenTotals(usage tokens.Usage) TokenTotals {
	estimated := usage.EffectiveCostUSD - usage.CostUSD
	if estimated < 0 {
		estimated = 0
	}
	share := 0.0
	if usage.EffectiveCostUSD > 0 {
		share = estimated / usage.EffectiveCostUSD
	}
	return TokenTotals{
		InputTokens: usage.InputTokens, OutputTokens: usage.OutputTokens,
		CacheReadInputTokens: usage.CacheReadInputTokens, CacheCreationInputTokens: usage.CacheCreationInputTokens,
		TotalTokens: usage.TotalTokens(), EffectiveSpendUSD: usage.EffectiveCostUSD,
		EstimatedSpendUSD: estimated, EstimatedSpendShare: share,
		UnpricedEvents: usage.UnpricedEvents, UnpricedTokens: usage.UnpricedTokens,
	}
}

func ratio(numerator, denominator int64) *float64 {
	if denominator == 0 {
		return nil
	}
	value := float64(numerator) / float64(denominator)
	return &value
}

func compare(current, previous Summary) Comparison {
	return Comparison{
		Sessions:              current.Sessions - previous.Sessions,
		EffectiveSpendPct:     percentChange(current.Tokens.EffectiveSpendUSD, previous.Tokens.EffectiveSpendUSD),
		TokensPct:             percentChange(float64(current.Tokens.TotalTokens), float64(previous.Tokens.TotalTokens)),
		CacheHitRatePoints:    pointChange(current.CacheHitRate, previous.CacheHitRate),
		ToolFailureRatePoints: pointChange(current.ToolFailureRate, previous.ToolFailureRate),
		CommitsLinked:         current.CommitsLinked - previous.CommitsLinked,
		ApprovalsRequested:    current.ApprovalsRequested - previous.ApprovalsRequested,
		ApprovalsDenied:       current.ApprovalsDenied - previous.ApprovalsDenied,
	}
}

func percentChange(current, previous float64) *float64 {
	if previous == 0 {
		return nil
	}
	value := (current - previous) / previous * 100
	return &value
}

func pointChange(current, previous *float64) *float64 {
	if current == nil || previous == nil {
		return nil
	}
	value := (*current - *previous) * 100
	return &value
}
