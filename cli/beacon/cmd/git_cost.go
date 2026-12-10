package cmd

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/dashboard"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/gitlink"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/tokens"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

type gitUsageLog struct {
	events   map[string][]schema.Event
	contexts map[string][]schema.Event
}

// Keep one maximum attribution window before the requested span so cumulative token counters can
// be differenced against an earlier sample without retaining unrelated sessions or future events.
const gitUsageSeedMargin = gitlink.DefaultMaxLookback

var readGitUsage = readGitUsageLog

func readGitUsageLog(ctx context.Context, path string, links []gitlink.Link, since, until time.Time) (gitUsageLog, error) {
	wanted := make(map[string]bool, len(links))
	for _, link := range links {
		wanted[usageLinkKey(link.Harness, link.SessionID)] = true
	}
	var events, contexts []schema.Event
	err := dashboard.StreamEventsContext(ctx, path, func(event schema.Event) error {
		if event.Session == nil || !wanted[usageLinkKey(event.Harness.Name, event.Session.ID)] {
			return nil
		}
		at, err := asymptoteobserve.ParseTimestamp(event.Timestamp)
		if err != nil || at.Before(since.Add(-gitUsageSeedMargin)) || at.After(until) {
			return nil
		}
		if event.Event.Action == "session.context" {
			contexts = append(contexts, event)
		} else {
			events = append(events, event)
		}
		return nil
	})
	if err != nil {
		return gitUsageLog{}, err
	}
	return newGitUsageLog(events, contexts), nil
}

func newGitUsageLog(events, contexts []schema.Event) gitUsageLog {
	index := func(source []schema.Event) map[string][]schema.Event {
		out := map[string][]schema.Event{}
		for _, event := range source {
			if event.Session == nil || strings.TrimSpace(event.Session.ID) == "" {
				continue
			}
			key := usageLinkKey(event.Harness.Name, event.Session.ID)
			out[key] = append(out[key], event)
		}
		return out
	}
	return gitUsageLog{events: index(events), contexts: index(contexts)}
}

// usageForLink applies the commit's same heuristic attribution window to spend. A session that
// spans commits is split at those windows, so one token contribution cannot be counted for both.
// The number is still approximate attribution: the link itself is inferred from file overlap.
func (l gitUsageLog) usageForLink(link gitlink.Link, since, until time.Time) gitlink.AttributionUsage {
	key := usageLinkKey(link.Harness, link.SessionID)
	events := l.events[key]
	contexts := l.contexts[key]
	report := tokens.AggregateScopedWithContexts(events, contexts, "", tokens.Options{
		SessionID: link.SessionID,
		Since:     since,
		Until:     until,
	})
	if report.EventsWithUsage == 0 {
		return gitlink.AttributionUsage{}
	}
	return gitlink.AttributionUsage{
		CostUSD:    ptr(report.Totals.EffectiveCostUSD),
		CostSource: report.Totals.CostSource,
		Tokens:     ptr(report.Totals.TotalTokens()),
		HasUsage:   true,
	}
}

func usageLinkKey(harness, session string) string {
	return strings.ToLower(asymptoteobserve.NormalizeHarnessName(strings.TrimSpace(harness))) + "\x00" + strings.ToLower(strings.TrimSpace(session))
}

func addAttributionUsage(total *gitlink.AttributionUsage, usage gitlink.AttributionUsage) {
	if !usage.HasUsage {
		return
	}
	hadUsage := total.HasUsage
	total.HasUsage = true
	if total.CostUSD == nil {
		total.CostUSD = ptr(0.0)
	}
	if total.Tokens == nil {
		total.Tokens = ptr(int64(0))
	}
	*total.CostUSD += *usage.CostUSD
	*total.Tokens += *usage.Tokens
	if usage.CostSource == "" {
		return
	}
	if !hadUsage || total.CostSource == "" {
		total.CostSource = usage.CostSource
		return
	}
	if total.CostSource != usage.CostSource {
		total.CostSource = tokens.CostSourceMixed
	}
}

func addResultUsage(result *gitlink.Result, usageLog gitUsageLog) {
	since, until := result.CostSince, result.CostUntil
	if since.IsZero() || until.IsZero() {
		since, until = gitlink.CostWindow(result.Commit, 0)
	}
	for i := range result.Candidates {
		candidate := &result.Candidates[i]
		candidate.AttributionUsage = usageLog.usageForLink(candidate.Link, since, until)
		if containsLink(result.Added, candidate.Link) {
			addAttributionUsage(&result.AttributionUsage, candidate.AttributionUsage)
		}
	}
}

func addLinkedCommitUsage(ctx context.Context, repo gitlink.Repo, commits []gitlink.LinkedCommit, usageLog gitUsageLog) error {
	for i := range commits {
		commit, err := gitlink.ResolveCommit(ctx, repo.Git, commits[i].SHA)
		if err != nil {
			return err
		}
		since, until := gitlink.CostWindow(commit, 0)
		for _, link := range commits[i].Links {
			addAttributionUsage(&commits[i].AttributionUsage, usageLog.usageForLink(link, since, until))
		}
	}
	return nil
}

func linkedCommitUsageScope(ctx context.Context, repo gitlink.Repo, commits []gitlink.LinkedCommit) ([]gitlink.Link, time.Time, time.Time) {
	seen := map[string]bool{}
	var links []gitlink.Link
	var earliest, latest time.Time
	for _, linked := range commits {
		commit, err := gitlink.ResolveCommit(ctx, repo.Git, linked.SHA)
		if err == nil {
			since, until := gitlink.CostWindow(commit, 0)
			if earliest.IsZero() || since.Before(earliest) {
				earliest = since
			}
			if until.After(latest) {
				latest = until
			}
		}
		for _, link := range linked.Links {
			if !seen[link.Key()] {
				seen[link.Key()] = true
				links = append(links, link)
			}
		}
	}
	return links, earliest, latest
}

func formatGitUsage(usage gitlink.AttributionUsage) string {
	if !usage.HasUsage {
		return "—"
	}
	tokensText := fmt.Sprintf("(%s tok)", formatGitTokens(*usage.Tokens))
	if usage.CostSource == "" {
		return "— " + tokensText
	}
	prefix := ""
	if usage.CostSource != tokens.CostSourceReported {
		prefix = "≈"
	}
	return fmt.Sprintf("%s$%.2f  %s", prefix, *usage.CostUSD, tokensText)
}

func ptr[T any](value T) *T { return &value }

func formatGitTokens(value int64) string {
	format := func(v float64, suffix string) string {
		text := strconv.FormatFloat(v, 'f', 1, 64)
		text = strings.TrimSuffix(text, ".0")
		return text + suffix
	}
	switch {
	case value >= 1_000_000:
		return format(float64(value)/1_000_000, "m")
	case value >= 1_000:
		return format(float64(value)/1_000, "k")
	default:
		return strconv.FormatInt(value, 10)
	}
}
