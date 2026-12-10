package cmd

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/writer"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/gitlink"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/pricing"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/tokens"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

type gitUsageLog struct {
	events   map[string][]schema.Event
	contexts map[string][]schema.Event
	// pricer prices usage the runtime did not report a cost for, from the catalog and the local
	// overrides file, as beacon token-usage does. Nil uses the catalog alone.
	pricer *pricing.Pricer
}

// Keep one maximum attribution window before the requested span so cumulative token counters can
// be differenced against an earlier sample without retaining unrelated sessions or future events.
const gitUsageSeedMargin = gitlink.DefaultMaxLookback

var readGitUsage = readGitUsageLog

// readGitUsageLog reads the linked sessions' events between since (less the seed margin) and
// until. Like ReadEvidence it walks the local view newest-first and stops at the first file last
// written before that span, so a commit's scan costs what recent activity costs, not the whole
// retained history; a line that does not name one of the sessions is skipped without decoding.
func readGitUsageLog(ctx context.Context, path string, links []gitlink.Link, since, until time.Time) (gitUsageLog, error) {
	wanted := make(map[string]bool, len(links))
	var needles [][]byte
	for _, link := range links {
		wanted[usageLinkKey(link.Harness, link.SessionID)] = true
		if id := strings.TrimSpace(link.SessionID); id != "" {
			needles = append(needles, []byte(id))
		}
	}
	floor := since.Add(-gitUsageSeedMargin)
	var newestFirst [][]schema.Event
	for _, file := range writer.LocalViewLogPaths(path) {
		info, err := os.Stat(file)
		if err != nil {
			continue
		}
		if info.ModTime().Before(floor) {
			break
		}
		events, err := readGitUsageFile(ctx, file, wanted, needles, floor, until)
		if err != nil {
			return gitUsageLog{}, err
		}
		newestFirst = append(newestFirst, events)
	}
	// The aggregator differences cumulative counters in append order: oldest file first.
	var events, contexts []schema.Event
	for i := len(newestFirst) - 1; i >= 0; i-- {
		for _, event := range newestFirst[i] {
			if event.Event.Action == "session.context" {
				contexts = append(contexts, event)
			} else {
				events = append(events, event)
			}
		}
	}
	return newGitUsageLog(events, contexts), nil
}

func readGitUsageFile(ctx context.Context, path string, wanted map[string]bool, needles [][]byte, floor, until time.Time) ([]schema.Event, error) {
	file, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	defer file.Close()
	reader := bufio.NewReaderSize(file, 64*1024)
	var events []schema.Event
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		line, readErr := reader.ReadBytes('\n')
		if len(line) > 0 && containsAny(line, needles) {
			var event schema.Event
			if json.Unmarshal(line, &event) == nil && event.Session != nil &&
				wanted[usageLinkKey(event.Harness.Name, event.Session.ID)] {
				if at, err := asymptoteobserve.ParseTimestamp(event.Timestamp); err == nil && !at.Before(floor) && !at.After(until) {
					events = append(events, event)
				}
			}
		}
		if readErr == io.EOF {
			return events, nil
		}
		if readErr != nil {
			return nil, readErr
		}
	}
}

func containsAny(line []byte, needles [][]byte) bool {
	for _, needle := range needles {
		if bytes.Contains(line, needle) {
			return true
		}
	}
	return false
}

// gitUsagePricer is beacon token-usage's pricer: the catalog with the local overrides file. An
// invalid file is reported and the catalog prices alone, because usage is best-effort here.
func gitUsagePricer(warn io.Writer) *pricing.Pricer {
	pricer, err := pricing.LoadPricer(pricing.Default(), pricing.DefaultOverridesPath(true), false)
	if err != nil && warn != nil {
		fmt.Fprintf(warn, "warning: pricing overrides ignored: %v\n", err)
	}
	return pricer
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

// usageForLink totals one session's usage inside its cost window for a commit
// (gitlink.CostWindow), which splits a session's spend between its own linked commits so no token
// is counted for two. The number is still approximate attribution: the link itself is inferred
// from file overlap. Nothing priced leaves CostUSD nil rather than a false $0.
func (l gitUsageLog) usageForLink(link gitlink.Link, since, until time.Time) gitlink.AttributionUsage {
	key := usageLinkKey(link.Harness, link.SessionID)
	events := l.events[key]
	contexts := l.contexts[key]
	report := tokens.AggregateScopedWithContexts(events, contexts, "", tokens.Options{
		SessionID: link.SessionID,
		Since:     since,
		Until:     until,
		Pricer:    l.pricer,
	})
	if report.EventsWithUsage == 0 {
		return gitlink.AttributionUsage{}
	}
	usage := gitlink.AttributionUsage{
		CostSource:     report.Totals.CostSource,
		Tokens:         ptr(report.Totals.TotalTokens()),
		UnpricedTokens: report.Totals.UnpricedTokens,
		HasUsage:       true,
	}
	if report.Totals.CostSource != "" {
		usage.CostUSD = ptr(report.Totals.EffectiveCostUSD)
	}
	return usage
}

func usageLinkKey(harness, session string) string {
	return strings.ToLower(asymptoteobserve.NormalizeHarnessName(strings.TrimSpace(harness))) + "\x00" + strings.ToLower(strings.TrimSpace(session))
}

func addAttributionUsage(total *gitlink.AttributionUsage, usage gitlink.AttributionUsage) {
	if !usage.HasUsage {
		return
	}
	hadCost := total.CostUSD != nil
	total.HasUsage = true
	if total.Tokens == nil {
		total.Tokens = ptr(int64(0))
	}
	*total.Tokens += *usage.Tokens
	total.UnpricedTokens += usage.UnpricedTokens
	if usage.CostUSD == nil {
		return
	}
	if total.CostUSD == nil {
		total.CostUSD = ptr(0.0)
	}
	*total.CostUSD += *usage.CostUSD
	switch {
	case !hadCost:
		total.CostSource = usage.CostSource
	case total.CostSource != usage.CostSource:
		total.CostSource = tokens.CostSourceMixed
	}
}

// candidateLinks is every candidate's link, already linked ones included, so each candidate's
// usage is read rather than shown as none.
func candidateLinks(result gitlink.Result) []gitlink.Link {
	links := make([]gitlink.Link, 0, len(result.Candidates))
	for _, candidate := range result.Candidates {
		links = append(links, candidate.Link)
	}
	return links
}

// gitResultUsageSpan is the span whose usage a commit's links can be attributed: one maximum
// window back from its author time (gitlink.CostWindow narrows each link's).
func gitResultUsageSpan(commit gitlink.Commit) (time.Time, time.Time) {
	return commit.AuthorTime.Add(-gitlink.DefaultMaxLookback), commit.AuthorTime
}

func addResultUsage(result *gitlink.Result, usageLog gitUsageLog, sessions gitlink.SessionLinks) {
	for i := range result.Candidates {
		candidate := &result.Candidates[i]
		since, until := gitlink.CostWindow(result.Commit.AuthorTime, candidate.Link, sessions, 0)
		candidate.AttributionUsage = usageLog.usageForLink(candidate.Link, since, until)
		if containsLink(result.Added, candidate.Link) {
			addAttributionUsage(&result.AttributionUsage, candidate.AttributionUsage)
		}
	}
}

func addLinkedCommitUsage(commits []gitlink.LinkedCommit, usageLog gitUsageLog, sessions gitlink.SessionLinks) {
	for i := range commits {
		for _, link := range commits[i].Links {
			since, until := gitlink.CostWindow(commits[i].AuthorTime, link, sessions, 0)
			addAttributionUsage(&commits[i].AttributionUsage, usageLog.usageForLink(link, since, until))
		}
	}
}

func linkedCommitUsageScope(commits []gitlink.LinkedCommit) ([]gitlink.Link, time.Time, time.Time) {
	seen := map[string]bool{}
	var links []gitlink.Link
	var earliest, latest time.Time
	for _, linked := range commits {
		if earliest.IsZero() || linked.AuthorTime.Before(earliest) {
			earliest = linked.AuthorTime
		}
		if linked.AuthorTime.After(latest) {
			latest = linked.AuthorTime
		}
		for _, link := range linked.Links {
			if !seen[link.Key()] {
				seen[link.Key()] = true
				links = append(links, link)
			}
		}
	}
	return links, earliest.Add(-gitlink.DefaultMaxLookback), latest
}

func formatGitUsage(usage gitlink.AttributionUsage) string {
	if !usage.HasUsage {
		return "—"
	}
	tokensText := fmt.Sprintf("(%s tok)", formatGitTokens(*usage.Tokens))
	if usage.UnpricedTokens > 0 {
		tokensText = fmt.Sprintf("(%s tok, %s unpriced)", formatGitTokens(*usage.Tokens), formatGitTokens(usage.UnpricedTokens))
	}
	if usage.CostUSD == nil {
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
