package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/gitlink"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/pricing"
)

func gitUsageEvent(ts, harness, session string, input int64, cost *float64) schema.Event {
	event := schema.NewEvent(schema.NewEventOptions{
		Action:  "token.usage",
		Harness: schema.HarnessInfo{Name: harness},
	})
	event.Timestamp = ts
	event.Session = &schema.SessionInfo{ID: session}
	event.Model = "claude-sonnet-4-5"
	event.GenAI = &schema.GenAIInfo{Usage: &schema.GenAIUsageInfo{InputTokens: &input, CostUSD: cost}}
	return event
}

func TestGitUsageSplitsSessionAcrossCommitWindows(t *testing.T) {
	cost1, cost2 := 0.25, 0.75
	log := newGitUsageLog([]schema.Event{
		gitUsageEvent("2026-06-11T09:30:00Z", "claude_code", "s1", 100, &cost1),
		gitUsageEvent("2026-06-11T10:30:00Z", "claude_code", "s1", 300, &cost2),
	}, nil)
	first := time.Date(2026, 6, 11, 10, 0, 0, 0, time.UTC)
	second := time.Date(2026, 6, 11, 11, 0, 0, 0, time.UTC)
	link := gitlink.Link{Harness: "claude_code", SessionID: "s1"}
	sessions := gitlink.SessionLinks{link.Key(): {first, second}}
	firstSince, firstUntil := gitlink.CostWindow(first, link, sessions, 0)
	secondSince, secondUntil := gitlink.CostWindow(second, link, sessions, 0)
	gotFirst := log.usageForLink(link, firstSince, firstUntil)
	gotSecond := log.usageForLink(link, secondSince, secondUntil)
	if gotFirst.Tokens == nil || *gotFirst.Tokens != 100 || gotFirst.CostUSD == nil || *gotFirst.CostUSD != cost1 || gotFirst.CostSource != "reported" {
		t.Fatalf("first window = %+v", gotFirst)
	}
	if gotSecond.Tokens == nil || *gotSecond.Tokens != 300 || gotSecond.CostUSD == nil || *gotSecond.CostUSD != cost2 || gotSecond.CostSource != "reported" {
		t.Fatalf("second window = tokens %d cost %v source %q", *gotSecond.Tokens, *gotSecond.CostUSD, gotSecond.CostSource)
	}
	if *gotFirst.Tokens+*gotSecond.Tokens != 400 {
		t.Fatalf("tokens counted across two commits = %d, want 400 exactly once", *gotFirst.Tokens+*gotSecond.Tokens)
	}
}

func TestReadGitUsageLogHonorsCancellation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "runtime.jsonl")
	if err := os.WriteFile(path, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := readGitUsageLog(ctx, path, []gitlink.Link{{Harness: "codex", SessionID: "s1"}}, time.Time{}, time.Now())
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("read error = %v, want context.Canceled", err)
	}
}

func TestGitResultUsageSumsLinkedSessions(t *testing.T) {
	cost1, cost2 := 0.25, 0.75
	log := newGitUsageLog([]schema.Event{
		gitUsageEvent("2026-06-11T10:00:00Z", "claude_code", "s1", 100, &cost1),
		gitUsageEvent("2026-06-11T10:01:00Z", "codex", "s2", 300, &cost2),
	}, nil)
	result := gitlink.Result{
		Commit: gitlink.Commit{AuthorTime: time.Date(2026, 6, 11, 11, 0, 0, 0, time.UTC)},
		Since:  time.Date(2026, 6, 11, 9, 0, 0, 0, time.UTC),
		Until:  time.Date(2026, 6, 11, 11, 0, 0, 0, time.UTC),
		Candidates: []gitlink.Candidate{
			{Link: gitlink.Link{Harness: "claude_code", SessionID: "s1"}},
			{Link: gitlink.Link{Harness: "codex", SessionID: "s2"}},
		},
		Added: []gitlink.Link{
			{Harness: "claude_code", SessionID: "s1"},
			{Harness: "codex", SessionID: "s2"},
		},
	}
	addResultUsage(&result, log, nil)
	if !result.HasUsage || result.Tokens == nil || *result.Tokens != 400 || result.CostUSD == nil || *result.CostUSD != 1 || result.CostSource != "reported" {
		t.Fatalf("result usage = %+v", result.AttributionUsage)
	}
	if *result.Candidates[0].Tokens != 100 || *result.Candidates[1].Tokens != 300 {
		t.Fatalf("candidate usage = %+v", result.Candidates)
	}
}

func TestFormatGitUsageDistinguishesMissingAndEstimated(t *testing.T) {
	if got := formatGitUsage(gitlink.AttributionUsage{}); got != "—" {
		t.Fatalf("missing usage = %q, want em dash", got)
	}
	if got := formatGitUsage(gitlink.AttributionUsage{HasUsage: true, CostUSD: ptr(0.381), CostSource: "estimated", Tokens: ptr(int64(61_000))}); got != "≈$0.38  (61k tok)" {
		t.Fatalf("estimated usage = %q", got)
	}
	if got := formatGitUsage(gitlink.AttributionUsage{HasUsage: true, CostUSD: ptr(2.14), CostSource: "reported", Tokens: ptr(int64(412_000))}); got != "$2.14  (412k tok)" {
		t.Fatalf("reported usage = %q", got)
	}
}

func TestGitUsageJSONDistinguishesMissingAndZero(t *testing.T) {
	missing := gitlink.Link{Harness: "codex", SessionID: "missing"}
	result := gitlink.Result{
		Since: time.Date(2026, 6, 11, 9, 0, 0, 0, time.UTC),
		Until: time.Date(2026, 6, 11, 11, 0, 0, 0, time.UTC),
		Candidates: []gitlink.Candidate{
			{Link: missing},
		},
	}
	addResultUsage(&result, newGitUsageLog(nil, nil), nil)
	zeroCost, zeroTokens := 0.0, int64(0)
	result.Candidates = append(result.Candidates, gitlink.Candidate{
		AttributionUsage: gitlink.AttributionUsage{
			CostUSD: &zeroCost, Tokens: &zeroTokens, CostSource: "reported", HasUsage: true,
		},
	})
	data, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(data, []byte(`"cost_usd":null`)) || !bytes.Contains(data, []byte(`"tokens":null`)) {
		t.Fatalf("missing usage is not visible: %s", data)
	}
	if !bytes.Contains(data, []byte(`"cost_usd":0`)) || !bytes.Contains(data, []byte(`"tokens":0`)) {
		t.Fatalf("real zero usage is not visible: %s", data)
	}
}

// Usage whose model has no price shows no cost rather than $0, and a partly priced total says how
// much of it was not priced.
func TestGitUsageNeverShowsUnpricedTokensAsFree(t *testing.T) {
	unknown := gitUsageEvent("2026-06-11T10:00:00Z", "claude_code", "s1", 100, nil)
	unknown.Model = "an-internal-model"
	link := gitlink.Link{Harness: "claude_code", SessionID: "s1"}
	since, until := time.Date(2026, 6, 11, 9, 0, 0, 0, time.UTC), time.Date(2026, 6, 11, 11, 0, 0, 0, time.UTC)
	usage := newGitUsageLog([]schema.Event{unknown}, nil).usageForLink(link, since, until)
	if !usage.HasUsage || usage.CostUSD != nil || usage.UnpricedTokens != 100 {
		t.Fatalf("unpriced usage = %+v, want no cost and 100 unpriced tokens", usage)
	}
	if got := formatGitUsage(usage); got != "— (100 tok, 100 unpriced)" {
		t.Fatalf("unpriced usage = %q", got)
	}
	data, _ := json.Marshal(gitlink.LinkedCommit{AttributionUsage: usage})
	if !bytes.Contains(data, []byte(`"cost_usd":null`)) || !bytes.Contains(data, []byte(`"unpriced_tokens":100`)) {
		t.Fatalf("unpriced usage JSON = %s", data)
	}

	// A commit summing a priced and an unpriced session keeps the priced cost and says the rest
	// was not priced.
	var total gitlink.AttributionUsage
	cost := 0.5
	priced := newGitUsageLog([]schema.Event{gitUsageEvent("2026-06-11T10:00:00Z", "codex", "s2", 300, &cost)}, nil).
		usageForLink(gitlink.Link{Harness: "codex", SessionID: "s2"}, since, until)
	addAttributionUsage(&total, usage)
	addAttributionUsage(&total, priced)
	if total.CostUSD == nil || *total.CostUSD != 0.5 || *total.Tokens != 400 || total.UnpricedTokens != 100 || total.CostSource != "reported" {
		t.Fatalf("total = %+v", total)
	}
	if got := formatGitUsage(total); got != "$0.50  (400 tok, 100 unpriced)" {
		t.Fatalf("partly priced total = %q", got)
	}
}

// Usage the runtime did not price is estimated with the local overrides file too, as beacon
// token-usage does, so a model only the overrides know is priced the same in both.
func TestGitUsagePricesWithOverrides(t *testing.T) {
	file := filepath.Join(t.TempDir(), "overrides.json")
	if err := os.WriteFile(file, []byte(`{"schema":"beacon.pricing.overrides/v1","models":{"an-internal-model":{"input_usd_per_mtok":2,"output_usd_per_mtok":3}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	pricer, err := pricing.LoadPricer(pricing.Default(), file, true)
	if err != nil {
		t.Fatal(err)
	}
	event := gitUsageEvent("2026-06-11T10:00:00Z", "claude_code", "s1", 1_000_000, nil)
	event.Model = "an-internal-model"
	log := newGitUsageLog([]schema.Event{event}, nil)
	log.pricer = pricer
	usage := log.usageForLink(gitlink.Link{Harness: "claude_code", SessionID: "s1"},
		time.Date(2026, 6, 11, 9, 0, 0, 0, time.UTC), time.Date(2026, 6, 11, 11, 0, 0, 0, time.UTC))
	if usage.CostUSD == nil || *usage.CostUSD != 2 || usage.CostSource != "estimated" || usage.UnpricedTokens != 0 {
		t.Fatalf("usage = %+v, want $2 estimated from the overrides", usage)
	}
}

// A candidate the note already named gets its own usage too; only the links this run added make
// up the commit's "new links cost" total.
func TestGitResultUsageCoversAlreadyLinkedCandidates(t *testing.T) {
	cost1, cost2 := 0.25, 0.75
	log := newGitUsageLog([]schema.Event{
		gitUsageEvent("2026-06-11T10:00:00Z", "claude_code", "s1", 100, &cost1),
		gitUsageEvent("2026-06-11T10:01:00Z", "codex", "s2", 300, &cost2),
	}, nil)
	added := gitlink.Link{Harness: "codex", SessionID: "s2"}
	result := gitlink.Result{
		Commit: gitlink.Commit{AuthorTime: time.Date(2026, 6, 11, 11, 0, 0, 0, time.UTC)},
		Candidates: []gitlink.Candidate{
			{Link: gitlink.Link{Harness: "claude_code", SessionID: "s1"}, AlreadyLinked: true},
			{Link: added},
		},
		Added: []gitlink.Link{added},
	}
	if links := candidateLinks(result); len(links) != 2 {
		t.Fatalf("usage is read for %v, want every candidate", links)
	}
	addResultUsage(&result, log, nil)
	if c := result.Candidates[0]; !c.HasUsage || c.Tokens == nil || *c.Tokens != 100 {
		t.Fatalf("already linked candidate usage = %+v", c.AttributionUsage)
	}
	if result.Tokens == nil || *result.Tokens != 300 {
		t.Fatalf("new links total = %+v, want only the added session", result.AttributionUsage)
	}
}

// The usage scan reads the local view newest-first and stops at the first file last written
// before the window, and hands the aggregator events oldest-first.
func TestReadGitUsageLogSkipsOldArchivesAndKeepsAppendOrder(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "runtime.jsonl")
	cost := 0.1
	write := func(file string, mtime time.Time, events ...schema.Event) {
		t.Helper()
		var buf bytes.Buffer
		for _, event := range events {
			line, err := json.Marshal(event)
			if err != nil {
				t.Fatal(err)
			}
			buf.Write(append(line, '\n'))
		}
		if err := os.WriteFile(file, buf.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(file, mtime, mtime); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Date(2026, 6, 11, 12, 0, 0, 0, time.UTC)
	// .2 was last written two days before the window: never read, though it names the session.
	write(path+".2", now.Add(-72*time.Hour), gitUsageEvent("2026-06-08T12:00:00Z", "claude_code", "s1", 999, &cost))
	write(path+".1", now.Add(-time.Hour), gitUsageEvent("2026-06-11T10:00:00Z", "claude_code", "s1", 100, &cost))
	write(path, now, gitUsageEvent("2026-06-11T11:00:00Z", "claude_code", "s1", 200, &cost),
		gitUsageEvent("2026-06-11T11:00:00Z", "codex", "other", 7, &cost))
	log, err := readGitUsageLog(context.Background(), path, []gitlink.Link{{Harness: "claude_code", SessionID: "s1"}},
		now.Add(-2*time.Hour), now)
	if err != nil {
		t.Fatal(err)
	}
	events := log.events[usageLinkKey("claude_code", "s1")]
	if len(events) != 2 || events[0].Timestamp != "2026-06-11T10:00:00Z" || events[1].Timestamp != "2026-06-11T11:00:00Z" {
		t.Fatalf("events = %v, want the two recent ones oldest first", events)
	}
	if len(log.events) != 1 {
		t.Fatalf("read sessions %v, want only the linked one", log.events)
	}
}
