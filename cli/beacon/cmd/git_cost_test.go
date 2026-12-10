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
	first := gitlink.Commit{
		CommitTime: time.Date(2026, 6, 11, 10, 0, 0, 0, time.UTC),
		ParentTime: time.Date(2026, 6, 11, 8, 0, 0, 0, time.UTC),
	}
	second := gitlink.Commit{
		CommitTime: time.Date(2026, 6, 11, 11, 0, 0, 0, time.UTC),
		ParentTime: first.CommitTime,
	}
	firstSince, firstUntil := gitlink.CostWindow(first, 0)
	secondSince, secondUntil := gitlink.CostWindow(second, 0)
	link := gitlink.Link{Harness: "claude_code", SessionID: "s1"}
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
		Since: time.Date(2026, 6, 11, 9, 0, 0, 0, time.UTC),
		Until: time.Date(2026, 6, 11, 11, 0, 0, 0, time.UTC),
		Candidates: []gitlink.Candidate{
			{Link: gitlink.Link{Harness: "claude_code", SessionID: "s1"}},
			{Link: gitlink.Link{Harness: "codex", SessionID: "s2"}},
		},
		Added: []gitlink.Link{
			{Harness: "claude_code", SessionID: "s1"},
			{Harness: "codex", SessionID: "s2"},
		},
	}
	addResultUsage(&result, log)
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
	addResultUsage(&result, newGitUsageLog(nil, nil))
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
