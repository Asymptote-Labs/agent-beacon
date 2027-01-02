package cmd

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/learning"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

func TestMemoryCandidatesFromFailuresGroupsByRepositoryAndIsIdempotent(t *testing.T) {
	repoA := filepath.Join(t.TempDir(), "repository-a")
	repoB := filepath.Join(t.TempDir(), "repository-b")
	for _, path := range []string{repoA, repoB} {
		if err := os.MkdirAll(path, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	var events []asymptoteobserve.Event
	for i, session := range []string{"one", "two", "three"} {
		day := "10"
		if i == 2 {
			day = "11"
		}
		events = append(events,
			memoryRecurringEvent(repoA, session, "2026-12-"+day+"T10:00:00Z", "fail-a-"+session, 1, "FAIL "+filepath.Join(repoA, "store_test.go")+":42"),
			memoryRecurringEvent(repoA, session, "2026-12-"+day+"T10:01:00Z", "pass-a-"+session, 0, "ok"),
		)
	}
	// The same normalized failure in another repository must not join repository A.
	events = append(events,
		memoryRecurringEvent(repoB, "other", "2026-12-11T12:00:00Z", "fail-b", 1, "FAIL "+filepath.Join(repoB, "store_test.go")+":99"),
		memoryRecurringEvent(repoB, "other", "2026-12-11T12:01:00Z", "pass-b", 0, "ok"),
	)
	logPath := memoryRecurringFixture(t, events)
	result := runMemoryRecurringJSON(t, logPath, "")
	if len(result.Candidates) != 1 || result.Candidates[0].Project.Path != filepath.Clean(repoA) {
		t.Fatalf("result = %#v", result)
	}
	candidate := result.Candidates[0]
	if candidate.Source != learning.RecurringFailureSource || candidate.SessionCount != 3 || len(candidate.Evidence) != 3 {
		t.Fatalf("candidate = %#v", candidate)
	}

	repeated := runMemoryRecurringJSON(t, logPath, "")
	if len(repeated.Candidates) != 1 || repeated.Candidates[0].ID != candidate.ID || len(repeated.Candidates[0].Evidence) != 3 {
		t.Fatalf("rerun changed the stored snapshot: %#v", repeated)
	}
	stored, err := learning.Open(learning.PathForRuntimeLog(logPath)).ListCandidates(learning.Query{ProjectPath: repoA})
	if err != nil || len(stored) != 1 {
		t.Fatalf("stored candidates = %#v, err=%v", stored, err)
	}
}

func TestMemoryCandidatesFromFailuresMergesCaptureCopiesBeforeProjectGrouping(t *testing.T) {
	repoA := filepath.Join(t.TempDir(), "repository-a")
	repoB := filepath.Join(t.TempDir(), "repository-b")
	for _, path := range []string{repoA, repoB} {
		if err := os.MkdirAll(path, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	var events []asymptoteobserve.Event
	for i, session := range []string{"one", "two", "three"} {
		day := "10"
		if i == 2 {
			day = "11"
		}
		for _, step := range []struct {
			name   string
			minute string
			exit   int
			output string
		}{
			{name: "fail", minute: "00", exit: 1, output: "FAIL package"},
			{name: "pass", minute: "01", exit: 0, output: "ok"},
		} {
			primary := memoryRecurringEvent(repoA, session, "2026-12-"+day+"T10:"+step.minute+":00Z", step.name+"-a-"+session, step.exit, step.output)
			primary.Harness.CollectionMethod = asymptoteobserve.CollectionMethodHook
			primary.GenAI = memoryRecurringCall(step.name + "-call-" + session)
			copy := memoryRecurringEvent(repoB, session, primary.Timestamp, step.name+"-b-"+session, step.exit, step.output)
			copy.Harness.Name = "codex_desktop"
			copy.Harness.CollectionMethod = asymptoteobserve.CollectionMethodPoll
			copy.GenAI = memoryRecurringCall(step.name + "-call-" + session)
			events = append(events, primary, copy)
		}
	}
	result := runMemoryRecurringJSON(t, memoryRecurringFixture(t, events), "")
	if len(result.Candidates) != 1 || result.Failures != 3 || result.Resolved != 3 || result.Scanned != 6 {
		t.Fatalf("capture copies split before project grouping: %#v", result)
	}
}

func TestMemoryCandidatesFromFailuresKeepsSessionInFirstProject(t *testing.T) {
	repo := filepath.Join(t.TempDir(), "repository")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	var events []asymptoteobserve.Event
	for i, session := range []string{"one", "two", "three"} {
		day := "10"
		if i == 2 {
			day = "11"
		}
		failure := memoryRecurringEvent(repo, session, "2026-12-"+day+"T10:00:00Z", "fail-"+session, 1, "FAIL package")
		success := memoryRecurringEvent("https://github.com/o/r", session, "2026-12-"+day+"T10:01:00Z", "pass-"+session, 0, "ok")
		events = append(events, failure, success)
	}
	result := runMemoryRecurringJSON(t, memoryRecurringFixture(t, events), "")
	if len(result.Candidates) != 1 || result.Resolved != 3 || result.Candidates[0].Project.Path != filepath.Clean(repo) {
		t.Fatalf("one session was split across project spellings: %#v", result)
	}
}

func TestMemoryCandidatesFromFailuresSinceThresholdsAndJSON(t *testing.T) {
	repo := filepath.Join(t.TempDir(), "repository")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	events := []asymptoteobserve.Event{
		memoryRecurringEvent(repo, "old", "2026-12-09T10:00:00Z", "old-f", 1, "FAIL package"),
		memoryRecurringEvent(repo, "old", "2026-12-09T10:01:00Z", "old-p", 0, "ok"),
		memoryRecurringEvent(repo, "one", "2026-12-10T10:00:00Z", "one-f", 1, "FAIL package"),
		memoryRecurringEvent(repo, "one", "2026-12-10T10:01:00Z", "one-p", 0, "ok"),
		memoryRecurringEvent(repo, "two", "2026-12-11T10:00:00Z", "two-f", 1, "FAIL package"),
		memoryRecurringEvent(repo, "two", "2026-12-11T10:01:00Z", "two-p", 0, "ok"),
	}
	result := runMemoryRecurringJSON(t, memoryRecurringFixture(t, events), "2026-12-10T00:00:00Z", "2", "2")
	if len(result.Candidates) != 1 || result.Candidates[0].SessionCount != 2 || result.Candidates[0].DistinctDays != 2 || result.Scanned != 4 {
		t.Fatalf("result = %#v", result)
	}
}

func TestMemoryCandidatesFromFailuresValidatesFlagsAndArguments(t *testing.T) {
	logPath := memoryRecurringFixture(t, nil)
	resetMemoryOpts(t)
	memoryOpts.logPath = logPath
	memoryRecurringSince = "not-a-time"
	memoryRecurringMinSessions = 3
	memoryRecurringMinDays = 2
	t.Cleanup(resetMemoryRecurringGlobals)
	cmd := &cobra.Command{}
	cmd.SetOut(&bytes.Buffer{})
	if err := runMemoryCandidatesFromFailures(cmd, nil); err == nil || !strings.Contains(err.Error(), "since must be RFC3339") {
		t.Fatalf("invalid since error = %v", err)
	}
	memoryRecurringSince = ""
	memoryRecurringMinSessions = 0
	if err := runMemoryCandidatesFromFailures(cmd, nil); err == nil || !strings.Contains(err.Error(), "min-sessions") {
		t.Fatalf("invalid min-sessions error = %v", err)
	}
	memoryRecurringMinSessions = 3
	memoryRecurringMinDays = 0
	if err := runMemoryCandidatesFromFailures(cmd, nil); err == nil || !strings.Contains(err.Error(), "min-days") {
		t.Fatalf("invalid min-days error = %v", err)
	}
	if err := memoryCandidatesFromFailuresCmd.Args(memoryCandidatesFromFailuresCmd, []string{"extra"}); err == nil {
		t.Fatal("from-failures accepted a positional argument")
	}
}

func TestMemoryCandidatesFromFailuresSummaryCountsMergedPhases(t *testing.T) {
	repo := filepath.Join(t.TempDir(), "repository")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	logPath := memoryRecurringFixture(t, []asymptoteobserve.Event{
		memoryRecurringEvent(repo, "one", "2026-12-10T10:00:00Z", "fail", 1, "FAIL package"),
		memoryRecurringEvent(repo, "one", "2026-12-10T10:01:00Z", "pass", 0, "ok"),
	})
	resetMemoryOpts(t)
	memoryOpts.logPath = logPath
	memoryRecurringMinSessions = 1
	memoryRecurringMinDays = 1
	t.Cleanup(resetMemoryRecurringGlobals)
	var out bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&out)
	cmd.SetErr(&bytes.Buffer{})
	if err := runMemoryCandidatesFromFailures(cmd, nil); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); !strings.Contains(got, "across 2 merged phase(s)") || strings.Contains(got, "scanned event(s)") {
		t.Fatalf("summary = %q", got)
	}
}

func memoryRecurringFixture(t *testing.T, events []asymptoteobserve.Event) string {
	t.Helper()
	testenv.SetHome(t, t.TempDir())
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	var data bytes.Buffer
	encoder := json.NewEncoder(&data)
	for _, event := range events {
		if err := encoder.Encode(event); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(logPath, data.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return logPath
}

func memoryRecurringEvent(repo, session, timestamp, eventID string, exit int, output string) asymptoteobserve.Event {
	return asymptoteobserve.Event{
		Timestamp:  timestamp,
		Event:      asymptoteobserve.EventInfo{ID: eventID, Action: "command.executed"},
		Harness:    asymptoteobserve.HarnessInfo{Name: "codex"},
		Session:    &asymptoteobserve.SessionInfo{ID: session, WorkingDirectory: repo},
		Repository: repo,
		Command:    &asymptoteobserve.CommandInfo{Command: "go test ./...", ExitCode: &exit, Output: output},
	}
}

func memoryRecurringCall(id string) *asymptoteobserve.GenAIInfo {
	return &asymptoteobserve.GenAIInfo{Tool: &asymptoteobserve.GenAIToolInfo{Call: &asymptoteobserve.GenAIToolCallInfo{ID: id}}}
}

func runMemoryRecurringJSON(t *testing.T, logPath, since string, thresholds ...string) memoryRecurringResult {
	t.Helper()
	resetMemoryOpts(t)
	memoryOpts.logPath = logPath
	memoryOpts.jsonOutput = true
	memoryRecurringSince = since
	memoryRecurringMinSessions = learning.DefaultRecurringMinSessions
	memoryRecurringMinDays = learning.DefaultRecurringMinDays
	if len(thresholds) == 2 {
		if _, err := fmt.Sscan(thresholds[0], &memoryRecurringMinSessions); err != nil {
			t.Fatal(err)
		}
		if _, err := fmt.Sscan(thresholds[1], &memoryRecurringMinDays); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(resetMemoryRecurringGlobals)
	var out bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&out)
	cmd.SetErr(&bytes.Buffer{})
	if err := runMemoryCandidatesFromFailures(cmd, nil); err != nil {
		t.Fatal(err)
	}
	var result memoryRecurringResult
	if err := json.NewDecoder(&out).Decode(&result); err != nil {
		t.Fatalf("decode result: %v\n%s", err, out.String())
	}
	return result
}

func resetMemoryRecurringGlobals() {
	memoryRecurringSince = ""
	memoryRecurringMinSessions = learning.DefaultRecurringMinSessions
	memoryRecurringMinDays = learning.DefaultRecurringMinDays
}
