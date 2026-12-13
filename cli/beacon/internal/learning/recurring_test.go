package learning

import (
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/shellcmd"
)

func TestCandidatesFromRecurringFailuresThreeSessions(t *testing.T) {
	repo := filepath.Join(t.TempDir(), "repo")
	project := asymptoteobserve.LearningProjectV1{ID: "sha256:project", Path: repo}
	var events []asymptoteobserve.Event
	for i, session := range []string{"one", "two", "three"} {
		day := "10"
		if i == 2 {
			day = "11"
		}
		failure := recurringCommandEvent(session, "2026-12-"+day+"T10:00:00Z", "fail-"+session, "go test ./internal/learning", 1, "--- FAIL: TestStore\nError: open "+filepath.Join(repo, "memory.db")+":42:9")
		failure.Repository = repo
		edit := recurringEditEvent(session, "2026-12-"+day+"T10:01:00Z", "edit-"+session, filepath.Join(repo, "store.go"))
		edit.Repository = repo
		success := recurringCommandEvent(session, "2026-12-"+day+"T10:02:00Z", "pass-"+session, "go test ./internal/learning", 0, "ok")
		success.Repository = repo
		events = append(events, failure, edit, success)
	}
	candidates, counts := CandidatesFromRecurringFailures(project, RecurringFailurePhases(events), RecurringFailureOptions{})
	if len(candidates) != 1 || counts.Failures != 3 || counts.Resolved != 3 {
		t.Fatalf("candidates = %#v, counts = %#v", candidates, counts)
	}
	candidate := candidates[0]
	if candidate.Source != RecurringFailureSource || candidate.SessionCount != 3 || candidate.DistinctDays != 2 || candidate.OccurrenceCount != 3 {
		t.Fatalf("candidate provenance = %#v", candidate)
	}
	if candidate.Signature != "go test: --- FAIL: TestStore" || !strings.Contains(candidate.Body, "edit store.go, then run go test successfully") {
		t.Fatalf("candidate = %#v", candidate)
	}
	if !strings.Contains(candidate.Body, "was resolved 3 times") {
		t.Fatalf("candidate body does not agree with occurrence_count: %q", candidate.Body)
	}
	if len(candidate.Sessions) != 3 || len(candidate.Evidence) != 3 || len(candidate.Evidence[0].EventIDs) != 3 {
		t.Fatalf("candidate evidence = %#v", candidate)
	}
	for _, text := range []string{candidate.Title, candidate.Body, candidate.Applicability} {
		if strings.Contains(text, "test ./internal") {
			t.Fatalf("candidate copied a raw command line: %q", text)
		}
	}
}

func TestCandidatesFromRecurringFailuresThresholdsAndUnresolved(t *testing.T) {
	events := []asymptoteobserve.Event{
		recurringCommandEvent("one", "2026-12-10T10:00:00Z", "f1", "go test ./...", 1, "FAIL package"),
		recurringCommandEvent("one", "2026-12-10T10:01:00Z", "p1", "go test ./...", 0, "ok"),
		recurringCommandEvent("two", "2026-12-11T10:00:00Z", "f2", "go test ./...", 1, "FAIL package"),
		recurringCommandEvent("two", "2026-12-11T10:01:00Z", "other", "git status", 0, "ok"),
	}
	if got, _ := recurringCandidates(t, events, RecurringFailureOptions{}); len(got) != 0 {
		t.Fatalf("one resolved session produced candidates: %#v", got)
	}
	got, _ := recurringCandidates(t, events[:2], RecurringFailureOptions{MinSessions: 1, MinDays: 1})
	if len(got) != 1 {
		t.Fatalf("configurable thresholds produced %#v", got)
	}
}

func TestCandidatesFromRecurringFailuresRequiresConsistentResolution(t *testing.T) {
	var events []asymptoteobserve.Event
	for i, session := range []string{"one", "two", "three"} {
		day := "10"
		if i == 2 {
			day = "11"
		}
		events = append(events, recurringCommandEvent(session, "2026-12-"+day+"T10:00:00Z", "f-"+session, "go test ./...", 1, "FAIL package"))
		if i == 1 {
			events = append(events, recurringCommandEvent(session, "2026-12-"+day+"T10:01:00Z", "fmt-"+session, "gofmt -w store.go", 0, ""))
		} else {
			events = append(events, recurringEditEvent(session, "2026-12-"+day+"T10:01:00Z", "e-"+session, "/repo/store.go"))
		}
		events = append(events, recurringCommandEvent(session, "2026-12-"+day+"T10:02:00Z", "p-"+session, "go test ./...", 0, "ok"))
	}
	candidates, counts := recurringCandidates(t, events, RecurringFailureOptions{})
	if len(candidates) != 0 || counts.Inconsistent != 1 {
		t.Fatalf("candidates = %#v, counts = %#v", candidates, counts)
	}
}

func TestCandidatesFromRecurringFailuresResolutionDistinguishesRunnerTargets(t *testing.T) {
	var events []asymptoteobserve.Event
	for i, session := range []string{"one", "two", "three"} {
		day := "10"
		if i == 2 {
			day = "11"
		}
		target := "build"
		if session == "two" {
			target = "lint"
		}
		events = append(events,
			recurringCommandEvent(session, "2026-12-"+day+"T10:00:00Z", "fail-"+session, "go test ./...", 1, "FAIL package"),
			recurringCommandEvent(session, "2026-12-"+day+"T10:01:00Z", "npm-"+session, "npm run "+target, 0, "ok"),
			recurringCommandEvent(session, "2026-12-"+day+"T10:02:00Z", "pass-"+session, "go test ./...", 0, "ok"),
		)
	}
	candidates, counts := recurringCandidates(t, events, RecurringFailureOptions{})
	if len(candidates) != 0 || counts.Inconsistent != 1 {
		t.Fatalf("different runner targets shared a resolution: candidates=%#v counts=%#v", candidates, counts)
	}
}

func TestCandidatesFromRecurringFailuresResolutionDistinguishesEditPaths(t *testing.T) {
	var events []asymptoteobserve.Event
	for i, session := range []string{"one", "two", "three"} {
		day := "10"
		if i == 2 {
			day = "11"
		}
		file := "a.go"
		if session == "two" {
			file = "b.go"
		}
		events = append(events,
			recurringCommandEvent(session, "2026-12-"+day+"T10:00:00Z", "fail-"+session, "go test ./...", 1, "FAIL package"),
			recurringEditEvent(session, "2026-12-"+day+"T10:01:00Z", "edit-"+session, file),
			recurringCommandEvent(session, "2026-12-"+day+"T10:02:00Z", "pass-"+session, "go test ./...", 0, "ok"),
		)
	}
	candidates, counts := recurringCandidates(t, events, RecurringFailureOptions{})
	if len(candidates) != 0 || counts.Inconsistent != 1 {
		t.Fatalf("different edit paths shared a resolution: candidates=%#v counts=%#v", candidates, counts)
	}
}

func TestRecurringResolutionKeyUsesUntruncatedSteps(t *testing.T) {
	prefix := strings.Repeat("x", recurringTextLimit)
	var events []asymptoteobserve.Event
	for i, session := range []string{"one", "two", "three"} {
		day := "10"
		path := prefix + "-first.go"
		if i == 1 {
			path = prefix + "-second.go"
		}
		if i == 2 {
			day = "11"
		}
		events = append(events,
			recurringCommandEvent(session, "2026-12-"+day+"T10:00:00Z", "fail-"+session, "go test ./...", 1, "FAIL package"),
			recurringEditEvent(session, "2026-12-"+day+"T10:01:00Z", "edit-"+session, path),
			recurringCommandEvent(session, "2026-12-"+day+"T10:02:00Z", "pass-"+session, "go test ./...", 0, "ok"),
		)
	}
	candidates, counts := recurringCandidates(t, events, RecurringFailureOptions{})
	if len(candidates) != 0 || counts.Inconsistent != 1 {
		t.Fatalf("distinct long resolution steps were treated as equal: candidates=%#v counts=%#v", candidates, counts)
	}
}

func TestCandidatesFromRecurringFailuresNormalizesEditPathsAcrossCheckouts(t *testing.T) {
	project := asymptoteobserve.LearningProjectV1{ID: "sha256:project", Path: filepath.Join(t.TempDir(), "canonical")}
	var events []asymptoteobserve.Event
	for i, session := range []string{"one", "two", "three"} {
		day := "10"
		if i == 2 {
			day = "11"
		}
		checkout := filepath.Join(t.TempDir(), "checkout")
		sessionEvents := []asymptoteobserve.Event{
			recurringCommandEvent(session, "2026-12-"+day+"T10:00:00Z", "fail-"+session, "go test ./...", 1, "FAIL package"),
			recurringEditEvent(session, "2026-12-"+day+"T10:01:00Z", "edit-"+session, filepath.Join(checkout, "src", "store.go")),
			recurringCommandEvent(session, "2026-12-"+day+"T10:02:00Z", "pass-"+session, "go test ./...", 0, "ok"),
		}
		for j := range sessionEvents {
			sessionEvents[j].Repository = checkout
			sessionEvents[j].Session.WorkingDirectory = checkout
		}
		events = append(events, sessionEvents...)
	}
	candidates, counts := CandidatesFromRecurringFailures(project, RecurringFailurePhases(events), RecurringFailureOptions{})
	if len(candidates) != 1 || counts.Inconsistent != 0 || !strings.Contains(candidates[0].Body, "edit src/store.go, then run go test successfully") {
		t.Fatalf("same relative edit path was not consistent: candidates=%#v counts=%#v", candidates, counts)
	}
}

func TestCandidatesFromRecurringFailuresSortsConsecutiveEditPaths(t *testing.T) {
	events := []asymptoteobserve.Event{
		recurringCommandEvent("one", "2026-12-10T10:00:00Z", "fail", "go test ./...", 1, "FAIL package"),
		recurringEditEvent("one", "2026-12-10T10:01:00Z", "edit-b", "src/b.go"),
		recurringEditEvent("one", "2026-12-10T10:02:00Z", "edit-a", "src/a.go"),
		recurringCommandEvent("one", "2026-12-10T10:03:00Z", "pass", "go test ./...", 0, "ok"),
	}
	candidates, counts := recurringCandidates(t, events, RecurringFailureOptions{MinSessions: 1, MinDays: 1})
	if len(candidates) != 1 || counts.Inconsistent != 0 || !strings.Contains(candidates[0].Body, "edit a.go, b.go, then run go test successfully") {
		t.Fatalf("consecutive edit paths were not sorted: candidates=%#v counts=%#v", candidates, counts)
	}
}

func TestCandidatesFromRecurringFailuresRedactsBeforeSigningAndNormalizes(t *testing.T) {
	secret := "sk-abcdefghijklmnopqrstuvwxyz012345"
	paths := []string{
		filepath.Join(t.TempDir(), "one", "file.go"),
		filepath.Join(t.TempDir(), "two", "file.go"),
		filepath.Join(t.TempDir(), "three", "file.go"),
	}
	var events []asymptoteobserve.Event
	for i, session := range []string{"one", "two", "three"} {
		day := "10"
		if i == 2 {
			day = "11"
		}
		output := "2026-12-" + day + "T10:00:00Z error " + paths[i] + ":" + string(rune('4'+i)) + ":2 request " + []string{"abcdef1234567890", "1234567890abcdef", "fedcba0987654321"}[i] + " token=" + secret
		events = append(events,
			recurringCommandEvent(session, "2026-12-"+day+"T10:00:00Z", "f-"+session, "go test ./...", 1, output),
			recurringCommandEvent(session, "2026-12-"+day+"T10:01:00Z", "p-"+session, "go test ./...", 0, "ok"),
		)
	}
	candidates, _ := recurringCandidates(t, events, RecurringFailureOptions{})
	if len(candidates) != 1 {
		t.Fatalf("normalized failures = %#v", candidates)
	}
	encoded := candidates[0].Signature + candidates[0].Title + candidates[0].Body
	if strings.Contains(encoded, secret) || !strings.Contains(encoded, "[REDACTED]") || strings.Contains(encoded, paths[0]) {
		t.Fatalf("candidate signature leaked or was not redacted first: %q", encoded)
	}
}

func TestCandidatesFromRecurringFailuresDeduplicatesSessionsAndCaptureCopies(t *testing.T) {
	var events []asymptoteobserve.Event
	for i, session := range []string{"one", "two", "three"} {
		day := "10"
		if i == 2 {
			day = "11"
		}
		failure := recurringCommandEvent(session, "2026-12-"+day+"T10:00:00Z", "hook-f-"+session, "go test ./...", 1, "FAIL package")
		failure.GenAI = recurringCall("call-f-" + session)
		poll := failure
		poll.Event.ID = "poll-f-" + session
		poll.Harness.Name = "codex_desktop"
		poll.Harness.CollectionMethod = asymptoteobserve.CollectionMethodPoll
		failure.Harness.CollectionMethod = asymptoteobserve.CollectionMethodHook
		success := recurringCommandEvent(session, "2026-12-"+day+"T10:01:00Z", "hook-p-"+session, "go test ./...", 0, "ok")
		success.GenAI = recurringCall("call-p-" + session)
		live := success
		live.Event.ID = "live-p-" + session
		live.Harness.Name = "codex_desktop"
		live.Harness.CollectionMethod = asymptoteobserve.CollectionMethodOTLP
		success.Harness.CollectionMethod = asymptoteobserve.CollectionMethodHook
		events = append(events, failure, poll, success, live)
	}
	candidates, counts := recurringCandidates(t, events, RecurringFailureOptions{})
	if len(candidates) != 1 || counts.Failures != 3 || candidates[0].SessionCount != 3 {
		t.Fatalf("capture copies counted twice: candidates=%#v counts=%#v", candidates, counts)
	}

	var repeated []asymptoteobserve.Event
	for i := 0; i < 3; i++ {
		repeated = append(repeated,
			recurringCommandEvent("one", "2026-12-1"+string(rune('0'+i))+"T10:00:00Z", "rf"+string(rune('0'+i)), "go test ./...", 1, "FAIL package"),
			recurringCommandEvent("one", "2026-12-1"+string(rune('0'+i))+"T10:01:00Z", "rp"+string(rune('0'+i)), "go test ./...", 0, "ok"),
		)
	}
	if got, _ := recurringCandidates(t, repeated, RecurringFailureOptions{}); len(got) != 0 {
		t.Fatalf("one session counted three times: %#v", got)
	}
}

func TestCandidatesFromRecurringFailuresBoundsHostileOutput(t *testing.T) {
	badUTF8 := string([]byte{'F', 'A', 'I', 'L', ' ', 0xff, 0xfe})
	huge := "FAIL " + strings.Repeat("x", 100_000)
	for _, output := range []string{badUTF8, huge} {
		var events []asymptoteobserve.Event
		for i, session := range []string{"one", "two", "three"} {
			day := "10"
			if i == 2 {
				day = "11"
			}
			events = append(events,
				recurringCommandEvent(session, "2026-12-"+day+"T10:00:00Z", "f-"+session, "go test ./...", 1, output),
				recurringCommandEvent(session, "2026-12-"+day+"T10:01:00Z", "p-"+session, "go test ./...", 0, "ok"),
			)
		}
		candidates, _ := recurringCandidates(t, events, RecurringFailureOptions{})
		if len(candidates) != 1 || len([]rune(candidates[0].Signature)) > recurringTextLimit || strings.ToValidUTF8(candidates[0].Body, "") != candidates[0].Body {
			t.Fatalf("hostile output candidate = %#v", candidates)
		}
	}
}

func TestCandidatesFromRecurringFailuresKeepsLongResolutionAndClosingSentence(t *testing.T) {
	errorLine := "Error: migration failed while rebuilding the customer activity index because the historical partition metadata did not match the current schema"
	events := []asymptoteobserve.Event{
		recurringCommandEvent("one", "2026-12-10T10:00:00Z", "fail", "go test ./internal/learning", 1, errorLine),
		recurringEditEvent("one", "2026-12-10T10:01:00Z", "edit", "internal/learning/recurring_resolution_migration.go"),
		recurringCommandEvent("one", "2026-12-10T10:02:00Z", "generate", "go generate ./internal/learning", 0, "ok"),
		recurringCommandEvent("one", "2026-12-10T10:03:00Z", "pass", "go test ./internal/learning", 0, "ok"),
	}
	candidates, _ := recurringCandidates(t, events, RecurringFailureOptions{MinSessions: 1, MinDays: 1})
	if len(candidates) != 1 {
		t.Fatalf("candidates = %#v", candidates)
	}
	wantResolution := "edit recurring_resolution_migration.go, then run go generate, then run go test successfully"
	if !strings.Contains(candidates[0].Body, wantResolution) {
		t.Fatalf("body omitted full resolution %q: %q", wantResolution, candidates[0].Body)
	}
	if !strings.HasSuffix(candidates[0].Body, "Review the linked evidence before approving this lesson.") {
		t.Fatalf("body omitted closing review sentence: %q", candidates[0].Body)
	}
}

func TestCandidatesFromRecurringFailuresBoundsManyResolutionSteps(t *testing.T) {
	events := []asymptoteobserve.Event{
		recurringCommandEvent("one", "2026-12-10T10:00:00Z", "fail", "go test ./...", 1, "FAIL package"),
	}
	start := time.Date(2026, 12, 10, 10, 1, 0, 0, time.UTC)
	for i := 0; i < 400; i++ {
		command := "go generate ./..."
		if i%2 != 0 {
			command = "gofmt -w store.go"
		}
		events = append(events, recurringCommandEvent("one", start.Add(time.Duration(i)*time.Second).Format(time.RFC3339), "step-"+strconv.Itoa(i), command, 0, "ok"))
	}
	events = append(events, recurringCommandEvent("one", start.Add(400*time.Second).Format(time.RFC3339), "pass", "go test ./...", 0, "ok"))
	candidates, _ := recurringCandidates(t, events, RecurringFailureOptions{MinSessions: 1, MinDays: 1})
	if len(candidates) != 1 {
		t.Fatalf("candidates = %#v", candidates)
	}
	body := candidates[0].Body
	if len([]rune(body)) > 1800 {
		t.Fatalf("body has %d runes, want a bounded recurring candidate", len([]rune(body)))
	}
	if !strings.Contains(body, "…") || !strings.HasSuffix(body, "Review the linked evidence before approving this lesson.") {
		t.Fatalf("bounded body omitted truncation marker or closing sentence: %q", body)
	}
}

func TestCandidatesFromRecurringFailuresSkipsToolFailureWithoutOutput(t *testing.T) {
	event := recurringCommandEvent("one", "2026-12-10T10:00:00Z", "failed", "go test ./...", 1, "")
	event.Event.Action = "tool.failed"
	event.Command.Output = ""
	candidates, counts := recurringCandidates(t, []asymptoteobserve.Event{event}, RecurringFailureOptions{MinSessions: 1, MinDays: 1})
	if len(candidates) != 0 || counts.Failures != 0 {
		t.Fatalf("empty failure output = %#v counts=%#v", candidates, counts)
	}
}

func TestCandidatesFromRecurringFailuresIncludesNamedToolFailures(t *testing.T) {
	var events []asymptoteobserve.Event
	for i, session := range []string{"one", "two", "three"} {
		day := "10"
		if i == 2 {
			day = "11"
		}
		failure := recurringCommandEvent(session, "2026-12-"+day+"T10:00:00Z", "f-"+session, "", 0, "")
		failure.Command = nil
		failure.Event.Action = "tool.failed"
		failure.Tool = &asymptoteobserve.ToolInfo{Name: "Read"}
		failure.GenAI = &asymptoteobserve.GenAIInfo{Tool: &asymptoteobserve.GenAIToolInfo{Name: "Read", Call: &asymptoteobserve.GenAIToolCallInfo{ID: "read-f-" + session, Result: "Error: file not found"}}}
		success := failure
		success.Timestamp = "2026-12-" + day + "T10:01:00Z"
		success.Event.ID = "p-" + session
		success.Event.Action = "tool.completed"
		success.GenAI = &asymptoteobserve.GenAIInfo{Tool: &asymptoteobserve.GenAIToolInfo{Name: "Read", Call: &asymptoteobserve.GenAIToolCallInfo{ID: "read-p-" + session, Result: "ok"}}}
		events = append(events, failure, success)
	}
	candidates, counts := recurringCandidates(t, events, RecurringFailureOptions{})
	if len(candidates) != 1 || counts.Failures != 3 || candidates[0].Signature != "Read: Error: file not found" {
		t.Fatalf("candidates = %#v counts=%#v", candidates, counts)
	}
}

func TestCandidatesFromRecurringFailuresRecognizesFailingTestOutputWithoutExitCode(t *testing.T) {
	if !recurringTestCommand("go test ./...") {
		t.Fatal("go test command was not recognized as a test run")
	}
	if !recurringErrorLine.MatchString("FAIL package") {
		t.Fatal("FAIL output was not recognized as an error line")
	}
	var phases []asymptoteobserve.PhaseView
	for i, session := range []string{"one", "two", "three"} {
		day := "10"
		if i == 2 {
			day = "11"
		}
		failure := recurringCommandEvent(session, "2026-12-"+day+"T10:00:00Z", "f-"+session, "go test ./...", 0, "FAIL package")
		failure.Command.ExitCode = nil
		phase := asymptoteobserve.PhaseView{Event: failure, Reports: []asymptoteobserve.Event{failure}}
		if phase.Outcome != "" || !recurringFailurePhase(phase) {
			t.Fatalf("failing test phase was not recognized: outcome=%q command=%#v output=%q", phase.Outcome, phase.Event.Command, recurringOutput(phase.Event))
		}
		success := recurringCommandEvent(session, "2026-12-"+day+"T10:01:00Z", "p-"+session, "go test ./...", 0, "ok")
		phases = append(phases, phase, RecurringFailurePhases([]asymptoteobserve.Event{success})[0])
	}
	project := asymptoteobserve.LearningProjectV1{ID: "sha256:project", Path: filepath.Join(t.TempDir(), "repo")}
	candidates, counts := CandidatesFromRecurringFailures(project, phases, RecurringFailureOptions{})
	if len(candidates) != 1 || counts.Failures != 3 {
		t.Fatalf("candidates = %#v counts=%#v", candidates, counts)
	}
}

func TestCandidatesFromRecurringFailuresConsumesFailedRetries(t *testing.T) {
	var events []asymptoteobserve.Event
	for i, session := range []string{"one", "two", "three"} {
		day := "10"
		if i == 2 {
			day = "11"
		}
		prefix := "2026-12-" + day + "T10:0"
		events = append(events,
			recurringCommandEvent(session, prefix+"0:00Z", "fail-1-"+session, "go test ./...", 1, "FAIL package"),
			recurringCommandEvent(session, prefix+"1:00Z", "fmt-"+session, "gofmt -w store.go", 0, ""),
			recurringCommandEvent(session, prefix+"2:00Z", "fail-2-"+session, "go test ./...", 1, "FAIL package"),
			recurringEditEvent(session, prefix+"3:00Z", "edit-"+session, "/repo/store.go"),
			recurringCommandEvent(session, prefix+"4:00Z", "pass-"+session, "go test ./...", 0, "ok"),
		)
	}
	candidates, counts := recurringCandidates(t, events, RecurringFailureOptions{})
	if len(candidates) != 1 || counts.Failures != 3 || counts.Resolved != 3 || counts.Inconsistent != 0 {
		t.Fatalf("retried sessions = %#v, counts = %#v", candidates, counts)
	}
}

func TestCandidatesFromRecurringFailuresUsesLastMeaningfulCommand(t *testing.T) {
	events := []asymptoteobserve.Event{
		recurringCommandEvent("one", "2026-12-10T10:00:00Z", "fail", "cd /repo && npm test", 1, "FAIL package"),
		recurringCommandEvent("one", "2026-12-10T10:01:00Z", "ls", "cd /repo && ls", 0, "ok"),
	}
	if candidates, _ := recurringCandidates(t, events, RecurringFailureOptions{MinSessions: 1, MinDays: 1}); len(candidates) != 0 {
		t.Fatalf("ls incorrectly resolved npm: %#v", candidates)
	}
	events = append(events, recurringCommandEvent("one", "2026-12-10T10:02:00Z", "pass", "cd /repo && npm test", 0, "ok"))
	candidates, _ := recurringCandidates(t, events, RecurringFailureOptions{MinSessions: 1, MinDays: 1})
	if len(candidates) != 1 || candidates[0].Signature != "npm test: FAIL package" {
		t.Fatalf("prefixed command candidate = %#v", candidates)
	}
}

func TestCandidatesFromRecurringFailuresUsesPipelineHead(t *testing.T) {
	events := []asymptoteobserve.Event{
		recurringCommandEvent("one", "2026-12-10T10:00:00Z", "fail", "go test ./... 2>&1 | tail -30", 1, "FAIL package"),
		recurringCommandEvent("one", "2026-12-10T10:01:00Z", "tail", "tail -50 build.log", 0, "ok"),
	}
	if candidates, _ := recurringCandidates(t, events, RecurringFailureOptions{MinSessions: 1, MinDays: 1}); len(candidates) != 0 {
		t.Fatalf("pipeline tail resolved go test: %#v", candidates)
	}
	events = append(events, recurringCommandEvent("one", "2026-12-10T10:02:00Z", "pass", "go test ./... | tail", 0, "ok"))
	candidates, _ := recurringCandidates(t, events, RecurringFailureOptions{MinSessions: 1, MinDays: 1})
	if len(candidates) != 1 || candidates[0].Signature != "go test: FAIL package" {
		t.Fatalf("pipeline heads did not match under go: %#v", candidates)
	}
}

func TestCandidatesFromRecurringFailuresResolutionIgnoresInvocationPhases(t *testing.T) {
	var events []asymptoteobserve.Event
	for i, session := range []string{"one", "two"} {
		day := string(rune('0' + 1 + i))
		at := func(minute int) string { return "2026-12-1" + day + "T10:0" + string(rune('0'+minute)) + ":00Z" }
		events = append(events, recurringCommandEvent(session, at(0), "fail-1-"+session, "go test ./...", 1, "FAIL package"))
		cycles := 1
		if session == "two" {
			cycles = 2
		}
		for cycle := 0; cycle < cycles; cycle++ {
			preEdit := recurringCommandEvent(session, at(1+cycle*3), "pre-edit-"+session+string(rune('0'+cycle)), "apply_patch", 0, "")
			preEdit.Event.Action = "tool.invoked"
			preEdit.Command.ExitCode = nil
			approval := recurringCommandEvent(session, at(2+cycle*3), "approval-"+session+string(rune('0'+cycle)), "apply_patch", 0, "")
			approval.Event.Action = "approval.requested"
			approval.Command.ExitCode = nil
			events = append(events, preEdit, approval, recurringEditEvent(session, at(3+cycle*3), "edit-"+session+string(rune('0'+cycle)), "/repo/store.go"))
			if cycle+1 < cycles {
				preTest := recurringCommandEvent(session, at(4+cycle*3), "pre-test-"+session, "go test ./...", 0, "")
				preTest.Event.Action = "tool.invoked"
				preTest.Command.ExitCode = nil
				events = append(events, preTest, recurringCommandEvent(session, at(5+cycle*3), "fail-2-"+session, "go test ./...", 1, "FAIL package"))
			}
		}
		events = append(events, recurringCommandEvent(session, at(8), "pass-"+session, "go test ./...", 0, "ok"))
	}
	candidates, counts := recurringCandidates(t, events, RecurringFailureOptions{MinSessions: 2, MinDays: 2})
	if len(candidates) != 1 || counts.Inconsistent != 0 || !strings.Contains(candidates[0].Body, "edit store.go, then run go test successfully") || strings.Contains(candidates[0].Body, "apply_patch") {
		t.Fatalf("invocation phases changed the resolution: candidates=%#v counts=%#v", candidates, counts)
	}
}

func TestCandidatesFromRecurringFailuresNormalizesDurations(t *testing.T) {
	outputs := []string{
		"--- FAIL: TestX (0.01s)",
		"--- FAIL: TestX (1.234s)",
		"--- FAIL: TestX (9.876s)",
	}
	var events []asymptoteobserve.Event
	for i, session := range []string{"one", "two", "three"} {
		day := "10"
		if i == 2 {
			day = "11"
		}
		events = append(events,
			recurringCommandEvent(session, "2026-12-"+day+"T10:00:00Z", "fail-"+session, "go test ./...", 1, outputs[i]),
			recurringCommandEvent(session, "2026-12-"+day+"T10:01:00Z", "pass-"+session, "go test ./...", 0, "ok"),
		)
	}
	candidates, _ := recurringCandidates(t, events, RecurringFailureOptions{})
	if len(candidates) != 1 || candidates[0].Signature != "go test: --- FAIL: TestX (<duration>)" {
		t.Fatalf("duration-normalized candidates = %#v", candidates)
	}
	for input, want := range map[string]string{
		"FAIL\tpkg\t0.123s":                      "FAIL pkg <duration>",
		"FAIL src/a.test.js (5.123 s)":           "FAIL src/a.test.js (<duration>)",
		"FAIL after 1 sec":                       "FAIL after <duration>",
		"FAIL after 2 secs":                      "FAIL after <duration>",
		"FAIL after 1 second":                    "FAIL after <duration>",
		"FAIL after 3 seconds":                   "FAIL after <duration>",
		"FAIL after 1 minute":                    "FAIL after <duration>",
		"FAIL after 2 minutes":                   "FAIL after <duration>",
		"FAIL after 5 ms":                        "FAIL after <duration>",
		"FAIL after 1 millisecond":               "FAIL after <duration>",
		"FAIL after 250 milliseconds":            "FAIL after <duration>",
		"FAIL localhost:3000 at 12:34:56":        "FAIL localhost:3000 at <timestamp>",
		"FAIL http://localhost:8080 unavailable": "FAIL http://localhost:8080 unavailable",
		"FAIL /repo/file.go:42:9":                "FAIL <path>:<line>",
		"FAIL ./main.go:10:2":                    "FAIL ./main.go:<line>",
		"FAIL pkg/a/b.go:42":                     "FAIL pkg/a/b.go:<line>",
	} {
		if got := normalizeRecurringError(input); got != want {
			t.Errorf("normalizeRecurringError(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestRecurringFailureLineUsesSpecificRuntimeError(t *testing.T) {
	python := func(class string) asymptoteobserve.Event {
		return recurringCommandEvent("one", "2026-12-10T10:00:00Z", "fail", "python test.py", 1,
			"Traceback (most recent call last):\n  File \"/repo/test.py\", line 7, in <module>\n    import missing\n"+class+": detail")
	}
	value := recurringFailureLine(python("ValueError"))
	missing := recurringFailureLine(python("ModuleNotFoundError"))
	if value != "ValueError: detail" || missing != "ModuleNotFoundError: detail" || value == missing {
		t.Fatalf("python signatures: ValueError=%q ModuleNotFoundError=%q", value, missing)
	}
	node := recurringCommandEvent("one", "2026-12-10T10:00:00Z", "fail", "node app.js", 1,
		"at call (/repo/app.js:7:2)\nTypeError: foo is not a function")
	if got := recurringFailureLine(node); got != "TypeError: foo is not a function" {
		t.Fatalf("node error line = %q", got)
	}
}

func TestRecurringFailureLineStripsANSIAndCandidateApproves(t *testing.T) {
	plain := recurringCommandEvent("one", "2026-12-10T10:00:00Z", "plain", "go test ./...", 1, "error: foo.go:12: x")
	colored := recurringCommandEvent("one", "2026-12-10T10:00:00Z", "colored", "go test ./...", 1, "\x1b[31merror\x1b[0m: foo.go:12: x")
	if got, want := recurringFailureLine(colored), recurringFailureLine(plain); got != want {
		t.Fatalf("colored signature = %q, want plain signature %q", got, want)
	}
	if got := safeRecurringText("\x1b]0;window title\x07go\u202e test"); got != "go test" {
		t.Fatalf("OSC and bidi text = %q, want %q", got, "go test")
	}

	events := []asymptoteobserve.Event{
		colored,
		recurringCommandEvent("one", "2026-12-10T10:01:00Z", "pass", "go test ./...", 0, "ok"),
	}
	candidates, _ := recurringCandidates(t, events, RecurringFailureOptions{MinSessions: 1, MinDays: 1})
	if len(candidates) != 1 {
		t.Fatalf("colored failure candidates = %#v", candidates)
	}
	store := Open(filepath.Join(t.TempDir(), "memory.db"))
	if err := store.PutCandidate(candidates[0]); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ApproveCandidate(store, candidates[0].ID, "reviewed"); err != nil {
		t.Fatalf("ApproveCandidate: %v", err)
	}
}

func TestRecurringFailureLineSeparatesCarriageReturnFrames(t *testing.T) {
	event := recurringCommandEvent("one", "2026-12-10T10:00:00Z", "progress", "go test ./...", 1, "10%\r100%\rerror: x")
	if got, want := recurringFailureLine(event), "error: x"; got != want {
		t.Fatalf("failure line = %q, want %q", got, want)
	}
}

func TestCandidatesFromRecurringFailuresDoNotCopyRawOperands(t *testing.T) {
	for _, test := range []struct {
		name          string
		command       string
		forbidden     string
		signature     string
		fingerprinted bool
	}{
		{name: "absolute path", command: "python /Users/alice/private/run.py", forbidden: "/Users/alice/private/run.py", signature: "python <path>: FAIL package", fingerprinted: true},
		{name: "shell script", command: `bash -c 'printf reviewer-secret'`, forbidden: "printf reviewer-secret", signature: "bash: FAIL package"},
	} {
		t.Run(test.name, func(t *testing.T) {
			events := []asymptoteobserve.Event{
				recurringCommandEvent("one", "2026-12-10T10:00:00Z", "fail", test.command, 1, "FAIL package"),
				recurringCommandEvent("one", "2026-12-10T10:01:00Z", "pass", test.command, 0, "ok"),
			}
			candidates, _ := recurringCandidates(t, events, RecurringFailureOptions{MinSessions: 1, MinDays: 1})
			if len(candidates) != 1 {
				t.Fatalf("candidates = %#v", candidates)
			}
			candidate := candidates[0]
			if got := candidate.Signature; test.fingerprinted && (!strings.HasPrefix(got, test.signature+" #") || len(got) != len(test.signature)+14) || !test.fingerprinted && got != test.signature {
				t.Fatalf("signature = %q, want %q with fingerprint=%t", got, test.signature, test.fingerprinted)
			}
			for field, value := range map[string]string{"title": candidate.Title, "body": candidate.Body, "signature": candidate.Signature} {
				if strings.Contains(value, test.forbidden) {
					t.Errorf("%s copied raw operand %q: %q", field, test.forbidden, value)
				}
			}
		})
	}
}

func TestRecurringCommandIdentitySkipsTrivialStatementsAndInputFeeders(t *testing.T) {
	for command, want := range map[string]recurringCommand{
		"go test ./... && echo ok": {name: "go", subcommand: "test"},
		"npm test || exit 1":       {name: "npm", subcommand: "test"},
		"npm test; echo done":      {name: "npm", subcommand: "test"},
		"cat input.sql | psql db":  {name: "psql", subcommand: "db"},
	} {
		got := recurringCommandIdentity(asymptoteobserve.Event{Command: &asymptoteobserve.CommandInfo{Command: command}})
		if got != want {
			t.Errorf("identity(%q) = %#v, want %#v", command, got, want)
		}
	}
}

func TestRecurringCommandIdentityUnwrapsShellScripts(t *testing.T) {
	for _, command := range []string{`bash -lc 'go test ./...'`, `bash -lc go test ./...`} {
		if got := recurringCommandIdentity(asymptoteobserve.Event{Command: &asymptoteobserve.CommandInfo{Command: command}}); got != (recurringCommand{name: "go", subcommand: "test"}) {
			t.Errorf("identity(%q) = %#v", command, got)
		}
	}
	event := asymptoteobserve.Event{Tool: &asymptoteobserve.ToolInfo{Name: "Bash", Command: `sh -c 'git status'`}}
	if got := recurringCommandIdentity(event); got.name != "git" || !recurringReadOnlyStep(event, got.name) {
		t.Fatalf("wrapped git status was not read-only: identity=%#v", got)
	}
}

func TestCandidatesFromRecurringFailuresNormalizesShellScriptOperandIdentity(t *testing.T) {
	for command, want := range map[string][2]string{
		"bash ./scripts/test.sh": {"bash", "<path>"},
		`sh -c "$CMD"`:           {"sh", ""},
	} {
		if got := recurringCommandIdentity(asymptoteobserve.Event{Command: &asymptoteobserve.CommandInfo{Command: command}}); got.name != want[0] || got.subcommand != want[1] {
			t.Errorf("identity(%q) = %#v, want %#v", command, got, want)
		}
	}
	events := []asymptoteobserve.Event{
		recurringCommandEvent("one", "2026-12-10T10:00:00Z", "fail", "bash ./scripts/test.sh", 1, "Error: script failed"),
		recurringCommandEvent("one", "2026-12-10T10:01:00Z", "other", "bash ./scripts/deploy.sh", 0, "ok"),
	}
	if candidates, _ := recurringCandidates(t, events, RecurringFailureOptions{MinSessions: 1, MinDays: 1}); len(candidates) != 0 {
		t.Fatalf("different shell script operand resolved failure: %#v", candidates)
	}
}

func TestCandidatesFromRecurringFailuresMatchesOnlySameInlineProgram(t *testing.T) {
	for _, test := range []struct {
		name    string
		program string
		flag    string
	}{
		{name: "python command", program: "python", flag: "-c"},
		{name: "pypy command", program: "pypy", flag: "-c"},
		{name: "node eval", program: "node", flag: "-e"},
		{name: "node print", program: "node", flag: "-p"},
		{name: "bun eval", program: "bun", flag: "-e"},
		{name: "bun print", program: "bun", flag: "-p"},
		{name: "ruby eval", program: "ruby", flag: "-e"},
		{name: "perl eval", program: "perl", flag: "-e"},
		{name: "php run", program: "php", flag: "-r"},
		{name: "deno eval", program: "deno", flag: "eval"},
	} {
		t.Run(test.name, func(t *testing.T) {
			command := func(script string) string {
				return test.program + " " + test.flag + " " + strconv.Quote(script)
			}
			a := recurringCommandIdentity(asymptoteobserve.Event{Command: &asymptoteobserve.CommandInfo{Command: command("import a")}})
			b := recurringCommandIdentity(asymptoteobserve.Event{Command: &asymptoteobserve.CommandInfo{Command: command("import b")}})
			if a.operandKey == "" || a.operandKey == b.operandKey || a.subcommand != "" || b.subcommand != "" {
				t.Fatalf("inline program identities collapsed or exposed their scripts: a=%#v b=%#v", a, b)
			}

			events := []asymptoteobserve.Event{
				recurringCommandEvent("one", "2026-12-10T10:00:00Z", "fail", command("import a"), 1, "Error: inline program failed"),
				recurringCommandEvent("one", "2026-12-10T10:01:00Z", "other", command("import b"), 0, "ok"),
			}
			if candidates, _ := recurringCandidates(t, events, RecurringFailureOptions{MinSessions: 1, MinDays: 1}); len(candidates) != 0 {
				t.Fatalf("different inline program resolved failure: %#v", candidates)
			}
			events = append(events, recurringCommandEvent("one", "2026-12-10T10:02:00Z", "same", command("import a"), 0, "ok"))
			if candidates, _ := recurringCandidates(t, events, RecurringFailureOptions{MinSessions: 1, MinDays: 1}); len(candidates) != 1 {
				t.Fatalf("same inline program did not resolve failure: %#v", candidates)
			}
		})
	}
}

func TestCandidatesFromRecurringFailuresNormalizesInlineProgramAcrossDirectories(t *testing.T) {
	for _, test := range []struct {
		name    string
		command string
		program string
	}{
		{name: "python command", command: `python -c "import pkg.mod"`, program: "import pkg.mod"},
		{name: "bun print", command: `bun -p "pkg.mod.value"`, program: "pkg.mod.value"},
	} {
		t.Run(test.name, func(t *testing.T) {
			repo := filepath.Join(t.TempDir(), "repo")
			events := []asymptoteobserve.Event{
				recurringCommandEvent("one", "2026-12-10T10:00:00Z", "fail", test.command, 1, "Error: inline program failed"),
				recurringCommandEvent("one", "2026-12-10T10:01:00Z", "pass", test.command, 0, "ok"),
			}
			events[0].Repository = repo
			events[0].Session.WorkingDirectory = repo
			events[1].Repository = repo
			events[1].Session.WorkingDirectory = filepath.Join(repo, "svc")

			first := recurringCommandIdentityForProject(events[0], repo)
			second := recurringCommandIdentityForProject(events[1], repo)
			if first != second || first.subcommand != "" || first.operandKey == "" {
				t.Fatalf("inline program identity changed with cwd or was displayed: first=%#v second=%#v", first, second)
			}
			candidates, _ := CandidatesFromRecurringFailures(asymptoteobserve.LearningProjectV1{ID: "sha256:project", Path: repo}, RecurringFailurePhases(events), RecurringFailureOptions{MinSessions: 1, MinDays: 1})
			if len(candidates) != 1 {
				t.Fatalf("same inline program did not match across directories: %#v", candidates)
			}
			for _, text := range []string{candidates[0].Title, candidates[0].Body} {
				if strings.Contains(text, "<path>") || strings.Contains(text, test.program) {
					t.Fatalf("candidate exposed or path-normalized inline program: %q", text)
				}
			}
		})
	}
}

func TestCandidatesFromRecurringFailuresMatchesNormalizedOperandAcrossSessions(t *testing.T) {
	repo := filepath.Join(t.TempDir(), "repo")
	project := asymptoteobserve.LearningProjectV1{ID: "sha256:project", Path: repo}
	events := []asymptoteobserve.Event{
		recurringCommandEvent("one", "2026-12-10T10:00:00Z", "fail", "python "+strconv.Quote(filepath.Join(repo, "scripts", "migrate.py")), 1, "Error: migration failed"),
		recurringCommandEvent("one", "2026-12-10T10:00:30Z", "other", "python scripts/seed.py", 0, "ok"),
		recurringCommandEvent("one", "2026-12-10T10:01:00Z", "pass", "python scripts/migrate.py", 0, "ok"),
		recurringCommandEvent("two", "2026-12-10T11:00:00Z", "fail-two", "python scripts/migrate.py", 1, "Error: migration failed"),
		recurringCommandEvent("two", "2026-12-10T11:00:30Z", "other-two", "python scripts/seed.py", 0, "ok"),
		recurringCommandEvent("two", "2026-12-10T11:01:00Z", "pass-two", "python "+strconv.Quote(filepath.Join(repo, "scripts", "migrate.py")), 0, "ok"),
	}
	for i := range events {
		events[i].Repository = repo
		events[i].Session.WorkingDirectory = repo
	}
	candidates, _ := CandidatesFromRecurringFailures(project, RecurringFailurePhases(events), RecurringFailureOptions{MinSessions: 2, MinDays: 1})
	if len(candidates) != 1 || candidates[0].SessionCount != 2 || candidates[0].OccurrenceCount != 2 {
		t.Fatalf("absolute and project-relative operands did not match: %#v", candidates)
	}
	if got := strings.Join(candidates[0].Evidence[0].EventIDs, ","); !strings.Contains(got, "pass") {
		t.Fatalf("normalized operand did not match its later success: %q", got)
	}
	if strings.Contains(candidates[0].Signature+candidates[0].Title+candidates[0].Body, "migrate.py") {
		t.Fatalf("candidate exposed raw operand: %#v", candidates[0])
	}
}

func TestCandidatesFromRecurringFailuresUsesSelectedCommandDirectory(t *testing.T) {
	repo := filepath.Join(t.TempDir(), "repo")
	project := asymptoteobserve.LearningProjectV1{ID: "sha256:project", Path: repo}
	events := []asymptoteobserve.Event{
		recurringCommandEvent("one", "2026-12-10T10:00:00Z", "fail", "cd svc-a && python migrate.py", 1, "Error: migration failed"),
		recurringCommandEvent("one", "2026-12-10T10:01:00Z", "wrong-dir", "cd svc-b && python migrate.py", 0, "ok"),
	}
	for i := range events {
		events[i].Repository = repo
		events[i].Session.WorkingDirectory = repo
	}
	if candidates, _ := CandidatesFromRecurringFailures(project, RecurringFailurePhases(events), RecurringFailureOptions{MinSessions: 1, MinDays: 1}); len(candidates) != 0 {
		t.Fatalf("svc-b command resolved svc-a failure: %#v", candidates)
	}
	events = append(events, recurringCommandEvent("one", "2026-12-10T10:02:00Z", "same-path", "python svc-a/migrate.py", 0, "ok"))
	events[2].Repository = repo
	events[2].Session.WorkingDirectory = repo
	candidates, _ := CandidatesFromRecurringFailures(project, RecurringFailurePhases(events), RecurringFailureOptions{MinSessions: 1, MinDays: 1})
	if len(candidates) != 1 || !strings.Contains(strings.Join(candidates[0].Evidence[0].EventIDs, ","), "same-path") {
		t.Fatalf("explicit svc-a path did not resolve cd svc-a failure: %#v", candidates)
	}
}

func TestCandidatesFromRecurringFailuresDoesNotResolveUnknownCommandDirectoryAtRoot(t *testing.T) {
	events := []asymptoteobserve.Event{
		recurringCommandEvent("one", "2026-12-10T10:00:00Z", "fail", `cd "$SVC_DIR" && python migrate.py`, 1, "Error: migration failed"),
		recurringCommandEvent("one", "2026-12-10T10:01:00Z", "root", "python migrate.py", 0, "ok"),
	}
	if candidates, _ := recurringCandidates(t, events, RecurringFailureOptions{MinSessions: 1, MinDays: 1}); len(candidates) != 0 {
		t.Fatalf("root command resolved failure from unknown directory: %#v", candidates)
	}
}

func TestRecurringCommandIdentityCarriesOuterShellDirectory(t *testing.T) {
	repo := filepath.Join(t.TempDir(), "repo")
	event := asymptoteobserve.Event{
		Repository: repo,
		Session:    &asymptoteobserve.SessionInfo{WorkingDirectory: repo},
		Command:    &asymptoteobserve.CommandInfo{Command: `cd svc-a && bash -c 'python migrate.py'`},
	}
	a := recurringCommandIdentity(event)
	event.Command.Command = `cd svc-b && bash -c 'python migrate.py'`
	b := recurringCommandIdentity(event)
	if a.name != "python" || a.subcommand != "<path>" || b.name != "python" || b.subcommand != "<path>" || a.operandKey == b.operandKey {
		t.Fatalf("outer shell directories did not distinguish nested identities: a=%#v b=%#v", a, b)
	}
}

func TestCandidatesFromRecurringFailuresUsesProjectPathForOperandIdentity(t *testing.T) {
	repo := filepath.Join(t.TempDir(), "repo")
	project := asymptoteobserve.LearningProjectV1{ID: "sha256:project", Path: repo}
	events := []asymptoteobserve.Event{
		recurringCommandEvent("one", "2026-12-10T10:00:00Z", "fail", "python "+strconv.Quote(filepath.Join(repo, "scripts", "m.py")), 1, "Error: migration failed"),
		recurringCommandEvent("one", "2026-12-10T10:01:00Z", "pass", "python scripts/m.py", 0, "ok"),
	}
	candidates, _ := CandidatesFromRecurringFailures(project, RecurringFailurePhases(events), RecurringFailureOptions{MinSessions: 1, MinDays: 1})
	if len(candidates) != 1 {
		t.Fatalf("project-relative operand did not match absolute operand without repository or working directory: %#v", candidates)
	}
}

func TestCandidatesFromRecurringFailuresPrefersProjectRootAcrossSessionDirectories(t *testing.T) {
	repo := filepath.Join(t.TempDir(), "repo")
	nested := filepath.Join(repo, "cli", "beacon")
	edited := filepath.Join(nested, "internal", "learning", "recurring.go")
	project := asymptoteobserve.LearningProjectV1{ID: "sha256:project", Path: repo}
	var events []asymptoteobserve.Event
	for i, sessionRepo := range []string{repo, nested} {
		session := []string{"root", "nested"}[i]
		day := []string{"10", "11"}[i]
		sessionEvents := []asymptoteobserve.Event{
			recurringCommandEvent(session, "2026-12-"+day+"T10:00:00Z", "fail-"+session, "go test", 1, "FAIL package"),
			recurringEditEvent(session, "2026-12-"+day+"T10:01:00Z", "edit-"+session, edited),
			recurringCommandEvent(session, "2026-12-"+day+"T10:02:00Z", "pass-"+session, "go test", 0, "ok"),
		}
		for j := range sessionEvents {
			sessionEvents[j].Repository = sessionRepo
			sessionEvents[j].Session.WorkingDirectory = sessionRepo
		}
		events = append(events, sessionEvents...)
	}
	candidates, counts := CandidatesFromRecurringFailures(project, RecurringFailurePhases(events), RecurringFailureOptions{MinSessions: 2, MinDays: 2})
	if len(candidates) != 1 || counts.Inconsistent != 0 || !strings.Contains(candidates[0].Body, "edit cli/beacon/internal/learning/recurring.go, then run go test successfully") {
		t.Fatalf("project-root edit path was not consistent: candidates=%#v counts=%#v", candidates, counts)
	}

	event := asymptoteobserve.Event{
		Repository: nested,
		Session:    &asymptoteobserve.SessionInfo{WorkingDirectory: nested},
	}
	if got := recurringNormalizedOperandPath("scripts/migrate.py", event, repo, recurringCommandDir{}); got != "cli/beacon/scripts/migrate.py" {
		t.Fatalf("project-root operand path = %q, want %q", got, "cli/beacon/scripts/migrate.py")
	}
}

func TestCandidatesFromRecurringFailuresAnchorsRelativeEditsToRepository(t *testing.T) {
	repo := filepath.Join(t.TempDir(), "repo")
	nested := filepath.Join(repo, "cli", "beacon")
	project := asymptoteobserve.LearningProjectV1{ID: "sha256:project", Path: repo}
	var events []asymptoteobserve.Event
	for i, test := range []struct {
		session    string
		repository string
		edit       string
	}{
		{session: "root", repository: repo, edit: filepath.Join("cli", "beacon", "internal", "store", "store.go")},
		{session: "nested", repository: nested, edit: filepath.Join("internal", "store", "store.go")},
	} {
		day := []string{"10", "11"}[i]
		sessionEvents := []asymptoteobserve.Event{
			recurringCommandEvent(test.session, "2026-12-"+day+"T10:00:00Z", "fail-"+test.session, "go test", 1, "FAIL package"),
			recurringEditEvent(test.session, "2026-12-"+day+"T10:01:00Z", "edit-"+test.session, test.edit),
			recurringCommandEvent(test.session, "2026-12-"+day+"T10:02:00Z", "pass-"+test.session, "go test", 0, "ok"),
		}
		for j := range sessionEvents {
			sessionEvents[j].Repository = test.repository
			sessionEvents[j].Session.WorkingDirectory = "relative-cwd"
		}
		events = append(events, sessionEvents...)
	}
	candidates, counts := CandidatesFromRecurringFailures(project, RecurringFailurePhases(events), RecurringFailureOptions{MinSessions: 2, MinDays: 2})
	if len(candidates) != 1 || counts.Inconsistent != 0 || !strings.Contains(candidates[0].Body, "edit cli/beacon/internal/store/store.go, then run go test successfully") {
		t.Fatalf("repository-relative edit path was not consistent: candidates=%#v counts=%#v", candidates, counts)
	}
}

func TestRecurringOperandIdentityKeepsPathsOutsideProjectAbsolute(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "repo")
	scratch := filepath.Join(root, "scratch")
	event := asymptoteobserve.Event{
		Repository: repo,
		Session:    &asymptoteobserve.SessionInfo{WorkingDirectory: scratch},
		Command:    &asymptoteobserve.CommandInfo{Command: "python scripts/x.py"},
	}
	outside := recurringCommandIdentity(event)
	event.Session.WorkingDirectory = repo
	inside := recurringCommandIdentity(event)
	if outside.operandKey == inside.operandKey {
		t.Fatalf("outside-project and project-relative paths share operand key %q", outside.operandKey)
	}
}

func TestRecurringNormalizedOperandPathLowercasesWindowsRelativeRemainder(t *testing.T) {
	event := asymptoteobserve.Event{Repository: `C:\Repo`}
	got := recurringNormalizedOperandPath(`C:\Repo\Scripts\X.py`, event, "", recurringCommandDir{})
	if got != "scripts/x.py" {
		t.Fatalf("Windows relative operand = %q, want %q", got, "scripts/x.py")
	}
}

func TestRecurringCommandIdentityPreservesUnquotedWindowsAbsolutePaths(t *testing.T) {
	for _, test := range []struct {
		name     string
		repo     string
		absolute string
		relative string
	}{
		{name: "drive operand", repo: `C:\Repo`, absolute: `python C:\Repo\scripts\x.py`, relative: `python scripts/x.py`},
		{name: "UNC operand", repo: `\\server\share\Repo`, absolute: `python \\server\share\Repo\scripts\x.py`, relative: `python scripts/x.py`},
		{name: "drive program", repo: `C:\Repo`, absolute: `C:\Repo\scripts\x.py`, relative: `scripts/x.py`},
	} {
		t.Run(test.name, func(t *testing.T) {
			event := asymptoteobserve.Event{
				Repository: test.repo,
				Session:    &asymptoteobserve.SessionInfo{WorkingDirectory: test.repo},
				Command:    &asymptoteobserve.CommandInfo{Command: test.absolute},
			}
			absolute := recurringCommandIdentity(event)
			event.Command.Command = test.relative
			relative := recurringCommandIdentity(event)
			if absolute != relative || absolute.operandKey == "" {
				t.Fatalf("absolute and relative identities differ: absolute=%#v relative=%#v", absolute, relative)
			}
		})
	}
}

func TestRecurringNormalizedOperandPathUsesDotForRoot(t *testing.T) {
	repo := filepath.Join(t.TempDir(), "repo")
	event := asymptoteobserve.Event{
		Repository: repo,
		Session:    &asymptoteobserve.SessionInfo{WorkingDirectory: repo},
	}
	for _, operand := range []string{".", repo} {
		if got := recurringNormalizedOperandPath(operand, event, repo, recurringCommandDir{}); got != "." {
			t.Errorf("normalized root operand %q = %q, want .", operand, got)
		}
	}
	for _, command := range []string{"go run .", "python ."} {
		event.Command = &asymptoteobserve.CommandInfo{Command: command}
		if got := recurringCommandIdentity(event).operandKey; got != "cdb4ee2aea69" {
			t.Errorf("operand key for %q = %q, want hash of normalized dot", command, got)
		}
	}
}

func TestCandidatesFromRecurringFailuresSeparatesRedactedOperandGroups(t *testing.T) {
	var events []asymptoteobserve.Event
	for i, session := range []string{"one", "two", "three"} {
		day := "10"
		if i == 2 {
			day = "11"
		}
		for _, script := range []string{"scripts/migrate.py", "scripts/seed.py"} {
			events = append(events,
				recurringCommandEvent(session, "2026-12-"+day+"T10:00:00Z", "fail-"+session+script, "python "+script, 1, "Error: database unavailable"),
				recurringCommandEvent(session, "2026-12-"+day+"T10:01:00Z", "pass-"+session+script, "python "+script, 0, "ok"),
			)
		}
	}
	candidates, _ := recurringCandidates(t, events, RecurringFailureOptions{})
	if len(candidates) != 2 {
		t.Fatalf("redacted operand groups were merged: %#v", candidates)
	}
	if candidates[0].ID == candidates[1].ID {
		t.Fatalf("distinct operand groups have the same candidate ID: %#v", candidates)
	}
	if candidates[0].Signature == candidates[1].Signature {
		t.Fatalf("distinct operand groups have the same signature: %#v", candidates)
	}
}

func TestCandidatesFromRecurringFailuresIgnoreAllTrivialCalls(t *testing.T) {
	var events []asymptoteobserve.Event
	for i, session := range []string{"one", "two", "three"} {
		day := "10"
		if i == 2 {
			day = "11"
		}
		events = append(events, recurringCommandEvent(session, "2026-12-"+day+"T10:00:00Z", "fail-"+session, "go test ./...", 1, "FAIL package"))
		if session == "two" {
			setup := recurringCommandEvent(session, "2026-12-"+day+"T10:01:00Z", "setup-"+session, "cd /repo; echo ok; sleep 5; export X=1", 0, "ok")
			setup.Tool = &asymptoteobserve.ToolInfo{Name: "Bash", Command: setup.Command.Command}
			events = append(events, setup)
		}
		events = append(events, recurringCommandEvent(session, "2026-12-"+day+"T10:02:00Z", "pass-"+session, "go test ./...", 0, "ok"))
	}
	candidates, counts := recurringCandidates(t, events, RecurringFailureOptions{})
	if len(candidates) != 1 || counts.Inconsistent != 0 || strings.Contains(candidates[0].Body, "run Bash") {
		t.Fatalf("trivial call changed resolution: candidates=%#v counts=%#v", candidates, counts)
	}
}

func TestRecurringSubcommandIncludesRunnerTargetAndSkipsFlagValues(t *testing.T) {
	for command, want := range map[string]string{
		"npm run build":              "run build",
		"npm run lint":               "run lint",
		"cargo x build":              "x build",
		"pnpm dlx eslint":            "dlx eslint",
		"docker compose up":          "compose up",
		"go mod tidy":                "mod tidy",
		"npm run ./scripts/build.js": "run <path>",
		`npm run "$TARGET"`:          "run",
		"npm --prefix web test":      "test",
		"cargo +nightly -p app test": "test",
	} {
		if got := recurringCommandIdentity(asymptoteobserve.Event{Command: &asymptoteobserve.CommandInfo{Command: command}}).subcommand; got != want {
			t.Errorf("subcommand(%q) = %q, want %q", command, got, want)
		}
	}
	events := []asymptoteobserve.Event{
		recurringCommandEvent("one", "2026-12-10T10:00:00Z", "fail", "npm run build", 1, "Error: build failed"),
		recurringCommandEvent("one", "2026-12-10T10:01:00Z", "pass", "npm run lint", 0, "ok"),
	}
	if candidates, _ := recurringCandidates(t, events, RecurringFailureOptions{MinSessions: 1, MinDays: 1}); len(candidates) != 0 {
		t.Fatalf("npm run lint resolved npm run build: %#v", candidates)
	}
	for _, pair := range [][2]string{
		{"npm run test:unit", "npm run lint:fix"},
		{"python scripts/migrate.py", "python scripts/seed.py"},
	} {
		events := []asymptoteobserve.Event{
			recurringCommandEvent("one", "2026-12-10T10:00:00Z", "fail", pair[0], 1, "Error: command failed"),
			recurringCommandEvent("one", "2026-12-10T10:01:00Z", "other", pair[1], 0, "ok"),
		}
		if candidates, _ := recurringCandidates(t, events, RecurringFailureOptions{MinSessions: 1, MinDays: 1}); len(candidates) != 0 {
			t.Errorf("%q resolved %q: %#v", pair[1], pair[0], candidates)
		}
	}
}

func TestRecurringSubcommandConsumesGenericShortFlagValues(t *testing.T) {
	for _, test := range []struct {
		command string
		want    string
	}{
		{command: "docker compose -p proj up", want: "compose up"},
		{command: "docker run -p 8080:80 img", want: "run img"},
		{command: "npx -p typescript tsc", want: "tsc"},
	} {
		t.Run(test.command, func(t *testing.T) {
			identity := recurringCommandIdentity(asymptoteobserve.Event{Command: &asymptoteobserve.CommandInfo{Command: test.command}})
			if identity.subcommand != test.want {
				t.Fatalf("identity = %#v, want subcommand %q", identity, test.want)
			}
		})
	}
}

func TestCandidatesFromRecurringFailuresMatchesOnlySameUnknownRunnerTarget(t *testing.T) {
	target := recurringCommandIdentity(asymptoteobserve.Event{Command: &asymptoteobserve.CommandInfo{Command: `npm run "$TARGET"`}})
	other := recurringCommandIdentity(asymptoteobserve.Event{Command: &asymptoteobserve.CommandInfo{Command: `npm run "$OTHER"`}})
	same := recurringCommandIdentity(asymptoteobserve.Event{Command: &asymptoteobserve.CommandInfo{Command: `npm run "$TARGET"`}})
	if target.subcommand != "run" || other.subcommand != "run" || target.operandKey == "" || target.operandKey == other.operandKey || target != same {
		t.Fatalf("unknown runner target identities collapsed or were unstable: target=%#v other=%#v same=%#v", target, other, same)
	}

	distinct := []asymptoteobserve.Event{
		recurringCommandEvent("one", "2026-12-10T10:00:00Z", "fail", `npm run "$TARGET"`, 1, "Error: command failed"),
		recurringCommandEvent("one", "2026-12-10T10:01:00Z", "other", `npm run "$OTHER"`, 0, "ok"),
	}
	if candidates, _ := recurringCandidates(t, distinct, RecurringFailureOptions{MinSessions: 1, MinDays: 1}); len(candidates) != 0 {
		t.Fatalf("different unknown runner target resolved failure: %#v", candidates)
	}

	matching := []asymptoteobserve.Event{
		recurringCommandEvent("one", "2026-12-10T10:00:00Z", "fail", `npm run "$TARGET"`, 1, "Error: command failed"),
		recurringCommandEvent("one", "2026-12-10T10:01:00Z", "same", `npm run "$TARGET"`, 0, "ok"),
	}
	if candidates, _ := recurringCandidates(t, matching, RecurringFailureOptions{MinSessions: 1, MinDays: 1}); len(candidates) != 1 {
		t.Fatalf("same unknown runner target did not resolve failure: %#v", candidates)
	}
}

func TestRecurringShellScriptStopsAtScriptOperand(t *testing.T) {
	for _, test := range []struct {
		command string
		name    string
		sub     string
		inspect bool
	}{
		{command: "bash ./deploy.sh -config prod", name: "bash", sub: "<path>"},
		{command: "sh ./ci.sh -count=1 ./pkg", name: "sh", sub: "<path>"},
		{command: `bash --login -c 'python migrate.py'`, name: "python", sub: "<path>", inspect: true},
		{command: `bash --norc -c 'python migrate.py'`, name: "python", sub: "<path>", inspect: true},
		{command: `bash -o pipefail -c 'python migrate.py'`, name: "python", sub: "<path>", inspect: true},
		{command: `bash -O extglob -c 'python migrate.py'`, name: "python", sub: "<path>", inspect: true},
		{command: `bash +o pipefail -c 'python migrate.py'`, name: "python", sub: "<path>", inspect: true},
		{command: `bash +O extglob -c 'python migrate.py'`, name: "python", sub: "<path>", inspect: true},
		{command: `bash --rcfile profile -c 'python migrate.py'`, name: "python", sub: "<path>", inspect: true},
		{command: `bash --init-file profile -c 'python migrate.py'`, name: "python", sub: "<path>", inspect: true},
	} {
		line := shellcmd.Read(test.command)
		outer := recurringSelectedCommand(line.Commands, false)
		if outer == nil || (recurringShellScript(*outer) != "") != test.inspect {
			t.Errorf("recurringShellScript(%q) inspect = %t, want %t", test.command, outer != nil && recurringShellScript(*outer) != "", test.inspect)
		}
		got := recurringCommandIdentity(asymptoteobserve.Event{Command: &asymptoteobserve.CommandInfo{Command: test.command}})
		if got.name != test.name || got.subcommand != test.sub {
			t.Errorf("identity(%q) = %#v, want %s %s", test.command, got, test.name, test.sub)
		}
	}
}

func TestRecurringShellOperandConsumesValueOptions(t *testing.T) {
	for _, prefix := range []string{"-o pipefail", "+o posix"} {
		t.Run(prefix, func(t *testing.T) {
			testScript := recurringCommandIdentity(asymptoteobserve.Event{Command: &asymptoteobserve.CommandInfo{Command: "bash " + prefix + " ./scripts/test.sh"}})
			lintScript := recurringCommandIdentity(asymptoteobserve.Event{Command: &asymptoteobserve.CommandInfo{Command: "bash " + prefix + " ./scripts/lint.sh"}})
			if testScript.name != "bash" || testScript.subcommand != "<path>" || testScript.operandKey == "" || lintScript.subcommand != "<path>" || testScript.operandKey == lintScript.operandKey {
				t.Fatalf("shell option value became the operand: test=%#v lint=%#v", testScript, lintScript)
			}
		})
	}
}

func TestCandidatesFromRecurringFailuresResolutionDistinguishesCommandOperands(t *testing.T) {
	var events []asymptoteobserve.Event
	for i, session := range []string{"one", "two", "three"} {
		day := "10"
		fix := "fix_a.sh"
		if i == 1 {
			fix = "fix_b.sh"
		}
		if i == 2 {
			day = "11"
		}
		events = append(events,
			recurringCommandEvent(session, "2026-12-"+day+"T10:00:00Z", "fail-"+session, "go test ./...", 1, "FAIL package"),
			recurringCommandEvent(session, "2026-12-"+day+"T10:01:00Z", "fix-"+session, "bash "+fix, 0, "ok"),
			recurringCommandEvent(session, "2026-12-"+day+"T10:02:00Z", "pass-"+session, "go test ./...", 0, "ok"),
		)
	}
	candidates, counts := recurringCandidates(t, events, RecurringFailureOptions{})
	if len(candidates) != 0 || counts.Inconsistent != 1 {
		t.Fatalf("different command operands were treated as the same resolution: candidates=%#v counts=%#v", candidates, counts)
	}
}

func TestCandidatesFromRecurringFailuresResolutionKeepsConsecutiveCommandIdentities(t *testing.T) {
	var events []asymptoteobserve.Event
	for i, session := range []string{"one", "two", "three"} {
		day := "10"
		secondFix := "fix_b.sh"
		if i == 1 {
			secondFix = "fix_c.sh"
		}
		if i == 2 {
			day = "11"
		}
		events = append(events,
			recurringCommandEvent(session, "2026-12-"+day+"T10:00:00Z", "fail-"+session, "go test ./...", 1, "FAIL package"),
			recurringCommandEvent(session, "2026-12-"+day+"T10:01:00Z", "fix-a-"+session, "bash fix_a.sh", 0, "ok"),
			recurringCommandEvent(session, "2026-12-"+day+"T10:02:00Z", "fix-second-"+session, "bash "+secondFix, 0, "ok"),
			recurringCommandEvent(session, "2026-12-"+day+"T10:03:00Z", "pass-"+session, "go test ./...", 0, "ok"),
		)
	}
	candidates, counts := recurringCandidates(t, events, RecurringFailureOptions{})
	if len(candidates) != 0 || counts.Inconsistent != 1 {
		t.Fatalf("different consecutive command operands were treated as the same resolution: candidates=%#v counts=%#v", candidates, counts)
	}
}

func TestRecurringDirectScriptPathIdentity(t *testing.T) {
	repo := filepath.Join(t.TempDir(), "repo")
	event := asymptoteobserve.Event{
		Repository: repo,
		Session:    &asymptoteobserve.SessionInfo{WorkingDirectory: repo},
		Command:    &asymptoteobserve.CommandInfo{Command: "cd a && ./run.sh"},
	}
	a := recurringCommandIdentity(event)
	event.Command.Command = "cd b && ./run.sh"
	b := recurringCommandIdentity(event)
	if a.name != "<path>" || b.name != "<path>" || a.operandKey == b.operandKey {
		t.Fatalf("direct scripts in different directories were not distinct: a=%#v b=%#v", a, b)
	}
	event.Command.Command = "./run.sh"
	relative := recurringCommandIdentity(event)
	event.Command.Command = strconv.Quote(filepath.Join(repo, "run.sh"))
	absolute := recurringCommandIdentity(event)
	if relative.name != "<path>" || relative != absolute {
		t.Fatalf("relative and absolute root scripts did not match: relative=%#v absolute=%#v", relative, absolute)
	}

	events := []asymptoteobserve.Event{
		recurringCommandEvent("one", "2026-12-10T10:00:00Z", "fail", "./run.sh", 1, "Error: script failed"),
		recurringCommandEvent("one", "2026-12-10T10:01:00Z", "pass", strconv.Quote(filepath.Join(repo, "run.sh")), 0, "ok"),
	}
	for i := range events {
		events[i].Repository = repo
		events[i].Session.WorkingDirectory = repo
	}
	project := asymptoteobserve.LearningProjectV1{ID: "sha256:project", Path: repo}
	candidates, _ := CandidatesFromRecurringFailures(project, RecurringFailurePhases(events), RecurringFailureOptions{MinSessions: 1, MinDays: 1})
	if len(candidates) != 1 {
		t.Fatalf("direct root script did not produce candidate: %#v", candidates)
	}
	if text := candidates[0].Title + candidates[0].Body; strings.Contains(text, "./run.sh") || !strings.Contains(text, "<path>") {
		t.Fatalf("direct script display was not normalized: %q", text)
	}
}

func TestCandidatesFromRecurringFailuresIgnoreFailedAndReadOnlyResolutionPhases(t *testing.T) {
	var events []asymptoteobserve.Event
	for i, session := range []string{"one", "two", "three"} {
		day := "10"
		if i == 2 {
			day = "11"
		}
		prefix := "2026-12-" + day + "T10:0"
		events = append(events, recurringCommandEvent(session, prefix+"0:00Z", "fail-"+session, "go test ./...", 1, "FAIL package"))
		if i == 0 {
			events = append(events,
				recurringToolEvent(session, prefix+"1:00Z", "todo-"+session, "TodoWrite", "tool.completed"),
				recurringToolEvent(session, prefix+"2:00Z", "web-"+session, "WebSearch", "tool.completed"),
			)
		}
		failedEdit := recurringEditEvent(session, prefix+"3:00Z", "failed-edit-"+session, "/repo/store.go")
		failedEdit.Event.Action = "tool.failed"
		events = append(events, failedEdit,
			recurringEditEvent(session, prefix+"4:00Z", "edit-"+session, "/repo/store.go"),
			recurringCommandEvent(session, prefix+"5:00Z", "pass-"+session, "go test ./...", 0, "ok"),
		)
	}
	candidates, counts := recurringCandidates(t, events, RecurringFailureOptions{})
	if len(candidates) != 1 || counts.Inconsistent != 0 || !strings.Contains(candidates[0].Body, "edit store.go, then run go test successfully") {
		t.Fatalf("read-only or failed phases changed resolution: candidates=%#v counts=%#v", candidates, counts)
	}
}

func TestCandidatesFromRecurringFailuresRequireCompletedFileWrites(t *testing.T) {
	actions := []string{"tool.started", "tool.call", "tool.execute.before", "tool.execution_start"}
	var events []asymptoteobserve.Event
	for i, session := range []string{"one", "two", "three"} {
		day := "10"
		if i == 2 {
			day = "11"
		}
		events = append(events, recurringCommandEvent(session, "2026-12-"+day+"T10:00:00Z", "fail-"+session, "go test ./...", 1, "FAIL package"))
		for j, action := range actions {
			invocation := recurringToolEvent(session, "2026-12-"+day+"T10:0"+string(rune('1'+j))+":00Z", "invoke-"+session+string(rune('0'+j)), "apply_patch", action)
			invocation.File = &asymptoteobserve.FileInfo{Path: "/repo/store.go", Operation: "modify"}
			events = append(events, invocation)
		}
		events = append(events,
			recurringEditEvent(session, "2026-12-"+day+"T10:05:00Z", "edit-"+session, "/repo/store.go"),
			recurringCommandEvent(session, "2026-12-"+day+"T10:06:00Z", "pass-"+session, "go test ./...", 0, "ok"),
		)
	}
	candidates, counts := recurringCandidates(t, events, RecurringFailureOptions{})
	if len(candidates) != 1 || counts.Inconsistent != 0 || !strings.Contains(candidates[0].Body, "edit store.go, then run go test successfully") {
		t.Fatalf("invocation-like file blocks changed resolution: candidates=%#v counts=%#v", candidates, counts)
	}
}

func TestRecurringCommandFallbackIsSharedByFailureAndReadOnlyChecks(t *testing.T) {
	failure := asymptoteobserve.Event{
		Event: asymptoteobserve.EventInfo{Action: "command.executed"},
		Tool:  &asymptoteobserve.ToolInfo{Name: "Bash", Command: "go test ./..."},
		GenAI: &asymptoteobserve.GenAIInfo{Tool: &asymptoteobserve.GenAIToolInfo{Call: &asymptoteobserve.GenAIToolCallInfo{Result: "FAIL package"}}},
	}
	if !recurringFailurePhase(asymptoteobserve.PhaseView{Event: failure}) {
		t.Fatal("Tool.Command fallback was not used for failure detection")
	}
	read := asymptoteobserve.Event{Command: &asymptoteobserve.CommandInfo{}, Tool: &asymptoteobserve.ToolInfo{Name: "Bash", Command: "git rev-parse HEAD"}}
	identity := recurringCommandIdentity(read)
	if identity.name != "git" || !recurringReadOnlyStep(read, identity.name) {
		t.Fatalf("Command then Tool.Command fallback was not used for read-only detection: %#v", identity)
	}
}

func TestRecurringReadOnlyStepCoversInspectionAndPlanningTools(t *testing.T) {
	for _, name := range []string{"TodoWrite", "TodoRead", "WebSearch", "WebFetch", "LS", "Glob", "Grep", "Read", "NotebookRead", "Task", "Agent", "update_plan"} {
		event := asymptoteobserve.Event{Tool: &asymptoteobserve.ToolInfo{Name: name}}
		if !recurringReadOnlyStep(event, name) {
			t.Errorf("tool %q was not treated as read-only/no-op", name)
		}
	}
	for _, command := range []string{
		"git branch", "git rev-parse HEAD", "git show", "git log", "git diff", "git status", "git remote",
		"sed -n 1,20p file", "head file", "tail file", "wc file", "find . -name x", "rg x", "which go", "pwd", "env",
	} {
		event := asymptoteobserve.Event{Command: &asymptoteobserve.CommandInfo{Command: command}}
		identity := recurringCommandIdentity(event)
		if identity.name != "" && !recurringReadOnlyStep(event, identity.name) {
			t.Errorf("command %q was not treated as read-only", command)
		}
	}
}

func TestCandidatesFromRecurringFailuresMatchesSubcommand(t *testing.T) {
	events := []asymptoteobserve.Event{
		recurringCommandEvent("one", "2026-12-10T10:00:00Z", "fail", "git -C /repo --no-pager push", 1, "fatal: rejected"),
		recurringCommandEvent("one", "2026-12-10T10:01:00Z", "status", "git -c color.ui=false status", 0, "ok"),
	}
	if candidates, _ := recurringCandidates(t, events, RecurringFailureOptions{MinSessions: 1, MinDays: 1}); len(candidates) != 0 {
		t.Fatalf("git status resolved git push: %#v", candidates)
	}
	events = append(events, recurringCommandEvent("one", "2026-12-10T10:02:00Z", "pass", "git push", 0, "ok"))
	if candidates, _ := recurringCandidates(t, events, RecurringFailureOptions{MinSessions: 1, MinDays: 1}); len(candidates) != 1 {
		t.Fatalf("git global options hid matching push: %#v", candidates)
	}
}

func TestCandidatesFromRecurringFailuresSubcommandSeparatesSignatureTitleAndID(t *testing.T) {
	buildEvents := []asymptoteobserve.Event{
		recurringCommandEvent("one", "2026-12-10T10:00:00Z", "build-fail", "go build ./...", 1, "Error: package failed"),
		recurringCommandEvent("one", "2026-12-10T10:01:00Z", "build-pass", "go build ./...", 0, "ok"),
	}
	testEvents := []asymptoteobserve.Event{
		recurringCommandEvent("one", "2026-12-10T10:00:00Z", "test-fail", "go test ./...", 1, "Error: package failed"),
		recurringCommandEvent("one", "2026-12-10T10:01:00Z", "test-pass", "go test ./...", 0, "ok"),
	}
	build, _ := recurringCandidates(t, buildEvents, RecurringFailureOptions{MinSessions: 1, MinDays: 1})
	test, _ := recurringCandidates(t, testEvents, RecurringFailureOptions{MinSessions: 1, MinDays: 1})
	if len(build) != 1 || len(test) != 1 {
		t.Fatalf("build=%#v test=%#v", build, test)
	}
	if build[0].Signature != "go build: Error: package failed" || !strings.Contains(build[0].Title, "go build") {
		t.Fatalf("build candidate did not include subcommand: %#v", build[0])
	}
	if test[0].Signature != "go test: Error: package failed" || !strings.Contains(test[0].Title, "go test") || build[0].ID == test[0].ID {
		t.Fatalf("subcommand did not separate candidate: build=%#v test=%#v", build[0], test[0])
	}
}

func TestCandidatesFromRecurringFailuresDifferentErrorStartsRecord(t *testing.T) {
	var events []asymptoteobserve.Event
	for i, session := range []string{"one", "two", "three"} {
		day := "10"
		if i == 2 {
			day = "11"
		}
		events = append(events,
			recurringCommandEvent(session, "2026-12-"+day+"T10:00:00Z", "a-"+session, "go test ./...", 1, "FAIL error A"),
			recurringCommandEvent(session, "2026-12-"+day+"T10:01:00Z", "b-"+session, "go test ./...", 1, "FAIL error B"),
			recurringEditEvent(session, "2026-12-"+day+"T10:02:00Z", "edit-"+session, "/repo/store.go"),
			recurringCommandEvent(session, "2026-12-"+day+"T10:03:00Z", "pass-"+session, "go test ./...", 0, "ok"),
		)
	}
	candidates, counts := recurringCandidates(t, events, RecurringFailureOptions{})
	if len(candidates) != 2 || counts.Failures != 6 || counts.Resolved != 6 {
		t.Fatalf("different errors were consumed as retries: candidates=%#v counts=%#v", candidates, counts)
	}
}

func TestRecurringReadOnlyGitSkipsGlobalOptionsAndToolCommandFallback(t *testing.T) {
	event := asymptoteobserve.Event{Tool: &asymptoteobserve.ToolInfo{Name: "Bash", Command: "git -C /repo --no-pager status"}}
	if recurringCommandName(event) != "git" || !recurringReadOnlyStep(event, "git") {
		t.Fatalf("git status through Tool.Command was not read-only: %#v", event)
	}
}

func TestRecurringTestCommandVariants(t *testing.T) {
	for _, command := range []string{"python -m pytest", "npx jest", "npx vitest", "make test", "uv run pytest"} {
		if !recurringTestCommand(command) {
			t.Errorf("%q was not recognized as a test command", command)
		}
	}
}

func TestRecurringCandidateEvidenceOrderBreaksSessionTies(t *testing.T) {
	group := recurringGroup{
		signature: "go: FAIL package",
		command:   "go",
		errorLine: "FAIL package",
		records: []recurringRecord{
			{sessionKey: "codex\x00one", session: asymptoteobserve.LearningSessionRefV1{Harness: "codex", ID: "one"}, day: "2026-12-10", evidence: map[string][]string{"trace": {"z"}}, resolution: []string{"run go successfully"}},
			{sessionKey: "codex\x00one", session: asymptoteobserve.LearningSessionRefV1{Harness: "codex", ID: "one"}, day: "2026-12-10", evidence: map[string][]string{"trace": {"a"}}, resolution: []string{"run go successfully"}},
		},
	}
	candidate := group.candidate(asymptoteobserve.LearningProjectV1{ID: "project"}, 1, 1)
	if got := strings.Join(candidate.Evidence[0].EventIDs, ","); got != "a,z" {
		t.Fatalf("evidence order = %q, want deterministic event ID order", got)
	}
}

func TestCandidatesFromRecurringFailuresScopesEvidenceEventIDsToTrace(t *testing.T) {
	copyFor := func(event asymptoteobserve.Event, harness, eventID string) asymptoteobserve.Event {
		event.Harness.Name = harness
		event.Event.ID = eventID
		if harness == "codex_cli" {
			event.Harness.CollectionMethod = asymptoteobserve.CollectionMethodHook
		} else {
			event.Harness.CollectionMethod = asymptoteobserve.CollectionMethodOTLP
		}
		return event
	}
	failure := recurringCommandEvent("one", "2026-12-10T10:00:00Z", "cli-fail", "go test ./...", 1, "FAIL package")
	failure.GenAI = recurringCall("failure-call")
	retry := recurringCommandEvent("one", "2026-12-10T10:01:00Z", "cli-retry", "go test ./...", 1, "FAIL package")
	retry.GenAI = recurringCall("retry-call")
	success := recurringCommandEvent("one", "2026-12-10T10:02:00Z", "cli-pass", "go test ./...", 0, "ok")
	success.GenAI = recurringCall("success-call")
	events := []asymptoteobserve.Event{
		copyFor(failure, "codex_cli", "cli-fail"), copyFor(failure, "codex_desktop", "desktop-fail"),
		copyFor(retry, "codex_cli", "cli-retry"), copyFor(retry, "codex_desktop", "desktop-retry"),
		copyFor(success, "codex_cli", "cli-pass"), copyFor(success, "codex_desktop", "desktop-pass"),
	}
	candidates, _ := recurringCandidates(t, events, RecurringFailureOptions{MinSessions: 1, MinDays: 1})
	if len(candidates) != 1 || len(candidates[0].Evidence) != 2 {
		t.Fatalf("candidate evidence = %#v", candidates)
	}
	want := []struct {
		trace string
		ids   string
	}{
		{"session:codex_cli:one", "cli-fail,cli-pass,cli-retry"},
		{"session:codex_desktop:one", "desktop-fail,desktop-pass,desktop-retry"},
	}
	for i, evidence := range candidates[0].Evidence {
		if evidence.TraceID != want[i].trace || strings.Join(evidence.EventIDs, ",") != want[i].ids {
			t.Fatalf("evidence[%d] = %#v, want trace %q ids %q", i, evidence, want[i].trace, want[i].ids)
		}
	}
}

func TestCandidatesFromRecurringFailuresIgnoresReadOnlyResolutionSteps(t *testing.T) {
	reads := [][]string{
		{"cat store.go", "git status"},
		{"grep TODO store.go", "ls"},
		{"rg TODO", "git diff"},
	}
	var events []asymptoteobserve.Event
	for i, session := range []string{"one", "two", "three"} {
		day := "10"
		if i == 2 {
			day = "11"
		}
		events = append(events, recurringCommandEvent(session, "2026-12-"+day+"T10:00:00Z", "fail-"+session, "go test ./...", 1, "FAIL package"))
		for j, command := range reads[i] {
			events = append(events, recurringCommandEvent(session, "2026-12-"+day+"T10:0"+string(rune('1'+j))+":00Z", "read-"+session+string(rune('0'+j)), command, 0, "ok"))
		}
		events = append(events,
			recurringEditEvent(session, "2026-12-"+day+"T10:03:00Z", "edit-"+session, "/repo/store.go"),
			recurringCommandEvent(session, "2026-12-"+day+"T10:04:00Z", "pass-"+session, "go test ./...", 0, "ok"),
		)
	}
	candidates, counts := recurringCandidates(t, events, RecurringFailureOptions{})
	if len(candidates) != 1 || counts.Inconsistent != 0 || !strings.Contains(candidates[0].Body, "edit store.go, then run go test successfully") {
		t.Fatalf("read-only steps changed resolution: %#v, counts=%#v", candidates, counts)
	}
}

func TestCandidatesFromRecurringFailuresIgnoresNormalizedFileReadActions(t *testing.T) {
	reads := [][]string{
		{"read_file"},
		{"read_file", "grep_search"},
		{"grep_search", "read_file", "grep_search"},
	}
	var events []asymptoteobserve.Event
	for i, session := range []string{"one", "two", "three"} {
		day := "10"
		if i == 2 {
			day = "11"
		}
		events = append(events, recurringCommandEvent(session, "2026-12-"+day+"T10:00:00Z", "fail-"+session, "go test", 1, "FAIL package"))
		for j, name := range reads[i] {
			read := recurringToolEvent(session, "2026-12-"+day+"T10:0"+strconv.Itoa(j+1)+":00Z", "read-"+session+strconv.Itoa(j), name, "file.read")
			read.Harness.Name = "gemini_cli"
			read.GenAI.Tool.Call.Result = "ok"
			events = append(events, read)
		}
		events = append(events,
			recurringEditEvent(session, "2026-12-"+day+"T10:05:00Z", "edit-"+session, "/repo/store.go"),
			recurringCommandEvent(session, "2026-12-"+day+"T10:06:00Z", "pass-"+session, "go test", 0, "ok"),
		)
	}
	for i := range events {
		events[i].Harness.Name = "gemini_cli"
	}
	candidates, counts := recurringCandidates(t, events, RecurringFailureOptions{})
	if len(candidates) != 1 || counts.Inconsistent != 0 {
		t.Fatalf("normalized file reads changed resolution consistency: candidates=%#v counts=%#v", candidates, counts)
	}
	body := candidates[0].Body
	if strings.Contains(body, "run read_file") || strings.Contains(body, "run grep_search") || !strings.Contains(body, "edit store.go, then run go test successfully") {
		t.Fatalf("normalized file reads appeared in resolution: %q", body)
	}
}

func TestRecurringFailurePhaseTrustsSuccessfulOutcome(t *testing.T) {
	event := recurringCommandEvent("one", "2026-12-10T10:00:00Z", "pass", "go test ./...", 0, "Error appears in a passing assertion")
	phase := RecurringFailurePhases([]asymptoteobserve.Event{event})[0]
	if recurringFailurePhase(phase) {
		t.Fatalf("successful phase was treated as a failure: %#v", phase)
	}
}

func TestCandidatesFromRecurringFailuresSortsPhasesByTimestamp(t *testing.T) {
	var events []asymptoteobserve.Event
	for i, session := range []string{"one", "two", "three"} {
		day := "10"
		if i == 2 {
			day = "11"
		}
		events = append(events,
			recurringCommandEvent(session, "2026-12-"+day+"T10:02:00Z", "pass-"+session, "go test ./...", 0, "ok"),
			recurringEditEvent(session, "2026-12-"+day+"T10:01:00Z", "edit-"+session, "/repo/store.go"),
			recurringCommandEvent(session, "2026-12-"+day+"T10:00:00Z", "fail-"+session, "go test ./...", 1, "FAIL package"),
		)
	}
	if candidates, _ := recurringCandidates(t, events, RecurringFailureOptions{}); len(candidates) != 1 {
		t.Fatalf("out-of-order phases produced %#v", candidates)
	}
}

func TestCandidatesFromRecurringFailuresUsesOriginalHarnessForEvidenceTrace(t *testing.T) {
	var events []asymptoteobserve.Event
	for i, session := range []string{"one", "two", "three"} {
		day := "10"
		if i == 2 {
			day = "11"
		}
		failure := recurringCommandEvent(session, "2026-12-"+day+"T10:00:00Z", "fail-"+session, "go test ./...", 1, "FAIL package")
		failure.Harness.Name = "codex_desktop"
		success := recurringCommandEvent(session, "2026-12-"+day+"T10:01:00Z", "pass-"+session, "go test ./...", 0, "ok")
		success.Harness.Name = "codex_desktop"
		events = append(events, failure, success)
	}
	candidates, _ := recurringCandidates(t, events, RecurringFailureOptions{})
	if len(candidates) != 1 {
		t.Fatalf("candidates = %#v", candidates)
	}
	want := map[string]bool{
		"session:codex_desktop:one":   true,
		"session:codex_desktop:two":   true,
		"session:codex_desktop:three": true,
	}
	for i, evidence := range candidates[0].Evidence {
		if !want[evidence.TraceID] {
			t.Fatalf("evidence[%d].trace_id = %q, want original codex_desktop session", i, evidence.TraceID)
		}
		delete(want, evidence.TraceID)
	}
	if len(want) != 0 {
		t.Fatalf("missing evidence traces: %#v", want)
	}
}

func recurringCommandEvent(session, timestamp, eventID, command string, exit int, output string) asymptoteobserve.Event {
	return asymptoteobserve.Event{
		Timestamp: timestamp,
		Event:     asymptoteobserve.EventInfo{ID: eventID, Action: "command.executed"},
		Harness:   asymptoteobserve.HarnessInfo{Name: "codex"},
		Session:   &asymptoteobserve.SessionInfo{ID: session},
		Command:   &asymptoteobserve.CommandInfo{Command: command, ExitCode: &exit, Output: output},
	}
}

func recurringToolEvent(session, timestamp, eventID, name, action string) asymptoteobserve.Event {
	return asymptoteobserve.Event{
		Timestamp: timestamp,
		Event:     asymptoteobserve.EventInfo{ID: eventID, Action: action},
		Harness:   asymptoteobserve.HarnessInfo{Name: "codex"},
		Session:   &asymptoteobserve.SessionInfo{ID: session},
		Tool:      &asymptoteobserve.ToolInfo{Name: name},
		GenAI:     &asymptoteobserve.GenAIInfo{Tool: &asymptoteobserve.GenAIToolInfo{Name: name, Call: &asymptoteobserve.GenAIToolCallInfo{ID: eventID}}},
	}
}

func recurringEditEvent(session, timestamp, eventID, path string) asymptoteobserve.Event {
	return asymptoteobserve.Event{
		Timestamp: timestamp,
		Event:     asymptoteobserve.EventInfo{ID: eventID, Action: "file.modified"},
		Harness:   asymptoteobserve.HarnessInfo{Name: "codex"},
		Session:   &asymptoteobserve.SessionInfo{ID: session},
		File:      &asymptoteobserve.FileInfo{Path: path, Operation: "modify"},
	}
}

func recurringCall(id string) *asymptoteobserve.GenAIInfo {
	return &asymptoteobserve.GenAIInfo{Tool: &asymptoteobserve.GenAIToolInfo{Call: &asymptoteobserve.GenAIToolCallInfo{ID: id}}}
}

func recurringCandidates(t *testing.T, events []asymptoteobserve.Event, opts RecurringFailureOptions) ([]asymptoteobserve.LearningCandidateV1, RecurringFailureCounts) {
	t.Helper()
	repo := filepath.Join(t.TempDir(), "repo")
	owned := make([]asymptoteobserve.Event, len(events))
	for i, event := range events {
		owned[i] = event
		owned[i].Repository = repo
		if owned[i].Session != nil {
			session := *owned[i].Session
			session.WorkingDirectory = repo
			owned[i].Session = &session
		}
		if owned[i].File != nil {
			file := *owned[i].File
			file.Path = filepath.Join(repo, filepath.Base(file.Path))
			owned[i].File = &file
		}
	}
	project := asymptoteobserve.LearningProjectV1{ID: "sha256:project", Path: repo}
	return CandidatesFromRecurringFailures(project, RecurringFailurePhases(owned), opts)
}
