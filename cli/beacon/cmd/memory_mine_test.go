package cmd

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/learning"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

func TestMemoryCandidatesMineAllPatternsAndIdempotency(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	project := filepath.Join(t.TempDir(), "demo-repo")
	if err := os.MkdirAll(project, 0o755); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(t.TempDir(), "logs", "runtime.jsonl")
	if err := os.MkdirAll(filepath.Dir(logPath), 0o755); err != nil {
		t.Fatal(err)
	}

	writeLine := func(ev asymptoteobserve.Event) string {
		t.Helper()
		b, err := json.Marshal(ev)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	exitCode := func(v int) *int { return &v }

	// Session 1: fail_then_fix where the passing event omits working_directory (e.g. OTLP export)
	// to verify session-level project grouping keeps the session intact.
	s1Fail := asymptoteobserve.Event{
		Timestamp: "2026-12-28T10:00:00Z",
		Event:     asymptoteobserve.EventInfo{ID: "mine-s1-1", Kind: asymptoteobserve.KindAgentRuntime, Action: "command.executed"},
		Harness:   asymptoteobserve.HarnessInfo{Name: "claude_code"},
		Session:   &asymptoteobserve.SessionInfo{ID: "sess-1", WorkingDirectory: project},
		Command:   &asymptoteobserve.CommandInfo{Command: "make build", ExitCode: exitCode(2), Output: "build failed: missing target"},
	}
	s1Pass := asymptoteobserve.Event{
		Timestamp: "2026-12-28T10:00:15Z",
		Event:     asymptoteobserve.EventInfo{ID: "mine-s1-2", Kind: asymptoteobserve.KindAgentRuntime, Action: "command.executed"},
		Harness:   asymptoteobserve.HarnessInfo{Name: "claude_code"},
		Session:   &asymptoteobserve.SessionInfo{ID: "sess-1"},
		Command:   &asymptoteobserve.CommandInfo{Command: "make build-hooks-current", ExitCode: exitCode(0)},
	}

	// Session 2: tests_red_to_green.
	s2Red := asymptoteobserve.Event{
		Timestamp: "2026-12-28T10:05:00Z",
		Event:     asymptoteobserve.EventInfo{ID: "mine-s2-1", Kind: asymptoteobserve.KindAgentRuntime, Action: "command.executed"},
		Harness:   asymptoteobserve.HarnessInfo{Name: "codex_cli"},
		Session:   &asymptoteobserve.SessionInfo{ID: "sess-2", WorkingDirectory: project},
		Command:   &asymptoteobserve.CommandInfo{Command: "go test ./...", ExitCode: exitCode(1), Output: "--- FAIL: TestMine (0.00s)"},
	}
	s2Edit := asymptoteobserve.Event{
		Timestamp: "2026-12-28T10:05:10Z",
		Event:     asymptoteobserve.EventInfo{ID: "mine-s2-2", Kind: asymptoteobserve.KindAgentRuntime, Action: "file.modified"},
		Harness:   asymptoteobserve.HarnessInfo{Name: "codex_cli"},
		Session:   &asymptoteobserve.SessionInfo{ID: "sess-2", WorkingDirectory: project},
		File:      &asymptoteobserve.FileInfo{Path: "mine.go", Operation: "modify"},
	}
	s2Green := asymptoteobserve.Event{
		Timestamp: "2026-12-28T10:05:20Z",
		Event:     asymptoteobserve.EventInfo{ID: "mine-s2-3", Kind: asymptoteobserve.KindAgentRuntime, Action: "command.executed"},
		Harness:   asymptoteobserve.HarnessInfo{Name: "codex_cli"},
		Session:   &asymptoteobserve.SessionInfo{ID: "sess-2", WorkingDirectory: project},
		Command:   &asymptoteobserve.CommandInfo{Command: "go test ./...", ExitCode: exitCode(0)},
	}

	// Session 3: user_correction.
	s3Act := asymptoteobserve.Event{
		Timestamp: "2026-12-28T10:10:00Z",
		Event:     asymptoteobserve.EventInfo{ID: "mine-s3-1", Kind: asymptoteobserve.KindAgentRuntime, Action: "command.executed"},
		Harness:   asymptoteobserve.HarnessInfo{Name: "cursor"},
		Session:   &asymptoteobserve.SessionInfo{ID: "sess-3", WorkingDirectory: project},
		Command:   &asymptoteobserve.CommandInfo{Command: "npm test", ExitCode: exitCode(0)},
	}
	s3Prompt := asymptoteobserve.Event{
		Timestamp: "2026-12-28T10:10:05Z",
		Event:     asymptoteobserve.EventInfo{ID: "mine-s3-2", Kind: asymptoteobserve.KindAgentRuntime, Action: "prompt.submitted"},
		Harness:   asymptoteobserve.HarnessInfo{Name: "cursor"},
		Session:   &asymptoteobserve.SessionInfo{ID: "sess-3", WorkingDirectory: project},
		Prompt:    &asymptoteobserve.PromptInfo{Text: "Don't run npm here, use bun test instead."},
	}

	// Session 4: denied_approval followed by alternative.
	s4Deny := asymptoteobserve.Event{
		Timestamp: "2026-12-28T10:15:00Z",
		Event:     asymptoteobserve.EventInfo{ID: "mine-s4-1", Kind: asymptoteobserve.KindAgentRuntime, Action: "approval.denied"},
		Harness:   asymptoteobserve.HarnessInfo{Name: "claude_code"},
		Session:   &asymptoteobserve.SessionInfo{ID: "sess-4", WorkingDirectory: project},
		Action:    &asymptoteobserve.ActionInfo{ID: "act-deny-4"},
		Approval:  &asymptoteobserve.ApprovalInfo{Required: true, Decision: "deny"},
		Command:   &asymptoteobserve.CommandInfo{Command: "rm -rf dist"},
	}
	s4Alt := asymptoteobserve.Event{
		Timestamp: "2026-12-28T10:15:08Z",
		Event:     asymptoteobserve.EventInfo{ID: "mine-s4-2", Kind: asymptoteobserve.KindAgentRuntime, Action: "command.executed"},
		Harness:   asymptoteobserve.HarnessInfo{Name: "claude_code"},
		Session:   &asymptoteobserve.SessionInfo{ID: "sess-4", WorkingDirectory: project},
		Action:    &asymptoteobserve.ActionInfo{ID: "act-alt-4"},
		Command:   &asymptoteobserve.CommandInfo{Command: "ls -la dist", ExitCode: exitCode(0)},
	}

	lines := []string{
		writeLine(s1Fail), writeLine(s1Pass),
		writeLine(s2Red), writeLine(s2Edit), writeLine(s2Green),
		writeLine(s3Act), writeLine(s3Prompt),
		writeLine(s4Deny), writeLine(s4Alt),
	}
	if err := os.WriteFile(logPath, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// First run creates 4 candidates.
	res1 := runMemoryMineJSON(t, logPath, "", "", "")
	if res1.Sessions != 4 || res1.Created != 4 || res1.Existing != 0 || len(res1.Candidates) != 4 {
		t.Fatalf("first run = %+v", res1)
	}
	if res1.Counts.FailThenFix != 1 || res1.Counts.TestsRedToGreen != 1 || res1.Counts.UserCorrection != 1 || res1.Counts.DeniedApproval != 1 {
		t.Fatalf("first run counts = %+v", res1.Counts)
	}
	for _, c := range res1.Candidates {
		if c.FailureSignature == "" || c.Body == "" || len(c.Evidence) == 0 {
			t.Fatalf("candidate missing required fields: %+v", c)
		}
	}

	// Second run on the same log creates 0 duplicates.
	res2 := runMemoryMineJSON(t, logPath, "", "", "")
	if res2.Created != 0 || res2.Existing != 4 || len(res2.Candidates) != 4 {
		t.Fatalf("second run should be idempotent, got %+v", res2)
	}
	stored, err := learning.Open(learning.PathForRuntimeLog(logPath)).ListCandidates(learning.Query{ProjectPath: project})
	if err != nil || len(stored) != 4 {
		t.Fatalf("stored candidates = %d, err = %v", len(stored), err)
	}

	// --session restricts output to one session.
	resSess := runMemoryMineJSON(t, logPath, "", "", "sess-2")
	if resSess.Sessions != 1 || len(resSess.Candidates) != 1 || resSess.Counts.TestsRedToGreen != 1 {
		t.Fatalf("session-filtered run = %+v", resSess)
	}

	// --since restricts to sessions at or after the cutoff.
	resSince := runMemoryMineJSON(t, logPath, "", "2026-12-28T10:12:00Z", "")
	if len(resSince.Candidates) != 1 || resSince.Counts.DeniedApproval != 1 {
		t.Fatalf("since-filtered run = %+v", resSince)
	}

	// `candidates show` prints the failure signature in text output.
	prevOpts := memoryOpts
	t.Cleanup(func() { memoryOpts = prevOpts })
	memoryOpts = prevOpts
	memoryOpts.userMode = true
	memoryOpts.systemMode = false
	memoryOpts.logPath = logPath
	memoryOpts.jsonOutput = false
	var showOut bytes.Buffer
	showCmd := &cobra.Command{}
	showCmd.SetOut(&showOut)
	if err := runMemoryCandidatesShow(showCmd, []string{res1.Candidates[0].ID}); err != nil {
		t.Fatalf("runMemoryCandidatesShow: %v", err)
	}
	if !strings.Contains(showOut.String(), "Failure signature: "+res1.Candidates[0].FailureSignature) {
		t.Fatalf("candidates show output missing failure signature:\n%s", showOut.String())
	}
}

func TestMemoryCandidatesMineRejectsInvalidSince(t *testing.T) {
	prevOpts, prevSince, prevSess := memoryOpts, memoryMineSince, memoryMineSession
	t.Cleanup(func() {
		memoryOpts, memoryMineSince, memoryMineSession = prevOpts, prevSince, prevSess
	})
	memoryMineSince = "not-a-timestamp"
	memoryMineSession = ""
	cmd := &cobra.Command{}
	if err := runMemoryCandidatesMine(cmd, nil); err == nil || !strings.Contains(err.Error(), "RFC3339") {
		t.Fatalf("expected RFC3339 error, got %v", err)
	}
}

func runMemoryMineJSON(t *testing.T, logPath, project, since, session string) memoryMineResult {
	t.Helper()
	prevOpts, prevSince, prevSess := memoryOpts, memoryMineSince, memoryMineSession
	t.Cleanup(func() {
		memoryOpts, memoryMineSince, memoryMineSession = prevOpts, prevSince, prevSess
	})
	memoryOpts = prevOpts
	memoryOpts.userMode = true
	memoryOpts.systemMode = false
	memoryOpts.logPath = logPath
	memoryOpts.projectPath = project
	memoryOpts.jsonOutput = true
	memoryMineSince = since
	memoryMineSession = session

	var stdout, stderr bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	if err := runMemoryCandidatesMine(cmd, nil); err != nil {
		t.Fatalf("runMemoryCandidatesMine failed: %v (stderr=%q)", err, stderr.String())
	}
	var result memoryMineResult
	if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
		t.Fatalf("unmarshal mine json: %v\n%s", err, stdout.String())
	}
	return result
}
