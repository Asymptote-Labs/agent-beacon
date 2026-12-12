package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/gitlink"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
)

func TestGitVerifyTextJSONStrictAndCustomCommand(t *testing.T) {
	root := gitCommandRepo(t)
	base := commitVerifyFile(t, root, "base.txt", "base", "base")
	pass := commitVerifyFile(t, root, "pass.go", "pass", "pass commit")
	fail := commitVerifyFile(t, root, "fail.go", "fail", "fail commit")
	unverified := commitVerifyFile(t, root, "unverified.go", "unverified", "unverified commit")
	custom := commitVerifyFile(t, root, "custom.go", "custom", "custom commit")
	_ = pass
	_ = fail
	_ = unverified
	_ = custom

	for sha, link := range map[string]string{
		pass: "beacon:codex/session-pass", fail: "beacon:claude_code/session-fail",
		unverified: "beacon:cursor/session-unverified", custom: "beacon:codex/session-custom",
	} {
		mustGit(t, root, "notes", "--ref="+gitlink.NotesRef, "add", "-m", link, sha)
	}
	mustGit(t, root, "config", "beacon.testCommands", "just verify*")

	now := time.Now().Add(-time.Minute)
	exit0, exit2 := 0, 2
	events := []schema.Event{
		verifyLogWrite(now, "codex", "session-pass", root, "pass.go"),
		prSummaryEvent(now.Add(time.Second), "codex", "session-pass", root, "command.executed", nil, &schema.CommandInfo{Command: "go test ./...", ExitCode: &exit0}, nil),
		verifyLogWrite(now, "claude_code", "session-fail", root, "fail.go"),
		prSummaryEvent(now.Add(time.Second), "claude_code", "session-fail", root, "command.executed", nil, &schema.CommandInfo{Command: "go test ./...", ExitCode: &exit2}, nil),
		prSummaryEvent(now, "cursor", "session-unverified", root, "command.executed", nil, &schema.CommandInfo{Command: "go test ./...", ExitCode: &exit0}, nil),
		verifyLogWrite(now.Add(time.Second), "cursor", "session-unverified", root, "unverified.go"),
		verifyLogWrite(now, "codex", "session-custom", root, "custom.go"),
		prSummaryEvent(now.Add(time.Second), "codex", "session-custom", root, "command.executed", nil, &schema.CommandInfo{Command: "just verify --all", ExitCode: &exit0}, nil),
	}
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	writePRSummaryEvents(t, logPath, events)
	rangeArg := base + "..HEAD"

	text, err := runGit(t, "verify", "--cwd", root, "--log-path", logPath, rangeArg)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"✓ " + shortSHA(pass), "✗ " + shortSHA(fail), "! " + shortSHA(unverified), "just verify --all exit 0"} {
		if !strings.Contains(text, want) {
			t.Errorf("text missing %q:\n%s", want, text)
		}
	}
	if !strings.HasSuffix(text, "2 passed, 1 failed, 1 unverified, 0 not judged\n") {
		t.Fatalf("text lacks final summary: %q", text)
	}

	jsonText, err := runGit(t, "verify", "--cwd", root, "--log-path", logPath, "--json", rangeArg)
	if err != nil {
		t.Fatal(err)
	}
	var report gitVerifyReport
	if err := json.Unmarshal([]byte(jsonText), &report); err != nil {
		t.Fatalf("JSON: %v\n%s", err, jsonText)
	}
	if report.Schema != gitVerifySchema || report.Summary.Passed != 2 || report.Summary.Failed != 1 || report.Summary.Unverified != 1 || len(report.Commits) != 4 {
		t.Fatalf("report = %+v", report)
	}
	var raw map[string]interface{}
	if err := json.Unmarshal([]byte(jsonText), &raw); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"schema", "range", "commits", "summary"} {
		if _, ok := raw[key]; !ok {
			t.Errorf("JSON missing %q: %s", key, jsonText)
		}
	}

	if _, err := runGit(t, "verify", "--cwd", root, "--log-path", logPath, "--strict", rangeArg); !isExitOne(err) {
		t.Fatalf("--strict err = %v", err)
	}
	if _, err := runGit(t, "verify", "--cwd", root, "--log-path", logPath, "--strict=true", rangeArg); !isExitOne(err) {
		t.Fatalf("--strict=true err = %v", err)
	}
	if _, err := runGit(t, "verify", "--cwd", root, "--log-path", logPath, "--strict=unverified", fail+".."+unverified); !isExitOne(err) {
		t.Fatalf("--strict=unverified err = %v", err)
	}
}

func TestGitVerifyMissingExitCodeAndHumanCommit(t *testing.T) {
	root := gitCommandRepo(t)
	base := commitVerifyFile(t, root, "base", "base", "base")
	agent := commitVerifyFile(t, root, "agent", "agent", "agent")
	commitVerifyFile(t, root, "human", "human", "human")
	mustGit(t, root, "notes", "--ref="+gitlink.NotesRef, "add", "-m", "beacon:codex/no-exit", agent)
	now := time.Now().Add(-time.Minute)
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	writePRSummaryEvents(t, logPath, []schema.Event{
		verifyLogWrite(now, "codex", "no-exit", root, "agent"),
		prSummaryEvent(now.Add(time.Second), "codex", "no-exit", root, "command.executed", nil, &schema.CommandInfo{Command: "go test ./..."}, nil),
	})
	out, err := runGit(t, "verify", "--cwd", root, "--log-path", logPath, "--json", base+"..HEAD")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, `"reason": "last test command exit code not reported"`) || !strings.Contains(out, `"not_judged": 1`) {
		t.Fatalf("output = %s", out)
	}
}

func TestGitVerifyDefaultRangeUsesUpstream(t *testing.T) {
	root, _ := gitCommandTeam(t)
	if err := os.WriteFile(filepath.Join(root, "agent.go"), []byte("package agent\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mustGit(t, root, "add", "agent.go")
	mustGit(t, root, "commit", "-q", "-m", "agent")
	sha := mustGit(t, root, "rev-parse", "HEAD")
	mustGit(t, root, "notes", "--ref="+gitlink.NotesRef, "add", "-m", "beacon:codex/upstream-session", sha)
	now := time.Now().Add(-time.Minute)
	exit0 := 0
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	writePRSummaryEvents(t, logPath, []schema.Event{
		verifyLogWrite(now, "codex", "upstream-session", root, "agent.go"),
		prSummaryEvent(now.Add(time.Second), "codex", "upstream-session", root, "command.executed", nil, &schema.CommandInfo{Command: "go test ./...", ExitCode: &exit0}, nil),
	})
	out, err := runGit(t, "verify", "--cwd", root, "--log-path", logPath, "--json")
	if err != nil {
		t.Fatal(err)
	}
	var report gitVerifyReport
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatal(err)
	}
	if report.Range != "@{upstream}..HEAD" || len(report.Commits) != 1 || report.Commits[0].Status != gitlink.VerifyPass {
		t.Fatalf("report = %+v", report)
	}
}

func TestGitVerifyBoundsEachCommitByCommitterTime(t *testing.T) {
	baseTime := time.Date(2025, 6, 1, 12, 0, 0, 0, time.UTC)
	exit0 := 0
	for _, tc := range []struct {
		name   string
		events func(root string) []schema.Event
		wantA  string
		wantB  string
	}{
		{
			name: "later edit cannot invalidate earlier tested commit",
			events: func(root string) []schema.Event {
				return []schema.Event{
					verifyLogWrite(baseTime, "codex", "bounded", root, "a.go"),
					prSummaryEvent(baseTime.Add(time.Second), "codex", "bounded", root, "command.executed", nil, &schema.CommandInfo{Command: "go test ./...", ExitCode: &exit0}, nil),
					verifyLogWrite(baseTime.Add(3*time.Second), "codex", "bounded", root, "a.go"),
				}
			},
			wantA: gitlink.VerifyPass, wantB: gitlink.VerifyUnverified,
		},
		{
			name: "later test cannot verify earlier untested commit",
			events: func(root string) []schema.Event {
				return []schema.Event{
					verifyLogWrite(baseTime, "codex", "bounded", root, "a.go"),
					verifyLogWrite(baseTime.Add(3*time.Second), "codex", "bounded", root, "a.go"),
					prSummaryEvent(baseTime.Add(5*time.Second), "codex", "bounded", root, "command.executed", nil, &schema.CommandInfo{Command: "go test ./...", ExitCode: &exit0}, nil),
				}
			},
			wantA: gitlink.VerifyUnverified, wantB: gitlink.VerifyPass,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := gitCommandRepo(t)
			base := commitVerifyFileAt(t, root, "base", "base", "base", baseTime.Add(-time.Second))
			a := commitVerifyFileAt(t, root, "a.go", "a", "A", baseTime.Add(2*time.Second))
			b := commitVerifyFileAt(t, root, "a.go", "b", "B", baseTime.Add(6*time.Second))
			for _, sha := range []string{a, b} {
				mustGit(t, root, "notes", "--ref="+gitlink.NotesRef, "add", "-m", "beacon:codex/bounded", sha)
			}
			logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
			writePRSummaryEvents(t, logPath, tc.events(root))
			out, err := runGit(t, "verify", "--cwd", root, "--log-path", logPath, "--json", base+"..HEAD")
			if err != nil {
				t.Fatal(err)
			}
			var report gitVerifyReport
			if err := json.Unmarshal([]byte(out), &report); err != nil {
				t.Fatal(err)
			}
			if len(report.Commits) != 2 || report.Commits[0].Status != tc.wantA || report.Commits[1].Status != tc.wantB {
				t.Fatalf("commits = %+v, want A=%s B=%s", report.Commits, tc.wantA, tc.wantB)
			}
		})
	}
}

func TestGitVerifyRejectsSingleRevisionAndTreatsLeadingDashAsRevision(t *testing.T) {
	root := gitCommandRepo(t)
	commitVerifyFile(t, root, "base", "base", "base")
	commitVerifyFile(t, root, "tip", "tip", "tip")
	repo, err := gitlink.OpenRepo(context.Background(), gitlink.Git{Dir: root})
	if err != nil {
		t.Fatal(err)
	}
	repo.Git = repo.Git.WithExtraEnv("LC_ALL=C", "LANG=C")
	for _, expression := range []string{"HEAD", "HEAD^", "HEAD~2^", "HEAD^@", "HEAD^{/..}"} {
		if _, err := resolveGitVerifyRange(context.Background(), repo, []string{expression}); err == nil || !strings.Contains(err.Error(), "use <base>..<rev>") {
			t.Errorf("single revision %q error = %v", expression, err)
		}
	}
	for _, expression := range []string{"HEAD^..HEAD", "HEAD^...HEAD", "..HEAD", "HEAD..", "HEAD^!"} {
		if _, err := resolveGitVerifyRange(context.Background(), repo, []string{expression}); err != nil {
			t.Errorf("range %q: %v", expression, err)
		}
	}
	for _, expression := range []string{"HEAD:tip..HEAD", "HEAD..HEAD:tip"} {
		if _, err := resolveGitVerifyRange(context.Background(), repo, []string{expression}); err == nil {
			t.Errorf("non-commit endpoint %q accepted", expression)
		}
	}
	if _, err := resolveGitVerifyRange(context.Background(), repo, []string{"-missing..HEAD"}); err == nil || strings.Contains(err.Error(), "unknown option") {
		t.Fatalf("leading-dash range error = %v", err)
	}
}

func TestGitVerifySessionLookupRequiresExactHarnessAndID(t *testing.T) {
	original := gitVerifyStreamReports
	gitVerifyStreamReports = func(_ string, fn func(schema.Event) error) error {
		for _, event := range []schema.Event{
			prSummaryEvent(time.Now(), "cursor", "same-id", "", "session.started", nil, nil, nil),
			prSummaryEvent(time.Now(), "codex", "different-id", "", "session.started", nil, nil, nil),
		} {
			if err := fn(event); err != nil {
				return err
			}
		}
		return nil
	}
	t.Cleanup(func() { gitVerifyStreamReports = original })

	key := [2]string{"codex", "same-id"}
	reads := readExactGitVerifySessions(context.Background(), "unused", []gitlink.Link{{Harness: key[0], SessionID: key[1]}})
	if read := reads[key]; read.found || len(read.events) != 0 || read.err != nil {
		t.Fatalf("collision matched exact session: %+v", read)
	}
}

func TestGitVerifyIgnoresGlobalTestCommands(t *testing.T) {
	root := gitCommandRepo(t)
	base := commitVerifyFile(t, root, "base", "base", "base")
	agent := commitVerifyFile(t, root, "agent", "agent", "agent")
	mustGit(t, root, "notes", "--ref="+gitlink.NotesRef, "add", "-m", "beacon:codex/global-command", agent)

	fakeHome := t.TempDir()
	globalConfig := filepath.Join(fakeHome, "global.gitconfig")
	if err := os.WriteFile(globalConfig, []byte("[beacon]\n\ttestCommands = just global*\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	testenv.SetHome(t, fakeHome)
	t.Setenv("GIT_CONFIG_GLOBAL", globalConfig)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")

	now := time.Now().Add(-time.Minute)
	exit0 := 0
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	writePRSummaryEvents(t, logPath, []schema.Event{
		verifyLogWrite(now, "codex", "global-command", root, "agent"),
		prSummaryEvent(now.Add(time.Second), "codex", "global-command", root, "command.executed", nil, &schema.CommandInfo{Command: "just global-check", ExitCode: &exit0}, nil),
	})
	out, err := runGit(t, "verify", "--cwd", root, "--log-path", logPath, "--json", base+"..HEAD")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, `"status": "unverified"`) || !strings.Contains(out, "no test command after the last edit") {
		t.Fatalf("global beacon.testCommands was not ignored: %s", out)
	}
}

func TestGitVerifyReadsRuntimeLogOnceForAllSessions(t *testing.T) {
	original := gitVerifyStreamReports
	reads := 0
	gitVerifyStreamReports = func(path string, fn func(schema.Event) error) error {
		reads++
		return original(path, fn)
	}
	t.Cleanup(func() { gitVerifyStreamReports = original })

	root := gitCommandRepo(t)
	base := commitVerifyFile(t, root, "base", "base", "base")
	one := commitVerifyFile(t, root, "one", "one", "one")
	two := commitVerifyFile(t, root, "two", "two", "two")
	mustGit(t, root, "notes", "--ref="+gitlink.NotesRef, "add", "-m", "beacon:codex/session-one", one)
	mustGit(t, root, "notes", "--ref="+gitlink.NotesRef, "add", "-m", "beacon:cursor/session-two", two)
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	writePRSummaryEvents(t, logPath, []schema.Event{
		verifyLogWrite(time.Now().Add(-time.Minute), "codex", "session-one", root, "one"),
		verifyLogWrite(time.Now().Add(-time.Minute), "cursor", "session-two", root, "two"),
	})
	if _, err := runGit(t, "verify", "--cwd", root, "--log-path", logPath, base+"..HEAD"); err != nil {
		t.Fatal(err)
	}
	if reads != 1 {
		t.Fatalf("runtime log read %d times, want 1", reads)
	}
}

func TestGitVerifyTextNoLinkedCommits(t *testing.T) {
	root := gitCommandRepo(t)
	base := commitVerifyFile(t, root, "base", "base", "base")
	commitVerifyFile(t, root, "human", "human", "human")
	rangeArg := base + "..HEAD"
	out, err := runGit(t, "verify", "--cwd", root, rangeArg)
	if err != nil {
		t.Fatal(err)
	}
	want := "no linked agent commits in " + rangeArg + "\n"
	if out != want {
		t.Fatalf("output = %q, want %q", out, want)
	}
}

func TestGitVerifyStrictErrorRequiresEquals(t *testing.T) {
	root := gitCommandRepo(t)
	commitVerifyFile(t, root, "base", "base", "base")
	_, err := runGit(t, "verify", "--cwd", root, "--strict=maybe", "HEAD^!")
	if err == nil || !strings.Contains(err.Error(), "--strict=unverified requires =") {
		t.Fatalf("error = %v", err)
	}
}

func TestSafeLineStripsTerminalControls(t *testing.T) {
	if got := safeLine("hello\n\x1b[31mworld\u2028next"); strings.ContainsAny(got, "\n\r\x1b") || got != "hello [31mworld next" {
		t.Fatalf("safeLine = %q", got)
	}
}

func commitVerifyFile(t *testing.T, root, name, content, subject string) string {
	t.Helper()
	if err := os.WriteFile(filepath.Join(root, name), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	mustGit(t, root, "add", "-A")
	mustGit(t, root, "commit", "-q", "-m", subject)
	return mustGit(t, root, "rev-parse", "HEAD")
}

func commitVerifyFileAt(t *testing.T, root, name, content, subject string, at time.Time) string {
	t.Helper()
	t.Setenv("GIT_AUTHOR_DATE", at.Format(time.RFC3339))
	t.Setenv("GIT_COMMITTER_DATE", at.Format(time.RFC3339))
	return commitVerifyFile(t, root, name, content, subject)
}

func verifyLogWrite(at time.Time, harness, session, root, path string) schema.Event {
	return prSummaryEvent(at, harness, session, root, "file.modified", nil, nil, &schema.FileInfo{Path: filepath.Join(root, path), Operation: "modify"})
}

func isExitOne(err error) bool {
	var status *exitStatusError
	return errors.As(err, &status) && status.code == 1
}
