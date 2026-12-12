package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/gitlink"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
)

// runGit executes `beacon git ...` through the root command with fresh flag values.
func runGit(t *testing.T, args ...string) (string, error) {
	t.Helper()
	gitOpts = gitOptions{}
	gitSetupOpts.allowHooksPath = false
	gitSetupOpts.shareNotes = false
	var reset func(*cobra.Command)
	reset = func(c *cobra.Command) {
		c.Flags().VisitAll(func(f *pflag.Flag) {
			_ = f.Value.Set(f.DefValue)
			f.Changed = false
		})
		for _, sub := range c.Commands() {
			reset(sub)
		}
	}
	reset(gitCmd)
	var stdout, stderr bytes.Buffer
	rootCmd.SetOut(&stdout)
	rootCmd.SetErr(&stderr)
	rootCmd.SetArgs(append([]string{"git"}, args...))
	t.Cleanup(func() {
		rootCmd.SetOut(nil)
		rootCmd.SetErr(nil)
		rootCmd.SetArgs(nil)
	})
	err := rootCmd.Execute()
	return stdout.String(), err
}

// gitCommandRepo makes a repository the command can reach through the process environment,
// which is how a real invocation finds git's configuration.
func gitCommandRepo(t *testing.T) string {
	t.Helper()
	testenv.RequireCommands(t, "git")
	home := t.TempDir()
	testenv.SetHome(t, home)
	for _, kv := range gitlink.IsolatedEnv(home) {
		key, value, _ := strings.Cut(kv, "=")
		t.Setenv(key, value)
	}
	root := filepath.Join(t.TempDir(), "repo")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	mustGit(t, root, "init", "-q", "-b", "main")
	mustGit(t, root, "config", "commit.gpgsign", "false")
	return root
}

func mustGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	out, err := exec.Command("git", append([]string{"-C", dir}, args...)...).CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func TestGitLinkAndNotesCommands(t *testing.T) {
	root := gitCommandRepo(t)
	if err := os.WriteFile(filepath.Join(root, "main.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mustGit(t, root, "add", "-A")
	mustGit(t, root, "commit", "-q", "-m", "Add main")
	sha := mustGit(t, root, "rev-parse", "HEAD")
	top := mustGit(t, root, "rev-parse", "--show-toplevel")

	event := schema.NewEvent(schema.NewEventOptions{Action: "file.created", Harness: schema.HarnessInfo{Name: "claude_code"}})
	event.Timestamp = schema.FormatTimestamp(time.Now().Add(-5 * time.Minute))
	event.Session = &schema.SessionInfo{ID: "sess-1", WorkingDirectory: top}
	event.File = &schema.FileInfo{Path: filepath.Join(top, "main.go"), Operation: "create"}
	line, _ := json.Marshal(event)
	usage := schema.NewEvent(schema.NewEventOptions{Action: "token.usage", Harness: schema.HarnessInfo{Name: "claude_code"}})
	usage.Timestamp = event.Timestamp
	usage.Session = &schema.SessionInfo{ID: "sess-1", WorkingDirectory: top}
	usage.Model = "claude-sonnet-4-5"
	input := int64(61_000)
	usage.GenAI = &schema.GenAIInfo{Usage: &schema.GenAIUsageInfo{InputTokens: &input}}
	usageLine, _ := json.Marshal(usage)
	secondUsage := schema.NewEvent(schema.NewEventOptions{Action: "token.usage", Harness: schema.HarnessInfo{Name: "codex"}})
	secondUsage.Timestamp = event.Timestamp
	secondUsage.Session = &schema.SessionInfo{ID: "sess-2", WorkingDirectory: top}
	secondUsage.Model = "gpt-5"
	secondInput, secondCost := int64(1_000), 0.25
	secondUsage.GenAI = &schema.GenAIInfo{Usage: &schema.GenAIUsageInfo{InputTokens: &secondInput, CostUSD: &secondCost}}
	secondUsageLine, _ := json.Marshal(secondUsage)
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	data := append(append(append([]byte{}, line...), '\n'), usageLine...)
	data = append(data, '\n')
	data = append(data, secondUsageLine...)
	data = append(data, '\n')
	if err := os.WriteFile(logPath, data, 0o644); err != nil {
		t.Fatal(err)
	}

	if _, err := runGit(t, "link", "--cwd", root, "--log-path", logPath, "--dry-run"); err != nil {
		t.Fatal(err)
	}
	if note := mustGitAllowFail(root, "notes", "--ref="+gitlink.NotesRef, "show", sha); note != "" {
		t.Fatalf("dry run wrote %q", note)
	}

	if _, err := runGit(t, "link", "--cwd", root, "--log-path", logPath); err != nil {
		t.Fatal(err)
	}
	if note := mustGit(t, root, "notes", "--ref="+gitlink.NotesRef, "show", sha); note != "beacon:claude_code/sess-1" {
		t.Fatalf("note %q", note)
	}
	// A teammate's existing link is included in the local cost total without changing its note.
	mustGit(t, root, "notes", "--ref="+gitlink.NotesRef, "append", "-m", "beacon:codex/sess-2", sha)

	out, err := runGit(t, "notes", "--cwd", root, "--log-path", logPath, "--json")
	if err != nil {
		t.Fatal(err)
	}
	var commits []gitlink.LinkedCommit
	if err := json.Unmarshal([]byte(out), &commits); err != nil {
		t.Fatalf("notes --json: %v\n%s", err, out)
	}
	if len(commits) != 1 || commits[0].SHA != sha || commits[0].Links[0] != (gitlink.Link{Harness: "claude_code", SessionID: "sess-1"}) {
		t.Fatalf("notes: %+v", commits)
	}
	if commits[0].Tokens == nil || *commits[0].Tokens != input+secondInput || commits[0].CostSource != "mixed" || commits[0].CostUSD == nil || *commits[0].CostUSD <= secondCost {
		t.Fatalf("notes usage: %+v", commits[0].AttributionUsage)
	}
	var raw []map[string]interface{}
	if err := json.Unmarshal([]byte(out), &raw); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"cost_usd", "cost_source", "tokens"} {
		if _, ok := raw[0][key]; !ok {
			t.Errorf("notes JSON missing %q: %s", key, out)
		}
	}
	text, err := runGit(t, "notes", "--cwd", root, "--log-path", logPath)
	if err != nil || !strings.Contains(text, "≈$") || !strings.Contains(text, "(62k tok)") {
		t.Fatalf("notes text: err=%v\n%s", err, text)
	}
	withoutCost, err := runGit(t, "notes", "--cwd", root, "--log-path", logPath, "--no-cost")
	if err != nil || strings.Contains(withoutCost, "≈$") || strings.Contains(withoutCost, "tok)") {
		t.Fatalf("notes --no-cost: err=%v\n%s", err, withoutCost)
	}
}

func TestGitNotesJSONIsAnArrayWhenEmpty(t *testing.T) {
	root := gitCommandRepo(t)
	mustGit(t, root, "commit", "-q", "--allow-empty", "-m", "empty")
	out, err := runGit(t, "notes", "--cwd", root, "--json")
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(out) != "[]" {
		t.Fatalf("got %q", out)
	}
}

func TestGitUsageReadErrorsAreWarnings(t *testing.T) {
	root := gitCommandRepo(t)
	top := mustGit(t, root, "rev-parse", "--show-toplevel")
	path := filepath.Join(root, "main.go")
	if err := os.WriteFile(path, []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	writeRuntimeEvent(t, logPath, top, "s1", "main.go")
	mustGit(t, root, "add", "-A")
	mustGit(t, root, "commit", "-q", "-m", "main")

	old := readGitUsage
	readGitUsage = func(context.Context, string, []gitlink.Link, time.Time, time.Time) (gitUsageLog, error) {
		return gitUsageLog{}, errors.New("read failed")
	}
	t.Cleanup(func() { readGitUsage = old })

	var stderr bytes.Buffer
	if _, err := runGitStderr(t, &stderr, "link", "--cwd", root, "--log-path", logPath); err != nil {
		t.Fatalf("git link failed on optional usage: %v", err)
	}
	if !strings.Contains(stderr.String(), "warning: token usage is unavailable: read failed") {
		t.Fatalf("git link warning = %q", stderr.String())
	}
	if note := mustGit(t, root, "notes", "--ref="+gitlink.NotesRef, "show", "HEAD"); note != "beacon:cursor/s1" {
		t.Fatalf("note = %q", note)
	}

	stderr.Reset()
	out, err := runGitStderr(t, &stderr, "notes", "--cwd", root, "--log-path", logPath, "--json")
	if err != nil {
		t.Fatalf("git notes failed on optional usage: %v", err)
	}
	if !strings.Contains(out, `"cost_usd": null`) || !strings.Contains(out, `"tokens": null`) {
		t.Fatalf("missing usage JSON = %s", out)
	}
}

func TestGitLinkOutsideRepository(t *testing.T) {
	gitCommandRepo(t)
	dir := t.TempDir()
	t.Setenv("GIT_CEILING_DIRECTORIES", filepath.Dir(dir))
	if _, err := runGit(t, "link", "--cwd", dir); err == nil {
		t.Fatal("link outside a repository succeeded")
	}
}

func mustGitAllowFail(dir string, args ...string) string {
	out, _ := exec.Command("git", append([]string{"-C", dir}, args...)...).Output()
	return strings.TrimSpace(string(out))
}

// runGitStderr is runGit with stderr captured into w.
func runGitStderr(t *testing.T, w *bytes.Buffer, args ...string) (string, error) {
	t.Helper()
	var stdout bytes.Buffer
	gitOpts = gitOptions{}
	var reset func(*cobra.Command)
	reset = func(c *cobra.Command) {
		c.Flags().VisitAll(func(f *pflag.Flag) {
			_ = f.Value.Set(f.DefValue)
			f.Changed = false
		})
		for _, sub := range c.Commands() {
			reset(sub)
		}
	}
	reset(gitCmd)
	rootCmd.SetOut(&stdout)
	rootCmd.SetErr(w)
	rootCmd.SetArgs(append([]string{"git"}, args...))
	t.Cleanup(func() {
		rootCmd.SetOut(nil)
		rootCmd.SetErr(nil)
		rootCmd.SetArgs(nil)
	})
	err := rootCmd.Execute()
	return stdout.String(), err
}
