package cmd

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/blame"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/gitlink"
)

func TestParseBlameTarget(t *testing.T) {
	t.Parallel()
	cases := []struct {
		arg        string
		file       string
		start, end int
		wantErr    bool
	}{
		{arg: "cost.go", file: "cost.go"},
		{arg: "internal/tokens/cost.go:120", file: "internal/tokens/cost.go", start: 120, end: 120},
		{arg: "internal/tokens/cost.go:120-128", file: "internal/tokens/cost.go", start: 120, end: 128},
		{arg: `C:\Users\me\cost.go`, file: `C:\Users\me\cost.go`},
		{arg: `C:/Users/me/cost.go:5`, file: `C:/Users/me/cost.go`, start: 5, end: 5},
		{arg: "weird:dir/cost.go", file: "weird:dir/cost.go"},
		{arg: "cost.go:0", wantErr: true},
		{arg: "cost.go:9-5", wantErr: true},
		{arg: ":5", wantErr: true},
	}
	for _, tc := range cases {
		file, start, end, err := parseBlameTarget(tc.arg)
		if tc.wantErr {
			if err == nil {
				t.Errorf("%q: expected an error", tc.arg)
			}
			continue
		}
		if err != nil {
			t.Errorf("%q: unexpected error %v", tc.arg, err)
			continue
		}
		if file != tc.file || start != tc.start || end != tc.end {
			t.Errorf("%q = (%q,%d,%d), want (%q,%d,%d)", tc.arg, file, start, end, tc.file, tc.start, tc.end)
		}
	}
}

// execBlame executes `beacon blame ...` through the root command with fresh flag values.
func execBlame(t *testing.T, args ...string) (string, error) {
	t.Helper()
	blameOpts = struct {
		dir        string
		logPath    string
		jsonOutput bool
		rev        string
		show       int
	}{}
	blameCmd.Flags().VisitAll(func(f *pflag.Flag) {
		_ = f.Value.Set(f.DefValue)
		f.Changed = false
	})
	var stdout, stderr bytes.Buffer
	rootCmd.SetOut(&stdout)
	rootCmd.SetErr(&stderr)
	rootCmd.SetArgs(append([]string{"blame"}, args...))
	t.Cleanup(func() {
		rootCmd.SetOut(nil)
		rootCmd.SetErr(nil)
		rootCmd.SetArgs(nil)
		var reset func(*cobra.Command)
		reset = func(c *cobra.Command) {
			c.Flags().VisitAll(func(f *pflag.Flag) { f.Changed = false })
			for _, sub := range c.Commands() {
				reset(sub)
			}
		}
		reset(rootCmd)
	})
	err := rootCmd.Execute()
	return stdout.String(), err
}

// blameFixture builds a repository whose one commit is linked to a session, with a runtime log
// carrying that session's prompt, file write and a command. It returns the repo root and log path.
func blameFixture(t *testing.T) (root, logPath string) {
	t.Helper()
	root = gitCommandRepo(t)
	top := mustGit(t, root, "rev-parse", "--show-toplevel")
	if err := os.WriteFile(filepath.Join(root, "cost.go"), []byte("the-line\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mustGit(t, root, "add", "-A")
	mustGit(t, root, "commit", "-q", "-m", "add cost")
	sha := mustGit(t, root, "rev-parse", "HEAD")
	mustGit(t, root, "notes", "--ref="+gitlink.NotesRef, "add", "-m", "beacon:claude_code/s1 https://beacon.sh/s/abc", sha)

	at := time.Now().Add(-10 * time.Minute)
	events := []schema.Event{
		blamePromptEvent(top, "claude_code", "s1", "p1", "make the cost math exact", at.Add(-2*time.Minute)),
		blameFileEvent(top, "claude_code", "s1", "p1", "cost.go", "+the-line\n", at),
		blameCmdEvent(top, "claude_code", "s1", "p1", "go build ./...", at.Add(time.Second)),
	}
	var b strings.Builder
	for _, ev := range events {
		data, _ := json.Marshal(ev)
		b.Write(data)
		b.WriteByte('\n')
	}
	logPath = filepath.Join(t.TempDir(), "runtime.jsonl")
	if err := os.WriteFile(logPath, []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	return root, logPath
}

// blameWriteLog marshals events into a runtime log and returns its path.
func blameWriteLog(t *testing.T, events []schema.Event) string {
	t.Helper()
	var b strings.Builder
	for _, ev := range events {
		data, err := json.Marshal(ev)
		if err != nil {
			t.Fatal(err)
		}
		b.Write(data)
		b.WriteByte('\n')
	}
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	if err := os.WriteFile(logPath, []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	return logPath
}

func blamePromptEvent(top, harness, session, promptID, text string, at time.Time) schema.Event {
	ev := schema.NewEvent(schema.NewEventOptions{Action: "prompt.submitted", Harness: schema.HarnessInfo{Name: harness}})
	ev.Timestamp = schema.FormatTimestamp(at)
	ev.Session = &schema.SessionInfo{ID: session, WorkingDirectory: top}
	ev.Prompt = &schema.PromptInfo{ID: promptID, Text: text}
	return ev
}

func blameFileEvent(top, harness, session, promptID, rel, diff string, at time.Time) schema.Event {
	ev := schema.NewEvent(schema.NewEventOptions{Action: "file.edited", Harness: schema.HarnessInfo{Name: harness}})
	ev.Timestamp = schema.FormatTimestamp(at)
	ev.Session = &schema.SessionInfo{ID: session, WorkingDirectory: top}
	ev.Prompt = &schema.PromptInfo{ID: promptID}
	ev.File = &schema.FileInfo{Path: filepath.Join(top, rel), Operation: "edit", Diff: diff}
	return ev
}

func blameCmdEvent(top, harness, session, promptID, command string, at time.Time) schema.Event {
	ev := schema.NewEvent(schema.NewEventOptions{Action: "command.executed", Harness: schema.HarnessInfo{Name: harness}})
	ev.Timestamp = schema.FormatTimestamp(at)
	ev.Session = &schema.SessionInfo{ID: session, WorkingDirectory: top}
	ev.Prompt = &schema.PromptInfo{ID: promptID}
	ev.Command = &schema.CommandInfo{Command: command}
	return ev
}

func TestBlameCommandTable(t *testing.T) {
	root, logPath := blameFixture(t)
	out, err := execBlame(t, "cost.go:1", "--cwd", root, "--log-path", logPath)
	if err != nil {
		t.Fatalf("blame: %v", err)
	}
	for _, want := range []string{"claude_code", "make the cost math exact", "https://beacon.sh/s/abc"} {
		if !strings.Contains(out, want) {
			t.Errorf("table output missing %q:\n%s", want, out)
		}
	}
}

func TestBlameCommandJSON(t *testing.T) {
	root, logPath := blameFixture(t)
	out, err := execBlame(t, "cost.go:1", "--cwd", root, "--log-path", logPath, "--json")
	if err != nil {
		t.Fatalf("blame --json: %v", err)
	}
	var result blame.Result
	if err := json.Unmarshal([]byte(out), &result); err != nil {
		t.Fatalf("json: %v\n%s", err, out)
	}
	if len(result.Lines) != 1 || result.Lines[0].Session == nil || result.Lines[0].Session.SessionID != "s1" {
		t.Fatalf("json result = %+v", result)
	}
}

func TestBlameCommandShow(t *testing.T) {
	root, logPath := blameFixture(t)
	out, err := execBlame(t, "cost.go", "--cwd", root, "--log-path", logPath, "--show", "1")
	if err != nil {
		t.Fatalf("blame --show: %v", err)
	}
	if !strings.Contains(out, "make the cost math exact") {
		t.Errorf("--show missing the prompt:\n%s", out)
	}
	if !strings.Contains(out, "go build ./...") {
		t.Errorf("--show missing the turn's command:\n%s", out)
	}
}

// TestBlameCommandCollapseDistinguishesPromptsWithoutIDs guards the "(same session)" collapse: two
// adjacent lines from the same session but different turns, on a runtime that stamps no prompt id,
// must each show their own prompt rather than the second reading "(same session)".
func TestBlameCommandCollapseDistinguishesPromptsWithoutIDs(t *testing.T) {
	root := gitCommandRepo(t)
	top := mustGit(t, root, "rev-parse", "--show-toplevel")
	if err := os.WriteFile(filepath.Join(root, "app.go"), []byte("line-one\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mustGit(t, root, "add", "-A")
	mustGit(t, root, "commit", "-q", "-m", "one")
	sha1 := mustGit(t, root, "rev-parse", "HEAD")
	if err := os.WriteFile(filepath.Join(root, "app.go"), []byte("line-one\nline-two\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mustGit(t, root, "add", "-A")
	mustGit(t, root, "commit", "-q", "-m", "two")
	sha2 := mustGit(t, root, "rev-parse", "HEAD")
	for _, sha := range []string{sha1, sha2} {
		mustGit(t, root, "notes", "--ref="+gitlink.NotesRef, "add", "-m", "beacon:claude_code/s1", sha)
	}
	now := time.Now()
	// No prompt ids on any event; the two turns differ only in their prompt text.
	events := []schema.Event{
		blamePromptEvent(top, "claude_code", "s1", "", "first task", now.Add(-27*time.Minute)),
		blameFileEvent(top, "claude_code", "s1", "", "app.go", "+line-one\n", now.Add(-25*time.Minute)),
		blamePromptEvent(top, "claude_code", "s1", "", "second task", now.Add(-9*time.Minute)),
		blameFileEvent(top, "claude_code", "s1", "", "app.go", "+line-two\n", now.Add(-7*time.Minute)),
	}
	out, err := execBlame(t, "app.go:1-2", "--cwd", root, "--log-path", blameWriteLog(t, events))
	if err != nil {
		t.Fatalf("blame: %v", err)
	}
	if strings.Contains(out, "(same session)") {
		t.Errorf("second line collapsed to (same session), hiding a different prompt:\n%s", out)
	}
	for _, want := range []string{"first task", "second task"} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
}

// TestBlameCommandShowReadsWholeTraceForLateTurn guards --show against the event-limit cap: the turn
// behind the blamed line sits past the 2000-event mark, so only reading the whole trace finds it.
func TestBlameCommandShowReadsWholeTraceForLateTurn(t *testing.T) {
	root := gitCommandRepo(t)
	top := mustGit(t, root, "rev-parse", "--show-toplevel")
	if err := os.WriteFile(filepath.Join(root, "cost.go"), []byte("the-line\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mustGit(t, root, "add", "-A")
	mustGit(t, root, "commit", "-q", "-m", "add cost")
	sha := mustGit(t, root, "rev-parse", "HEAD")
	mustGit(t, root, "notes", "--ref="+gitlink.NotesRef, "add", "-m", "beacon:claude_code/s1", sha)

	now := time.Now()
	var events []schema.Event
	// Filler events early in the session push the real turn past the dashboard's 2000-event cap; each
	// carries distinct text so none dedupes away.
	for i := 0; i < 2100; i++ {
		events = append(events, blameCmdEvent(top, "claude_code", "s1", "filler",
			"echo filler "+strconv.Itoa(i), now.Add(-40*time.Minute).Add(time.Duration(i)*time.Second)))
	}
	events = append(events,
		blamePromptEvent(top, "claude_code", "s1", "pLate", "finish the feature", now.Add(-3*time.Minute)),
		blameFileEvent(top, "claude_code", "s1", "pLate", "cost.go", "+the-line\n", now.Add(-2*time.Minute)),
		blameCmdEvent(top, "claude_code", "s1", "pLate", "go test ./...", now.Add(-time.Minute)),
	)
	out, err := execBlame(t, "cost.go", "--cwd", root, "--log-path", blameWriteLog(t, events), "--show", "1")
	if err != nil {
		t.Fatalf("blame --show: %v", err)
	}
	if !strings.Contains(out, "finish the feature") {
		t.Errorf("--show missing the prompt:\n%s", out)
	}
	if !strings.Contains(out, "go test ./...") {
		t.Errorf("--show dropped the late turn's command; it must read the whole trace:\n%s", out)
	}
}

// TestBlameCommandShowReadsOTLPSessionTrace guards --show for a session captured over OTLP, whose
// events carry a provider trace id and so project under trace:<id>, not session:<harness>:<id>.
// Reading one session-stamped trace would miss the turn's commands; --show must gather them from the
// session wherever its events landed.
func TestBlameCommandShowReadsOTLPSessionTrace(t *testing.T) {
	root := gitCommandRepo(t)
	top := mustGit(t, root, "rev-parse", "--show-toplevel")
	if err := os.WriteFile(filepath.Join(root, "cost.go"), []byte("the-line\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mustGit(t, root, "add", "-A")
	mustGit(t, root, "commit", "-q", "-m", "add cost")
	sha := mustGit(t, root, "rev-parse", "HEAD")
	mustGit(t, root, "notes", "--ref="+gitlink.NotesRef, "add", "-m", "beacon:claude_code/s1", sha)

	at := time.Now().Add(-10 * time.Minute)
	events := []schema.Event{
		blamePromptEvent(top, "claude_code", "s1", "p1", "make the cost math exact", at.Add(-2*time.Minute)),
		blameFileEvent(top, "claude_code", "s1", "p1", "cost.go", "+the-line\n", at),
		blameCmdEvent(top, "claude_code", "s1", "p1", "go build otlp-path", at.Add(time.Second)),
	}
	// Every event carries a provider trace id, so all of them project under trace:t-otlp and none
	// under the session-stamped trace that SessionTraceID names.
	for i := range events {
		events[i].Trace = &schema.TraceInfo{ID: "t-otlp"}
	}
	out, err := execBlame(t, "cost.go", "--cwd", root, "--log-path", blameWriteLog(t, events), "--show", "1")
	if err != nil {
		t.Fatalf("blame --show: %v", err)
	}
	if !strings.Contains(out, "make the cost math exact") {
		t.Errorf("--show missing the prompt:\n%s", out)
	}
	if !strings.Contains(out, "go build otlp-path") {
		t.Errorf("--show dropped the turn's command for an OTLP-traced session:\n%s", out)
	}
}

func TestBlameCommandNoNote(t *testing.T) {
	root := gitCommandRepo(t)
	if err := os.WriteFile(filepath.Join(root, "plain.go"), []byte("hand written\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mustGit(t, root, "add", "-A")
	mustGit(t, root, "commit", "-q", "-m", "plain")
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	if err := os.WriteFile(logPath, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := execBlame(t, "plain.go:1", "--cwd", root, "--log-path", logPath)
	if err != nil {
		t.Fatalf("blame: %v", err)
	}
	if !strings.Contains(out, "(no agent session linked)") {
		t.Errorf("want the no-session marker:\n%s", out)
	}
}
