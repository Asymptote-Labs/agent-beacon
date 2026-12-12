package cmd

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/gitlink"
)

func TestGitPRSummaryMarkdownFromDefaultRange(t *testing.T) {
	root, logPath, shas := gitPRSummaryFixture(t)
	out, err := runGit(t, "pr-summary", "--cwd", root, "--log-path", logPath, "--no-cost", "--prompts", "all")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"## Agent sessions",
		"| \"Add cache hit rate OPENAI\\_KEY=sk-\\[REDACTED\\]\" | Claude Code | 2 | [link](https://beacon.sh/s/1234567890abcdef12345678) |",
		"| \"Fix rotation test\" | Codex CLI | 2 | — |",
		"| \"missing-session\" | Codex CLI | 1 | — |",
		"- Add cache hit rate OPENAI\\_KEY=sk-\\[REDACTED\\]",
		"- Follow up with unicode café",
		"- `go test ./...` ❌ then ✅",
		"- `npm run check` ✅",
		"- `internal/cache.go` (claude_code)",
		"`internal/rotation_test.go` (codex_cli)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("summary missing %q:\n%s", want, out)
		}
	}
	for _, unwanted := range []string{"sk-abcdefghijklmnopqrstuvwxyz", "echo \"go test ./...\"", "| Cost |"} {
		if strings.Contains(out, unwanted) {
			t.Errorf("summary contains %q:\n%s", unwanted, out)
		}
	}
	if got := strings.Count(out, "go test ./..."); got != 1 {
		t.Fatalf("failed-then-passing command printed %d times, want once:\n%s", got, out)
	}
	if len(shas) != 4 {
		t.Fatalf("fixture commits = %d", len(shas))
	}
}

func TestGitPRSummaryJSONSchemaAndFullPrompts(t *testing.T) {
	root, logPath, shas := gitPRSummaryFixture(t)
	base := mustGit(t, root, "rev-parse", "main")
	out, err := runGit(t, "pr-summary", "--cwd", root, "--log-path", logPath, "--format", "json", "--prompts", "all", "--full-prompts", base+"..HEAD")
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal([]byte(out), &raw); err != nil {
		t.Fatalf("decode JSON: %v\n%s", err, out)
	}
	wantKeys := []string{"files", "no_cost", "range", "schema", "sessions", "verification_commands"}
	var gotKeys []string
	for key := range raw {
		gotKeys = append(gotKeys, key)
	}
	sortStrings(gotKeys)
	if !reflect.DeepEqual(gotKeys, wantKeys) {
		t.Fatalf("top-level schema keys = %v, want %v", gotKeys, wantKeys)
	}
	var report gitPRSummaryReport
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatal(err)
	}
	if report.Schema != gitPRSummarySchema || report.Range.Commits != 4 || report.Range.Base != base || report.Range.Head != shas[3] {
		t.Fatalf("range/schema = %+v schema=%q", report.Range, report.Schema)
	}
	if len(report.Sessions) != 3 || !report.Sessions[0].Found || !report.Sessions[1].Found || report.Sessions[2].Found {
		t.Fatalf("sessions = %+v", report.Sessions)
	}
	if got := report.Sessions[0].Prompts[1]; got != "Follow up with unicode café\nand another line" {
		t.Fatalf("full follow-up prompt = %q", got)
	}
	if strings.Contains(out, "sk-abcdefghijklmnopqrstuvwxyz") || !strings.Contains(out, "[REDACTED]") {
		t.Fatalf("secret redaction failed:\n%s", out)
	}
	if report.Sessions[0].CostUSD == nil || report.Sessions[0].Tokens == nil || *report.Sessions[0].Tokens != 1200 {
		t.Fatalf("session cost = %+v", report.Sessions[0])
	}
}

func TestGitPRSummaryJSONUsesEmptyArraysWithoutLinks(t *testing.T) {
	root, logPath, _ := gitPRSummaryFixture(t)
	head := mustGit(t, root, "rev-parse", "HEAD")
	out, err := runGit(t, "pr-summary", "--cwd", root, "--log-path", logPath, "--format", "json", head+".."+head)
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal([]byte(out), &raw); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"sessions", "verification_commands", "files"} {
		if got := string(raw[field]); got != "[]" {
			t.Errorf("%s = %s, want []", field, got)
		}
	}
}

func TestExactGitPRSummaryLogSessionSeparatesDuplicateIDsByHarness(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	root := t.TempDir()
	now := time.Now().UTC()
	exit0 := 0
	events := []schema.Event{
		prSummaryEvent(now, "claude_code", "abcdefgh-full", root, "prompt.submitted", &schema.PromptInfo{Text: "prefix only"}, nil, nil),
		prSummaryEvent(now.Add(time.Second), "claude_code", "same-session", root, "prompt.submitted", &schema.PromptInfo{Text: "claude prompt"}, nil, nil),
		prSummaryEvent(now.Add(2*time.Second), "claude_code", "same-session", root, "command.executed", nil, &schema.CommandInfo{Command: "go test ./claude", ExitCode: &exit0}, nil),
		prSummaryEvent(now.Add(3*time.Second), "claude_code", "same-session", root, "file.modified", nil, nil, &schema.FileInfo{Path: "claude.go"}),
		prSummaryEvent(now.Add(4*time.Second), "codex_cli", "same-session", root, "prompt.submitted", &schema.PromptInfo{Text: "codex prompt"}, nil, nil),
		prSummaryEvent(now.Add(5*time.Second), "codex_cli", "same-session", root, "command.executed", nil, &schema.CommandInfo{Command: "go test ./codex", ExitCode: &exit0}, nil),
		prSummaryEvent(now.Add(6*time.Second), "codex_cli", "same-session", root, "file.modified", nil, nil, &schema.FileInfo{Path: "codex.go"}),
	}
	writePRSummaryEvents(t, logPath, events)

	if _, found, err := exactGitPRSummaryLogSession(logPath, gitlink.Link{Harness: "claude_code", SessionID: "abcdefgh"}); err != nil || found {
		t.Fatalf("prefix-only match = found %t, err %v; want not found", found, err)
	}

	old := gitPRSummaryOpts
	gitPRSummaryOpts.logPath = logPath
	gitPRSummaryOpts.noCost = true
	t.Cleanup(func() { gitPRSummaryOpts = old })
	report := gitPRSummaryReport{Sessions: []gitPRSummarySession{}, VerificationCommands: []gitPRSummaryCommand{}, Files: []gitPRSummaryFile{}}
	commits := []gitPRSummaryCommit{{SHA: "commit", Links: []gitlink.Link{
		{Harness: "claude_code", SessionID: "same-session"},
		{Harness: "codex_cli", SessionID: "same-session"},
	}}}
	if err := populateGitPRSummary(&cobra.Command{}, gitlink.Repo{Root: root}, commits, "all", &report); err != nil {
		t.Fatal(err)
	}
	if len(report.Sessions) != 2 {
		t.Fatalf("sessions = %+v, want two", report.Sessions)
	}
	for i, want := range []struct {
		harness string
		prompt  string
		command string
		file    string
	}{
		{harness: "claude_code", prompt: "claude prompt", command: "go test ./claude", file: "claude.go"},
		{harness: "codex_cli", prompt: "codex prompt", command: "go test ./codex", file: "codex.go"},
	} {
		got := report.Sessions[i]
		if !got.Found || got.Harness != want.harness || !reflect.DeepEqual(got.Prompts, []string{want.prompt}) ||
			len(got.VerificationCommands) != 1 || got.VerificationCommands[0].Command != want.command ||
			!reflect.DeepEqual(got.Files, []string{want.file}) {
			t.Errorf("session %d = %+v, want harness=%q prompt=%q command=%q file=%q", i, got, want.harness, want.prompt, want.command, want.file)
		}
	}
}

func TestPopulateGitPRSummaryTreatsAmbiguousLogPrefixAsMissing(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	now := time.Now().UTC()
	writePRSummaryEvents(t, logPath, []schema.Event{
		prSummaryEvent(now, "codex_cli", "abcdefgh-one", "/repo", "prompt.submitted", &schema.PromptInfo{Text: "one"}, nil, nil),
		prSummaryEvent(now.Add(time.Second), "codex_cli", "abcdefgh-two", "/repo", "prompt.submitted", &schema.PromptInfo{Text: "two"}, nil, nil),
	})
	old := gitPRSummaryOpts
	gitPRSummaryOpts.logPath = logPath
	gitPRSummaryOpts.noCost = true
	t.Cleanup(func() { gitPRSummaryOpts = old })
	var stderr bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetErr(&stderr)
	report := gitPRSummaryReport{Sessions: []gitPRSummarySession{}, VerificationCommands: []gitPRSummaryCommand{}, Files: []gitPRSummaryFile{}}
	err := populateGitPRSummary(cmd, gitlink.Repo{}, []gitPRSummaryCommit{{Links: []gitlink.Link{{Harness: "codex_cli", SessionID: "abcdefgh"}}}}, "first", &report)
	if err != nil {
		t.Fatalf("populate returned lookup error: %v", err)
	}
	if len(report.Sessions) != 1 || report.Sessions[0].Found {
		t.Fatalf("sessions = %+v, want one missing session", report.Sessions)
	}
	if !strings.Contains(stderr.String(), "warning: session codex_cli/abcdefgh is unavailable") {
		t.Fatalf("warning = %q", stderr.String())
	}
}

func TestVerificationCommandDetectionUsesParsedNamesAndWords(t *testing.T) {
	tests := map[string]bool{
		"go test ./...":                          true,
		"sudo /opt/homebrew/bin/go vet ./...":    true,
		"npm run check":                          true,
		"python3 -m pytest -q":                   true,
		"cargo test --workspace":                 true,
		"make test":                              true,
		"cmake --build build":                    true,
		"echo 'go test ./...'":                   false,
		"printf '%s' 'npm run check'":            false,
		"go env":                                 false,
		"npm install":                            false,
		"echo start && go test ./... && echo ok": true,
	}
	for command, want := range tests {
		if got := isVerificationCommand(command); got != want {
			t.Errorf("isVerificationCommand(%q) = %t, want %t", command, got, want)
		}
	}
}

func TestGitPRSummaryFilePathNormalizesRelativeWindowsPath(t *testing.T) {
	repo := gitlink.Repo{}
	if got := gitPRSummaryFilePath(repo, `internal\tokens\report.go`, nil); got != "internal/tokens/report.go" {
		t.Fatalf("relative Windows path = %q", got)
	}
	if got := gitPRSummaryFilePath(repo, `..\secret`, nil); got != "" {
		t.Fatalf("parent path = %q", got)
	}
	if got := gitPRSummaryFilePath(repo, `C:\repo\secret`, nil); got != "" {
		t.Fatalf("absolute Windows path = %q", got)
	}
}

func TestGitPRSummaryFilePathUsesSessionDirectoryAndFiltersFileURIs(t *testing.T) {
	fileURI := func(path string) string {
		slashPath := filepath.ToSlash(path)
		if !strings.HasPrefix(slashPath, "/") {
			slashPath = "/" + slashPath
		}
		return "file://" + slashPath
	}

	root := t.TempDir()
	repo := gitlink.Repo{Root: root}
	sessionDir := filepath.Join(root, "nested")
	session := &schema.SessionInfo{WorkingDirectory: sessionDir}
	if got := gitPRSummaryFilePath(repo, `src\report.go`, session); got != "nested/src/report.go" {
		t.Fatalf("session-relative path = %q", got)
	}
	inside := fileURI(filepath.Join(root, "inside.go"))
	if got := gitPRSummaryFilePath(repo, inside, session); got != "inside.go" {
		t.Fatalf("inside file URI = %q", got)
	}
	outside := fileURI(filepath.Join(filepath.Dir(root), "private.go"))
	if got := gitPRSummaryFilePath(repo, outside, session); got != "" {
		t.Fatalf("outside file URI leaked as %q", got)
	}
}

func TestGitPRSummaryMarkdownEscapesUntrustedTextAndCapsOutput(t *testing.T) {
	report := gitPRSummaryReport{NoCost: true, Sessions: []gitPRSummarySession{{
		ID: "s", Agent: "Codex | @ops", Title: strings.Repeat("界", 100) + ` <!-- hide -->`, CommitCount: 1,
		Prompts:   []string{"@alice <!-- hidden --> | [link](target) ```"},
		SharedURL: "https://example.invalid/share(x)",
	}}}
	var out bytes.Buffer
	renderGitPRSummaryMarkdown(&out, report)
	text := out.String()
	for _, unsafe := range []string{"@alice", "<!-- hidden -->", "https://example.invalid/share(x)"} {
		if strings.Contains(text, unsafe) {
			t.Errorf("Markdown contains unsafe text %q:\n%s", unsafe, text)
		}
	}
	for _, want := range []string{"@\u200balice", "&lt;\\!-- hidden --&gt;", "https://example.invalid/share%28x%29"} {
		if !strings.Contains(text, want) {
			t.Errorf("Markdown missing escaped text %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, strings.Repeat("界", 100)) {
		t.Fatal("session title was not truncated")
	}

	report.Sessions[0].Prompts = []string{strings.Repeat("x", gitPRSummaryMaxBytes*2)}
	out.Reset()
	renderGitPRSummaryMarkdown(&out, report)
	if out.Len() > gitPRSummaryMaxBytes || !strings.Contains(out.String(), "Summary truncated") {
		t.Fatalf("bounded output length = %d, note present = %t", out.Len(), strings.Contains(out.String(), "Summary truncated"))
	}
}

func TestGitPRSummaryMarkdownCollapsesCodeSpansToOneLine(t *testing.T) {
	report := gitPRSummaryReport{
		NoCost: true,
		VerificationCommands: []gitPRSummaryCommand{{
			Command: "go test ./...\n# ping @alice\n<b>", Status: "passed",
		}},
		Files: []gitPRSummaryFile{{Path: "pkg/report.go\n# ping @alice\n<b>", Agents: []string{"codex_cli"}}},
	}
	var out bytes.Buffer
	renderGitPRSummaryMarkdown(&out, report)
	text := out.String()
	for _, want := range []string{
		"`go test ./... # ping @alice <b>` ✅",
		"`pkg/report.go # ping @alice <b>` (codex_cli)",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("Markdown missing collapsed code span %q:\n%s", want, text)
		}
	}
	for _, unsafe := range []string{"\n# ping @alice", "\n<b>"} {
		if strings.Contains(text, unsafe) {
			t.Errorf("Markdown contains live continuation %q:\n%s", unsafe, text)
		}
	}
}

func TestPopulateGitPRSummaryScrubsHomeAndWorkingDirectory(t *testing.T) {
	home := filepath.Join(t.TempDir(), "home")
	work := filepath.Join(home, "project")
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	exit0 := 0
	events := []schema.Event{
		prSummaryEvent(time.Now(), "codex_cli", "session", work, "prompt.submitted", &schema.PromptInfo{
			Text: "inspect " + work + "/pkg and " + home + "/notes",
		}, nil, nil),
		prSummaryEvent(time.Now(), "codex_cli", "session", work, "command.executed", nil, &schema.CommandInfo{
			Command: "go test " + work + "/pkg " + home + "/cache", ExitCode: &exit0,
		}, nil),
	}
	summary := gitPRSummarySession{ID: "session", Harness: "codex_cli"}
	populateGitPRSummarySession(gitlink.Repo{Root: work}, &summary, events, "all", true)

	if !reflect.DeepEqual(summary.Prompts, []string{"inspect ./pkg and ~/notes"}) {
		t.Fatalf("prompts = %q", summary.Prompts)
	}
	if len(summary.VerificationCommands) != 1 || summary.VerificationCommands[0].Command != "go test ./pkg ~/cache" {
		t.Fatalf("commands = %+v", summary.VerificationCommands)
	}
}

func gitPRSummaryFixture(t *testing.T) (root, logPath string, shas []string) {
	t.Helper()
	root = gitCommandRepo(t)
	if err := os.WriteFile(filepath.Join(root, "README.md"), []byte("base\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mustGit(t, root, "add", "README.md")
	mustGit(t, root, "commit", "-q", "-m", "base")
	mustGit(t, root, "checkout", "-q", "-b", "feature")
	files := []string{"internal/cache.go", "internal/cache_test.go", "internal/rotation.go", "internal/rotation_test.go"}
	links := []string{
		"beacon:claude_code/session-one https://beacon.sh/s/1234567890abcdef12345678",
		"beacon:claude_code/session-one",
		"beacon:codex_cli/session-two",
		"beacon:codex_cli/session-two\nbeacon:codex_cli/missing-session",
	}
	for i, file := range files {
		path := filepath.Join(root, filepath.FromSlash(file))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("package internal\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		mustGit(t, root, "add", file)
		mustGit(t, root, "commit", "-q", "-m", "change "+file)
		sha := mustGit(t, root, "rev-parse", "HEAD")
		shas = append(shas, sha)
		ref := gitlink.NotesRef
		if i == 2 {
			ref = gitlink.RemoteNotesPrefix + "origin"
		}
		mustGit(t, root, "notes", "--ref="+ref, "add", "-m", links[i], sha)
	}

	now := time.Now().Add(-time.Minute).UTC()
	exit1, exit0 := 1, 0
	cost := 0.42
	input := int64(1200)
	events := []schema.Event{
		prSummaryEvent(now, "claude_code", "session-one", root, "prompt.submitted", &schema.PromptInfo{Text: "Add cache hit rate OPENAI_KEY=sk-abcdefghijklmnopqrstuvwxyz"}, nil, nil),
		prSummaryEvent(now.Add(time.Second), "claude_code", "session-one", root, "prompt.submitted", &schema.PromptInfo{Text: "Follow up with unicode café\nand another line"}, nil, nil),
		prSummaryEvent(now.Add(2*time.Second), "claude_code", "session-one", root, "command.executed", nil, &schema.CommandInfo{Command: "go test ./...", ExitCode: &exit1}, nil),
		prSummaryEvent(now.Add(3*time.Second), "claude_code", "session-one", root, "command.executed", nil, &schema.CommandInfo{Command: "go test ./...", ExitCode: &exit0}, nil),
		prSummaryEvent(now.Add(4*time.Second), "claude_code", "session-one", root, "command.executed", nil, &schema.CommandInfo{Command: `echo "go test ./..."`, ExitCode: &exit0}, nil),
		prSummaryEvent(now.Add(5*time.Second), "claude_code", "session-one", root, "file.modified", nil, nil, &schema.FileInfo{Path: "internal/cache.go"}),
		prSummaryUsage(now.Add(6*time.Second), "claude_code", "session-one", root, input, cost),
		prSummaryEvent(now.Add(7*time.Second), "codex_cli", "session-two", root, "prompt.submitted", &schema.PromptInfo{Text: "Fix rotation test"}, nil, nil),
		prSummaryEvent(now.Add(8*time.Second), "codex_cli", "session-two", root, "command.executed", nil, &schema.CommandInfo{Command: "npm run check", ExitCode: &exit0}, nil),
		prSummaryEvent(now.Add(9*time.Second), "codex_cli", "session-two", root, "file.modified", nil, nil, &schema.FileInfo{Path: `internal\rotation_test.go`}),
	}
	logPath = filepath.Join(t.TempDir(), "runtime.jsonl")
	writeEvents := func(path string, source []schema.Event, suffix string) {
		t.Helper()
		var data strings.Builder
		for _, event := range source {
			line, err := json.Marshal(event)
			if err != nil {
				t.Fatal(err)
			}
			data.Write(line)
			data.WriteByte('\n')
		}
		data.WriteString(suffix)
		if err := os.WriteFile(path, []byte(data.String()), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Keep one linked session in a rotated segment and the other in the active log. Empty and
	// malformed active lines exercise the tolerant archive reader used by traces.
	writeEvents(logPath+".1", events[:7], "")
	writeEvents(logPath, events[7:], "\n{not-json}\n")
	return root, logPath, shas
}

func prSummaryEvent(at time.Time, harness, session, root, action string, prompt *schema.PromptInfo, command *schema.CommandInfo, file *schema.FileInfo) schema.Event {
	event := schema.NewEvent(schema.NewEventOptions{Action: action, Harness: schema.HarnessInfo{Name: harness}})
	event.Timestamp = schema.FormatTimestamp(at)
	event.Session = &schema.SessionInfo{ID: session, WorkingDirectory: root}
	event.Prompt = prompt
	event.Command = command
	event.File = file
	return event
}

func prSummaryUsage(at time.Time, harness, session, root string, input int64, cost float64) schema.Event {
	event := prSummaryEvent(at, harness, session, root, "token.usage", nil, nil, nil)
	event.Model = "reported-model"
	event.GenAI = &schema.GenAIInfo{Usage: &schema.GenAIUsageInfo{InputTokens: &input, CostUSD: &cost}}
	return event
}

func writePRSummaryEvents(t *testing.T, path string, events []schema.Event) {
	t.Helper()
	var data strings.Builder
	for _, event := range events {
		line, err := json.Marshal(event)
		if err != nil {
			t.Fatal(err)
		}
		data.Write(line)
		data.WriteByte('\n')
	}
	if err := os.WriteFile(path, []byte(data.String()), 0o600); err != nil {
		t.Fatal(err)
	}
}

func sortStrings(values []string) {
	for i := 1; i < len(values); i++ {
		for j := i; j > 0 && values[j] < values[j-1]; j-- {
			values[j], values[j-1] = values[j-1], values[j]
		}
	}
}
