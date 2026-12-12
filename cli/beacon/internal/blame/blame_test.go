package blame

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/gitlink"
)

// harness is a real repository plus a runtime log, driven with an environment that ignores the
// developer's git configuration. It mirrors the gitlink package's test repo.
type harness struct {
	t       *testing.T
	root    string
	logPath string
	env     []string
	events  []logEvent
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	base := t.TempDir()
	home := filepath.Join(base, "home")
	root := filepath.Join(base, "repo")
	for _, dir := range []string{home, root} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	h := &harness{t: t, root: root, logPath: filepath.Join(base, "runtime.jsonl"), env: gitlink.IsolatedEnv(home)}
	h.git("init", "-q", "-b", "main")
	h.git("config", "commit.gpgsign", "false")
	return h
}

func (h *harness) gitClient() gitlink.Git { return gitlink.Git{Dir: h.root, Env: h.env} }

func (h *harness) open() gitlink.Repo {
	h.t.Helper()
	repo, err := gitlink.OpenRepo(context.Background(), h.gitClient())
	if err != nil {
		h.t.Fatal(err)
	}
	return repo
}

func (h *harness) git(args ...string) string {
	h.t.Helper()
	out, err := h.gitClient().Run(context.Background(), nil, args...)
	if err != nil {
		h.t.Fatalf("git %s: %v", strings.Join(args, " "), err)
	}
	return out
}

func (h *harness) write(rel, content string) {
	h.t.Helper()
	path := filepath.Join(h.root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		h.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		h.t.Fatal(err)
	}
}

// commit writes files (path to content), stages everything and commits with both dates pinned.
func (h *harness) commit(files map[string]string, message string, at time.Time) string {
	return h.commitWithDates(files, message, at, at)
}

// commitWithDates commits with the author and committer dates set apart, so a test can mimic an
// amend or cherry-pick (which keeps the author date but resets the committer date).
func (h *harness) commitWithDates(files map[string]string, message string, authorAt, committerAt time.Time) string {
	h.t.Helper()
	for rel, content := range files {
		h.write(rel, content)
	}
	h.git("add", "-A")
	cmd := exec.Command("git", "-C", h.root, "commit", "-q", "--allow-empty", "-m", message)
	cmd.Env = append(append([]string{}, h.env...),
		"GIT_AUTHOR_DATE="+authorAt.UTC().Format(time.RFC3339),
		"GIT_COMMITTER_DATE="+committerAt.UTC().Format(time.RFC3339))
	if out, err := cmd.CombinedOutput(); err != nil {
		h.t.Fatalf("commit: %v\n%s", err, out)
	}
	return h.git("rev-parse", "HEAD")
}

// commitRename renames from to to and commits the rename with both dates pinned.
func (h *harness) commitRename(from, to, message string, at time.Time) string {
	h.t.Helper()
	h.git("mv", from, to)
	h.git("add", "-A")
	stamp := at.UTC().Format(time.RFC3339)
	cmd := exec.Command("git", "-C", h.root, "commit", "-q", "-m", message)
	cmd.Env = append(append([]string{}, h.env...), "GIT_AUTHOR_DATE="+stamp, "GIT_COMMITTER_DATE="+stamp)
	if out, err := cmd.CombinedOutput(); err != nil {
		h.t.Fatalf("rename commit: %v\n%s", err, out)
	}
	return h.git("rev-parse", "HEAD")
}

func (h *harness) link(sha string, links ...gitlink.Link) {
	h.t.Helper()
	if _, err := gitlink.AddLinks(context.Background(), h.gitClient(), sha, links); err != nil {
		h.t.Fatalf("add links: %v", err)
	}
}

// logEvent is the part of a runtime event the tests vary.
type logEvent struct {
	at       time.Time
	harness  string
	session  string
	action   string
	filePath string // repository-relative; written absolute into the log
	op       string
	diff     string
	promptID string
	prompt   string
	command  string // a shell command line, run in the repository root
}

func (h *harness) add(events ...logEvent) { h.events = append(h.events, events...) }

func (h *harness) writeLog() {
	h.t.Helper()
	var b strings.Builder
	for _, e := range h.events {
		ev := schema.NewEvent(schema.NewEventOptions{Action: e.action, Harness: schema.HarnessInfo{Name: e.harness}})
		ev.Timestamp = schema.FormatTimestamp(e.at)
		ev.Session = &schema.SessionInfo{ID: e.session, WorkingDirectory: h.root}
		if e.filePath != "" {
			ev.File = &schema.FileInfo{Path: filepath.Join(h.root, filepath.FromSlash(e.filePath)), Operation: e.op, Diff: e.diff}
		}
		if e.command != "" {
			ev.Command = &schema.CommandInfo{Command: e.command}
		}
		if e.prompt != "" || e.promptID != "" {
			ev.Prompt = &schema.PromptInfo{ID: e.promptID, Text: e.prompt}
		}
		data, err := json.Marshal(ev)
		if err != nil {
			h.t.Fatal(err)
		}
		b.Write(data)
		b.WriteByte('\n')
	}
	if err := os.WriteFile(h.logPath, []byte(b.String()), 0o644); err != nil {
		h.t.Fatal(err)
	}
}

func (h *harness) blame(file string, start, end int) Result {
	h.t.Helper()
	h.writeLog()
	result, err := Blame(context.Background(), h.open(), Options{
		File: file, Dir: h.root, Start: start, End: end, LogPath: h.logPath,
	})
	if err != nil {
		h.t.Fatalf("blame %s: %v", file, err)
	}
	return result
}

// times returns a recent, pinned set of timestamps so the fixture log falls inside the evidence
// window and the log file's own mtime is after the window's start.
func times() (commit, write, prompt time.Time) {
	now := time.Now().UTC().Truncate(time.Second)
	return now.Add(-10 * time.Minute), now.Add(-15 * time.Minute), now.Add(-16 * time.Minute)
}

func lineFor(result Result, n int) Line {
	for _, l := range result.Lines {
		if l.Line == n {
			return l
		}
	}
	return Line{}
}

func TestBlameAttributesOneSession(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	commitAt, writeAt, promptAt := times()
	sha := h.commit(map[string]string{"cost.go": "alpha\nbeta\n"}, "add cost", commitAt)
	h.link(sha, gitlink.Link{Harness: "claude_code", SessionID: "s1", URL: "https://beacon.sh/s/abc"})
	h.add(
		logEvent{at: promptAt, harness: "claude_code", session: "s1", action: "prompt.submitted", promptID: "p1", prompt: "make cost math exact\nsecond line"},
		logEvent{at: writeAt, harness: "claude_code", session: "s1", action: "file.edited", filePath: "cost.go", op: "edit", diff: "@@\n+alpha\n+beta\n", promptID: "p1"},
	)
	result := h.blame("cost.go", 1, 2)

	if len(result.Lines) != 2 {
		t.Fatalf("lines = %d, want 2", len(result.Lines))
	}
	line := lineFor(result, 1)
	if line.Session == nil {
		t.Fatalf("line 1 has no session: %+v", line)
	}
	if line.Session.Harness != "claude_code" || line.Session.SessionID != "s1" {
		t.Errorf("session = %s/%s, want claude_code/s1", line.Session.Harness, line.Session.SessionID)
	}
	if !line.Session.InLog {
		t.Errorf("InLog = false, want true")
	}
	if line.Session.PromptID != "p1" {
		t.Errorf("prompt id = %q, want p1", line.Session.PromptID)
	}
	if !strings.HasPrefix(line.Session.Prompt, "make cost math exact") {
		t.Errorf("prompt = %q, want it to start with the submitted prompt", line.Session.Prompt)
	}
	if line.Session.URL != "https://beacon.sh/s/abc" {
		t.Errorf("url = %q, want the note's share url", line.Session.URL)
	}
	if line.Commit != strings.TrimSpace(sha) {
		t.Errorf("commit = %q, want %q", line.Commit, strings.TrimSpace(sha))
	}
}

func TestBlameTwoSessionsDifferentFiles(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	commitAt, writeAt, promptAt := times()
	sha := h.commit(map[string]string{"a.go": "aaa\n", "b.go": "bbb\n"}, "add a and b", commitAt)
	h.link(sha,
		gitlink.Link{Harness: "claude_code", SessionID: "sa"},
		gitlink.Link{Harness: "codex_cli", SessionID: "sb"},
	)
	h.add(
		logEvent{at: promptAt, harness: "claude_code", session: "sa", action: "prompt.submitted", promptID: "pa", prompt: "write a"},
		logEvent{at: writeAt, harness: "claude_code", session: "sa", action: "file.edited", filePath: "a.go", op: "edit", diff: "+aaa\n", promptID: "pa"},
		logEvent{at: promptAt, harness: "codex_cli", session: "sb", action: "prompt.submitted", promptID: "pb", prompt: "write b"},
		logEvent{at: writeAt, harness: "codex_cli", session: "sb", action: "file.edited", filePath: "b.go", op: "edit", diff: "+bbb\n", promptID: "pb"},
	)

	a := lineFor(h.blame("a.go", 1, 1), 1)
	if a.Session == nil || a.Session.SessionID != "sa" {
		t.Fatalf("a.go line 1 session = %+v, want sa", a.Session)
	}
	b := lineFor(h.blame("b.go", 1, 1), 1)
	if b.Session == nil || b.Session.SessionID != "sb" {
		t.Fatalf("b.go line 1 session = %+v, want sb", b.Session)
	}
}

func TestBlameTwoSessionsSameFileLineTextWins(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	commitAt, writeAt, promptAt := times()
	sha := h.commit(map[string]string{"shared.go": "from-one\nfrom-two\n"}, "both edit", commitAt)
	h.link(sha,
		gitlink.Link{Harness: "claude_code", SessionID: "one"},
		gitlink.Link{Harness: "claude_code", SessionID: "two"},
	)
	h.add(
		// One wrote the file earlier and added only the first line.
		logEvent{at: promptAt.Add(-time.Minute), harness: "claude_code", session: "one", action: "prompt.submitted", promptID: "o1", prompt: "add the first line"},
		logEvent{at: writeAt.Add(-time.Minute), harness: "claude_code", session: "one", action: "file.edited", filePath: "shared.go", op: "edit", diff: "+from-one\n", promptID: "o1"},
		// Two wrote later and added the second line.
		logEvent{at: promptAt, harness: "claude_code", session: "two", action: "prompt.submitted", promptID: "t1", prompt: "add the second line"},
		logEvent{at: writeAt, harness: "claude_code", session: "two", action: "file.edited", filePath: "shared.go", op: "edit", diff: "+from-two\n", promptID: "t1"},
	)
	result := h.blame("shared.go", 1, 2)

	first := lineFor(result, 1)
	if first.Session == nil || first.Session.SessionID != "one" {
		t.Fatalf("line 1 (from-one) session = %+v, want one", first.Session)
	}
	second := lineFor(result, 2)
	if second.Session == nil || second.Session.SessionID != "two" {
		t.Fatalf("line 2 (from-two) session = %+v, want two", second.Session)
	}
}

func TestBlameTwoSessionsSameFileNoLineMatchPrefersLatestWrite(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	commitAt, writeAt, promptAt := times()
	// The committed line was later rewritten by hand, so neither session's diff contains it.
	sha := h.commit(map[string]string{"shared.go": "hand-edited\n"}, "both edit", commitAt)
	h.link(sha,
		gitlink.Link{Harness: "claude_code", SessionID: "early"},
		gitlink.Link{Harness: "claude_code", SessionID: "late"},
	)
	h.add(
		logEvent{at: promptAt.Add(-time.Minute), harness: "claude_code", session: "early", action: "prompt.submitted", promptID: "e1", prompt: "first attempt"},
		logEvent{at: writeAt.Add(-time.Minute), harness: "claude_code", session: "early", action: "file.edited", filePath: "shared.go", op: "edit", diff: "+something-else\n", promptID: "e1"},
		logEvent{at: promptAt, harness: "claude_code", session: "late", action: "prompt.submitted", promptID: "l1", prompt: "second attempt"},
		logEvent{at: writeAt, harness: "claude_code", session: "late", action: "file.edited", filePath: "shared.go", op: "edit", diff: "+another-thing\n", promptID: "l1"},
	)
	line := lineFor(h.blame("shared.go", 1, 1), 1)
	if line.Session == nil || line.Session.SessionID != "late" {
		t.Fatalf("session = %+v, want the latest writer 'late'", line.Session)
	}
}

func TestBlameCommitWithNoNote(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	commitAt, _, _ := times()
	h.commit(map[string]string{"plain.go": "no agent here\n"}, "hand written", commitAt)
	line := lineFor(h.blame("plain.go", 1, 1), 1)
	if line.Session != nil {
		t.Errorf("session = %+v, want none", line.Session)
	}
	if len(line.Linked) != 0 {
		t.Errorf("linked = %+v, want none", line.Linked)
	}
	if line.Uncommitted {
		t.Errorf("Uncommitted = true, want committed")
	}
	if line.Commit == "" {
		t.Errorf("commit is empty, want the hand-written commit")
	}
}

func TestBlameSessionMissingFromLog(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	commitAt, _, _ := times()
	sha := h.commit(map[string]string{"remote.go": "from a teammate\n"}, "teammate work", commitAt)
	// A single linked session with no events in the local log: a link fetched from a remote.
	h.link(sha, gitlink.Link{Harness: "claude_code", SessionID: "teammate", URL: "https://beacon.sh/s/xyz"})
	line := lineFor(h.blame("remote.go", 1, 1), 1)
	if line.Session == nil {
		t.Fatalf("session is nil, want the teammate link")
	}
	if line.Session.InLog {
		t.Errorf("InLog = true, want false for a session not in the local log")
	}
	if line.Session.Prompt != "" {
		t.Errorf("prompt = %q, want empty for a session not in the local log", line.Session.Prompt)
	}
	if line.Session.URL != "https://beacon.sh/s/xyz" {
		t.Errorf("url = %q, want the note's share url", line.Session.URL)
	}
}

func TestBlameSeveralLinksNoLocalEvidenceListsAll(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	commitAt, _, _ := times()
	sha := h.commit(map[string]string{"shared.go": "whodunit\n"}, "ambiguous", commitAt)
	// Two linked sessions, neither in the local log: blame cannot single one out.
	h.link(sha,
		gitlink.Link{Harness: "claude_code", SessionID: "x"},
		gitlink.Link{Harness: "codex_cli", SessionID: "y"},
	)
	line := lineFor(h.blame("shared.go", 1, 1), 1)
	if line.Session != nil {
		t.Errorf("session = %+v, want none (should list all)", line.Session)
	}
	if len(line.Linked) != 2 {
		t.Fatalf("linked = %d, want 2", len(line.Linked))
	}
}

func TestBlamePrefersMatchingPromptIDThenNearest(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	commitAt, writeAt, promptAt := times()
	sha := h.commit(map[string]string{"turn.go": "the line\n"}, "turns", commitAt)
	h.link(sha, gitlink.Link{Harness: "claude_code", SessionID: "s"})
	h.add(
		// An earlier prompt in the same session, and the turn's own prompt. The write carries p2,
		// so the p2 prompt must win over the nearer-in-time p1.
		logEvent{at: promptAt.Add(-5 * time.Minute), harness: "claude_code", session: "s", action: "prompt.submitted", promptID: "p1", prompt: "earlier unrelated prompt"},
		logEvent{at: promptAt, harness: "claude_code", session: "s", action: "prompt.submitted", promptID: "p2", prompt: "the prompt that wrote the line"},
		logEvent{at: writeAt, harness: "claude_code", session: "s", action: "file.edited", filePath: "turn.go", op: "edit", diff: "+the line\n", promptID: "p2"},
	)
	line := lineFor(h.blame("turn.go", 1, 1), 1)
	if line.Session == nil || line.Session.PromptID != "p2" {
		t.Fatalf("prompt id = %+v, want p2", line.Session)
	}
	if !strings.HasPrefix(line.Session.Prompt, "the prompt that wrote the line") {
		t.Errorf("prompt = %q, want the p2 prompt", line.Session.Prompt)
	}
}

func TestBlameNearestPrecedingPromptWhenWriteHasNoID(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	commitAt, writeAt, promptAt := times()
	sha := h.commit(map[string]string{"noid.go": "x\n"}, "no id", commitAt)
	h.link(sha, gitlink.Link{Harness: "claude_code", SessionID: "s"})
	h.add(
		logEvent{at: promptAt, harness: "claude_code", session: "s", action: "prompt.submitted", prompt: "the only prompt"},
		// Write carries no prompt id (a runtime that does not stamp one).
		logEvent{at: writeAt, harness: "claude_code", session: "s", action: "file.edited", filePath: "noid.go", op: "edit", diff: "+x\n"},
	)
	line := lineFor(h.blame("noid.go", 1, 1), 1)
	if line.Session == nil || !strings.HasPrefix(line.Session.Prompt, "the only prompt") {
		t.Fatalf("prompt = %+v, want the nearest preceding prompt", line.Session)
	}
}

func TestBlameUncommittedLine(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	commitAt, _, _ := times()
	h.commit(map[string]string{"wip.go": "committed\n"}, "base", commitAt)
	// Append an uncommitted line in the working tree.
	h.write("wip.go", "committed\nnot yet\n")
	h.writeLog()
	result, err := Blame(context.Background(), h.open(), Options{File: "wip.go", Dir: h.root, Start: 1, End: 2, LogPath: h.logPath})
	if err != nil {
		t.Fatal(err)
	}
	if lineFor(result, 1).Uncommitted {
		t.Errorf("line 1 marked uncommitted, want committed")
	}
	if !lineFor(result, 2).Uncommitted {
		t.Errorf("line 2 not marked uncommitted, want uncommitted")
	}
}

func TestBlameRangeOnly(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	commitAt, _, _ := times()
	h.commit(map[string]string{"big.go": "l1\nl2\nl3\nl4\nl5\n"}, "five lines", commitAt)
	result := h.blame("big.go", 2, 4)
	if len(result.Lines) != 3 {
		t.Fatalf("lines = %d, want 3 (the requested range only)", len(result.Lines))
	}
	if result.Lines[0].Line != 2 || result.Lines[2].Line != 4 {
		t.Errorf("range = %d..%d, want 2..4", result.Lines[0].Line, result.Lines[2].Line)
	}
}

func TestBlameFileOutsideRepo(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	commitAt, _, _ := times()
	h.commit(map[string]string{"in.go": "x\n"}, "base", commitAt)
	h.writeLog()
	_, err := Blame(context.Background(), h.open(), Options{File: "../outside.go", Dir: h.root, LogPath: h.logPath})
	if err == nil {
		t.Fatal("blame of a path outside the repo returned no error")
	}
}

// TestBlameLineKeepsItsOwnTurnsPrompt covers one session that edits a file in two turns before a
// single commit: each line must carry the prompt of the turn that added it, not the latest turn's.
func TestBlameLineKeepsItsOwnTurnsPrompt(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	commitAt, writeAt, promptAt := times()
	sha := h.commit(map[string]string{"two.go": "line-a\nline-b\n"}, "two turns", commitAt)
	h.link(sha, gitlink.Link{Harness: "claude_code", SessionID: "s"})
	h.add(
		// Turn p1 adds line-a.
		logEvent{at: promptAt.Add(-2 * time.Minute), harness: "claude_code", session: "s", action: "prompt.submitted", promptID: "p1", prompt: "add the first line"},
		logEvent{at: writeAt.Add(-2 * time.Minute), harness: "claude_code", session: "s", action: "file.edited", filePath: "two.go", op: "edit", diff: "+line-a\n", promptID: "p1"},
		// Turn p2, later, adds line-b -- the newest write of the file.
		logEvent{at: promptAt, harness: "claude_code", session: "s", action: "prompt.submitted", promptID: "p2", prompt: "add the second line"},
		logEvent{at: writeAt, harness: "claude_code", session: "s", action: "file.edited", filePath: "two.go", op: "edit", diff: "+line-b\n", promptID: "p2"},
	)
	result := h.blame("two.go", 1, 2)

	first := lineFor(result, 1)
	if first.Session == nil || first.Session.PromptID != "p1" {
		t.Fatalf("line 1 (line-a) prompt id = %+v, want p1", first.Session)
	}
	second := lineFor(result, 2)
	if second.Session == nil || second.Session.PromptID != "p2" {
		t.Fatalf("line 2 (line-b) prompt id = %+v, want p2", second.Session)
	}
}

// TestBlameWriteAfterCommitDoesNotWin covers a commit that links two sessions where the second wrote
// the blamed file only later, for a different commit: its later write must not be counted as this
// commit's evidence and win the line.
func TestBlameWriteAfterCommitDoesNotWin(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	now := time.Now().UTC().Truncate(time.Second)
	aAt := now.Add(-20 * time.Minute)
	bAt := now.Add(-5 * time.Minute)
	// Commit A creates X (line stays from A) and Y; it links s1 and s2. s1 wrote X, s2 wrote Y.
	shaA := h.commit(map[string]string{"x.go": "x-line\n", "y.go": "y-line\n"}, "A", aAt)
	h.link(shaA,
		gitlink.Link{Harness: "claude_code", SessionID: "s1"},
		gitlink.Link{Harness: "claude_code", SessionID: "s2"},
	)
	// Commit B appends to X and links s2, which edited X for it -- after A's window.
	shaB := h.commit(map[string]string{"x.go": "x-line\nx-line-2\n"}, "B", bAt)
	h.link(shaB, gitlink.Link{Harness: "claude_code", SessionID: "s2"})
	h.add(
		// s1's and s2's A-era writes. Neither diff contains the committed "x-line", so the line-text
		// matcher cannot pick between them and selection falls to the in-window most-recent write.
		logEvent{at: aAt.Add(-5 * time.Minute), harness: "claude_code", session: "s1", action: "prompt.submitted", promptID: "a1", prompt: "write x"},
		logEvent{at: aAt.Add(-5 * time.Minute), harness: "claude_code", session: "s1", action: "file.edited", filePath: "x.go", op: "edit", diff: "+something-s1\n", promptID: "a1"},
		logEvent{at: aAt.Add(-5 * time.Minute), harness: "claude_code", session: "s2", action: "prompt.submitted", promptID: "a2", prompt: "write y"},
		logEvent{at: aAt.Add(-5 * time.Minute), harness: "claude_code", session: "s2", action: "file.edited", filePath: "y.go", op: "edit", diff: "+y-line\n", promptID: "a2"},
		// s2 edits X later, for commit B -- more recent than s1's write, but outside A's window.
		logEvent{at: bAt.Add(-2 * time.Minute), harness: "claude_code", session: "s2", action: "prompt.submitted", promptID: "b1", prompt: "extend x"},
		logEvent{at: bAt.Add(-2 * time.Minute), harness: "claude_code", session: "s2", action: "file.edited", filePath: "x.go", op: "edit", diff: "+x-line-2\n", promptID: "b1"},
	)
	line := lineFor(h.blame("x.go", 1, 1), 1)
	if line.Commit != strings.TrimSpace(shaA) {
		t.Fatalf("line 1 commit = %q, want A %q", line.Commit, strings.TrimSpace(shaA))
	}
	if line.Session == nil || line.Session.SessionID != "s1" {
		t.Fatalf("session = %+v, want s1 (s2's write belongs to commit B, not A)", line.Session)
	}
}

// TestBlameWindowUsesCommitterTime covers an amended or cherry-picked commit: its author time is
// older than the writes, so a window built from author time would drop them; the committer time, as
// beacon git link uses, keeps them.
func TestBlameWindowUsesCommitterTime(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	now := time.Now().UTC().Truncate(time.Second)
	authorAt := now.Add(-3 * time.Hour)       // original authorship, kept across the amend
	committerAt := now.Add(-10 * time.Minute) // the amend, when the work actually landed
	sha := h.commitWithDates(map[string]string{"amend.go": "landed\n"}, "amended", authorAt, committerAt)
	h.link(sha, gitlink.Link{Harness: "claude_code", SessionID: "s"})
	h.add(
		logEvent{at: now.Add(-16 * time.Minute), harness: "claude_code", session: "s", action: "prompt.submitted", promptID: "p", prompt: "land the change"},
		logEvent{at: now.Add(-15 * time.Minute), harness: "claude_code", session: "s", action: "file.edited", filePath: "amend.go", op: "edit", diff: "+landed\n", promptID: "p"},
	)
	line := lineFor(h.blame("amend.go", 1, 1), 1)
	if line.Session == nil {
		t.Fatalf("line 1 has no session: %+v", line)
	}
	if line.Session.PromptID != "p" || !strings.HasPrefix(line.Session.Prompt, "land the change") {
		t.Fatalf("prompt = %+v, want p; writes after the author time must stay in the committer-time window", line.Session)
	}
}

// TestBlameFollowsRename covers a file that was renamed after the agent wrote it: git blame
// attributes the line to the commit where the file had its old path, and blame must look the session
// up under that old path, where the log recorded the write.
func TestBlameFollowsRename(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	now := time.Now().UTC().Truncate(time.Second)
	writeAt := now.Add(-25 * time.Minute)
	promptAt := now.Add(-26 * time.Minute)
	aAt := now.Add(-20 * time.Minute)
	sha := h.commit(map[string]string{"old.go": "agent line\n"}, "write old", aAt)
	h.link(sha, gitlink.Link{Harness: "claude_code", SessionID: "s"})
	// A later commit renames the file; git blame of the new path still points lines at the commit
	// above, under the old path.
	h.commitRename("old.go", "new.go", "rename", now.Add(-10*time.Minute))
	h.add(
		logEvent{at: promptAt, harness: "claude_code", session: "s", action: "prompt.submitted", promptID: "p", prompt: "write the file"},
		logEvent{at: writeAt, harness: "claude_code", session: "s", action: "file.edited", filePath: "old.go", op: "edit", diff: "+agent line\n", promptID: "p"},
	)
	line := lineFor(h.blame("new.go", 1, 1), 1)
	if line.Session == nil {
		t.Fatalf("line 1 has no session (the write was recorded under the old path): %+v", line)
	}
	if line.Session.SessionID != "s" || !strings.HasPrefix(line.Session.Prompt, "write the file") {
		t.Fatalf("session = %+v, want s with its prompt, found under the pre-rename path", line.Session)
	}
}

// TestBlameUncommittedLineJSONOmitsCommitted guards the JSON shape: an uncommitted line must not
// carry a zero "committed" timestamp.
func TestBlameUncommittedLineJSONOmitsCommitted(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	commitAt, _, _ := times()
	h.commit(map[string]string{"wip.go": "committed\n"}, "base", commitAt)
	h.write("wip.go", "committed\nnot yet\n")
	h.writeLog()
	result, err := Blame(context.Background(), h.open(), Options{File: "wip.go", Dir: h.root, Start: 2, End: 2, LogPath: h.logPath})
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "0001-01-01") {
		t.Errorf("JSON carries a zero committed time for an uncommitted line: %s", data)
	}
	if strings.Contains(string(data), `"committed"`) {
		t.Errorf("JSON carries a committed field for an uncommitted line: %s", data)
	}
}

// TestBlameRebaseKeepsAttributionViaAuthorTime covers a rebased commit: a recent parent floors the
// committer-time window to about two hours before the rebase, which would drop writes made hours
// earlier, but the note survived the rebase (notes.rewriteRef) and the author time did too, so blame
// keeps the attribution by widening the window to the author time.
func TestBlameRebaseKeepsAttributionViaAuthorTime(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	now := time.Now().UTC().Truncate(time.Second)
	// A recent parent, so a committer-time-only window floors to ~2h before the child commit.
	h.commit(map[string]string{"base.go": "base\n"}, "base", now.Add(-6*time.Minute))
	// Authored hours ago, rebased just now: committer time (and the parent's) is recent, author time
	// is the original and survives the rebase.
	authorAt := now.Add(-5 * time.Hour)
	committerAt := now.Add(-4 * time.Minute)
	sha := h.commitWithDates(map[string]string{"feature.go": "agent line\n"}, "feature", authorAt, committerAt)
	h.link(sha, gitlink.Link{Harness: "claude_code", SessionID: "s"})
	h.add(
		logEvent{at: authorAt.Add(-time.Minute), harness: "claude_code", session: "s", action: "prompt.submitted", promptID: "p", prompt: "write the feature"},
		logEvent{at: authorAt, harness: "claude_code", session: "s", action: "file.edited", filePath: "feature.go", op: "edit", diff: "+agent line\n", promptID: "p"},
	)
	line := lineFor(h.blame("feature.go", 1, 1), 1)
	if line.Session == nil {
		t.Fatalf("line 1 has no session; the rebase moved the committer-time window off the writes: %+v", line)
	}
	if line.Session.SessionID != "s" || !strings.HasPrefix(line.Session.Prompt, "write the feature") {
		t.Fatalf("session = %+v, want s with its prompt via the surviving author time", line.Session)
	}
}

// TestBlameAttributesFileWithQuotedPath covers a file whose name has non-ASCII bytes: git blame
// prints its porcelain filename C-quoted (core.quotePath), and blame must unquote it to match the
// real path the scan and the evidence key writes by, or the line loses its session and prompt.
func TestBlameAttributesFileWithQuotedPath(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	// Force the quoting git applies by default to a non-ASCII path, so the test exercises it.
	h.git("config", "core.quotePath", "true")
	commitAt, writeAt, promptAt := times()
	const name = "docs/café.md"
	sha := h.commit(map[string]string{name: "agent line\n"}, "add doc", commitAt)
	h.link(sha, gitlink.Link{Harness: "claude_code", SessionID: "s"})
	h.add(
		logEvent{at: promptAt, harness: "claude_code", session: "s", action: "prompt.submitted", promptID: "p", prompt: "write the doc"},
		logEvent{at: writeAt, harness: "claude_code", session: "s", action: "file.edited", filePath: name, op: "edit", diff: "+agent line\n", promptID: "p"},
	)
	line := lineFor(h.blame(name, 1, 1), 1)
	if line.Session == nil {
		t.Fatalf("line 1 has no session for a quoted-path file: %+v", line)
	}
	if !strings.HasPrefix(line.Session.Prompt, "write the doc") {
		t.Fatalf("prompt = %+v, want it found under the unquoted path", line.Session)
	}
}

// TestBlamePromptBeforeWindowIsStillFound covers a turn whose prompt was submitted before the
// commit's evidence window opened, while the write it produced is in-window: the prompt must still be
// found, because the scan reads prompts from before the window even though it bounds writes to it.
func TestBlamePromptBeforeWindowIsStillFound(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	now := time.Now().UTC().Truncate(time.Second)
	// A recent parent floors the window to ~2h before the commit.
	h.commit(map[string]string{"base.go": "base\n"}, "base", now.Add(-7*time.Minute))
	cAt := now.Add(-5 * time.Minute)
	sha := h.commitWithDates(map[string]string{"feature.go": "the line\n"}, "feature", cAt, cAt)
	h.link(sha, gitlink.Link{Harness: "claude_code", SessionID: "s"})
	h.add(
		// Prompt ~3h ago, before the window start; the write it produced is inside the window.
		logEvent{at: now.Add(-3 * time.Hour), harness: "claude_code", session: "s", action: "prompt.submitted", promptID: "p", prompt: "start the feature"},
		logEvent{at: now.Add(-90 * time.Minute), harness: "claude_code", session: "s", action: "file.edited", filePath: "feature.go", op: "edit", diff: "+the line\n", promptID: "p"},
	)
	line := lineFor(h.blame("feature.go", 1, 1), 1)
	if line.Session == nil {
		t.Fatalf("line 1 has no session: %+v", line)
	}
	if !strings.HasPrefix(line.Session.Prompt, "start the feature") {
		t.Fatalf("prompt = %+v, want the pre-window prompt, read from before the window start", line.Session)
	}
}

func TestBlameJSONShape(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	commitAt, writeAt, promptAt := times()
	sha := h.commit(map[string]string{"j.go": "only\n"}, "json", commitAt)
	h.link(sha, gitlink.Link{Harness: "claude_code", SessionID: "s", URL: "https://beacon.sh/s/j"})
	h.add(
		logEvent{at: promptAt, harness: "claude_code", session: "s", action: "prompt.submitted", promptID: "p", prompt: "do the thing"},
		logEvent{at: writeAt, harness: "claude_code", session: "s", action: "file.edited", filePath: "j.go", op: "edit", diff: "+only\n", promptID: "p"},
	)
	result := h.blame("j.go", 1, 1)
	data, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	var round Result
	if err := json.Unmarshal(data, &round); err != nil {
		t.Fatalf("result does not round-trip through JSON: %v", err)
	}
	if round.File != "j.go" || len(round.Lines) != 1 || round.Lines[0].Session == nil {
		t.Fatalf("round-tripped result = %+v", round)
	}
	if round.Lines[0].Session.Harness != "claude_code" {
		t.Errorf("harness = %q, want claude_code", round.Lines[0].Session.Harness)
	}
}

// TestBlameShellWriteForEarlierCommitKeepsItsSession covers a session that wrote a file only through
// shell commands, once for commit A and again for a later commit B. Each write is its own record, so
// A's line is judged on the A-era write and keeps that session and its prompt, rather than losing
// them because the session's latest write of the file is B's.
func TestBlameShellWriteForEarlierCommitKeepsItsSession(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	now := time.Now().UTC().Truncate(time.Second)
	aAt := now.Add(-5 * time.Hour)
	bAt := now.Add(-5 * time.Minute)
	shaA := h.commit(map[string]string{"x.go": "x-line\n", "y.go": "y-line\n"}, "A", aAt)
	h.link(shaA,
		gitlink.Link{Harness: "claude_code", SessionID: "s1"},
		gitlink.Link{Harness: "claude_code", SessionID: "s2"},
	)
	shaB := h.commit(map[string]string{"x.go": "x-line\nx-line-2\n"}, "B", bAt)
	h.link(shaB, gitlink.Link{Harness: "claude_code", SessionID: "s1"})
	h.add(
		logEvent{at: aAt.Add(-6 * time.Minute), harness: "claude_code", session: "s1", action: "prompt.submitted", promptID: "a1", prompt: "write x"},
		logEvent{at: aAt.Add(-5 * time.Minute), harness: "claude_code", session: "s1", action: "command.executed", command: "sed -i s/a/b/ x.go", promptID: "a1"},
		logEvent{at: aAt.Add(-5 * time.Minute), harness: "claude_code", session: "s2", action: "prompt.submitted", promptID: "a2", prompt: "write y"},
		logEvent{at: aAt.Add(-5 * time.Minute), harness: "claude_code", session: "s2", action: "file.edited", filePath: "y.go", op: "edit", diff: "+y-line\n", promptID: "a2"},
		logEvent{at: bAt.Add(-3 * time.Minute), harness: "claude_code", session: "s1", action: "prompt.submitted", promptID: "b1", prompt: "extend x"},
		logEvent{at: bAt.Add(-2 * time.Minute), harness: "claude_code", session: "s1", action: "command.executed", command: "sed -i s/b/c/ x.go", promptID: "b1"},
	)
	result := h.blame("x.go", 1, 2)
	line := lineFor(result, 1)
	if line.Commit != strings.TrimSpace(shaA) {
		t.Fatalf("line 1 commit = %q, want A %q", line.Commit, strings.TrimSpace(shaA))
	}
	if line.Session == nil || line.Session.SessionID != "s1" || line.Session.PromptID != "a1" {
		t.Fatalf("line 1 session = %+v (linked %v), want s1 with prompt a1 from its A-era shell write", line.Session, line.Linked)
	}
	if line := lineFor(result, 2); line.Session == nil || line.Session.PromptID != "b1" {
		t.Fatalf("line 2 session = %+v, want s1 with prompt b1", line.Session)
	}
}

// TestBlameRebaseDoesNotLetALaterCommitsEditIn covers a branch rebased long after it was written:
// the author-anchored span of commit A is its own, apart from the committer span at the rebase, so a
// session's edit of the file for the later commit B, made in between, is not A's evidence.
func TestBlameRebaseDoesNotLetALaterCommitsEditIn(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	now := time.Now().UTC().Truncate(time.Second)
	h.commit(map[string]string{"base.go": "base\n"}, "base", now.Add(-12*time.Minute))
	aAuthor := now.Add(-30 * time.Hour)
	bAuthor := now.Add(-27 * time.Hour)
	shaA := h.commitWithDates(map[string]string{"x.go": "x-line\n", "y.go": "y-line\n"}, "A", aAuthor, now.Add(-10*time.Minute))
	h.link(shaA,
		gitlink.Link{Harness: "claude_code", SessionID: "s1"},
		gitlink.Link{Harness: "claude_code", SessionID: "s2"},
	)
	shaB := h.commitWithDates(map[string]string{"x.go": "x-line\nx-line-2\n"}, "B", bAuthor, now.Add(-9*time.Minute))
	h.link(shaB, gitlink.Link{Harness: "claude_code", SessionID: "s2"})
	h.add(
		logEvent{at: aAuthor.Add(-6 * time.Minute), harness: "claude_code", session: "s1", action: "prompt.submitted", promptID: "a1", prompt: "write x"},
		logEvent{at: aAuthor.Add(-5 * time.Minute), harness: "claude_code", session: "s1", action: "command.executed", command: "sed -i s/a/b/ x.go", promptID: "a1"},
		logEvent{at: aAuthor.Add(-5 * time.Minute), harness: "claude_code", session: "s2", action: "prompt.submitted", promptID: "a2", prompt: "write y"},
		logEvent{at: aAuthor.Add(-5 * time.Minute), harness: "claude_code", session: "s2", action: "file.edited", filePath: "y.go", op: "edit", diff: "+y-line\n", promptID: "a2"},
		// s2 edits x.go for B, between A's authoring and the rebase; its diff does not add line 1.
		logEvent{at: bAuthor.Add(-3 * time.Minute), harness: "claude_code", session: "s2", action: "prompt.submitted", promptID: "b1", prompt: "extend x"},
		logEvent{at: bAuthor.Add(-2 * time.Minute), harness: "claude_code", session: "s2", action: "file.edited", filePath: "x.go", op: "edit", diff: "+x-line-2\n", promptID: "b1"},
	)
	line := lineFor(h.blame("x.go", 1, 1), 1)
	if line.Commit != strings.TrimSpace(shaA) {
		t.Fatalf("line 1 commit = %q, want A %q", line.Commit, strings.TrimSpace(shaA))
	}
	if line.Session == nil || line.Session.SessionID != "s1" || line.Session.PromptID != "a1" {
		t.Fatalf("line 1 session = %+v (linked %v), want s1 with prompt a1; s2's write belongs to B", line.Session, line.Linked)
	}
}

// TestBlameAmendDoesNotReachIntoTheParentsWrites covers an amended commit: its author-anchored span
// starts at the parent's author time, as the link's window did, not a day before the author time,
// so a session's write for the parent commit is not counted as the amended commit's, even when its
// diff happened to add the same text.
func TestBlameAmendDoesNotReachIntoTheParentsWrites(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	now := time.Now().UTC().Truncate(time.Second)
	parentAt := now.Add(-10 * time.Hour)
	authorAt := now.Add(-5 * time.Hour)
	h.commit(map[string]string{"x.go": "old\n"}, "parent", parentAt)
	sha := h.commitWithDates(map[string]string{"x.go": "shared\n"}, "amended", authorAt, now.Add(-10*time.Minute))
	h.link(sha,
		gitlink.Link{Harness: "claude_code", SessionID: "s1"},
		gitlink.Link{Harness: "claude_code", SessionID: "s2"},
	)
	h.add(
		// s2 wrote x.go for the parent commit, adding the same text the amended commit holds.
		logEvent{at: parentAt.Add(-6 * time.Minute), harness: "claude_code", session: "s2", action: "prompt.submitted", promptID: "p2", prompt: "parent work"},
		logEvent{at: parentAt.Add(-5 * time.Minute), harness: "claude_code", session: "s2", action: "file.edited", filePath: "x.go", op: "edit", diff: "+shared\n", promptID: "p2"},
		// s1 wrote x.go for this commit through a shell command, so it has no diff to match.
		logEvent{at: authorAt.Add(-6 * time.Minute), harness: "claude_code", session: "s1", action: "prompt.submitted", promptID: "p1", prompt: "this commit"},
		logEvent{at: authorAt.Add(-5 * time.Minute), harness: "claude_code", session: "s1", action: "command.executed", command: "sed -i s/old/shared/ x.go", promptID: "p1"},
	)
	line := lineFor(h.blame("x.go", 1, 1), 1)
	if line.Session == nil || line.Session.SessionID != "s1" || line.Session.PromptID != "p1" {
		t.Fatalf("line 1 session = %+v (linked %v), want s1; s2's write was for the parent commit", line.Session, line.Linked)
	}
}
