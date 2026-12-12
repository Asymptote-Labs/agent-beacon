package gitlink

import (
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
)

func TestTestCommandsDefaultsAndCustomGlob(t *testing.T) {
	t.Parallel()
	tests := []struct {
		line   string
		custom []string
		want   bool
	}{
		{"go test ./...", nil, true}, {"go vet ./...", nil, true},
		{"npm test", nil, true}, {"npm run check", nil, true}, {"npm run lint", nil, true},
		{"pnpm test", nil, true}, {"yarn test", nil, true}, {"bun test", nil, true},
		{"pytest -q", nil, true}, {"python -m pytest", nil, true},
		{"cargo test", nil, true}, {"cargo check", nil, true}, {"cargo clippy", nil, true},
		{"make test", nil, true}, {"make check", nil, true}, {"mvn test", nil, true},
		{"gradle test", nil, true}, {"dotnet test", nil, true}, {"rspec", nil, true},
		{"bundle exec rspec", nil, true}, {"phpunit", nil, true},
		{"pytest tests/test_*.py", nil, true},
		{`go test -run "$T" ./...`, nil, true},
		{"go test ./... -run ''", nil, true},
		{`echo "go test ./..."`, nil, false}, {"go build ./...", nil, false},
		{"just verify --all", []string{"just verify*"}, true},
		{`just "$UNKNOWN"`, []string{"just *"}, false},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.line, func(t *testing.T) {
			t.Parallel()
			if got := len(TestCommands(tc.line, tc.custom)) > 0; got != tc.want {
				t.Fatalf("TestCommands(%q) = %v, want %v", tc.line, got, tc.want)
			}
		})
	}
	if got := ParseTestCommandGlobs([]string{"just verify*, task check", "mage test"}); !reflect.DeepEqual(got, []string{"just verify*", "task check", "mage test"}) {
		t.Fatalf("ParseTestCommandGlobs = %#v", got)
	}
}

func TestVerifySessionVerdictsAndWorkingDirectories(t *testing.T) {
	r := newTestRepo(t)
	r.env = append(r.env, "LC_ALL=C", "LANG=C")
	repo := r.open()
	base := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	exit0, exit1 := 0, 1
	write := verifyEvent(base, repo.Root, "file.modified", nil)
	write.File = &schema.FileInfo{Path: filepath.Join(repo.Root, "main.go"), Operation: "modify"}

	tests := []struct {
		name   string
		events []schema.Event
		want   string
		reason string
	}{
		{"pass", []schema.Event{write, verifyCommand(base.Add(time.Second), repo.Root, "go test ./...", &exit0)}, VerifyPass, "passed"},
		{"fail", []schema.Event{write, verifyCommand(base.Add(time.Second), repo.Root, "go test ./...", &exit1)}, VerifyFail, "failed"},
		{"before last edit", []schema.Event{verifyCommand(base.Add(-time.Second), repo.Root, "go test ./...", &exit0), write}, VerifyUnverified, "no test"},
		{"subdirectory counts", []schema.Event{write, verifyCommand(base.Add(time.Second), filepath.Join(repo.Root, "pkg"), "go test ./...", &exit0)}, VerifyPass, "passed"},
		{"session cwd fallback counts", []schema.Event{write, verifyCommand(base.Add(time.Second), "", "go test ./...", &exit0)}, VerifyPass, "passed"},
		{"cd subdirectory counts", []schema.Event{write, verifyCommand(base.Add(time.Second), repo.Root, "cd pkg && go test ./...", &exit0)}, VerifyPass, "passed"},
		{"unknown cd does not count", []schema.Event{write, verifyCommand(base.Add(time.Second), repo.Root, "cd \"$UNKNOWN\" && go test ./...", &exit0)}, VerifyUnverified, "no test"},
		{"outside does not count", []schema.Event{write, verifyCommand(base.Add(time.Second), filepath.Dir(repo.Root), "go test ./...", &exit0)}, VerifyUnverified, "no test"},
		{"cd outside does not count", []schema.Event{write, verifyCommand(base.Add(time.Second), repo.Root, "cd /tmp && go test ./...", &exit0)}, VerifyUnverified, "no test"},
		{"cd relative outside does not count", []schema.Event{write, verifyCommand(base.Add(time.Second), repo.Root, "cd ../other && go test ./...", &exit0)}, VerifyUnverified, "no test"},
		{"exit code missing", []schema.Event{write, verifyCommand(base.Add(time.Second), repo.Root, "go test ./...", nil)}, VerifyUnverified, "exit code not reported"},
		{"pipeline exit is not attributable", []schema.Event{write, verifyCommand(base.Add(time.Second), repo.Root, "go test ./... | tee out.log", &exit0)}, VerifyUnverified, "exit code not attributable to the test command"},
		{"or-list exit is not attributable", []schema.Event{write, verifyCommand(base.Add(time.Second), repo.Root, "make test || true", &exit0)}, VerifyUnverified, "exit code not attributable to the test command"},
		{"or before test is not attributable", []schema.Event{write, verifyCommand(base.Add(time.Second), repo.Root, "make build || go test ./...", &exit0)}, VerifyUnverified, "exit code not attributable to the test command"},
		{"negated test is not attributable", []schema.Event{write, verifyCommand(base.Add(time.Second), repo.Root, "! go test ./...", &exit0)}, VerifyUnverified, "exit code not attributable to the test command"},
		{"failed and chain may not run test", []schema.Event{write, verifyCommand(base.Add(time.Second), repo.Root, "false && go test ./...", &exit1)}, VerifyUnverified, "exit code not attributable to the test command"},
		{"semicolon exit is not attributable", []schema.Event{write, verifyCommand(base.Add(time.Second), repo.Root, "pytest; echo done", &exit0)}, VerifyUnverified, "exit code not attributable to the test command"},
		{"background exit is not attributable", []schema.Event{write, verifyCommand(base.Add(time.Second), repo.Root, "go test ./... &", &exit0)}, VerifyUnverified, "exit code not attributable to the test command"},
		{"successful and chain is attributable", []schema.Event{write, verifyCommand(base.Add(time.Second), repo.Root, "cd pkg && go test ./...", &exit0)}, VerifyPass, "passed"},
		{"test alone failure is attributable", []schema.Event{write, verifyCommand(base.Add(time.Second), repo.Root, "go test ./...", &exit1)}, VerifyFail, "failed"},
		{"wrapper argument matching program name", []schema.Event{write, verifyCommand(base.Add(time.Second), repo.Root, "sudo -u go go test ./...", &exit0)}, VerifyPass, "passed"},
		{"last test wins", []schema.Event{write, verifyCommand(base.Add(time.Second), repo.Root, "go test ./...", &exit1), verifyCommand(base.Add(2*time.Second), repo.Root, "go test ./...", &exit0)}, VerifyPass, "passed"},
		{"failed tool call after pass wins", []schema.Event{write, verifyCommand(base.Add(time.Second), repo.Root, "go test ./...", &exit0), verifyFailed(base.Add(2*time.Second), repo.Root, "go test ./...", nil)}, VerifyFail, "failed"},
		{"failed tool call with exit code", []schema.Event{write, verifyFailed(base.Add(time.Second), repo.Root, "go test ./...", &exit1)}, VerifyFail, "failed"},
		{"failed and chain tool call is not attributable", []schema.Event{write, verifyFailed(base.Add(time.Second), repo.Root, "make build && go test ./...", nil)}, VerifyUnverified, "exit code not attributable"},
		{"bash -lc script passes", []schema.Event{write, verifyCommand(base.Add(time.Second), repo.Root, "/bin/bash -lc 'go test ./...'", &exit0)}, VerifyPass, "passed"},
		{"bash -c and chain passes", []schema.Event{write, verifyCommand(base.Add(time.Second), repo.Root, `bash -c "cd pkg && go test ./..."`, &exit0)}, VerifyPass, "passed"},
		{"bash -lc script fails", []schema.Event{write, verifyCommand(base.Add(time.Second), repo.Root, "bash -lc 'go test ./...'", &exit1)}, VerifyFail, "failed"},
		{"bash -lc pipeline is not attributable", []schema.Event{write, verifyCommand(base.Add(time.Second), repo.Root, "bash -lc 'go test ./... | tee out'", &exit0)}, VerifyUnverified, "exit code not attributable"},
		{"bash script with arguments is not unwrapped", []schema.Event{write, verifyCommand(base.Add(time.Second), repo.Root, "bash -c 'go test ./...' x y", &exit0)}, VerifyUnverified, "exit code not attributable"},
		{"edit then test in one line passes", []schema.Event{write, verifyCommand(base.Add(time.Second), repo.Root, "sed -i s/a/b/ main.go && go test ./...", &exit0)}, VerifyPass, "passed"},
		{"edit then test in one bash -lc passes", []schema.Event{write, verifyCommand(base.Add(time.Second), repo.Root, "bash -lc 'gofmt -w main.go && go test ./...'", &exit0)}, VerifyPass, "passed"},
		{"edit then test after semicolon is not attributable", []schema.Event{write, verifyCommand(base.Add(time.Second), repo.Root, "sed -i s/a/b/ main.go ; go test ./...", &exit1)}, VerifyUnverified, "exit code not attributable"},
		{"test then edit in one line is unverified", []schema.Event{write, verifyCommand(base.Add(time.Second), repo.Root, "go test ./... && sed -i s/a/b/ main.go", &exit0)}, VerifyUnverified, "no test"},
		{"test then edit after earlier pass is unverified", []schema.Event{write, verifyCommand(base.Add(time.Second), repo.Root, "go test ./...", &exit0), verifyCommand(base.Add(2*time.Second), repo.Root, "go test ./... && sed -i s/a/b/ main.go", &exit0)}, VerifyUnverified, "no test"},
		{"write elsewhere at the same time is not ordered", []schema.Event{write, verifyCommand(base, repo.Root, "sed -i s/a/b/ main.go && go test ./...", &exit0)}, VerifyUnverified, "no test"},
		{"isolated cd keeps event cwd", []schema.Event{write, verifyCommand(base.Add(time.Second), repo.Root, "go test ./...", &exit0), verifyCommand(base.Add(2*time.Second), repo.Root, "(cd web && npm ci) && go test ./...", &exit1)}, VerifyUnverified, "exit code not attributable"},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			got := VerifySession(repo, tc.events, []string{"main.go"}, nil, base.Add(time.Hour))
			if got.Status != tc.want || !stringsContains(got.Reason, tc.reason) {
				t.Fatalf("VerifySession = %+v, want %s containing %q", got, tc.want, tc.reason)
			}
		})
	}
}

func TestVerifySessionFallsBackToPathlessWrite(t *testing.T) {
	r := newTestRepo(t)
	repo := r.open()
	base := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	exit0 := 0
	write := verifyEvent(base, repo.Root, "file.modified", nil)
	write.File = &schema.FileInfo{Operation: "modify"}
	got := VerifySession(repo, []schema.Event{write, verifyCommand(base.Add(time.Second), repo.Root, "go test ./...", &exit0)}, []string{"main.go"}, nil, base.Add(time.Hour))
	if got.Status != VerifyPass || !got.FallbackWrite {
		t.Fatalf("VerifySession = %+v", got)
	}
}

func TestVerifySessionLaterPathlessWriteBecomesFallbackBaseline(t *testing.T) {
	r := newTestRepo(t)
	repo := r.open()
	base := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	exit0 := 0
	pathed := verifyEvent(base, repo.Root, "file.modified", nil)
	pathed.File = &schema.FileInfo{Path: filepath.Join(repo.Root, "main.go"), Operation: "modify"}
	pathless := verifyEvent(base.Add(2*time.Second), repo.Root, "file.modified", nil)
	pathless.File = &schema.FileInfo{Operation: "modify"}
	got := VerifySession(repo, []schema.Event{
		pathed,
		verifyCommand(base.Add(time.Second), repo.Root, "go test ./...", &exit0),
		pathless,
		verifyCommand(base.Add(3*time.Second), repo.Root, "go test ./...", &exit0),
	}, []string{"main.go"}, nil, base.Add(time.Hour))
	if got.Status != VerifyPass || !got.FallbackWrite || !got.LastWriteAt.Equal(base.Add(2*time.Second)) {
		t.Fatalf("VerifySession = %+v", got)
	}
}

func TestVerifySessionStopsAtCommitTime(t *testing.T) {
	r := newTestRepo(t)
	repo := r.open()
	base := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	exit0 := 0
	writeAt := func(at time.Time) schema.Event {
		event := verifyEvent(at, repo.Root, "file.modified", nil)
		event.File = &schema.FileInfo{Path: filepath.Join(repo.Root, "a.go"), Operation: "modify"}
		return event
	}
	events := []schema.Event{
		writeAt(base),
		verifyCommand(base.Add(time.Second), repo.Root, "go test ./...", &exit0),
		writeAt(base.Add(3 * time.Second)),
		verifyCommand(base.Add(4*time.Second), repo.Root, "go test ./...", &exit0),
	}
	if got := VerifySession(repo, events, []string{"a.go"}, nil, base.Add(2*time.Second)); got.Status != VerifyPass {
		t.Fatalf("commit A = %+v, want pass", got)
	}
	if got := VerifySession(repo, events[:3], []string{"a.go"}, nil, base.Add(3*time.Second)); got.Status != VerifyUnverified {
		t.Fatalf("commit B = %+v, want unverified", got)
	}

	reverse := []schema.Event{
		writeAt(base),
		writeAt(base.Add(3 * time.Second)),
		verifyCommand(base.Add(4*time.Second), repo.Root, "go test ./...", &exit0),
	}
	if got := VerifySession(repo, reverse, []string{"a.go"}, nil, base.Add(2*time.Second)); got.Status != VerifyUnverified {
		t.Fatalf("untested commit A = %+v, want unverified", got)
	}
	if got := VerifySession(repo, reverse, []string{"a.go"}, nil, base.Add(5*time.Second)); got.Status != VerifyPass {
		t.Fatalf("tested commit B = %+v, want pass", got)
	}
}

func TestVerifySessionCountsWritesByTheCommittingLine(t *testing.T) {
	r := newTestRepo(t)
	repo := r.open()
	base := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	exit0 := 0
	write := verifyEvent(base, repo.Root, "file.modified", nil)
	write.File = &schema.FileInfo{Path: filepath.Join(repo.Root, "main.go"), Operation: "modify"}
	test := verifyCommand(base.Add(time.Second), repo.Root, "go test ./...", &exit0)
	commitAt := base.Add(2 * time.Second)
	// The committing line is stamped once it finishes, after git wrote the commit.
	commit := verifyCommand(commitAt.Add(3*time.Second), repo.Root, "sed -i s/a/b/ main.go && git commit -am fix", &exit0)
	if got := VerifySession(repo, []schema.Event{write, test, commit}, []string{"main.go"}, nil, commitAt); got.Status != VerifyUnverified {
		t.Fatalf("VerifySession = %+v, want unverified", got)
	}
	// A later write by a line that does not commit is later work.
	later := verifyCommand(commitAt.Add(3*time.Second), repo.Root, "sed -i s/a/b/ main.go", &exit0)
	if got := VerifySession(repo, []schema.Event{write, test, later}, []string{"main.go"}, nil, commitAt); got.Status != VerifyPass {
		t.Fatalf("VerifySession = %+v, want pass", got)
	}
	// Committer time drops sub-second precision, so a test in the commit's second still counts.
	sameSecond := verifyCommand(commitAt.Add(500*time.Millisecond), repo.Root, "go test ./...", &exit0)
	if got := VerifySession(repo, []schema.Event{write, sameSecond}, []string{"main.go"}, nil, commitAt); got.Status != VerifyPass {
		t.Fatalf("VerifySession = %+v, want pass", got)
	}
}

func TestCommandEventInsideRepoDeclinesPOSIXRootedDirOnWindows(t *testing.T) {
	r := newTestRepo(t)
	repo := r.open()
	event := verifyEvent(time.Now(), repo.Root, "command.executed", nil)
	if commandEventInsideRepo(repo, event, "/c/Users/me/other/", true, repo.Root) {
		t.Fatal("slash-rooted directory outside the repo counted as inside it")
	}
}

func verifyFailed(at time.Time, cwd, command string, exit *int) schema.Event {
	return verifyEvent(at, cwd, "tool.failed", &schema.CommandInfo{Command: command, ExitCode: exit})
}

func verifyEvent(at time.Time, cwd, action string, command *schema.CommandInfo) schema.Event {
	e := schema.NewEvent(schema.NewEventOptions{Action: action, Harness: schema.HarnessInfo{Name: "codex"}})
	e.Timestamp = schema.FormatTimestamp(at)
	e.Session = &schema.SessionInfo{ID: "session-1", WorkingDirectory: cwd}
	e.Command = command
	return e
}

func verifyCommand(at time.Time, cwd, command string, exit *int) schema.Event {
	return verifyEvent(at, cwd, "command.executed", &schema.CommandInfo{Command: command, ExitCode: exit})
}

func stringsContains(value, part string) bool {
	return len(part) == 0 || len(value) >= len(part) && func() bool {
		for i := 0; i+len(part) <= len(value); i++ {
			if value[i:i+len(part)] == part {
				return true
			}
		}
		return false
	}()
}
