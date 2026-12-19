package gitlink

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
)

// A test command told only to build, list or plan its tests exits 0 without running one, so it
// cannot show that the tests pass. It can still show they are broken: a test build that fails is
// a failing test command. Each verdict below was worked out by hand from the events.
func TestVerifySessionDoesNotPassACommandThatRunsNoTests(t *testing.T) {
	r := newTestRepo(t)
	r.env = append(r.env, "LC_ALL=C", "LANG=C")
	repo := r.open()
	base := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	exit0, exit1 := 0, 1
	write := verifyEvent(base, repo.Root, "file.modified", nil)
	write.File = &schema.FileInfo{Path: filepath.Join(repo.Root, "main.go"), Operation: "modify"}
	after := func(seconds int, line string, exit *int) schema.Event {
		return verifyCommand(base.Add(time.Duration(seconds)*time.Second), repo.Root, line, exit)
	}
	const noTest = "no test command after the last edit"

	tests := []struct {
		name   string
		events []schema.Event
		want   string
		reason string
	}{
		// Each of these passed on main: the command exits 0 and ran no test.
		{"go test -c builds only", []schema.Event{write, after(1, "go test -c ./pkg", &exit0)}, VerifyUnverified, noTest},
		{"go test --c=true builds only", []schema.Event{write, after(1, "go test --c=true ./pkg", &exit0)}, VerifyUnverified, noTest},
		{"go test -list lists only", []schema.Event{write, after(1, "go test -list . ./...", &exit0)}, VerifyUnverified, noTest},
		{"go test -list= lists only", []schema.Event{write, after(1, "go test -list=Test ./...", &exit0)}, VerifyUnverified, noTest},
		{"go test -n prints only", []schema.Event{write, after(1, "go test -n ./...", &exit0)}, VerifyUnverified, noTest},
		{"cargo test --no-run builds only", []schema.Event{write, after(1, "cargo test --no-run", &exit0)}, VerifyUnverified, noTest},
		{"pytest --collect-only", []schema.Event{write, after(1, "pytest --collect-only -q", &exit0)}, VerifyUnverified, noTest},
		{"python -m pytest --co", []schema.Event{write, after(1, "python -m pytest --co", &exit0)}, VerifyUnverified, noTest},
		{"mvn test -DskipTests", []schema.Event{write, after(1, "mvn test -DskipTests", &exit0)}, VerifyUnverified, noTest},
		{"mvn test -Dmaven.test.skip=true", []schema.Event{write, after(1, "mvn test -Dmaven.test.skip=true", &exit0)}, VerifyUnverified, noTest},
		{"dotnet test --list-tests", []schema.Event{write, after(1, "dotnet test --list-tests", &exit0)}, VerifyUnverified, noTest},
		{"dotnet test -t", []schema.Event{write, after(1, "dotnet test -t", &exit0)}, VerifyUnverified, noTest},
		{"bash -lc script builds only", []schema.Event{write, after(1, "/bin/bash -lc 'go test -c ./pkg'", &exit0)}, VerifyUnverified, noTest},
		{"mvn test -DskipTests=TRUE builds only", []schema.Event{write, after(1, "mvn test -DskipTests=TRUE", &exit0)}, VerifyUnverified, noTest},
		{"and chain builds only", []schema.Event{write, after(1, "cd pkg && go test -c", &exit0)}, VerifyUnverified, noTest},
		// The last test run failed; a later build of the tests does not make them pass.
		{"failed run then a build", []schema.Event{write, after(1, "go test ./...", &exit1), after(2, "go test -c ./pkg", &exit0)}, VerifyFail, "last test command failed"},
		{"failed run then a build that runs the binary", []schema.Event{write, after(1, "go test ./...", &exit1), after(2, "go test -c -o x.test ./pkg && ./x.test", &exit0)}, VerifyUnverified, "not attributable"},
		{"failed run then cargo --no-run that runs the binary", []schema.Event{write, after(1, "cargo test", &exit1), after(2, "cargo test --no-run && target/debug/deps/app-1", &exit0)}, VerifyUnverified, "not attributable"},
		{"failed run then a listing", []schema.Event{write, after(1, "pytest", &exit1), after(2, "pytest --collect-only", &exit0)}, VerifyFail, "last test command failed"},

		// Controls: the same on main and here.
		{"passed run then a build", []schema.Event{write, after(1, "go test ./...", &exit0), after(2, "go test -c ./pkg", &exit0)}, VerifyPass, "passed"},
		{"a test build that fails", []schema.Event{write, after(1, "go test -c ./pkg", &exit1)}, VerifyFail, "last test command failed"},
		{"passed run then a failing build", []schema.Event{write, after(1, "go test ./...", &exit0), after(2, "cargo test --no-run", &exit1)}, VerifyFail, "last test command failed"},
		{"failed tool call that builds only", []schema.Event{write, verifyFailed(base.Add(time.Second), repo.Root, "cargo test --no-run", nil)}, VerifyFail, "last test command failed"},
		{"go test -c=false runs tests", []schema.Event{write, after(1, "go test -c=false ./...", &exit0)}, VerifyPass, "passed"},
		{"go test flags that only start with c", []schema.Event{write, after(1, "go test -cover -count=1 -coverprofile=c.out -cpu 2 ./...", &exit0)}, VerifyPass, "passed"},
		{"go test -run with -bench", []schema.Event{write, after(1, "go test -run '^$' -bench . ./...", &exit0)}, VerifyPass, "passed"},
		{"go test -c after -args belongs to the test binary", []schema.Event{write, after(1, "go test ./pkg -args -c", &exit0)}, VerifyPass, "passed"},
		{"go test -c after -- belongs to the test binary", []schema.Event{write, after(1, "go test ./pkg -- -c", &exit0)}, VerifyPass, "passed"},
		{"cargo test --no-run after -- belongs to the test binary", []schema.Event{write, after(1, "cargo test -- --no-run", &exit0)}, VerifyPass, "passed"},
		{"pytest -k collect", []schema.Event{write, after(1, "pytest -k collect", &exit0)}, VerifyPass, "passed"},
		{"pytest --co after -- is a path", []schema.Event{write, after(1, "pytest -- --co", &exit0)}, VerifyPass, "passed"},
		{"mvn test -DskipTests=false runs tests", []schema.Event{write, after(1, "mvn test -DskipTests=false", &exit0)}, VerifyPass, "passed"},
		{"mvn test -DskipTests=1 runs tests", []schema.Event{write, after(1, "mvn test -DskipTests=1", &exit0)}, VerifyPass, "passed"},
		{"mvn test -Dmaven.test.skip=t runs tests", []schema.Event{write, after(1, "mvn test -Dmaven.test.skip=t", &exit0)}, VerifyPass, "passed"},
		{"go vet is still a check", []schema.Event{write, after(1, "go vet ./...", &exit0)}, VerifyPass, "passed"},
		{"go vet -c is a context flag, not a test build", []schema.Event{write, after(1, "go vet -c 3 ./...", &exit0)}, VerifyPass, "passed"},
		{"exit code missing", []schema.Event{write, after(1, "go test -c ./pkg", nil)}, VerifyUnverified, noTest},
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

// The check is a property of the command, not of how it was matched: a repository glob that
// matches go test still does not pass a build of the tests.
func TestVerifySessionCustomGlobDoesNotPassACommandThatRunsNoTests(t *testing.T) {
	r := newTestRepo(t)
	repo := r.open()
	base := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	exit0 := 0
	write := verifyEvent(base, repo.Root, "file.modified", nil)
	write.File = &schema.FileInfo{Path: filepath.Join(repo.Root, "main.go"), Operation: "modify"}
	custom := []string{"go test*", "just verify*"}
	if got := VerifySession(repo, []schema.Event{write, verifyCommand(base.Add(time.Second), repo.Root, "go test -c ./pkg", &exit0)}, []string{"main.go"}, custom, base.Add(time.Hour)); got.Status != VerifyUnverified {
		t.Fatalf("custom glob build = %+v, want unverified", got)
	}
	if got := VerifySession(repo, []schema.Event{write, verifyCommand(base.Add(time.Second), repo.Root, "just verify -c", &exit0)}, []string{"main.go"}, custom, base.Add(time.Hour)); got.Status != VerifyPass {
		t.Fatalf("custom command = %+v, want pass", got)
	}
}
