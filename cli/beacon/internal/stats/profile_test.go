package stats

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/shellcmd"
)

func profileCommandEvent(at, session, repository, cwd, action, command, callID, method string, exit *int) schema.Event {
	event := fixtureEvent(at, session, "codex_cli", repository, action, "command", nil, nil)
	event.Session.WorkingDirectory = cwd
	event.Harness.CollectionMethod = method
	event.Command = &schema.CommandInfo{Command: command, ExitCode: exit, Output: "output must never enter a profile"}
	setToolCallID(&event, callID)
	return event
}

func profileFileEvent(at, session, repository, cwd, path, callID, method string) schema.Event {
	event := fixtureEvent(at, session, "codex_cli", repository, "file.modified", "file", nil, nil)
	event.Session.WorkingDirectory = cwd
	event.Harness.CollectionMethod = method
	event.File = &schema.FileInfo{Path: path, Operation: "modify", Diff: "private diff"}
	setToolCallID(&event, callID)
	return event
}

func profileFileURI(path string) string {
	slashed := filepath.ToSlash(path)
	if !strings.HasPrefix(slashed, "/") {
		slashed = "/" + slashed
	}
	return (&url.URL{Scheme: "file", Path: slashed}).String()
}

func parseProfileCommandsForTest(t *testing.T, line string) []parsedProfileCommand {
	t.Helper()
	root := t.TempDir()
	matcher := newRepositoryMatcher(root, "linux", filepath.EvalSymlinks)
	return parseProfileCommands(line, nil, "", matcher)
}

func pinProfileOS(t *testing.T, goos string) {
	t.Helper()
	original := profileRuntimeGOOS
	profileRuntimeGOOS = goos
	t.Cleanup(func() { profileRuntimeGOOS = original })
}

func pinProfileIsAbs(t *testing.T, isAbs func(string) bool) {
	t.Helper()
	original := profilePathIsAbs
	profilePathIsAbs = isAbs
	t.Cleanup(func() { profilePathIsAbs = original })
}

func TestProfileMergesRepeatMarkedReportsBeforeCounting(t *testing.T) {
	root := t.TempDir()
	exit0, exit1 := 0, 1

	successStart := profileCommandEvent("2026-12-12T10:00:00Z", "s", root, root, "tool.invoked", "go test ./repeat-success/...", "repeat-success", schema.CollectionMethodHook, nil)
	successResult := profileCommandEvent("2026-12-12T10:00:01Z", "s", root, root, "command.executed", "go test ./repeat-success/...", "repeat-success", schema.CollectionMethodPoll, &exit0)
	successResult.Event.Repeat = true

	failureStart := profileCommandEvent("2026-12-12T10:01:00Z", "s", root, root, "command.executed", "go test ./repeat-failure/...", "repeat-failure", schema.CollectionMethodHook, nil)
	failureResult := profileCommandEvent("2026-12-12T10:01:01Z", "s", root, root, "tool.failed", "go test ./repeat-failure/...", "repeat-failure", schema.CollectionMethodPoll, &exit1)
	failureResult.Event.Repeat = true

	writeStart := profileFileEvent("2026-12-12T10:02:00Z", "s", root, root, "", "repeat-write", schema.CollectionMethodHook)
	writeStart.File = nil
	writeResult := profileFileEvent("2026-12-12T10:02:01Z", "s", root, root, filepath.Join(root, "pkg", "repeat.go"), "repeat-write", schema.CollectionMethodPoll)
	writeResult.Event.Repeat = true

	report := Profile([]schema.Event{successStart, successResult, failureStart, failureResult, writeStart, writeResult}, ProfileOptions{Repository: root})
	if got, want := report.Commands, []ProfileCommand{{Category: "test", Command: "go test ./repeat-success/...", Successes: 1, SuccessRate: 1, Observations: 1}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("success reported only on marked repeat = %#v, want %#v", got, want)
	}
	if got, want := report.UsuallyFailing, []ProfileFailure{{Category: "test", Command: "go test ./repeat-failure/...", Failures: 1, FailureRate: 1, Observations: 1, Variant: "go test ./repeat-success/..."}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("failure reported only on marked repeat = %#v, want %#v", got, want)
	}
	if got, want := report.Files, []ChangedPath{{Path: "pkg/repeat.go", Changes: 1}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("write reported only on marked repeat = %#v, want %#v", got, want)
	}
}

func TestProfileRejectsWindowsRootedPathsWhenFilepathDoesNot(t *testing.T) {
	root := t.TempDir()
	nativeIsAbs := filepath.IsAbs
	pinProfileIsAbs(t, func(value string) bool {
		switch value {
		case `C:\repo\a.go`:
			return true
		case "/c/other", "/c/repo", "/p:Configuration=Release", "/tmp/x", `\x`:
			return false
		default:
			return nativeIsAbs(value)
		}
	})
	matcher := newRepositoryMatcher(root, "windows", filepath.EvalSymlinks)

	t.Run("cd directory", func(t *testing.T) {
		if got, ok := profileRelativeDirectory("/c/other", matcher); ok {
			t.Fatalf("POSIX-rooted cd directory = %q, true; want rejected", got)
		}
	})
	t.Run("session cwd", func(t *testing.T) {
		if got, ok := profileWorkingDirectory(&schema.SessionInfo{WorkingDirectory: `\x`}, matcher); ok {
			t.Fatalf("rooted session cwd = %q, true; want rejected", got)
		}
	})
	t.Run("file path", func(t *testing.T) {
		if got, ok := profileRelativePath("/tmp/x", &schema.SessionInfo{WorkingDirectory: root}, matcher); ok {
			t.Fatalf("POSIX-rooted file path = %q, true; want rejected", got)
		}
	})
	t.Run("file session cwd", func(t *testing.T) {
		if got, ok := profileRelativePath("relative.go", &schema.SessionInfo{WorkingDirectory: `\x`}, matcher); ok {
			t.Fatalf("file under rooted session cwd = %q, true; want rejected", got)
		}
	})
	t.Run("absolute file ignores rooted session cwd", func(t *testing.T) {
		windowsMatcher := newRepositoryMatcher(`C:\repo`, "windows", filepath.EvalSymlinks)
		if got, ok := profileRelativePath(`C:\repo\a.go`, &schema.SessionInfo{WorkingDirectory: "/c/repo"}, windowsMatcher); !ok || got != "a.go" {
			t.Fatalf("absolute file under rooted session cwd = %q, %t; want %q, true", got, ok, "a.go")
		}
	})
	t.Run("slash switch", func(t *testing.T) {
		words := []string{"dotnet", "build", "/p:Configuration=Release"}
		if got := profileResolveAbsoluteWords(words, "", matcher); got != nil {
			t.Fatalf("slash switch words = %#v, want rejected", got)
		}
		exit0 := 0
		report := Profile([]schema.Event{profileCommandEvent("2026-12-12T10:00:00Z", "s", root, root, "command.executed", "dotnet build /p:Configuration=Release", "dotnet-build", schema.CollectionMethodHook, &exit0)}, ProfileOptions{Repository: root})
		if len(report.Commands) != 0 || len(report.UsuallyFailing) != 0 {
			t.Fatalf("dotnet slash switch entered profile: %#v", report)
		}
	})
	t.Run("multi-segment rooted argument words", func(t *testing.T) {
		for _, word := range []string{"/tmp/x", "/c/other", `\x`, `\\x\\y`} {
			if got := profileResolveAbsoluteWords([]string{"go", word}, "", matcher); got != nil {
				t.Fatalf("rooted argument word %q = %#v, want rejected", word, got)
			}
		}
	})
}

func TestProfileDoesNotFoldEnvironmentOrWrapperRunsIntoBareCommands(t *testing.T) {
	tests := []struct {
		name    string
		wrapped string
		bare    string
	}{
		{name: "assignment", wrapped: "CGO_ENABLED=0 go build ./...", bare: "go build ./..."},
		{name: "env", wrapped: "env GOOS=windows go build ./...", bare: "go build ./..."},
		{name: "uv run", wrapped: "uv run pytest", bare: "pytest"},
		{name: "timeout", wrapped: "timeout 60 go test ./...", bare: "go test ./..."},
		{name: "sudo", wrapped: "sudo -u ci make test", bare: "make test"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			exit0, exit1 := 0, 1
			var events []schema.Event
			for i := 0; i < 5; i++ {
				events = append(events, profileCommandEvent("2026-12-12T10:00:00Z", "s", root, root, "command.executed", tc.wrapped, "wrapped-"+strconv.Itoa(i), schema.CollectionMethodHook, &exit0))
			}
			for i := 0; i < 3; i++ {
				events = append(events, profileCommandEvent("2026-12-12T10:01:00Z", "s", root, root, "command.executed", tc.bare, "bare-"+strconv.Itoa(i), schema.CollectionMethodHook, &exit1))
			}

			report := Profile(events, ProfileOptions{Repository: root})
			if len(report.Commands) != 0 {
				t.Fatalf("wrapped successes entered successful commands: %#v", report.Commands)
			}
			if len(report.UsuallyFailing) != 1 || report.UsuallyFailing[0].Command != tc.bare || report.UsuallyFailing[0].Failures != 3 || report.UsuallyFailing[0].Observations != 3 {
				t.Fatalf("bare failure tally = %#v, want only 3 bare failures", report.UsuallyFailing)
			}
		})
	}
}

func TestProfileSkipsShellScriptsWithOuterEnvironmentOrWrappers(t *testing.T) {
	for _, line := range []string{
		"FOO=1 bash -lc 'go test ./...'",
		"sudo bash -c 'make test'",
		"timeout 60 bash -c 'go test ./...'",
	} {
		t.Run(line, func(t *testing.T) {
			if got := parseProfileCommandsForTest(t, line); len(got) != 0 {
				t.Fatalf("parseProfileCommands(%q) = %#v, want none", line, got)
			}
		})
	}
}

func TestProfileSkipsCommandsAfterTopLevelEnvironmentChanges(t *testing.T) {
	for _, line := range []string{
		"export CGO_ENABLED=0 && go build ./...",
		"FOO=1; go test ./...",
		"source .venv/bin/activate && pytest",
		". ./env.sh && make test",
		"unset X && go test ./...",
		"set -a && go test ./...",
	} {
		t.Run(line, func(t *testing.T) {
			if got := parseProfileCommandsForTest(t, line); len(got) != 0 {
				t.Fatalf("parseProfileCommands(%q) = %#v, want none", line, got)
			}
		})
	}

	commands := parseProfileCommandsForTest(t, "go test ./before/... && export CGO_ENABLED=0 && go build ./...")
	if len(commands) != 1 || commands[0].command != "go test ./before/..." {
		t.Fatalf("command before environment change = %#v, want only earlier go test", commands)
	}
}

func TestProfileSkipsEveryUnrepresentedCommandPrefix(t *testing.T) {
	for _, line := range []string{
		"FOO= go test ./...",
		"env -i go test ./...",
		"env -- go test ./...",
		"command go test ./...",
		"builtin go test ./...",
		"exec go test ./...",
		"nice go test ./...",
		"sudo go test ./...",
		"uv run pytest",
		"timeout 60 go test ./...",
		"$x = go test ./...",
		"sudo bundle exec rspec",
		"FOO=1 bundle exec rspec",
		"npx pytest",
	} {
		t.Run(line, func(t *testing.T) {
			if got := parseProfileCommandsForTest(t, line); len(got) != 0 {
				t.Fatalf("parseProfileCommands(%q) = %#v, want none", line, got)
			}
		})
	}
	commands := parseProfileCommandsForTest(t, "bundle exec rspec")
	if len(commands) != 1 || commands[0].category != "test" || commands[0].command != "bundle exec rspec" {
		t.Fatalf("bundle exec rspec = %#v, want explicit test identity", commands)
	}
}

func TestProfileRejectsSingleSegmentRootedCommandArgumentsOnWindows(t *testing.T) {
	root := t.TempDir()
	nativeIsAbs := filepath.IsAbs
	pinProfileIsAbs(t, func(value string) bool {
		switch value {
		case "/tmp", "/c", "/app", "/p:Configuration=Release":
			return false
		default:
			return nativeIsAbs(value)
		}
	})
	exit0 := 0
	for _, line := range []string{"pytest /tmp", "go test /tmp", "node /app", "pytest /c"} {
		t.Run(line, func(t *testing.T) {
			report := Profile([]schema.Event{profileCommandEvent("2026-12-12T10:00:00Z", "s", root, root, "command.executed", line, "rooted", schema.CollectionMethodHook, &exit0)}, ProfileOptions{Repository: root})
			if len(report.Commands) != 0 || len(report.UsuallyFailing) != 0 {
				t.Fatalf("rooted command argument entered profile: %#v", report)
			}
		})
	}

	for _, line := range []string{"dotnet build /p:Configuration=Release", "dotnet build /m", "dotnet build /nologo"} {
		t.Run(line, func(t *testing.T) {
			report := Profile([]schema.Event{profileCommandEvent("2026-12-12T10:00:00Z", "s", root, root, "command.executed", line, "switch", schema.CollectionMethodHook, &exit0)}, ProfileOptions{Repository: root})
			if len(report.Commands) != 0 || len(report.UsuallyFailing) != 0 {
				t.Fatalf("slash switch command entered profile: %#v", report)
			}
		})
	}
}

func TestProfileRejectsSlashArgumentsOnPOSIX(t *testing.T) {
	for _, line := range []string{
		"dotnet build /p:Configuration=Release",
		"dotnet build /m",
		"dotnet build /nologo",
		"go test /tmp",
		"go test /c",
	} {
		t.Run(line, func(t *testing.T) {
			if got := parseProfileCommandsForTest(t, line); len(got) != 0 {
				t.Fatalf("parseProfileCommands(%q) = %#v, want none", line, got)
			}
		})
	}
}

func TestProfileRepositoryRootGuards(t *testing.T) {
	nativeIsAbs := filepath.IsAbs
	pinProfileIsAbs(t, func(value string) bool {
		return value == "native-absolute" || nativeIsAbs(value)
	})
	for _, value := range []string{"/tmp", `\tmp`, "C:/tmp", `C:\tmp`, "C:foo", "C:../other", "//server/share", `\\server\share`, "/c/Users", "native-absolute"} {
		if got := profileRepositoryCommandTarget(value, "", false); got != unsafeProfileTarget {
			t.Errorf("profileRepositoryCommandTarget(%q) = %q, want unsafe", value, got)
		}
		if got, ok := profileUsableRepositoryRelative(value, false); ok {
			t.Errorf("profileUsableRepositoryRelative(%q) = %q, true; want rejected", value, got)
		}
	}
}

func TestProfileRejectsDriveRelativeWindowsCommandTargets(t *testing.T) {
	for _, line := range []string{"go test C:../other", "go test C:foo"} {
		t.Run(line, func(t *testing.T) {
			if got := parseProfileCommandsForTest(t, line); len(got) != 0 {
				t.Fatalf("parseProfileCommands(%q) = %#v, want none", line, got)
			}
		})
	}
}

func TestProfileKeepsColonBearingRunnerTargetsOnWindowsAndPOSIX(t *testing.T) {
	for _, goos := range []string{"windows", "linux"} {
		t.Run(goos, func(t *testing.T) {
			pinProfileOS(t, goos)
			root := t.TempDir()
			exit0 := 0
			events := []schema.Event{
				profileCommandEvent("2026-12-12T10:00:00Z", "npm", root, root, "command.executed", "npm run c:test", "npm", schema.CollectionMethodHook, &exit0),
				profileCommandEvent("2026-12-12T10:01:00Z", "pnpm", root, root, "command.executed", "pnpm run a:b", "pnpm", schema.CollectionMethodHook, &exit0),
			}
			report := Profile(events, ProfileOptions{Repository: root})
			if got, want := report.Commands, []ProfileCommand{
				{Category: "run", Command: "npm run c:test", Successes: 1, SuccessRate: 1, Observations: 1},
				{Category: "run", Command: "pnpm run a:b", Successes: 1, SuccessRate: 1, Observations: 1},
			}; !reflect.DeepEqual(got, want) {
				t.Fatalf("colon-bearing runner targets on %s = %#v, want %#v", goos, got, want)
			}
		})
	}
}

func TestProfileFoldsChangedPathTotalsAcrossActions(t *testing.T) {
	pinProfileOS(t, "darwin")
	root := t.TempDir()
	events := []schema.Event{
		profileFileEvent("2026-12-12T10:00:00Z", "s", root, root, "Pkg/A.go", "first", schema.CollectionMethodHook),
		profileFileEvent("2026-12-12T10:01:00Z", "s", root, root, "pkg/a.go", "second", schema.CollectionMethodHook),
	}
	report := Profile(events, ProfileOptions{Repository: root})
	if got, want := report.Files, []ChangedPath{{Path: "Pkg/A.go", Changes: 2}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("case-folded file totals = %#v, want first spelling %#v", got, want)
	}
	if got, want := report.Directories, []ChangedPath{{Path: "Pkg", Changes: 2}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("case-folded directory totals = %#v, want first spelling %#v", got, want)
	}
}

func TestProfileNormalizesFileURIsBeforeRepositoryCheck(t *testing.T) {
	root := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside.go")
	inside := filepath.Join(root, "pkg", "inside.go")
	events := []schema.Event{
		profileFileEvent("2026-12-12T10:00:00Z", "s", root, root, inside, "plain", schema.CollectionMethodHook),
		profileFileEvent("2026-12-12T10:01:00Z", "s", root, root, profileFileURI(inside), "inside-uri", schema.CollectionMethodHook),
		profileFileEvent("2026-12-12T10:02:00Z", "s", root, root, profileFileURI(outside), "outside-uri", schema.CollectionMethodHook),
	}
	report := Profile(events, ProfileOptions{Repository: root})
	if got, want := report.Files, []ChangedPath{{Path: "pkg/inside.go", Changes: 2}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("URI-normalized files = %#v, want %#v", got, want)
	}
}

func TestProfileListsSuccessfulCommandsFailuresVariantsAndChangedPaths(t *testing.T) {
	root := t.TempDir()
	other := t.TempDir()
	subdir := filepath.Join(root, "pkg")
	exit0, exit2 := 0, 2
	orphanRepeat := profileCommandEvent("2026-12-12T09:59:00Z", "s1", root, root, "command.executed", "go test ./orphan/...", "orphan", schema.CollectionMethodPoll, &exit0)
	orphanRepeat.Event.Repeat = true
	failedWrite := profileFileEvent("2026-12-12T10:09:45Z", "s1", root, root, filepath.Join(root, "failed.go"), "failed-write", schema.CollectionMethodHook)
	failedWrite.Event.Action = "tool.failed"
	failedWrite.Error = &schema.ErrorInfo{Type: "tool_error"}
	erroredWrite := profileFileEvent("2026-12-12T10:09:46Z", "s1", root, root, filepath.Join(root, "errored.go"), "errored-write", schema.CollectionMethodHook)
	erroredWrite.Error = &schema.ErrorInfo{Type: "tool_error"}
	events := []schema.Event{
		orphanRepeat,
		profileCommandEvent("2026-12-12T10:00:00Z", "s1", root, root, "command.executed", "go test ./...", "pass-1", schema.CollectionMethodHook, &exit0),
		// The poll copy is one action and must not increment the success count.
		profileCommandEvent("2026-12-12T10:00:01Z", "s1", root, root, "command.executed", "go test ./...", "pass-1", schema.CollectionMethodPoll, &exit0),
		profileCommandEvent("2026-12-12T10:01:00Z", "s1", root, root, "command.executed", "go test ./...", "pass-2", schema.CollectionMethodHook, &exit0),
		profileCommandEvent("2026-12-12T10:01:30Z", "s1", root, root, "command.executed", "go test ./...", "pass-unknown", schema.CollectionMethodHook, nil),
		profileCommandEvent("2026-12-12T10:02:00Z", "s1", root, root, "command.executed", "go test ./broken/...", "fail-exit", schema.CollectionMethodHook, &exit2),
		profileCommandEvent("2026-12-12T10:03:00Z", "s1", root, root, "tool.failed", "go test ./broken/...", "fail-tool", schema.CollectionMethodHook, nil),
		profileCommandEvent("2026-12-12T10:04:00Z", "s1", root, root, "command.executed", "go test ./unknown/...", "unknown", schema.CollectionMethodHook, nil),
		profileCommandEvent("2026-12-12T10:05:00Z", "s1", root, root, "tool.failed", "npm run lint", "lint-fail", schema.CollectionMethodHook, nil),
		profileCommandEvent("2026-12-12T10:06:00Z", "foreign", other, other, "command.executed", "go test ./foreign/...", "foreign", schema.CollectionMethodHook, &exit0),
		profileFileEvent("2026-12-12T10:07:00Z", "s1", root, root, filepath.Join(root, "pkg", "b.go"), "write-b1", schema.CollectionMethodHook),
		profileFileEvent("2026-12-12T10:07:01Z", "s1", root, root, filepath.Join(root, "pkg", "b.go"), "write-b1", schema.CollectionMethodPoll),
		profileFileEvent("2026-12-12T10:08:00Z", "s1", root, root, filepath.Join(root, "pkg", "b.go"), "write-b2", schema.CollectionMethodHook),
		profileFileEvent("2026-12-12T10:09:00Z", "s1", root, subdir, "a.go", "write-a", schema.CollectionMethodHook),
		profileFileEvent("2026-12-12T10:09:30Z", "s1", root, root, filepath.Join(other, "outside.go"), "outside-write", schema.CollectionMethodHook),
		failedWrite,
		erroredWrite,
		profileFileEvent("2026-12-12T10:10:00Z", "foreign", other, other, filepath.Join(other, "foreign.go"), "foreign-write", schema.CollectionMethodHook),
	}

	report := Profile(events, ProfileOptions{Repository: root})
	if report.SchemaVersion != ProfileSchemaVersion || report.Since != nil {
		t.Fatalf("profile header = %#v", report)
	}
	if len(report.Commands) != 2 {
		t.Fatalf("successful commands = %#v, want go test ./... and one orphan", report.Commands)
	}
	command := report.Commands[0]
	if command.Category != "test" || command.Command != "go test ./..." || command.Successes != 2 || command.Failures != 0 || command.Unknown != 1 || command.SuccessRate != 1 || command.Observations != 3 {
		t.Fatalf("successful command = %#v", command)
	}
	orphanCount := 0
	for _, command := range report.Commands {
		if command.Command == "go test ./orphan/..." {
			orphanCount++
			if command.Successes != 1 || command.Observations != 1 {
				t.Fatalf("orphan repeat command = %#v, want exactly one observation", command)
			}
		}
	}
	if orphanCount != 1 {
		t.Fatalf("orphan repeat rows = %d, want exactly 1 in %#v", orphanCount, report.Commands)
	}
	if len(report.UsuallyFailing) != 1 {
		t.Fatalf("usually failing = %#v", report.UsuallyFailing)
	}
	failed := report.UsuallyFailing[0]
	if failed.Command != "go test ./broken/..." || failed.Failures != 1 || failed.Unknown != 1 || failed.Observations != 2 || failed.Variant != "go test ./..." || failed.FailureRate != 1 {
		t.Fatalf("failed test = %#v", failed)
	}
	for _, row := range append(append([]ProfileCommand{}, report.Commands...), ProfileCommand{Command: report.UsuallyFailing[0].Command}) {
		if strings.Contains(row.Command, "unknown") || strings.Contains(row.Command, "foreign") {
			t.Fatalf("unknown or foreign command was claimed: %#v", row)
		}
	}
	if got, want := report.Files, []ChangedPath{{Path: "pkg/b.go", Changes: 2}, {Path: "pkg/a.go", Changes: 1}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("files = %#v, want %#v", got, want)
	}
	if got, want := report.Directories, []ChangedPath{{Path: "pkg", Changes: 3}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("directories = %#v, want %#v", got, want)
	}
}

func TestProfileCountsOneMergedActionAndRejectsFilesFromFailedCalls(t *testing.T) {
	root := t.TempDir()
	exit0 := 0
	invoked := profileCommandEvent("2026-12-12T10:00:00Z", "s", root, root, "tool.invoked", "go test ./...", "command", schema.CollectionMethodHook, nil)
	executed := profileCommandEvent("2026-12-12T10:00:01Z", "s", root, root, "command.executed", "go test ./...", "command", schema.CollectionMethodPoll, &exit0)
	writeAfter := profileFileEvent("2026-12-12T10:01:00Z", "s", root, root, filepath.Join(root, "pkg", "once.go"), "write", schema.CollectionMethodHook)
	writeAfter.Event.Action = "tool.execute.after"
	writeResult := profileFileEvent("2026-12-12T10:01:01Z", "s", root, root, filepath.Join(root, "pkg", "once.go"), "write", schema.CollectionMethodPoll)
	failedWrite := profileFileEvent("2026-12-12T10:02:00Z", "s", root, root, filepath.Join(root, "pkg", "failed.go"), "failed-write", schema.CollectionMethodHook)
	failed := profileCommandEvent("2026-12-12T10:02:01Z", "s", root, root, "tool.failed", "apply_patch", "failed-write", schema.CollectionMethodPoll, nil)

	report := Profile([]schema.Event{invoked, executed, writeAfter, writeResult, failedWrite, failed}, ProfileOptions{Repository: root})
	if got, want := report.Commands, []ProfileCommand{{Category: "test", Command: "go test ./...", Successes: 1, SuccessRate: 1, Observations: 1}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("merged command action = %#v, want %#v", got, want)
	}
	if got, want := report.Files, []ChangedPath{{Path: "pkg/once.go", Changes: 1}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("merged file actions = %#v, want %#v", got, want)
	}
}

func TestProfileCountsOnlyCommandCalls(t *testing.T) {
	root := t.TempDir()
	const command = "go test ./..."
	exit0 := 0
	for _, tc := range []struct {
		name, action, callID, kind string
		unknown                    int
	}{
		{name: "inferred approval", action: "approval.allowed", callID: "call", kind: asymptoteobserve.ActionKindApproval},
		{name: "unkeyed approval", action: "approval.allowed"},
		{name: "unkeyed policy decision", action: "policy.decision"},
		{name: "unfinished call", action: "tool.invoked", callID: "unfinished", kind: asymptoteobserve.ActionKindToolCall, unknown: 1},
		{name: "unkeyed unfinished call", action: "tool.invoked", unknown: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			event := profileCommandEvent("2026-12-12T10:00:00Z", "s", root, root, tc.action, command, tc.callID, schema.CollectionMethodHook, nil)
			event.Command.Output = ""
			switch tc.action {
			case "approval.allowed":
				event.Event.Category = "approval"
				event.Event.Fidelity = asymptoteobserve.FidelityInferred
				event.Approval = &asymptoteobserve.ApprovalInfo{Decision: asymptoteobserve.ApprovalDecisionAllow}
			case "policy.decision":
				event.Event.Category = "approval"
				event.Policy = &asymptoteobserve.PolicyInfo{Enforcement: "enforce", Decision: asymptoteobserve.ApprovalDecisionDeny}
			case "tool.invoked":
				event.Event.Category = "tool"
			}
			call := profileCommandEvent("2026-12-12T10:00:01Z", "s", root, root, "command.executed", command, "call", schema.CollectionMethodHook, &exit0)
			events := []schema.Event{event, call}
			if views := asymptoteobserve.Project(events); len(views) != 2 || views[0].Kind != tc.kind {
				t.Fatalf("test requires independent %q and tool-call views, got %#v", tc.kind, views)
			}
			report := Profile(events, ProfileOptions{Repository: root})
			want := []ProfileCommand{{Category: "test", Command: command, Successes: 1, Unknown: tc.unknown, SuccessRate: 1, Observations: 1 + tc.unknown}}
			if !reflect.DeepEqual(report.Commands, want) || len(report.UsuallyFailing) != 0 {
				t.Fatalf("commands = %#v, failures = %#v, want %#v and no failures", report.Commands, report.UsuallyFailing, want)
			}
		})
	}
}

func TestProfileAttributesRealCodexShellWrapper(t *testing.T) {
	root := t.TempDir()
	exit0 := 0
	event := profileCommandEvent("2026-12-12T10:00:00Z", "s", root, root, "command.executed", `bash -lc 'go test ./...'`, "wrapped", schema.CollectionMethodHook, &exit0)
	report := Profile([]schema.Event{event}, ProfileOptions{Repository: root})
	if len(report.Commands) != 1 || report.Commands[0].Command != "go test ./..." || report.Commands[0].Successes != 1 {
		t.Fatalf("Codex shell wrapper = %#v", report.Commands)
	}
}

func TestProfileIncludesKnownRelativeWorkingDirectoryAndSkipsUnknownCD(t *testing.T) {
	root := t.TempDir()
	frontend := filepath.Join(root, "frontend")
	if err := os.Mkdir(frontend, 0o755); err != nil {
		t.Fatal(err)
	}
	exit0 := 0
	events := []schema.Event{
		profileCommandEvent("2026-12-12T10:00:00Z", "cwd", root, frontend, "command.executed", "npm run build", "cwd", schema.CollectionMethodHook, &exit0),
		profileCommandEvent("2026-12-12T10:01:00Z", "cd", root, root, "command.executed", "cd frontend && npm run build", "cd", schema.CollectionMethodHook, &exit0),
		profileCommandEvent("2026-12-12T10:02:00Z", "unknown", root, root, "command.executed", `cd "$TARGET" && npm run build`, "unknown", schema.CollectionMethodHook, &exit0),
	}
	report := Profile(events, ProfileOptions{Repository: root})
	if len(report.Commands) != 1 || report.Commands[0].Command != "(in frontend) npm run build" || report.Commands[0].Successes != 2 {
		t.Fatalf("directory-qualified commands = %#v", report.Commands)
	}
}

func TestProfileResolvesAbsoluteDirectoriesAndTargetsBeforeDisplay(t *testing.T) {
	root := t.TempDir()
	web := filepath.Join(root, "web")
	for _, directory := range []string{web, filepath.Join(root, "api"), filepath.Join(root, "pkg")} {
		if err := os.Mkdir(directory, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	exit0 := 0
	events := []schema.Event{
		profileCommandEvent("2026-12-12T10:00:00Z", "relative", root, web, "command.executed", "go test ./...", "relative", schema.CollectionMethodHook, &exit0),
		profileCommandEvent("2026-12-12T10:01:00Z", "absolute-cd", root, web, "command.executed", "cd "+strconv.Quote(filepath.Join(root, "api"))+" && go test ./...", "absolute-cd", schema.CollectionMethodHook, &exit0),
		profileCommandEvent("2026-12-12T10:02:00Z", "absolute-target", root, web, "command.executed", "go test "+strconv.Quote(filepath.Join(root, "pkg")), "absolute-target", schema.CollectionMethodHook, &exit0),
	}
	report := Profile(events, ProfileOptions{Repository: root})
	got := map[string]bool{}
	for _, command := range report.Commands {
		got[command.Command] = true
	}
	want := []string{
		"(in web) go test ./...",
		"(in api) go test ./...",
		"(in web) go test ../pkg",
	}
	if runtime.GOOS == "windows" {
		// shellcmd does not resolve a cd to a drive path, so the directory change stays
		// unresolved there and the command after it is skipped, not misplaced.
		want = []string{"(in web) go test ./...", "(in web) go test ../pkg"}
	}
	for _, command := range want {
		if !got[command] {
			t.Fatalf("absolute path commands = %#v, missing %q", report.Commands, command)
		}
	}
	if len(report.Commands) != len(want) {
		t.Fatalf("absolute path commands = %#v, want only %q", report.Commands, want)
	}
}

func TestProfileValidatesRelativeCommandTargetsAgainstRepository(t *testing.T) {
	root := t.TempDir()
	web := filepath.Join(root, "web")
	if err := os.Mkdir(web, 0o755); err != nil {
		t.Fatal(err)
	}
	exit0 := 0
	events := []schema.Event{
		profileCommandEvent("2026-12-12T10:00:00Z", "go-outside", root, root, "command.executed", "go test ../outside", "go-outside", schema.CollectionMethodHook, &exit0),
		profileCommandEvent("2026-12-12T10:01:00Z", "go-dot-git", root, root, "command.executed", "go test ./.git/...", "go-dot-git", schema.CollectionMethodHook, &exit0),
		profileCommandEvent("2026-12-12T10:02:00Z", "go-inside", root, web, "command.executed", "go test ../api/...", "go-inside", schema.CollectionMethodHook, &exit0),
		profileCommandEvent("2026-12-12T10:03:00Z", "go-parent", root, root, "command.executed", "go test ..", "go-parent", schema.CollectionMethodHook, &exit0),
		profileCommandEvent("2026-12-12T10:04:00Z", "pytest-outside", root, root, "command.executed", "pytest ../outside", "pytest-outside", schema.CollectionMethodHook, &exit0),
		profileCommandEvent("2026-12-12T10:05:00Z", "pytest-dot-git", root, root, "command.executed", "pytest ./.git/...", "pytest-dot-git", schema.CollectionMethodHook, &exit0),
		profileCommandEvent("2026-12-12T10:06:00Z", "pytest-inside", root, web, "command.executed", "pytest ../api/...", "pytest-inside", schema.CollectionMethodHook, &exit0),
	}
	report := Profile(events, ProfileOptions{Repository: root})
	if got, want := report.Commands, []ProfileCommand{
		{Category: "test", Command: "(in web) go test ../api/...", Successes: 1, SuccessRate: 1, Observations: 1},
		{Category: "test", Command: "(in web) pytest ../api/...", Successes: 1, SuccessRate: 1, Observations: 1},
	}; !reflect.DeepEqual(got, want) {
		t.Fatalf("repository-relative command targets = %#v, want %#v", got, want)
	}
}

func TestProfileValidatesRunnerPathTargetsAgainstRepository(t *testing.T) {
	root := t.TempDir()
	web := filepath.Join(root, "web")
	for _, directory := range []string{web, filepath.Join(root, "build"), filepath.Join(root, "scripts")} {
		if err := os.Mkdir(directory, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	exit0 := 0
	var events []schema.Event
	sequence := 0
	appendEvent := func(program, cwd, command string) {
		sequence++
		at := time.Date(2026, 12, 12, 10, sequence, 0, 0, time.UTC).Format(time.RFC3339)
		callID := program + "-" + strconv.Itoa(sequence)
		events = append(events, profileCommandEvent(at, "runner-paths", root, cwd, "command.executed", command, callID, schema.CollectionMethodHook, &exit0))
	}
	for _, runner := range []struct {
		program string
		script  string
	}{
		{program: "python", script: "task.py"},
		{program: "python3", script: "task.py"},
		{program: "py", script: "task.py"},
		{program: "node", script: "task.js"},
		{program: "deno", script: "task.ts"},
	} {
		appendEvent(runner.program, root, runner.program+" ../outside"+filepath.Ext(runner.script))
		appendEvent(runner.program, root, runner.program+" ./.git/hooks/"+runner.script)
		appendEvent(runner.program, web, runner.program+" ../scripts/"+runner.script)
	}
	appendEvent("cmake", root, "cmake --build ../outside")
	appendEvent("cmake", root, "cmake --build ./.git/build")
	appendEvent("cmake", web, "cmake --build ../build")

	report := Profile(events, ProfileOptions{Repository: root})
	if got, want := report.Commands, []ProfileCommand{
		{Category: "build", Command: "(in web) cmake --build ../build", Successes: 1, SuccessRate: 1, Observations: 1},
		{Category: "run", Command: "(in web) deno ../scripts/task.ts", Successes: 1, SuccessRate: 1, Observations: 1},
		{Category: "run", Command: "(in web) node ../scripts/task.js", Successes: 1, SuccessRate: 1, Observations: 1},
		{Category: "run", Command: "(in web) py ../scripts/task.py", Successes: 1, SuccessRate: 1, Observations: 1},
		{Category: "run", Command: "(in web) python ../scripts/task.py", Successes: 1, SuccessRate: 1, Observations: 1},
		{Category: "run", Command: "(in web) python3 ../scripts/task.py", Successes: 1, SuccessRate: 1, Observations: 1},
	}; !reflect.DeepEqual(got, want) {
		t.Fatalf("runner path targets = %#v, want %#v", got, want)
	}
}

func TestProfileSkipsMakePathTargets(t *testing.T) {
	root := t.TempDir()
	exit0 := 0
	events := []schema.Event{
		profileCommandEvent("2026-12-12T10:00:00Z", "make", root, root, "command.executed", "make ../build", "outside", schema.CollectionMethodHook, &exit0),
		profileCommandEvent("2026-12-12T10:01:00Z", "make", root, root, "command.executed", "make .git/build", "dot-git", schema.CollectionMethodHook, &exit0),
		profileCommandEvent("2026-12-12T10:02:00Z", "make", root, root, "command.executed", "make build", "plain", schema.CollectionMethodHook, &exit0),
	}

	report := Profile(events, ProfileOptions{Repository: root})
	if got, want := report.Commands, []ProfileCommand{
		{Category: "build", Command: "make build", Successes: 1, SuccessRate: 1, Observations: 1},
	}; !reflect.DeepEqual(got, want) {
		t.Fatalf("make targets = %#v, want %#v", got, want)
	}
}

func TestProfileUsesSessionProjectMembershipAndFiltersSinceAfterProjection(t *testing.T) {
	root := t.TempDir()
	exit0 := 0
	start := profileCommandEvent("2026-12-12T09:00:00Z", "matched", root, root, "command.executed", "go test ./old/...", "old", schema.CollectionMethodHook, &exit0)
	// The later repeat is after --since, but filtering after phase projection uses the phase's
	// first timestamp and excludes the action as a whole.
	repeat := profileCommandEvent("2026-12-12T11:00:00Z", "matched", "", "", "command.executed", "go test ./old/...", "old", schema.CollectionMethodPoll, &exit0)
	pathless := profileCommandEvent("2026-12-12T11:01:00Z", "matched", "", "", "command.executed", "go test ./new/...", "new", schema.CollectionMethodHook, &exit0)
	invalid := profileCommandEvent("not-a-time", "matched", "", "", "command.executed", "go test ./invalid/...", "invalid", schema.CollectionMethodHook, &exit0)
	since := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	report := Profile([]schema.Event{start, repeat, pathless, invalid}, ProfileOptions{Repository: root, Since: since})
	if report.Since == nil || !report.Since.Equal(since) || len(report.Commands) != 1 || report.Commands[0].Command != "go test ./new/..." {
		t.Fatalf("since-scoped commands = %#v", report)
	}
}

func TestProfileIncludesRepositoryScopedEventsWithoutSessions(t *testing.T) {
	root := t.TempDir()
	exit0 := 0
	event := profileCommandEvent("2026-12-12T10:00:00Z", "unused", root, root, "command.executed", "go build ./cmd/beacon", "build", schema.CollectionMethodHook, &exit0)
	event.Session = nil
	report := Profile([]schema.Event{event}, ProfileOptions{Repository: root})
	if len(report.Commands) != 1 || report.Commands[0].Category != "build" || report.Commands[0].Command != "go build ./cmd/beacon" {
		t.Fatalf("sessionless repository event = %#v", report.Commands)
	}
}

func TestProfileEmptyInputUsesStableEmptyArrays(t *testing.T) {
	report := Profile(nil, ProfileOptions{Repository: t.TempDir()})
	if report.Commands == nil || report.UsuallyFailing == nil || report.Files == nil || report.Directories == nil {
		t.Fatalf("empty profile contains nil arrays: %#v", report)
	}
	data, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	var decoded ProfileReport
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
}

func TestProfileClassifiesOnlySafeParsedCommandIdentities(t *testing.T) {
	tests := []struct {
		name     string
		line     string
		category string
		command  string
	}{
		{name: "environment assignment", line: "TOKEN=hidden npm run build"},
		{name: "harmless go test flags", line: "go test -v --count 1 -timeout=2m ./...", category: "test", command: "go test ./..."},
		{name: "runner test target", line: "npm run test:unit", category: "test", command: "npm run test:unit"},
		{name: "lint", line: "npm run lint", category: "lint", command: "npm run lint"},
		{name: "run", line: "go run ./cmd/server", category: "run", command: "go run ./cmd/server"},
		{name: "runner run target", line: "npm run dev:local", category: "run", command: "npm run dev:local"},
		{name: "bundle rspec", line: "bundle exec rspec", category: "test", command: "bundle exec rspec"},
		{name: "quoted text", line: `echo "go test ./..."`},
		{name: "unknown command", line: "echo ok"},
		{name: "incomplete", line: "go test '"},
		{name: "hidden target", line: "npm run lint\u202e"},
		{name: "secret looking target", line: "npm run deploy-token"},
		{name: "secret looking path target", line: "go test ./secret-token/..."},
		{name: "literal shell wrapper", line: `bash -lc 'go test ./...'`, category: "test", command: "go test ./..."},
		{name: "heredoc body", line: "bash <<'EOF'\ngo test ./...\nEOF"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			commands := parseProfileCommandsForTest(t, tc.line)
			if tc.command == "" {
				if len(commands) != 0 {
					t.Fatalf("parseProfileCommands(%q) = %#v, want none", tc.line, commands)
				}
				return
			}
			if len(commands) != 1 || commands[0].category != tc.category || commands[0].command != tc.command {
				t.Fatalf("parseProfileCommands(%q) = %#v, want %s %q", tc.line, commands, tc.category, tc.command)
			}
		})
	}
}

func TestProfileSkipsBehaviorNarrowingAndUnknownGoFlags(t *testing.T) {
	for _, line := range []string{
		"go test -run TestOne ./...",
		"go test ./... -skip TestSlow",
		"go test --tags integration ./...",
		"go test -short ./...",
		"npm test -- --filter unit",
		"pytest -k focused tests/",
		"docker compose up -d",
		"cmake --build . --target app",
	} {
		t.Run(line, func(t *testing.T) {
			if got := parseProfileCommandsForTest(t, line); len(got) != 0 {
				t.Fatalf("parseProfileCommands(%q) = %#v, want none", line, got)
			}
		})
	}
}

func TestProfileNeverTreatsGoFlagValuesAsTargets(t *testing.T) {
	for _, line := range []string{
		"go test -cpuprofile profiles/cpu.out ./...",
		"go test --memprofile profiles/mem.out ./...",
		"go test -memprofilerate 1 ./...",
		"go test -blockprofile profiles/block.out ./...",
		"go test -mutexprofile profiles/mutex.out ./...",
		"go test -trace traces/test.out ./...",
		"go test -outputdir artifacts ./...",
		"go test -pgo profiles/default.pgo ./...",
	} {
		t.Run(line, func(t *testing.T) {
			if got := parseProfileCommandsForTest(t, line); len(got) != 0 {
				t.Fatalf("parseProfileCommands(%q) = %#v, want none", line, got)
			}
		})
	}
}

func TestProfileSkipsPathTargetsAfterUnknownFlags(t *testing.T) {
	for _, line := range []string{
		"eslint -c config/eslint.js src/",
		"cargo build --manifest-path crates/app/Cargo.toml",
		"pytest -c config/pytest.ini tests/",
	} {
		t.Run(line, func(t *testing.T) {
			if got := parseProfileCommandsForTest(t, line); len(got) != 0 {
				t.Fatalf("parseProfileCommands(%q) = %#v, want none", line, got)
			}
		})
	}
}

func TestProfileSkipsCommandsWithUnrepresentedPositionals(t *testing.T) {
	for _, line := range []string{
		"cargo test parser",
		"make test TESTS=unit",
		"yarn test Button",
		"eslint src",
		"python app.py extra",
		"node server.js extra",
		"dotnet test project extra",
	} {
		t.Run(line, func(t *testing.T) {
			if got := parseProfileCommandsForTest(t, line); len(got) != 0 {
				t.Fatalf("parseProfileCommands(%q) = %#v, want none", line, got)
			}
		})
	}
}

func TestProfileRecoversFromOneCommandParserPanic(t *testing.T) {
	root := t.TempDir()
	exit0 := 0
	original := profileReadCommandLine
	profileReadCommandLine = func(line string) shellcmd.Line {
		if strings.Contains(line, "malformed") {
			panic("malformed shell line")
		}
		return shellcmd.Read(line)
	}
	t.Cleanup(func() { profileReadCommandLine = original })
	events := []schema.Event{
		profileCommandEvent("2026-12-12T10:00:00Z", "bad", root, root, "command.executed", "go test ./malformed/...", "bad", schema.CollectionMethodHook, &exit0),
		profileCommandEvent("2026-12-12T10:01:00Z", "good", root, root, "command.executed", "go test ./good/...", "good", schema.CollectionMethodHook, &exit0),
	}
	report := Profile(events, ProfileOptions{Repository: root})
	if len(report.Commands) != 1 || report.Commands[0].Command != "go test ./good/..." {
		t.Fatalf("profile after parser panic = %#v", report.Commands)
	}
}

func TestProfileScrubsNativeAbsoluteCommandTargets(t *testing.T) {
	root := t.TempDir()
	exit0 := 0
	target := filepath.Join(root, "pkg")
	event := profileCommandEvent("2026-12-12T10:00:00Z", "s", root, root, "command.executed", "go test "+strconv.Quote(target), "native", schema.CollectionMethodHook, &exit0)
	report := Profile([]schema.Event{event}, ProfileOptions{Repository: root})
	if len(report.Commands) != 1 || report.Commands[0].Command != "go test ./pkg" {
		t.Fatalf("scrubbed native command target = %#v", report.Commands)
	}
}

func TestProfilePreservesGoRelativeSyntaxForAbsoluteTargets(t *testing.T) {
	root := t.TempDir()
	exit0 := 0
	for _, tc := range []struct {
		name, cwd, target, want string
	}{
		{name: "repo wildcard", cwd: root, target: filepath.Join(root, "..."), want: "go test ./..."},
		{name: "hidden directory", cwd: root, target: filepath.Join(root, ".tools", "cmd"), want: "go test ./.tools/cmd"},
		{name: "current directory", cwd: root, target: root, want: "go test ."},
		{name: "parent directory", cwd: filepath.Join(root, "pkg"), target: root, want: "(in pkg) go test .."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			event := profileCommandEvent("2026-12-12T10:00:00Z", "s", root, tc.cwd, "command.executed", "go test "+strconv.Quote(tc.target), "absolute", schema.CollectionMethodHook, &exit0)
			report := Profile([]schema.Event{event}, ProfileOptions{Repository: root})
			if len(report.Commands) != 1 || report.Commands[0].Command != tc.want {
				t.Fatalf("absolute command target = %#v, want %q", report.Commands, tc.want)
			}
		})
	}
}

func TestProfileUnknownAndAmbiguousExitsNeverBecomeSuccessOrFailure(t *testing.T) {
	root := t.TempDir()
	exit0, exit1 := 0, 1
	errorWithoutExit := profileCommandEvent("2026-12-12T10:00:30Z", "s", root, root, "command.executed", "go test ./error-no-exit/...", "error-no-exit", schema.CollectionMethodHook, nil)
	errorWithoutExit.Error = &schema.ErrorInfo{Type: "tool_error"}
	events := []schema.Event{
		profileCommandEvent("2026-12-12T10:00:00Z", "s", root, root, "command.executed", "go test ./missing/...", "missing", schema.CollectionMethodHook, nil),
		errorWithoutExit,
		profileCommandEvent("2026-12-12T10:01:00Z", "s", root, root, "command.executed", "cd pkg && go test ./ambiguous/...", "ambiguous", schema.CollectionMethodHook, &exit1),
		profileCommandEvent("2026-12-12T10:02:00Z", "s", root, root, "command.executed", "cd pkg && go test ./passes/...", "passes", schema.CollectionMethodHook, &exit0),
		profileCommandEvent("2026-12-12T10:03:00Z", "s", root, root, "command.executed", "go test ./listed/...; true", "list", schema.CollectionMethodHook, &exit0),
		profileCommandEvent("2026-12-12T10:04:00Z", "s", root, root, "command.executed", "go test ./or/... || true", "or", schema.CollectionMethodHook, &exit0),
		profileCommandEvent("2026-12-12T10:05:00Z", "s", root, root, "command.executed", "go test ./tie/...", "tie-pass", schema.CollectionMethodHook, &exit0),
		profileCommandEvent("2026-12-12T10:06:00Z", "s", root, root, "command.executed", "go test ./tie/...", "tie-fail", schema.CollectionMethodHook, &exit1),
	}
	report := Profile(events, ProfileOptions{Repository: root})
	if len(report.Commands) != 1 || report.Commands[0].Command != "(in pkg) go test ./passes/..." {
		t.Fatalf("successful commands = %#v", report.Commands)
	}
	if len(report.UsuallyFailing) != 0 {
		t.Fatalf("action outcomes or ambiguous failures were misclassified: %#v", report.UsuallyFailing)
	}
}

func TestProfileClaudeCommandCompletion(t *testing.T) {
	root := t.TempDir()
	const command = "go test ./..."
	exit0, exit130 := 0, 130
	completedRaw := map[string]interface{}{"claude_completed": true}
	oversizedRaw := map[string]interface{}{
		"claude_background": true,
		"payload":           strings.Repeat("x", asymptoteobserve.DefaultMaxEventBytes),
	}
	for _, tc := range []struct {
		name, line, harness string
		action, method      string
		output              string
		exit                *int
		arguments           map[string]interface{}
		raw                 map[string]interface{}
		extraMethod         string
		extraAction         string
		extraArguments      map[string]interface{}
		extraRaw            map[string]interface{}
		truncated           bool
		metadataOnly        bool
		metadataWithMarker  bool
		fitOversizedLine    bool
		success             bool
	}{
		{name: "foreground", line: command, harness: "claude", raw: completedRaw, success: true},
		{name: "old hook without marker", line: command},
		{name: "and chain", line: command + " && go vet ./...", raw: completedRaw, success: true},
		{name: "pipeline", line: command + " | tee log", raw: completedRaw},
		{name: "list", line: command + "; true", raw: completedRaw},
		{name: "or chain", line: command + " || true", raw: completedRaw},
		{name: "shell background", line: command + " &", raw: completedRaw},
		{name: "negation", line: "! " + command, raw: completedRaw},
		{name: "interrupted", line: command, extraMethod: schema.CollectionMethodHook,
			extraRaw: map[string]interface{}{"claude_interrupted": true}},
		{name: "completion with interruption on another report", line: command, raw: completedRaw,
			extraMethod: schema.CollectionMethodPoll, extraRaw: map[string]interface{}{"claude_interrupted": true}},
		{name: "interrupted failure", line: command, action: "tool.failed", exit: &exit130,
			raw: map[string]interface{}{"claude_interrupted": true}},
		{name: "background hook marker", line: command,
			raw: map[string]interface{}{"claude_background": true}},
		{name: "truncated hook completion", line: command, raw: oversizedRaw, fitOversizedLine: true},
		{name: "truncated hook with typed exit", line: command, raw: oversizedRaw, fitOversizedLine: true, exit: &exit0, success: true},
		{name: "truncated poll completion", line: command, method: schema.CollectionMethodPoll,
			raw: oversizedRaw, fitOversizedLine: true, output: "PASS"},
		{name: "truncated with completion marker", line: command, raw: completedRaw, truncated: true},
		{name: "metadata-only with completion marker", line: command, raw: completedRaw, metadataWithMarker: true},
		{name: "metadata-only hook completion", line: command, output: "PASS", metadataOnly: true,
			raw: map[string]interface{}{"claude_interrupted": true}},
		{name: "background poll marker on a separate report", line: command, raw: completedRaw, extraMethod: schema.CollectionMethodPoll,
			extraRaw: map[string]interface{}{"claude_background": true}},
		{name: "background failure with typed exit", line: command, action: "tool.failed", exit: &exit130,
			raw: map[string]interface{}{"claude_background": true}},
		{name: "background in session sync arguments", line: command, raw: completedRaw, extraMethod: schema.CollectionMethodPoll,
			extraArguments: map[string]interface{}{"command": command, "run_in_background": true}},
		{name: "background in OTLP input", line: command, raw: completedRaw, extraMethod: schema.CollectionMethodOTLP,
			extraRaw: map[string]interface{}{"attributes": map[string]interface{}{
				"tool_input": `{"command":"go test ./...","run_in_background":true}`,
			}}},
		{name: "old sync interrupted without marker", line: command, method: schema.CollectionMethodPoll,
			arguments: map[string]interface{}{"command": command}, output: "partial output before interruption"},
		{name: "silent synced success", line: command, method: schema.CollectionMethodPoll,
			arguments: map[string]interface{}{"command": command, "run_in_background": false}, raw: completedRaw, success: true},
		{name: "silent synced success without arguments", line: command, method: schema.CollectionMethodPoll,
			raw: completedRaw, success: true},
		{name: "synced success with exit-like output", line: command, method: schema.CollectionMethodPoll,
			output: "Exit code 1\nordinary stdout", raw: completedRaw, success: true},
		{name: "synced failure without exit header", line: command, method: schema.CollectionMethodPoll,
			action: "tool.failed", output: "not started\nExit code 1"},
		{name: "synced failure with malformed exit header", line: command, method: schema.CollectionMethodPoll,
			action: "tool.failed", output: "Exit code 1 extra"},
		{name: "non-Claude poll failure with exit-like output", line: command, harness: "codex_cli",
			method: schema.CollectionMethodPoll, action: "tool.failed", output: "Exit code 1"},
		{name: "hook failure with exit-like output", line: command, action: "tool.failed", output: "Exit code 1"},
		{name: "metadata-only synced success", line: command, method: schema.CollectionMethodPoll,
			arguments: map[string]interface{}{"command": command}, output: "PASS", metadataOnly: true},
		{name: "metadata-only synced failure", line: command, method: schema.CollectionMethodPoll,
			action: "tool.failed", arguments: map[string]interface{}{"command": command},
			output: "Exit code 1\nFAIL", metadataOnly: true},
		{name: "OTLP-only success", line: command, method: schema.CollectionMethodOTLP},
		{name: "OTLP-only failure", line: command, method: schema.CollectionMethodOTLP, action: "tool.failed"},
		{name: "OTLP success with hook invocation", line: command, method: schema.CollectionMethodOTLP,
			extraMethod: schema.CollectionMethodHook, extraAction: "tool.invoked"},
		{name: "OTLP success with hook completion", line: command, method: schema.CollectionMethodOTLP,
			extraMethod: schema.CollectionMethodHook, extraRaw: completedRaw, success: true},
		{name: "non-Claude", line: command, harness: "codex_cli", raw: completedRaw},
		{name: "unfinished", line: command, action: "tool.invoked", raw: completedRaw},
	} {
		t.Run(tc.name, func(t *testing.T) {
			baseline := profileCommandEvent("2026-12-12T10:00:00Z", "s", root, root, "command.executed", command, "baseline", schema.CollectionMethodHook, &exit0)
			action := tc.action
			if action == "" {
				action = "command.executed"
			}
			method := tc.method
			if method == "" {
				method = schema.CollectionMethodHook
			}
			event := profileCommandEvent("2026-12-12T10:01:00Z", "s", root, root, action, tc.line, "toolu_test", method, tc.exit)
			event.Harness.Name = tc.harness
			if event.Harness.Name == "" {
				event.Harness.Name = asymptoteobserve.HarnessClaudeCode
			}
			event.Tool = &schema.ToolInfo{Name: "Bash", Command: tc.line}
			event.GenAI.Tool.Name = "Bash"
			event.GenAI.Tool.Call.Arguments = tc.arguments
			event.Raw = tc.raw
			event.Command.Output = tc.output
			event.Truncated = tc.truncated
			if tc.metadataWithMarker {
				event.Content = &schema.ContentInfo{Retention: schema.ContentRetentionMetadata}
			}
			if tc.metadataOnly {
				event.Content = asymptoteobserve.ContentMarker(tc.output)
				asymptoteobserve.StripToMetadata(&event, nil)
			}
			if tc.fitOversizedLine {
				data, err := json.Marshal(event)
				if err != nil {
					t.Fatal(err)
				}
				line, err := asymptoteobserve.FitEventLine(data, asymptoteobserve.DefaultMaxEventBytes, nil)
				if err != nil {
					t.Fatal(err)
				}
				event = schema.Event{}
				if err := json.Unmarshal(line, &event); err != nil {
					t.Fatal(err)
				}
				if !event.Truncated || event.Raw != nil {
					t.Fatalf("fitted event should be marked truncated and omit raw")
				}
			}
			events := []schema.Event{baseline, event}
			if tc.extraMethod != "" {
				extra := event
				extra.Timestamp = "2026-12-12T10:01:01Z"
				extra.Harness.CollectionMethod = tc.extraMethod
				extra.Raw = tc.extraRaw
				setToolCallID(&extra, "toolu_test")
				extra.GenAI.Tool.Name = "Bash"
				extra.GenAI.Tool.Call.Arguments = tc.extraArguments
				if tc.extraAction != "" {
					extra.Event.Action = tc.extraAction
				}
				if tc.extraMethod == schema.CollectionMethodHook {
					events[1].Harness.CollectionMethod = schema.CollectionMethodOTLP
				}
				events = append(events, extra)
			}
			report := Profile(events, ProfileOptions{Repository: root})
			successes, unknown := 1, 1
			if tc.success {
				successes, unknown = 2, 0
			}
			want := ProfileCommand{Category: "test", Command: command, Successes: successes, Unknown: unknown, SuccessRate: 1, Observations: 2}
			if len(report.Commands) == 0 || report.Commands[0] != want || len(report.UsuallyFailing) != 0 {
				t.Fatalf("commands = %#v, failures = %#v, want first row %#v and no failures", report.Commands, report.UsuallyFailing, want)
			}
			if tc.name == "and chain" && (len(report.Commands) != 2 || report.Commands[1].Command != "go vet ./..." || report.Commands[1].Successes != 1) {
				t.Fatalf("all-&& commands = %#v, want both commands attributed", report.Commands)
			}
		})
	}
}

func TestProfileClaudeOTLPResultWithoutSuccess(t *testing.T) {
	// Command and call fields from the Collector's EventFromLog output for a
	// claude_code.tool_result record that has no success attribute.
	const result = `{
		"timestamp":"2026-12-12T10:01:00.000000000Z",
		"event":{"kind":"agent_runtime","action":"command.executed","category":"command","fidelity":"observed"},
		"harness":{"name":"claude_code","collection_method":"otlp"},
		"session":{"id":"s"},
		"tool":{"name":"Bash","command":"go test ./..."},
		"command":{"command":"go test ./..."},
		"gen_ai":{"tool":{"call":{"id":"toolu_otlp"},"name":"Bash"}},
		"raw":{"attributes":{"event.name":"tool_result","service.name":"claude-code","session.id":"s",
			"tool_input":"{\"command\":\"go test ./...\"}","tool_name":"Bash","tool_use_id":"toolu_otlp"},"otel_signal":"logs"}
	}`
	var event schema.Event
	if err := json.Unmarshal([]byte(result), &event); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	baseline := profileCommandEvent("2026-12-12T10:00:00Z", "s", root, root, "command.executed",
		"go test ./...", "baseline", schema.CollectionMethodHook, new(0))
	baseline.Harness.Name = asymptoteobserve.HarnessClaudeCode
	report := Profile([]schema.Event{baseline, event}, ProfileOptions{Repository: root})
	want := ProfileCommand{Category: "test", Command: "go test ./...", Successes: 1, Unknown: 1, SuccessRate: 1, Observations: 2}
	if !reflect.DeepEqual(report.Commands, []ProfileCommand{want}) || len(report.UsuallyFailing) != 0 {
		t.Fatalf("commands = %#v, failures = %#v, want %#v and no failures", report.Commands, report.UsuallyFailing, want)
	}
}

func TestProfileClaudeBashToolRequired(t *testing.T) {
	root := t.TempDir()
	const command = "go test ./..."
	exit0 := 0
	baseline := profileCommandEvent("2026-12-12T10:00:00Z", "s", root, root,
		"command.executed", command, "baseline", schema.CollectionMethodHook, &exit0)
	for _, tc := range []struct {
		name, tool, genAITool  string
		action, method, output string
		invokedTool            string
		exit                   *int
		success                bool
	}{
		{name: "PowerShell hook success", tool: "PowerShell", action: "command.executed", method: schema.CollectionMethodHook},
		{name: "PowerShell hook failure", tool: "PowerShell", action: "tool.failed", method: schema.CollectionMethodHook},
		{name: "PowerShell synced failure with exit-like output", genAITool: "PowerShell",
			action: "tool.failed", method: schema.CollectionMethodPoll, output: "Exit code 1\nFAIL"},
		{name: "PowerShell typed exit", tool: "PowerShell", action: "command.executed",
			method: schema.CollectionMethodHook, exit: &exit0, success: true},
		{name: "unnamed hook success", action: "command.executed", method: schema.CollectionMethodHook},
		{name: "unnamed synced failure with exit-like output", action: "tool.failed",
			method: schema.CollectionMethodPoll, output: "Exit code 1\nFAIL"},
		{name: "Bash in tool name", tool: " bAsH ", action: "command.executed", method: schema.CollectionMethodHook, success: true},
		{name: "Bash in GenAI tool name", genAITool: " BaSh ", action: "command.executed", method: schema.CollectionMethodHook, success: true},
		{name: "Bash named on invocation", invokedTool: " BaSh ", action: "command.executed", method: schema.CollectionMethodHook, success: true},
		{name: "conflicting tool names", tool: "Bash", genAITool: "PowerShell", action: "command.executed", method: schema.CollectionMethodHook},
	} {
		t.Run(tc.name, func(t *testing.T) {
			event := profileCommandEvent("2026-12-12T10:01:01Z", "s", root, root,
				tc.action, command, "toolu_test", tc.method, tc.exit)
			event.Harness.Name = asymptoteobserve.HarnessClaudeCode
			if tc.tool != "" {
				event.Tool = &schema.ToolInfo{Name: tc.tool}
			}
			event.GenAI.Tool.Name = tc.genAITool
			event.Command.Output = tc.output
			if tc.action == "command.executed" {
				event.Raw = map[string]interface{}{"claude_completed": true}
			}
			events := []schema.Event{baseline, event}
			if tc.invokedTool != "" {
				invoked := profileCommandEvent("2026-12-12T10:01:00Z", "s", root, root,
					"tool.invoked", command, "toolu_test", schema.CollectionMethodPoll, nil)
				invoked.Harness.Name = asymptoteobserve.HarnessClaudeCode
				invoked.GenAI.Tool.Name = tc.invokedTool
				events = append(events, invoked)
			}
			report := Profile(events, ProfileOptions{Repository: root})
			want := ProfileCommand{Category: "test", Command: command, Successes: 1, Unknown: 1, SuccessRate: 1, Observations: 2}
			if tc.success {
				want.Successes, want.Unknown = 2, 0
			}
			if !reflect.DeepEqual(report.Commands, []ProfileCommand{want}) || len(report.UsuallyFailing) != 0 {
				t.Fatalf("commands = %#v, failures = %#v, want %#v and no failures", report.Commands, report.UsuallyFailing, want)
			}
		})
	}
}

func TestProfileClaudeSyncedFailuresOutweighSuccess(t *testing.T) {
	root := t.TempDir()
	const command = "go test ./..."
	var events []schema.Event
	for i := range 10 {
		action, output := "tool.failed", "Exit code 1\nFAIL"
		if i == 0 {
			action, output = "command.executed", "PASS"
		}
		event := profileCommandEvent(fmt.Sprintf("2026-12-12T10:00:%02dZ", i), "s", root, root,
			action, command, "toolu_"+strconv.Itoa(i), schema.CollectionMethodPoll, nil)
		event.Harness.Name = asymptoteobserve.HarnessClaudeCode
		event.GenAI.Tool.Name = "Bash"
		event.GenAI.Tool.Call.Arguments = map[string]interface{}{"command": command}
		event.Command.Output = output
		if action == "command.executed" {
			event.Raw = map[string]interface{}{"claude_completed": true}
		}
		events = append(events, event)
	}
	report := Profile(events, ProfileOptions{Repository: root})
	want := []ProfileFailure{{Category: "test", Command: command, Successes: 1, Failures: 9, FailureRate: 0.9, Observations: 10}}
	if len(report.Commands) != 0 || !reflect.DeepEqual(report.UsuallyFailing, want) {
		t.Fatalf("commands = %#v, usually failing = %#v, want only %#v", report.Commands, report.UsuallyFailing, want)
	}
}

func TestProfileDeniedCrushCommandIsUnknown(t *testing.T) {
	root := t.TempDir()
	const command = "npm run build"
	exit0 := 0
	passed := profileCommandEvent("2026-12-12T10:00:00Z", "s", root, root, "command.executed", command, "pass", schema.CollectionMethodHook, &exit0)
	// Crush PostToolUseFailure has an error, but sends no shell exit code or output.
	denied := profileCommandEvent("2026-12-12T10:01:00Z", "crush-session", root, root, "tool.failed", command, "call_2", schema.CollectionMethodHook, nil)
	denied.Harness.Name = "crush"
	denied.Event.Category = "tool"
	denied.Tool = &schema.ToolInfo{Name: "bash", Command: command}
	denied.Command.Output = ""
	denied.Error = &schema.ErrorInfo{Type: "tool_error"}
	denied.Raw = map[string]interface{}{"crush": map[string]interface{}{
		"hook_event_name": "PostToolUseFailure", "tool_use_id": "call_2", "tool_name": "bash",
		"tool_input": map[string]interface{}{"command": command}, "error": "User denied permission",
	}}
	report := Profile([]schema.Event{passed, denied}, ProfileOptions{Repository: root})
	want := []ProfileCommand{{Category: "build", Command: command, Successes: 1, Unknown: 1, SuccessRate: 1, Observations: 2}}
	if !reflect.DeepEqual(report.Commands, want) || len(report.UsuallyFailing) != 0 {
		t.Fatalf("commands = %#v, failures = %#v, want %#v and no failures", report.Commands, report.UsuallyFailing, want)
	}
}

func TestProfileFailedOutcomeWithZeroExitDoesNotAttributeAndChain(t *testing.T) {
	root := t.TempDir()
	exit0 := 0
	event := profileCommandEvent("2026-12-12T10:00:00Z", "failed", root, root, "tool.failed", "go test ./first/... && go test ./last/...", "failed", schema.CollectionMethodHook, &exit0)
	report := Profile([]schema.Event{event}, ProfileOptions{Repository: root})
	if len(report.Commands) != 0 || len(report.UsuallyFailing) != 0 {
		t.Fatalf("failed outcome with zero exit attributed an && chain: %#v", report)
	}
}

func TestProfileMatchesUnquotedWindowsTestTargetsOnParsedWords(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "tests")
	exit0 := 0
	event := profileCommandEvent("2026-12-12T10:00:00Z", "windows", root, root, "command.executed", "pytest "+target, "windows", schema.CollectionMethodHook, &exit0)
	report := Profile([]schema.Event{event}, ProfileOptions{Repository: root})
	if len(report.Commands) != 1 || report.Commands[0].Category != "test" || report.Commands[0].Command != "pytest ./tests" {
		t.Fatalf("native unquoted pytest command = %#v", report.Commands)
	}
}

func TestProfileSkipsNestedLiteralShellWrappers(t *testing.T) {
	if got := parseProfileCommandsForTest(t, `bash -lc "bash -lc 'go test ./...'"`); len(got) != 0 {
		t.Fatalf("nested literal wrappers = %#v, want none", got)
	}
}

func TestProfileStableOrderingLimitsAndRates(t *testing.T) {
	root := t.TempDir()
	exit0, exit1 := 0, 1
	var events []schema.Event
	for i, target := range []string{"z", "a", "m"} {
		events = append(events,
			profileCommandEvent("2026-12-12T10:00:00Z", target+"-1", root, root, "command.executed", "npm run "+target, target+"-1", schema.CollectionMethodHook, &exit0),
			profileCommandEvent("2026-12-12T10:01:00Z", target+"-2", root, root, "command.executed", "npm run "+target, target+"-2", schema.CollectionMethodHook, &exit0),
			profileCommandEvent("2026-12-12T10:02:00Z", target+"-3", root, root, "command.executed", "npm run "+target, target+"-3", schema.CollectionMethodHook, &exit1),
		)
		_ = i
	}
	report := Profile(events, ProfileOptions{Repository: root, Limit: 2})
	if len(report.Commands) != 2 || report.Commands[0].Command != "npm run a" || report.Commands[1].Command != "npm run m" {
		t.Fatalf("stable limited order = %#v", report.Commands)
	}
	if math.Abs(report.Commands[0].SuccessRate-2.0/3.0) > 1e-12 || report.Commands[0].Observations != 3 {
		t.Fatalf("rate = %#v", report.Commands[0])
	}
	first, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	second, err := json.Marshal(Profile(events, ProfileOptions{Repository: root, Limit: 2}))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, second) {
		t.Fatalf("JSON changed between identical derivations:\n%s\n%s", first, second)
	}
}

func TestProfileLimitAppliesPerCategoryAndRootFilesHaveNoDotDirectory(t *testing.T) {
	root := t.TempDir()
	exit0, exit1 := 0, 1
	var events []schema.Event
	for i := 0; i < 3; i++ {
		target := strconv.Itoa(i)
		events = append(events,
			profileCommandEvent("2026-12-12T10:00:00Z", "build-"+target, root, root, "command.executed", "npm run build:"+target, "build-"+target, schema.CollectionMethodHook, &exit0),
			profileCommandEvent("2026-12-12T10:00:01Z", "test-"+target, root, root, "command.executed", "npm run test:"+target, "test-"+target, schema.CollectionMethodHook, &exit0),
			profileCommandEvent("2026-12-12T10:00:02Z", "build-fail-"+target, root, root, "command.executed", "npm run build-fail:"+target, "build-fail-"+target, schema.CollectionMethodHook, &exit1),
			profileCommandEvent("2026-12-12T10:00:03Z", "test-fail-"+target, root, root, "command.executed", "npm run test-fail:"+target, "test-fail-"+target, schema.CollectionMethodHook, &exit1),
		)
	}
	events = append(events, profileFileEvent("2026-12-12T10:01:00Z", "file", root, root, filepath.Join(root, "root.go"), "root-file", schema.CollectionMethodHook))
	report := Profile(events, ProfileOptions{Repository: root, Limit: 2})
	if len(report.Commands) != 4 {
		t.Fatalf("per-category command limit = %#v, want two build and two test rows", report.Commands)
	}
	if len(report.UsuallyFailing) != 4 {
		t.Fatalf("per-category failure limit = %#v, want two build and two test rows", report.UsuallyFailing)
	}
	if got, want := report.Files, []ChangedPath{{Path: "root.go", Changes: 1}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("root file ranking = %#v, want %#v", got, want)
	}
	if len(report.Directories) != 0 {
		t.Fatalf("root file produced dot directory: %#v", report.Directories)
	}
}

func TestProfileRelativePathUsesComparableRepositorySpellings(t *testing.T) {
	rootParent := t.TempDir()
	realRoot := filepath.Join(rootParent, "real")
	aliasRoot := filepath.Join(rootParent, "alias")
	if err := os.MkdirAll(filepath.Join(realRoot, "pkg"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realRoot, aliasRoot); err != nil {
		t.Fatal(err)
	}
	matcher := newRepositoryMatcher(aliasRoot, "darwin", filepath.EvalSymlinks)
	if got, ok := profileRelativePath(filepath.Join(realRoot, "pkg", "new.go"), &schema.SessionInfo{WorkingDirectory: aliasRoot}, matcher); !ok || got != "pkg/new.go" {
		t.Fatalf("symlink spelling relative path = %q, %v", got, ok)
	}
	upper := strings.ToUpper(filepath.ToSlash(aliasRoot)) + "/pkg/new.go"
	if got, ok := profileRepositoryRelative(filepath.FromSlash(upper), "", matcher); !ok || got != "pkg/new.go" {
		t.Fatalf("case-folded spelling relative path = %q, %v", got, ok)
	}
}

func TestProfileRepositoryPathsExcludeDotGitThroughEveryRoute(t *testing.T) {
	root := t.TempDir()
	matcher := newRepositoryMatcher(root, "darwin", filepath.EvalSymlinks)
	event := profileFileEvent("2026-12-12T10:00:00Z", "dot-git", root, root, filepath.Join(root, ".git", "config"), "dot-git", schema.CollectionMethodHook)
	report := Profile([]schema.Event{event}, ProfileOptions{Repository: root})
	if len(report.Files) != 0 || len(report.Directories) != 0 {
		t.Fatalf(".git write entered changed paths: %#v", report)
	}
	for _, candidate := range []struct {
		name string
		path string
		base string
	}{
		{name: "absolute RelPath", path: filepath.Join(root, ".git", "config")},
		{name: "relative RelPath", path: filepath.Join(".git", "index"), base: root},
		{name: "comparable fallback", path: filepath.FromSlash(strings.ToUpper(filepath.ToSlash(root)) + "/.git/HEAD")},
	} {
		t.Run(candidate.name, func(t *testing.T) {
			if got, ok := profileRepositoryRelative(candidate.path, candidate.base, matcher); ok {
				t.Fatalf("profileRepositoryRelative(%q) = %q, true; want excluded", candidate.path, got)
			}
		})
	}
}

func TestRenderProfileTextStripsHiddenAndControlCharacters(t *testing.T) {
	report := ProfileReport{
		Project:        "pro\u202eject\nnext",
		Commands:       []ProfileCommand{{Category: "test", Command: "go test\x1b[31m ./...", Successes: 1, SuccessRate: 1}},
		UsuallyFailing: []ProfileFailure{{Category: "lint", Command: "npm run li\u200bnt", Failures: 1, FailureRate: 1, Variant: "npm run lint\r"}},
		Files:          []ChangedPath{{Path: "pkg/\u2066a.go", Changes: 1}},
		Directories:    []ChangedPath{},
	}
	var out strings.Builder
	RenderProfileText(&out, report)
	if strings.ContainsFunc(out.String(), func(r rune) bool {
		return unicode.IsControl(r) && r != '\n' || unicode.Is(unicode.Cf, r)
	}) {
		t.Fatalf("rendered hidden/control text: %q", out.String())
	}
	for _, want := range []string{"project next", "go test[31m ./...", "npm run lint", "pkg/a.go"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("rendered text missing %q:\n%s", want, out.String())
		}
	}
}
