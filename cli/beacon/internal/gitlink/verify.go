package gitlink

import (
	"path/filepath"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/shellcmd"
	"mvdan.cc/sh/v3/syntax"
)

const (
	VerifyPass       = "pass"
	VerifyFail       = "fail"
	VerifyUnverified = "unverified"
)

// TestCommand is the parsed, safe-to-display description of a command that counts as a test.
// Words come from shellcmd.Read, never from matching the raw line.
type TestCommand struct {
	Words    []string  `json:"words"`
	ExitCode *int      `json:"exit_code"`
	At       time.Time `json:"at"`
}

// SessionVerification is one linked session's verdict for one commit.
type SessionVerification struct {
	Status        string       `json:"status"`
	Reason        string       `json:"reason"`
	LastWriteAt   time.Time    `json:"last_write_at,omitempty"`
	FallbackWrite bool         `json:"fallback_write,omitempty"`
	Test          *TestCommand `json:"test,omitempty"`
}

// ParseTestCommandGlobs splits beacon.testCommands values. Git permits the key more than once,
// and each value is a comma-separated list.
func ParseTestCommandGlobs(values []string) []string {
	var out []string
	for _, value := range values {
		for _, item := range strings.Split(value, ",") {
			if item = strings.TrimSpace(item); item != "" {
				out = append(out, item)
			}
		}
	}
	return out
}

// TestCommands returns every parsed command in line that matches Beacon's defaults or a custom
// glob. A custom glob is matched against normalized parsed words joined by one space; * and ? do
// not treat slashes specially. Unknown/expanded words never match literal text.
func TestCommands(line string, custom []string) [][]string {
	commands := parsedTestCommands(line, custom)
	var out [][]string
	for _, command := range commands {
		out = append(out, command.words)
	}
	return out
}

type parsedTest struct {
	words        []string
	cwd          string
	dirChanged   bool
	attributable bool
	onlyCommand  bool
}

func parsedTestCommands(line string, custom []string) []parsedTest {
	if script, ok := shellScript(line); ok {
		// bash's exit status is its script's, so a lone `bash -lc '...'` (how Codex records every
		// command) is judged by the same rules as the script run directly.
		return parsedTestCommands(script, custom)
	}
	parsed := shellcmd.Read(line)
	last := -1
	for i := range parsed.Commands {
		command := &parsed.Commands[i]
		if !command.Nested && !command.InScript {
			last = i
		}
	}
	attributableOffset, onlyCommand := attributableTestOffset(line)
	var out []parsedTest
	for i, command := range parsed.Commands {
		words := parsedWords(command)
		if len(words) > 0 && (defaultTestCommand(words) || customTestCommand(words, custom)) {
			attributable := !parsed.Incomplete && i == last && !command.Nested && !command.InScript && command.Offset == attributableOffset
			cwd := command.Dir
			if relative, ok := parsed.RelativeDir(i); ok {
				cwd = relative
			}
			out = append(out, parsedTest{
				words: words, cwd: cwd, dirChanged: command.DirChanged(),
				attributable: attributable, onlyCommand: attributable && onlyCommand,
			})
		}
	}
	return out
}

// shellScript returns the script of a line that is exactly one shell running one literal -c
// script and nothing after it: `bash -lc 'go test ./...'`, `/bin/sh -c "make test"`.
func shellScript(line string) (string, bool) {
	if _, only := attributableTestOffset(line); !only {
		return "", false
	}
	parsed := shellcmd.Read(line)
	if parsed.Incomplete {
		return "", false
	}
	var outer []shellcmd.Command
	for _, command := range parsed.Commands {
		if !command.Nested && !command.InScript {
			outer = append(outer, command)
		}
	}
	if len(outer) != 1 || !oneOf(outer[0].Name(), "sh", "bash", "zsh", "dash") {
		return "", false
	}
	start := outer[0].ProgramIndex()
	if start < 0 {
		return "", false
	}
	args := outer[0].Argv[start+1:]
	script := false
	for i, arg := range args {
		if !arg.Known {
			return "", false
		}
		if script {
			return arg.Text, i == len(args)-1 && arg.Text != ""
		}
		if arg.Text == "--login" {
			continue
		}
		if len(arg.Text) < 2 || arg.Text[0] != '-' || strings.Trim(arg.Text[1:], "lceux") != "" {
			return "", false
		}
		script = strings.Contains(arg.Text, "c")
	}
	return "", false
}

func parsedWords(command shellcmd.Command) []string {
	name := command.Name()
	start := command.ProgramIndex()
	if name == "" || start < 0 {
		return nil
	}
	words := []string{name}
	for _, word := range command.Argv[start+1:] {
		words = append(words, word.Text)
	}
	return words
}

// attributableTestOffset returns the offset of the final command only when the complete line is
// either that one simple command or a chain of simple commands joined exclusively by &&. This
// excludes pipelines, lists, ||, backgrounding and negation. In an && chain, a non-zero line exit
// remains ambiguous because an earlier command may have prevented the test from running.
func attributableTestOffset(line string) (offset int, onlyCommand bool) {
	file, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(line), "")
	if err != nil || len(file.Stmts) != 1 {
		return -1, false
	}
	var leaves []*syntax.Stmt
	var walk func(*syntax.Stmt) bool
	walk = func(stmt *syntax.Stmt) bool {
		if stmt == nil || stmt.Negated || stmt.Background || stmt.Coprocess || stmt.Disown {
			return false
		}
		if binary, ok := stmt.Cmd.(*syntax.BinaryCmd); ok {
			return binary.Op == syntax.AndStmt && walk(binary.X) && walk(binary.Y)
		}
		if _, ok := stmt.Cmd.(*syntax.CallExpr); !ok {
			return false
		}
		leaves = append(leaves, stmt)
		return true
	}
	if !walk(file.Stmts[0]) || len(leaves) == 0 {
		return -1, false
	}
	return int(leaves[len(leaves)-1].Pos().Offset()), len(leaves) == 1
}

func defaultTestCommand(words []string) bool {
	name := strings.ToLower(words[0])
	args := words[1:]
	first := func(values ...string) bool {
		if len(args) == 0 {
			return false
		}
		for _, value := range values {
			if strings.EqualFold(args[0], value) {
				return true
			}
		}
		return false
	}
	switch name {
	case "go":
		return first("test", "vet")
	case "npm":
		return first("test") || len(args) >= 2 && strings.EqualFold(args[0], "run") && oneOf(args[1], "test", "check", "lint")
	case "pnpm", "yarn", "bun":
		return first("test")
	case "pytest", "phpunit", "rspec":
		return true
	case "python", "python3", "py":
		return len(args) >= 2 && args[0] == "-m" && strings.EqualFold(args[1], "pytest")
	case "cargo":
		return first("test", "check", "clippy")
	case "make", "gmake":
		return first("test", "check")
	case "mvn", "mvnw":
		return first("test")
	case "gradle", "gradlew":
		return first("test")
	case "dotnet":
		return first("test")
	case "bundle":
		return len(args) >= 2 && strings.EqualFold(args[0], "exec") && strings.EqualFold(args[1], "rspec")
	}
	return false
}

func oneOf(value string, choices ...string) bool {
	for _, choice := range choices {
		if strings.EqualFold(value, choice) {
			return true
		}
	}
	return false
}

func customTestCommand(words, patterns []string) bool {
	for _, word := range words {
		if word == "" {
			return false
		}
	}
	value := strings.Join(words, " ")
	for _, pattern := range patterns {
		if globMatch(pattern, value) {
			return true
		}
	}
	return false
}

// globMatch implements the two shell-style wildcards needed by beacon.testCommands without
// filepath.Match's platform-dependent separators: * is any run and ? is one rune.
func globMatch(pattern, value string) bool {
	p, v := []rune(pattern), []rune(value)
	pi, vi, star, retry := 0, 0, -1, 0
	for vi < len(v) {
		if pi < len(p) && (p[pi] == '?' || p[pi] == v[vi]) {
			pi++
			vi++
			continue
		}
		if pi < len(p) && p[pi] == '*' {
			star = pi
			pi++
			retry = vi
			continue
		}
		if star >= 0 {
			pi = star + 1
			retry++
			vi = retry
			continue
		}
		return false
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}

// VerifySession judges a linked session against the files changed by one commit. Test commands
// count only when their event cwd is within repo. A pathless write later than the last write to a
// changed file is the conservative fallback baseline. Events after until do not affect the commit,
// except a write by the command line that ran git commit itself: it is stamped once the line
// finished, after git wrote the commit, so it may land up to commitTimeSlack later. until is a
// committer time of whole seconds, so an event within that second still counts.
func VerifySession(repo Repo, events []schema.Event, changedFiles []string, custom []string, until time.Time) SessionVerification {
	within := func(at time.Time) bool { return until.IsZero() || at.Before(until.Add(time.Second)) }
	bounded := make([]schema.Event, 0, len(events))
	for _, event := range events {
		at, err := schema.ParseTimestamp(event.Timestamp)
		if err == nil && (within(at) || at.Before(until.Add(commitTimeSlack)) && runsGitCommit(event)) {
			bounded = append(bounded, event)
		}
	}
	projected := make([]schema.Event, 0, len(bounded))
	for _, phase := range asymptoteobserve.ProjectPhases(bounded) {
		projected = append(projected, phase.Event)
	}
	events = projected
	wanted := make(map[string]bool, len(changedFiles))
	for _, path := range changedFiles {
		wanted[filepath.ToSlash(filepath.Clean(path))] = true
	}
	var lastFileWrite, lastPathlessWrite time.Time
	sessionCWD := ""
	for _, event := range events {
		if event.Session != nil && filepath.IsAbs(event.Session.WorkingDirectory) {
			sessionCWD = event.Session.WorkingDirectory
			break
		}
	}
	for _, event := range events {
		if asymptoteobserve.IsBeaconOnlyAction(event.Event.Action) {
			continue
		}
		at, err := schema.ParseTimestamp(event.Timestamp)
		if err != nil {
			continue
		}
		paths := WrittenPaths(event)
		cwd := sessionCWD
		if event.Session != nil {
			if event.Session.WorkingDirectory != "" {
				cwd = event.Session.WorkingDirectory
			}
		}
		for _, path := range paths {
			if rel, ok := repo.RelPath(path, cwd); ok && wanted[filepath.ToSlash(rel)] && at.After(lastFileWrite) {
				lastFileWrite = at
			}
		}
		if len(paths) == 0 && eventRecordsWrite(event) && at.After(lastPathlessWrite) {
			lastPathlessWrite = at
		}
	}
	baseline := lastFileWrite
	fallback := false
	if lastPathlessWrite.After(baseline) {
		baseline, fallback = lastPathlessWrite, true
	}
	result := SessionVerification{Status: VerifyUnverified, Reason: "no test command after the last edit", LastWriteAt: baseline, FallbackWrite: fallback}
	if baseline.IsZero() {
		result.Reason = "no recorded write to a file in the commit"
		return result
	}
	exitAttributable, testFailed := false, false
	for _, event := range events {
		// A harness that logs a failed shell call as tool.failed keeps its command block, so a
		// failing test run there counts as one exactly as a command.executed would.
		failed := event.Event.Action == "tool.failed"
		if event.Event.Action != "command.executed" && !failed || event.Command == nil {
			continue
		}
		at, err := schema.ParseTimestamp(event.Timestamp)
		if err != nil || !at.After(baseline) || !within(at) {
			continue
		}
		matches := parsedTestCommands(event.Command.Command, custom)
		if len(matches) == 0 {
			continue
		}
		for _, match := range matches {
			if commandEventInsideRepo(repo, event, match.cwd, match.dirChanged, sessionCWD) && (result.Test == nil || !at.Before(result.Test.At)) {
				exit := event.Command.ExitCode
				exitAttributable = match.attributable && (match.onlyCommand || exit != nil && *exit == 0)
				testFailed = failed && exit == nil
				result.Test = &TestCommand{Words: match.words, At: at}
				if exitAttributable {
					result.Test.ExitCode = exit
				}
			}
		}
	}
	if result.Test == nil {
		return result
	}
	if !exitAttributable {
		result.Reason = "exit code not attributable to the test command"
		return result
	}
	if result.Test.ExitCode == nil && testFailed {
		// The harness reported the lone test call failed without its exit code.
		result.Status = VerifyFail
		result.Reason = "last test command failed"
		return result
	}
	if result.Test.ExitCode == nil {
		result.Reason = "last test command exit code not reported"
		return result
	}
	if *result.Test.ExitCode == 0 {
		result.Status = VerifyPass
		result.Reason = "test passed after the last edit"
	} else {
		result.Status = VerifyFail
		result.Reason = "last test command failed"
	}
	return result
}

func eventRecordsWrite(event schema.Event) bool {
	if asymptoteobserve.IsBeaconOnlyAction(event.Event.Action) {
		return false
	}
	if asymptoteobserve.EventWroteFile(&event) {
		return true
	}
	return len(WrittenPaths(event)) > 0
}

// runsGitCommit reports whether event is a shell command whose line runs git commit.
func runsGitCommit(event schema.Event) bool {
	if event.Command == nil {
		return false
	}
	line := event.Command.Command
	if script, ok := shellScript(line); ok {
		line = script
	}
	for _, command := range shellcmd.Read(line).Commands {
		words := parsedWords(command)
		if len(words) < 2 || !strings.EqualFold(words[0], "git") {
			continue
		}
		for i := 1; i < len(words); i++ {
			switch {
			case words[i] == "-C" || words[i] == "-c":
				i++
			case strings.HasPrefix(words[i], "-"):
			default:
				if words[i] == "commit" {
					return true
				}
				i = len(words)
			}
		}
	}
	return false
}

func commandEventInsideRepo(repo Repo, event schema.Event, parsedCWD string, dirChanged bool, sessionCWD string) bool {
	cwd := sessionCWD
	if event.Session != nil && strings.TrimSpace(event.Session.WorkingDirectory) != "" {
		cwd = event.Session.WorkingDirectory
	}
	if cwd == "" {
		return false
	}
	if dirChanged && parsedCWD == "" {
		return false
	}
	if parsedCWD != "" {
		if !filepath.IsAbs(parsedCWD) && (strings.HasPrefix(parsedCWD, "/") || strings.HasPrefix(parsedCWD, `\`)) {
			// A POSIX-rooted directory such as Git Bash's /c/other is not absolute on Windows,
			// and joining it under the session cwd would place a test elsewhere inside the repo.
			return false
		}
		if filepath.IsAbs(parsedCWD) {
			cwd = parsedCWD
		} else {
			cwd = filepath.Join(cwd, parsedCWD)
		}
	}
	cwd = filepath.Clean(cwd)
	_, ok := repo.RelPath(".beacon-verify-cwd", cwd)
	return ok
}
