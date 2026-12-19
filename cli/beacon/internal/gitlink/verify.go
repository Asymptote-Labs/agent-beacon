package gitlink

import (
	"path/filepath"
	"strconv"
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
	// runsNoTests is set when the command was told only to build, list or plan its tests.
	runsNoTests bool
	// offset is the command's position in the line (in its script, for a lone `bash -c`), and
	// top is set when the command is neither nested nor handed on, so offset can be compared
	// with another top-level command's.
	offset int
	top    bool
}

func parsedTestCommands(line string, custom []string) []parsedTest {
	line = judgedLine(line)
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
				attributable: attributable, onlyCommand: attributable && onlyCommand, runsNoTests: runsNoTests(words),
				offset: command.Offset, top: !command.Nested && !command.InScript,
			})
		}
	}
	return out
}

// judgedLine is the text a command line is judged by: bash's exit status is its script's, so a
// lone `bash -lc '...'` (how Codex records every command) is judged as the script run directly.
func judgedLine(line string) string {
	if script, ok := shellScript(line); ok {
		return script
	}
	return line
}

// lastLineWrite returns the offset, in judgedLine's text, of the last command in a shell event's
// line that writes a file wanted reports true for. It reports false when the event has no command
// line, writes no wanted file from it, or also writes one some other way (a file block, a patch),
// or when a writing command is nested or handed on, since none of those can be ordered against a
// test in the same line.
func lastLineWrite(event schema.Event, wanted func(string) bool) (int, bool) {
	if event.Command == nil || event.Command.Command == "" {
		return 0, false
	}
	if event.File != nil && event.File.Path != "" && asymptoteobserve.EventWroteFile(&event) && wanted(event.File.Path) {
		return 0, false
	}
	if event.GenAI != nil && event.GenAI.Tool != nil && event.GenAI.Tool.Call != nil {
		for _, path := range patchPathsIn(event.GenAI.Tool.Call.Arguments) {
			if wanted(path) {
				return 0, false
			}
		}
	}
	commands, err := shellcmd.Parse(judgedLine(event.Command.Command))
	if err != nil {
		return 0, false
	}
	last, found := 0, false
	for _, command := range commands {
		for _, effect := range command.FileEffects() {
			if command.AfterCD && !filepath.IsAbs(effect.Path) || !wanted(effect.Path) {
				continue
			}
			if command.Nested || command.InScript {
				return 0, false
			}
			last, found = max(last, command.Offset), true
		}
	}
	return last, found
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

// runsNoTests reports whether a test command was told only to build, list or plan its tests:
// `go test -c|-list|-n`, `cargo test --no-run`, `pytest --collect-only`, `mvn test -DskipTests`,
// `dotnet test --list-tests`. Each exits 0 without running a test. Only literal flags count, and
// words after `-args` or `--` belong to the test binary, not to the command.
func runsNoTests(words []string) bool {
	if len(words) < 2 {
		return false
	}
	name, args := strings.ToLower(words[0]), words[1:]
	if (name == "python" || name == "python3" || name == "py") && len(args) >= 2 && args[0] == "-m" {
		name, args = strings.ToLower(args[1]), args[2:]
	}
	// Other subcommands such as `go vet -c 3` give these flags another meaning.
	if (name == "go" || name == "cargo" || name == "dotnet") && (len(args) == 0 || args[0] != "test") {
		return false
	}
	for _, arg := range args {
		switch name {
		case "go":
			if arg == "-args" || arg == "--args" || arg == "--" {
				return false
			}
			if !strings.HasPrefix(arg, "-") {
				continue
			}
			// The go command takes -flag, --flag and -flag=value alike.
			flag, value, hasValue := strings.Cut(strings.TrimPrefix(arg[1:], "-"), "=")
			switch flag {
			case "c", "n":
				if !hasValue || isTrue(value) {
					return true
				}
			case "list":
				return true
			}
		case "cargo":
			if arg == "--" {
				return false
			}
			if arg == "--no-run" {
				return true
			}
		case "pytest":
			if arg == "--" {
				return false
			}
			if arg == "--collect-only" || arg == "--co" {
				return true
			}
		case "dotnet":
			if arg == "--" {
				return false
			}
			if arg == "--list-tests" || arg == "-t" {
				return true
			}
		case "mvn", "mvnw":
			flag, value, hasValue := strings.Cut(arg, "=")
			// Maven reads these with Java's Boolean.valueOf: only "true", in any case, is true.
			if (flag == "-DskipTests" || flag == "-Dmaven.test.skip") && (!hasValue || strings.EqualFold(value, "true")) {
				return true
			}
		}
	}
	return false
}

func isTrue(value string) bool {
	parsed, err := strconv.ParseBool(value)
	return err == nil && parsed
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
	// When the last write to a changed file is a shell line's, a test later in that same line ran
	// after it even though both share the event's time: lastWriteEvent is that event's index and
	// lastWriteOffset the position of its last writing command, or lastWriteEvent is -1.
	lastWriteEvent, lastWriteOffset := -1, 0
	for i, event := range events {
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
		changes := func(path string) bool {
			rel, ok := repo.RelPath(path, cwd)
			return ok && wanted[filepath.ToSlash(rel)]
		}
		writesChanged := false
		for _, path := range paths {
			writesChanged = writesChanged || changes(path)
		}
		switch {
		case writesChanged && at.After(lastFileWrite):
			lastFileWrite = at
			lastWriteEvent = -1
			if offset, ok := lastLineWrite(event, changes); ok {
				lastWriteEvent, lastWriteOffset = i, offset
			}
		case writesChanged && at.Equal(lastFileWrite):
			// Two writes at one time cannot be ordered against a test in either.
			lastWriteEvent = -1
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
	for i, event := range events {
		// A harness that logs a failed shell call as tool.failed keeps its command block, so a
		// failing test run there counts as one exactly as a command.executed would.
		failed := event.Event.Action == "tool.failed"
		if event.Event.Action != "command.executed" && !failed || event.Command == nil {
			continue
		}
		at, err := schema.ParseTimestamp(event.Timestamp)
		sameLine := !fallback && i == lastWriteEvent
		if err != nil || !at.After(baseline) && !sameLine || !within(at) {
			continue
		}
		matches := parsedTestCommands(event.Command.Command, custom)
		if len(matches) == 0 {
			continue
		}
		for _, match := range matches {
			if sameLine && (!match.top || match.offset <= lastWriteOffset) {
				continue
			}
			// A command that runs no tests can show they are broken (its build failed), never
			// that they pass, so only its failure counts. When it is not the command the line's
			// exit status belongs to, a later command on the line may run the tests it built, so
			// it still replaces an earlier result, as one whose exit is not attributable.
			if match.runsNoTests && match.attributable && !failed && (event.Command.ExitCode == nil || *event.Command.ExitCode == 0) {
				continue
			}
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
