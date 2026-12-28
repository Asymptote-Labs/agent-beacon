package learning

import (
	"fmt"
	"path"
	"strings"
	"unicode"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/threatrules"
)

// FailureSig identifies a normalized failure by its program, optional subcommand, and error class.
// Downstream memory workflows (#1665 recurrence ranking and #1664 retrieval/recurrence tracking)
// group and compare candidates and approved memories by FailureSig.String().
type FailureSig struct {
	Program    string
	Subcommand string
	ErrorClass string
}

// IsZero reports whether the signature has no meaningful fields.
func (s FailureSig) IsZero() bool {
	return s.Program == "" && s.Subcommand == "" && s.ErrorClass == ""
}

// String formats s as "<program>:<subcommand>:<error_class>" or "<program>:<error_class>" when
// Subcommand is empty.
func (s FailureSig) String() string {
	return FormatFailureSignature(s.Program, s.Subcommand, s.ErrorClass)
}

// FormatFailureSignature normalizes program, subcommand, and errorClass into a canonical colon-
// separated signature string. Returns "" when program or errorClass is empty after normalization.
func FormatFailureSignature(program, subcommand, errorClass string) string {
	prog := normalizeSignatureToken(program)
	sub := normalizeSignatureSubcommand(subcommand)
	errClass := normalizeSignatureToken(errorClass)
	if prog == "" || errClass == "" {
		return ""
	}
	if sub == "" {
		return prog + ":" + errClass
	}
	return prog + ":" + sub + ":" + errClass
}

// EventParsedCommands returns the structured parsed commands for event. When
// event.Command.ParsedCommands is already populated it is reused directly; otherwise it is derived
// from the command text via threatrules.ParsedCommands.
func EventParsedCommands(event asymptoteobserve.Event) []asymptoteobserve.ParsedCommand {
	if event.Command != nil && len(event.Command.ParsedCommands) > 0 {
		return event.Command.ParsedCommands
	}
	cmdText := eventCommandText(event)
	if cmdText == "" {
		return nil
	}
	return threatrules.ParsedCommands(cmdText)
}

// PrimaryParsedCommand selects the primary command from event's parsed commands, skipping leading
// shell setup builtins (such as cd, export, or set) and preferring the head of the final pipeline
// (Stage == 0) over trailing output filters such as tee or head.
func PrimaryParsedCommand(event asymptoteobserve.Event) (asymptoteobserve.ParsedCommand, bool) {
	return primaryFromParsed(EventParsedCommands(event))
}

func primaryFromParsed(cmds []asymptoteobserve.ParsedCommand) (asymptoteobserve.ParsedCommand, bool) {
	if len(cmds) == 0 {
		return asymptoteobserve.ParsedCommand{}, false
	}
	// Prefer the last top-level, non-builtin command at pipeline stage 0 (e.g. `cd repo && go test ./... | tee log` -> `go test ./...`).
	for i := len(cmds) - 1; i >= 0; i-- {
		c := cmds[i]
		name := normalizeSignatureToken(c.Name)
		if name == "" || c.Nested || c.Stage > 0 || shellSetupBuiltins[name] {
			continue
		}
		return c, true
	}
	// Fallback: any non-builtin command with a name.
	for i := len(cmds) - 1; i >= 0; i-- {
		c := cmds[i]
		name := normalizeSignatureToken(c.Name)
		if name == "" || shellSetupBuiltins[name] {
			continue
		}
		return c, true
	}
	// Last resort: any named command.
	for i := len(cmds) - 1; i >= 0; i-- {
		if normalizeSignatureToken(cmds[i].Name) != "" {
			return cmds[i], true
		}
	}
	return asymptoteobserve.ParsedCommand{}, false
}

// FailureSignatureForEvent derives a normalized FailureSig for a failing command, denied approval,
// or failed tool call.
func FailureSignatureForEvent(event asymptoteobserve.Event) (FailureSig, bool) {
	if DeniedFindingEvent(event) {
		return ActionSignatureForEvent(event, "denied")
	}
	errClass := errorClassForEvent(event)
	if errClass == "" {
		return FailureSig{}, false
	}
	return ActionSignatureForEvent(event, errClass)
}

// ActionSignatureForEvent derives a normalized FailureSig for an event's subject (parsed command,
// file action, MCP tool, or tool name) paired with the given errorClass.
func ActionSignatureForEvent(event asymptoteobserve.Event, errorClass string) (FailureSig, bool) {
	errClass := normalizeSignatureToken(errorClass)
	if errClass == "" {
		return FailureSig{}, false
	}
	if cmd, ok := PrimaryParsedCommand(event); ok {
		prog := normalizeSignatureToken(cmd.Name)
		if prog != "" {
			return FailureSig{
				Program:    prog,
				Subcommand: commandSubcommand(cmd),
				ErrorClass: errClass,
			}, true
		}
	}
	if event.MCP != nil {
		server := normalizeSignatureToken(event.MCP.Server)
		tool := normalizeSignatureToken(event.MCP.Tool)
		switch {
		case server != "" && tool != "":
			return FailureSig{Program: "mcp." + server, Subcommand: tool, ErrorClass: errClass}, true
		case server != "":
			return FailureSig{Program: "mcp." + server, ErrorClass: errClass}, true
		case tool != "":
			return FailureSig{Program: "mcp", Subcommand: tool, ErrorClass: errClass}, true
		}
	}
	if event.File != nil && strings.TrimSpace(event.File.Path) != "" {
		op := normalizeSignatureToken(event.File.Operation)
		if op == "" {
			if _, after, ok := strings.Cut(strings.ToLower(strings.TrimSpace(event.Event.Action)), "file."); ok {
				op = normalizeSignatureToken(after)
			}
		}
		return FailureSig{Program: "file", Subcommand: op, ErrorClass: errClass}, true
	}
	if event.Tool != nil && strings.TrimSpace(event.Tool.Name) != "" {
		return FailureSig{Program: normalizeSignatureToken(event.Tool.Name), ErrorClass: errClass}, true
	}
	if action := strings.TrimSpace(event.Event.Action); action != "" {
		prog, sub, _ := strings.Cut(strings.ToLower(action), ".")
		prog = normalizeSignatureToken(prog)
		sub = normalizeSignatureToken(sub)
		if prog != "" {
			return FailureSig{Program: prog, Subcommand: sub, ErrorClass: errClass}, true
		}
	}
	return FailureSig{}, false
}

// IsTestCommand reports whether cmd represents a test runner invocation using its parsed command
// name and structured arguments (no regexes over raw command text).
func IsTestCommand(cmd asymptoteobserve.ParsedCommand) bool {
	prog := normalizeSignatureToken(cmd.Name)
	if prog == "" {
		return false
	}
	if directTestPrograms[prog] {
		return true
	}
	args := parsedCommandArgs(cmd)
	sub := commandSubcommand(cmd)
	switch prog {
	case "go", "dotnet", "mix", "mvn", "gradle", "gradlew", "bazel", "buck", "buck2", "deno", "swift", "flutter", "dart", "rake", "rspec":
		return sub == "test"
	case "cargo":
		return sub == "test" || sub == "nextest"
	case "zig":
		if sub == "test" {
			return true
		}
		if sub == "build" {
			for _, w := range args {
				if strings.EqualFold(strings.TrimSpace(w), "test") {
					return true
				}
			}
		}
		return false
	case "npm", "pnpm", "yarn", "bun":
		if sub == "test" || sub == "t" {
			return true
		}
		if script, ok := strings.CutPrefix(sub, "run:"); ok {
			return isTestScriptName(script)
		}
		return isTestScriptName(sub)
	case "make", "just", "task":
		return isTestScriptName(sub)
	case "python", "python3", "py":
		return sub == "pytest" || sub == "unittest" || sub == "nose" || sub == "nose2"
	case "npx", "pnpx", "bunx", "dlx":
		for _, w := range args {
			w = strings.TrimSpace(w)
			if w == "" || strings.HasPrefix(w, "-") {
				continue
			}
			return directTestPrograms[normalizeSignatureToken(w)]
		}
		return false
	case "bundle":
		// bundle exec rspec / minitest
		nonFlags := nonFlagWords(args, nil)
		return len(nonFlags) >= 2 && strings.EqualFold(nonFlags[0], "exec") && directTestPrograms[normalizeSignatureToken(nonFlags[1])]
	}
	return false
}

func isTestScriptName(name string) bool {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" {
		return false
	}
	return name == "test" ||
		strings.HasPrefix(name, "test:") ||
		strings.HasPrefix(name, "test-") ||
		strings.HasPrefix(name, "test_") ||
		strings.HasSuffix(name, ":test") ||
		name == "check" ||
		name == "e2e"
}

func eventCommandText(event asymptoteobserve.Event) string {
	if event.Command != nil && strings.TrimSpace(event.Command.Command) != "" {
		return strings.TrimSpace(event.Command.Command)
	}
	if event.Tool != nil && strings.TrimSpace(event.Tool.Command) != "" {
		return strings.TrimSpace(event.Tool.Command)
	}
	return ""
}

func parsedCommandArgs(c asymptoteobserve.ParsedCommand) []string {
	if c.Args != "" {
		return strings.Split(c.Args, "\n")
	}
	if len(c.Argv) > 1 {
		return c.Argv[1:]
	}
	if len(c.ArgvRaw) > 1 {
		return c.ArgvRaw[1:]
	}
	return nil
}

func commandSubcommand(c asymptoteobserve.ParsedCommand) string {
	prog := normalizeSignatureToken(c.Name)
	if prog == "" {
		return ""
	}
	args := parsedCommandArgs(c)
	if len(args) == 0 {
		return ""
	}
	// Python module execution: `python3 -m pytest ...` -> subcommand "pytest".
	if prog == "python" || prog == "python3" || prog == "py" {
		for i := 0; i < len(args); i++ {
			w := strings.TrimSpace(args[i])
			if w == "-m" && i+1 < len(args) {
				return normalizeSignatureToken(args[i+1])
			}
			if mod, ok := strings.CutPrefix(w, "-m"); ok && mod != "" {
				return normalizeSignatureToken(mod)
			}
		}
		return ""
	}
	if !subcommandPrograms[prog] {
		return ""
	}
	words := nonFlagWords(args, globalValueFlags[prog])
	if len(words) == 0 {
		return ""
	}
	first := strings.TrimSpace(words[0])
	if !isSubcommandWord(first) {
		return ""
	}
	firstNorm := normalizeSignatureToken(first)
	if (prog == "npm" || prog == "pnpm" || prog == "yarn" || prog == "bun") && firstNorm == "run" && len(words) >= 2 {
		if script := normalizeSignatureSubcommand(words[1]); script != "" {
			return "run:" + script
		}
	}
	return firstNorm
}

func nonFlagWords(args []string, valueFlags map[string]bool) []string {
	var out []string
	skipNext := false
	for _, raw := range args {
		w := strings.TrimSpace(raw)
		if w == "" {
			continue
		}
		if skipNext {
			skipNext = false
			continue
		}
		if w == "--" {
			break
		}
		if strings.HasPrefix(w, "-") {
			if valueFlags != nil && !strings.Contains(w, "=") && valueFlags[w] {
				skipNext = true
			}
			continue
		}
		out = append(out, w)
	}
	return out
}

func isSubcommandWord(word string) bool {
	if word == "" || len(word) > 32 {
		return false
	}
	if strings.ContainsAny(word, `/\.=`) {
		return false
	}
	hasLetter := false
	for _, r := range word {
		if unicode.IsLetter(r) {
			hasLetter = true
			continue
		}
		if unicode.IsDigit(r) || r == '-' || r == '_' || r == ':' {
			continue
		}
		return false
	}
	return hasLetter
}

func errorClassForEvent(event asymptoteobserve.Event) string {
	if event.Error != nil {
		t := normalizeSignatureToken(event.Error.Type)
		if t != "" && !genericErrorTypes[t] {
			return t
		}
	}
	exitCode, hasExit := commandExitCode(event)
	if hasExit && exitCode == 0 && !isFailedEventAction(event) {
		return ""
	}
	if hasExit && exitCode == 1 && isBenignExitOne(event) {
		return ""
	}
	if hasExit {
		switch exitCode {
		case 127:
			return "command_not_found"
		case 126:
			return "permission_denied"
		case 124:
			return "timeout"
		case 130:
			return "interrupted"
		case 137:
			return "oom_or_sigkill"
		case 139:
			return "segfault"
		}
	}
	if class := classifyErrorOutput(eventErrorText(event)); class != "" {
		return class
	}
	if hasExit && exitCode != 0 {
		return fmt.Sprintf("exit_%d", exitCode)
	}
	if isFailedEventAction(event) || event.Error != nil {
		return "failed"
	}
	return ""
}

func commandExitCode(event asymptoteobserve.Event) (int, bool) {
	if event.Command != nil && event.Command.ExitCode != nil {
		return *event.Command.ExitCode, true
	}
	return 0, false
}

// isBenignExitOne reports whether event's exit code 1 is a normal non-error outcome (such as
// "no match", "files differ", or "false") for search/comparison/predicate commands rather than a
// command failure. Exit codes >= 2 (e.g. invalid flags or missing files) still count as failures.
func isBenignExitOne(event asymptoteobserve.Event) bool {
	if event.Error != nil || isFailedEventAction(event) {
		return false
	}
	code, hasCode := commandExitCode(event)
	if !hasCode || code != 1 {
		return false
	}
	cmds := EventParsedCommands(event)
	if len(cmds) == 0 {
		return false
	}
	if primary, ok := primaryFromParsed(cmds); ok && isBenignExitOneCommand(primary) {
		return true
	}
	// In a pipeline without pipefail (e.g. `git log | grep foo`), exit 1 comes from a trailing
	// search filter reporting no matches rather than an error in the upstream command.
	for i := len(cmds) - 1; i >= 0; i-- {
		c := cmds[i]
		if c.Nested {
			continue
		}
		if c.Stage > 0 && benignPipelineFilterPrograms[normalizeSignatureToken(c.Name)] {
			return true
		}
		break
	}
	return false
}

func isBenignExitOneCommand(c asymptoteobserve.ParsedCommand) bool {
	// `[` strips to empty under normalizeSignatureToken, so check the trimmed raw name first.
	rawName := strings.ToLower(strings.TrimSpace(c.Name))
	if rawName == "[" || rawName == "[[" {
		return true
	}
	prog := normalizeSignatureToken(c.Name)
	if benignExitOnePrograms[prog] {
		return true
	}
	if prog == "git" {
		sub := commandSubcommand(c)
		switch sub {
		case "grep", "check-ignore":
			return true
		case "diff":
			for _, w := range parsedCommandArgs(c) {
				switch strings.TrimSpace(w) {
				case "--quiet", "-q", "--exit-code":
					return true
				}
			}
		}
	}
	return false
}

func isFailedEventAction(event asymptoteobserve.Event) bool {
	action := strings.ToLower(strings.TrimSpace(event.Event.Action))
	return action == "command.failed" || action == "tool.failed" || strings.HasSuffix(action, ".failed")
}

func eventErrorText(event asymptoteobserve.Event) string {
	if event.Command != nil && strings.TrimSpace(event.Command.Output) != "" {
		return event.Command.Output
	}
	if event.GenAI != nil && event.GenAI.Tool != nil && event.GenAI.Tool.Call != nil {
		if s, ok := event.GenAI.Tool.Call.Result.(string); ok && strings.TrimSpace(s) != "" {
			return s
		}
	}
	if strings.TrimSpace(event.Message) != "" {
		return event.Message
	}
	return ""
}

func classifyErrorOutput(output string) string {
	lower := strings.ToLower(output)
	if strings.TrimSpace(lower) == "" {
		return ""
	}
	switch {
	case strings.Contains(lower, "command not found") || strings.Contains(lower, "not recognized as an internal or external command"):
		return "command_not_found"
	case strings.Contains(lower, "permission denied") || strings.Contains(lower, "operation not permitted") || strings.Contains(lower, "eacces") || strings.Contains(lower, "eperm"):
		return "permission_denied"
	case strings.Contains(lower, "timed out") || strings.Contains(lower, "deadline exceeded") || strings.Contains(lower, "etimedout"):
		return "timeout"
	case strings.Contains(lower, "address already in use") || strings.Contains(lower, "eaddrinuse"):
		return "port_in_use"
	case strings.Contains(lower, "connection refused") || strings.Contains(lower, "econnrefused"):
		return "connection_refused"
	case strings.Contains(lower, "unknown flag") || strings.Contains(lower, "unknown option") || strings.Contains(lower, "flag provided but not defined") || strings.Contains(lower, "unrecognized arguments"):
		return "invalid_flag"
	case strings.Contains(lower, "cannot find package") || strings.Contains(lower, "cannot find module") || strings.Contains(lower, "modulenotfounderror") || strings.Contains(lower, "no module named") || strings.Contains(lower, "importerror") || strings.Contains(lower, "unresolved import"):
		return "missing_dependency"
	case strings.Contains(lower, "syntax error") || strings.Contains(lower, "syntaxerror") || strings.Contains(lower, "parse error") || strings.Contains(lower, "unexpected token"):
		return "syntax_error"
	case strings.Contains(lower, "--- fail:") || strings.Contains(lower, "assertionerror") || strings.Contains(lower, "test failed") || strings.Contains(lower, "tests failed") || strings.Contains(lower, "failures:") || strings.Contains(lower, "failed ("):
		return "test_failure"
	case strings.Contains(lower, "build failed") || strings.Contains(lower, "compilation failed") || strings.Contains(lower, "undefined:") || strings.Contains(lower, "cannot use ") || strings.Contains(lower, "error ts"):
		return "build_error"
	case strings.Contains(lower, "no such file or directory") || strings.Contains(lower, "enoent") || strings.Contains(lower, "file not found"):
		return "not_found"
	default:
		return ""
	}
}

func normalizeSignatureToken(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	// Strip path prefixes so `/usr/bin/go` and `go` normalize identically.
	if strings.ContainsAny(value, `/\`) {
		value = strings.ReplaceAll(value, `\`, "/")
		value = path.Base(value)
	}
	value = strings.ToLower(value)
	value = strings.TrimSuffix(value, ".exe")
	var b strings.Builder
	lastSep := false
	for _, r := range value {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'):
			b.WriteRune(r)
			lastSep = false
		case r == '_' || r == '-' || r == '.':
			if b.Len() > 0 && !lastSep {
				b.WriteRune(r)
				lastSep = true
			}
		default:
			if b.Len() > 0 && !lastSep {
				b.WriteByte('_')
				lastSep = true
			}
		}
	}
	return strings.Trim(b.String(), "_-.")
}

func normalizeSignatureSubcommand(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	parts := strings.Split(value, ":")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if tok := normalizeSignatureToken(p); tok != "" {
			out = append(out, tok)
		}
	}
	return strings.Join(out, ":")
}

var shellSetupBuiltins = map[string]bool{
	"cd": true, "pushd": true, "popd": true,
	"export": true, "unset": true, "declare": true, "local": true, "readonly": true, "typeset": true,
	"set": true, "shopt": true, "umask": true, "true": true, "false": true, ":": true,
}

var directTestPrograms = map[string]bool{
	"pytest": true, "jest": true, "vitest": true, "mocha": true, "ava": true,
	"rspec": true, "phpunit": true, "ctest": true, "playwright": true, "cypress": true,
	"gotestsum": true, "bats": true, "nose": true, "nose2": true,
}

var subcommandPrograms = map[string]bool{
	"go": true, "git": true, "cargo": true, "npm": true, "pnpm": true, "yarn": true, "bun": true,
	"docker": true, "podman": true, "kubectl": true, "helm": true, "terraform": true, "tofu": true,
	"gh": true, "aws": true, "gcloud": true, "az": true, "brew": true, "apt": true, "apt-get": true,
	"pip": true, "pip3": true, "uv": true, "poetry": true, "pipx": true, "make": true, "just": true,
	"task": true, "bazel": true, "buck": true, "buck2": true, "dotnet": true, "mvn": true,
	"gradle": true, "gradlew": true, "mix": true, "zig": true, "deno": true, "swift": true,
	"flutter": true, "dart": true, "bundle": true, "beacon": true, "systemctl": true, "launchctl": true,
}

var globalValueFlags = map[string]map[string]bool{
	"git":     {"-C": true, "-c": true, "--git-dir": true, "--work-tree": true, "--namespace": true},
	"make":    {"-C": true, "-f": true, "--file": true, "--directory": true},
	"npm":     {"--prefix": true, "-C": true, "--workspace": true, "-w": true},
	"pnpm":    {"-C": true, "--dir": true, "--filter": true, "-F": true},
	"yarn":    {"--cwd": true},
	"bun":     {"--cwd": true, "--filter": true},
	"docker":  {"-H": true, "--host": true, "--context": true, "--config": true},
	"podman":  {"--connection": true, "-c": true},
	"kubectl": {"--context": true, "--namespace": true, "-n": true, "--kubeconfig": true, "--cluster": true},
	"cargo":   {"--manifest-path": true, "--target-dir": true, "-p": true, "--package": true},
}

var genericErrorTypes = map[string]bool{
	"tool_error":      true,
	"command_error":   true,
	"error":           true,
	"execution_error": true,
}

var benignExitOnePrograms = map[string]bool{
	"grep":    true,
	"egrep":   true,
	"fgrep":   true,
	"rg":      true,
	"ag":      true,
	"ack":     true,
	"diff":    true,
	"cmp":     true,
	"test":    true,
	"which":   true,
	"type":    true,
	"where":   true,
	"whereis": true,
	"pgrep":   true,
	"pidof":   true,
	"findstr": true,
}

var benignPipelineFilterPrograms = map[string]bool{
	"grep":  true,
	"egrep": true,
	"fgrep": true,
	"rg":    true,
	"ag":    true,
	"ack":   true,
}
