package learning

import (
	"crypto/sha256"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/shellcmd"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/threatrules"
)

const (
	RecurringFailureSource      = "recurring_failure"
	DefaultRecurringMinSessions = 3
	DefaultRecurringMinDays     = 2
	recurringTextLimit          = 240
	recurringResolutionLimit    = 960
)

var (
	recurringErrorLine        = regexp.MustCompile(`(?i)(?:\b(?:error|fail(?:ed|ure)?|fatal|panic|exception|undefined|cannot|can't|no such|not found|permission denied|time(?:d)? out)(?:\b|:)|\b\w+(?:Error|Exception)\b)`)
	recurringRFC3339          = regexp.MustCompile(`\b\d{4}-\d{2}-\d{2}[Tt ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[Zz]|[+-]\d{2}:?\d{2})\b`)
	recurringClock            = regexp.MustCompile(`\b\d{2}:\d{2}:\d{2}(?:\.\d+)?\b`)
	recurringWindowsPath      = regexp.MustCompile(`(?i)\b[A-Z]:\\(?:[^\s:]+\\)*[^\s:]*`)
	recurringPOSIXPath        = regexp.MustCompile(`(?:^|[\s(\["'])/(?:[^\s:()\[\]"']+/)*[^\s:()\[\]"']*`)
	recurringLineNumber       = regexp.MustCompile(`(?i)\bline\s+\d+\b`)
	recurringPathLine         = regexp.MustCompile(`(<path>):\d+(?::\d+)?\b`)
	recurringRelativePathLine = regexp.MustCompile(`((?:\.\.?/|[A-Za-z0-9_.-]+/)[A-Za-z0-9_./-]*[A-Za-z0-9_.-]):\d+(?::\d+)?\b`)
	recurringHexID            = regexp.MustCompile(`(?i)\b(?:0x)?[0-9a-f]{12,}\b|\b[0-9a-f]{8}-[0-9a-f-]{27,}\b`)
	recurringDuration         = regexp.MustCompile(`(?i)\b(?:(?:\d+(?:\.\d+)?(?:ns|µs|us|ms|s|m|h))+|\d+(?:\.\d+)?\s+(?:ns|µs|us|ms|s|m|h|milliseconds?|seconds?|secs?|sec|minutes?))\b`)
	recurringANSICSI          = regexp.MustCompile("(?:\x1b\\[|\u009b)[0-?]*[ -/]*(?:[@-~]|$)")
	recurringANSIOSC          = regexp.MustCompile("(?:\x1b\\]|\u009d)[^\x07\x1b\u009c]*(?:\x07|\x1b\\\\|\u009c|$)")
	recurringSimpleIdentifier = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]*$`)
)

type recurringCommand struct {
	name       string
	subcommand string
	operandKey string
}

type recurringCommandDir struct {
	path    string
	unknown bool
}

func (c recurringCommand) key() string {
	return strings.ToLower(c.name) + "\x00" + strings.ToLower(c.subcommand) + "\x00" + c.operandKey
}

// RecurringFailureOptions controls which resolved failure groups become candidates.
type RecurringFailureOptions struct {
	MinSessions int
	MinDays     int
	Since       time.Time
}

// RecurringFailureCounts describes the phases considered by the miner.
type RecurringFailureCounts struct {
	Scanned      int
	Failures     int
	Resolved     int
	Inconsistent int
}

type recurringRecord struct {
	signature     string
	command       string
	errorLine     string
	sessionKey    string
	session       asymptoteobserve.LearningSessionRefV1
	day           string
	evidence      map[string][]string
	resolution    []string
	resolutionKey string
}

type recurringGroup struct {
	signature string
	matchKey  string
	command   string
	errorLine string
	records   []recurringRecord
}

// RecurringFailurePhases merges every capture path's reports before callers divide phases by
// project. Harness families are used only for matching capture copies; Reports retain the
// original events so evidence IDs continue to name traces that exist in the log.
func RecurringFailurePhases(events []asymptoteobserve.Event) []asymptoteobserve.PhaseView {
	canonical := make([]asymptoteobserve.Event, len(events))
	for i, event := range events {
		canonical[i] = event
		canonical[i].Harness.Name = asymptoteobserve.HarnessFamily(asymptoteobserve.EventHarness(&event))
	}
	phases := asymptoteobserve.ProjectPhases(canonical)
	for i := range phases {
		phases[i].Reports = make([]asymptoteobserve.Event, len(phases[i].Indexes))
		for j, index := range phases[i].Indexes {
			phases[i].Reports[j] = events[index]
		}
	}
	return phases
}

// CandidatesFromRecurringFailures mines one project's merged phases for failures that recur
// across sessions and have one consistent, observed resolution. It is deterministic and
// performs no I/O. Callers must merge all capture paths before grouping phases by project.
func CandidatesFromRecurringFailures(project asymptoteobserve.LearningProjectV1, phases []asymptoteobserve.PhaseView, opts RecurringFailureOptions) ([]asymptoteobserve.LearningCandidateV1, RecurringFailureCounts) {
	if opts.MinSessions <= 0 {
		opts.MinSessions = DefaultRecurringMinSessions
	}
	if opts.MinDays <= 0 {
		opts.MinDays = DefaultRecurringMinDays
	}
	phases = recurringPhasesSince(phases, opts.Since)
	recurringSortPhases(phases)
	counts := RecurringFailureCounts{Scanned: len(phases)}
	groups := map[string]*recurringGroup{}
	sessions := map[string][]asymptoteobserve.PhaseView{}
	for _, phase := range phases {
		if sessionKey, _, ok := recurringSession(phase.Event); ok {
			sessions[sessionKey] = append(sessions[sessionKey], phase)
		}
	}
	sessionKeys := make([]string, 0, len(sessions))
	for sessionKey := range sessions {
		sessionKeys = append(sessionKeys, sessionKey)
	}
	sort.Strings(sessionKeys)
	for _, sessionKey := range sessionKeys {
		sessionPhases := sessions[sessionKey]
		consumed := map[int]bool{}
		for i, phase := range sessionPhases {
			if consumed[i] {
				continue
			}
			if recurringBookkeeping(phase.Event.Event.Action) || !recurringFailurePhase(phase) {
				continue
			}
			identity := recurringCommandIdentityForProject(phase.Event, project.Path)
			command := recurringCommandDisplay(identity)
			if command == "" {
				continue
			}
			errorLine := recurringFailureLine(phase.Event)
			if errorLine == "" {
				continue
			}
			at, err := asymptoteobserve.ParseTimestamp(phase.Event.Timestamp)
			if err != nil {
				continue
			}
			_, session, ok := recurringSession(phase.Event)
			if !ok {
				continue
			}
			signature := recurringSignature(command, errorLine, identity.operandKey)
			if signature == "" {
				continue
			}
			matchKey := identity.key() + "\x00" + errorLine
			counts.Failures++
			record, retries, ok := recurringResolution(sessionPhases, i, identity, errorLine, project.Path)
			for _, retry := range retries {
				consumed[retry] = true
			}
			if !ok {
				continue
			}
			counts.Resolved++
			record.signature = signature
			record.command = command
			record.errorLine = errorLine
			record.sessionKey = sessionKey
			record.session = session
			record.day = at.UTC().Format("2006-01-02")
			record.addEvidence(phase)
			group := groups[matchKey]
			if group == nil {
				group = &recurringGroup{signature: signature, matchKey: matchKey, command: command, errorLine: errorLine}
				groups[matchKey] = group
			}
			group.records = append(group.records, record)
		}
	}

	keys := make([]string, 0, len(groups))
	for key := range groups {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var candidates []asymptoteobserve.LearningCandidateV1
	for _, key := range keys {
		group := groups[key]
		days := map[string]bool{}
		sessions := map[string]bool{}
		resolutions := map[string]bool{}
		for _, record := range group.records {
			days[record.day] = true
			sessions[record.sessionKey] = true
			resolutions[record.resolutionKey] = true
		}
		if len(sessions) < opts.MinSessions || len(days) < opts.MinDays {
			continue
		}
		if len(resolutions) != 1 {
			counts.Inconsistent++
			continue
		}
		candidates = append(candidates, group.candidate(project, len(sessions), len(days)))
	}
	return candidates, counts
}

func recurringPhasesSince(phases []asymptoteobserve.PhaseView, since time.Time) []asymptoteobserve.PhaseView {
	kept := append([]asymptoteobserve.PhaseView(nil), phases...)
	if since.IsZero() {
		return kept
	}
	kept = kept[:0]
	for _, phase := range phases {
		at, err := asymptoteobserve.ParseTimestamp(phase.Event.Timestamp)
		if err == nil && !at.Before(since) {
			kept = append(kept, phase)
		}
	}
	return kept
}

func recurringSortPhases(phases []asymptoteobserve.PhaseView) {
	events := make([]asymptoteobserve.Event, len(phases))
	for i := range phases {
		events[i] = phases[i].Event
	}
	order := threatrules.SortOrder(events)
	if order == nil {
		return
	}
	sorted := make([]asymptoteobserve.PhaseView, len(phases))
	for i, index := range order {
		sorted[i] = phases[index]
	}
	copy(phases, sorted)
}

func recurringFailurePhase(phase asymptoteobserve.PhaseView) bool {
	if phase.Outcome == asymptoteobserve.OutcomeFailed {
		return true
	}
	if phase.Outcome == asymptoteobserve.OutcomeSucceeded {
		return false
	}
	action := strings.ToLower(strings.TrimSpace(phase.Event.Event.Action))
	if action == "tool.failed" {
		return true
	}
	if phase.Event.Command != nil && phase.Event.Command.ExitCode != nil {
		return *phase.Event.Command.ExitCode != 0
	}
	command := recurringCommandText(phase.Event)
	return command != "" && recurringTestCommand(command) && recurringErrorLine.MatchString(asymptoteobserve.RedactString(recurringOutput(phase.Event)))
}

func recurringTestCommand(command string) bool {
	line := shellcmd.Read(command)
	for _, parsed := range line.Commands {
		name := strings.ToLower(parsed.Name())
		args := "\n" + strings.ToLower(parsed.ArgsText()) + "\n"
		switch name {
		case "go", "cargo":
			if strings.Contains(args, "\ntest\n") {
				return true
			}
		case "pytest", "jest", "vitest", "ctest":
			return true
		case "python", "python3":
			if strings.Contains(args, "\n-m\npytest\n") {
				return true
			}
		case "npx":
			if strings.Contains(args, "\njest\n") || strings.Contains(args, "\nvitest\n") {
				return true
			}
		case "make":
			if strings.Contains(args, "\ntest\n") {
				return true
			}
		case "npm", "pnpm", "yarn", "bun":
			if strings.Contains(args, "\ntest\n") {
				return true
			}
		}
	}
	return false
}

func recurringCommandName(event asymptoteobserve.Event) string {
	return recurringCommandIdentity(event).name
}

func recurringCommandDisplay(command recurringCommand) string {
	if command.name == "" {
		return ""
	}
	if command.subcommand == "" {
		return command.name
	}
	return safeRecurringText(command.name + " " + command.subcommand)
}

func recurringSignature(command, errorLine, operandKey string) string {
	signature := safeRecurringText(command + ": " + errorLine)
	if operandKey == "" {
		return signature
	}
	suffix := " #" + operandKey
	runes := []rune(signature)
	if len(runes)+len([]rune(suffix)) > recurringTextLimit {
		runes = runes[:recurringTextLimit-len([]rune(suffix))-1]
		signature = string(runes) + "…"
	}
	return signature + suffix
}

func recurringCommandIdentity(event asymptoteobserve.Event) recurringCommand {
	return recurringCommandIdentityForProject(event, "")
}

func recurringCommandIdentityForProject(event asymptoteobserve.Event, projectPath string) recurringCommand {
	return recurringCommandIdentityWithBase(event, projectPath, recurringCommandDir{})
}

func recurringCommandIdentityWithBase(event asymptoteobserve.Event, projectPath string, baseDir recurringCommandDir) recurringCommand {
	command := recurringCommandText(event)
	line := shellcmd.Read(command)
	selected := recurringSelectedCommand(line.Commands, false)
	if selected != nil && recurringShellCommand(selected.Name()) {
		commandDir := recurringSelectedCommandDir(line, selected, baseDir)
		display, operandKey := recurringShellOperand(*selected, event, projectPath, commandDir)
		shell := recurringCommand{name: safeRecurringText(selected.Name()), subcommand: display, operandKey: operandKey}
		if script := recurringShellScript(*selected); script != "" {
			nested := event
			nested.Command = &asymptoteobserve.CommandInfo{Command: script}
			if identity := recurringCommandIdentityWithBase(nested, projectPath, commandDir); identity.name != "" {
				return identity
			}
		}
		if inner := recurringSelectedCommand(line.Commands, true); inner != nil {
			selected = inner
			baseDir = commandDir
		} else {
			return shell
		}
	}
	if selected != nil {
		commandDir := recurringSelectedCommandDir(line, selected, baseDir)
		if program := recurringCommandProgram(*selected); recurringPathLike(program) {
			name, operandKey := recurringOperandIdentity(program, event, projectPath, commandDir)
			return recurringCommand{name: name, operandKey: operandKey}
		}
		name := safeRecurringText(selected.Name())
		subcommand, operandKey := recurringSubcommand(*selected, event, projectPath, commandDir)
		return recurringCommand{name: name, subcommand: subcommand, operandKey: operandKey}
	}
	if strings.TrimSpace(command) != "" {
		return recurringCommand{}
	}
	if event.GenAI != nil && event.GenAI.Tool != nil {
		if name := safeRecurringText(event.GenAI.Tool.Name); name != "" {
			return recurringCommand{name: name}
		}
	}
	if event.Tool != nil {
		if name := safeRecurringText(event.Tool.Name); name != "" {
			return recurringCommand{name: name}
		}
	}
	return recurringCommand{}
}

func recurringSelectedCommandDir(line shellcmd.Line, selected *shellcmd.Command, base recurringCommandDir) recurringCommandDir {
	if selected.Dir != "" {
		return recurringJoinCommandDir(base, selected.Dir)
	}
	for i := range line.Commands {
		if &line.Commands[i] == selected {
			if relative, ok := line.RelativeDir(i); ok {
				return recurringJoinCommandDir(base, relative)
			}
			if selected.DirChanged() {
				return recurringCommandDir{unknown: true}
			}
			break
		}
	}
	return base
}

func recurringJoinCommandDir(base recurringCommandDir, directory string) recurringCommandDir {
	directory = path.Clean(strings.ReplaceAll(strings.TrimSpace(directory), `\`, "/"))
	if asymptoteobserve.IsRootedPath(directory) {
		return recurringCommandDir{path: directory}
	}
	if base.unknown {
		return recurringCommandDir{unknown: true}
	}
	if base.path != "" && base.path != "." {
		directory = path.Join(base.path, directory)
	}
	return recurringCommandDir{path: directory}
}

func recurringCommandText(event asymptoteobserve.Event) string {
	if event.Command != nil && strings.TrimSpace(event.Command.Command) != "" {
		return event.Command.Command
	}
	if event.Tool != nil {
		return event.Tool.Command
	}
	return ""
}

func recurringSelectedCommand(commands []shellcmd.Command, inScript bool) *shellcmd.Command {
	var selected *shellcmd.Command
	for i := 0; i < len(commands); {
		command := &commands[i]
		if command.Nested || command.InScript != inScript {
			i++
			continue
		}
		pipeline := command.Pipeline
		candidate := command
		for i++; i < len(commands) && commands[i].Pipeline == pipeline; i++ {
			stage := &commands[i]
			if !stage.Nested && stage.InScript == inScript && recurringInputFeeder(candidate.Name()) {
				candidate = stage
			}
		}
		name := safeRecurringText(candidate.Name())
		if name == "" || recurringPrefixCommand(name) || recurringTrivialCommand(name) {
			continue
		}
		selected = candidate
	}
	return selected
}

func recurringShellCommand(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "bash", "sh", "zsh":
		return true
	}
	return false
}

func recurringShellScript(command shellcmd.Command) string {
	args := recurringCommandArgs(command)
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			return ""
		}
		if recurringShellOptionTakesValue(arg) {
			i++
			continue
		}
		if recurringShellInlineScriptFlag(arg) {
			if i+1 < len(args) {
				return strings.Join(args[i+1:], " ")
			}
			return ""
		}
		if strings.HasPrefix(arg, "-") || strings.HasPrefix(arg, "+") {
			continue
		}
		return ""
	}
	return ""
}

func recurringShellOperand(command shellcmd.Command, event asymptoteobserve.Event, projectPath string, commandDir recurringCommandDir) (string, string) {
	args := recurringCommandArgs(command)
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "":
		case recurringShellOptionTakesValue(arg):
			i++
		case recurringShellInlineScriptFlag(arg):
			return "", ""
		case strings.HasPrefix(arg, "-") || strings.HasPrefix(arg, "+"):
		default:
			return recurringOperandIdentity(arg, event, projectPath, commandDir)
		}
	}
	return "", ""
}

func recurringShellInlineScriptFlag(arg string) bool {
	return strings.HasPrefix(arg, "-") && !strings.HasPrefix(arg, "--") && strings.Contains(arg[1:], "c")
}

func recurringShellOptionTakesValue(arg string) bool {
	switch arg {
	case "-o", "-O", "+o", "+O", "--rcfile", "--init-file":
		return true
	}
	return false
}

func recurringCommandProgram(command shellcmd.Command) string {
	program := command.ProgramIndex()
	if program < 0 || program >= len(command.Argv) {
		return ""
	}
	return recurringCommandWord(command.Argv[program])
}

func recurringCommandArgs(command shellcmd.Command) []string {
	program := command.ProgramIndex()
	if program < 0 || program+1 >= len(command.Argv) {
		return nil
	}
	args := make([]string, 0, len(command.Argv)-program-1)
	for _, word := range command.Argv[program+1:] {
		args = append(args, recurringCommandWord(word))
	}
	return args
}

func recurringCommandWord(word shellcmd.Word) string {
	// Bash removes the backslashes from an unquoted native Windows path. Keep the parser's
	// source spelling only for unmistakably rooted drive and UNC paths.
	if recurringRawWindowsPath(word.Raw) {
		return word.Raw
	}
	if word.Known {
		return word.Text
	}
	return word.Unquoted
}

func recurringRawWindowsPath(raw string) bool {
	return len(raw) >= 3 && (raw[1] == ':' && raw[2] == '\\' && (raw[0] >= 'A' && raw[0] <= 'Z' || raw[0] >= 'a' && raw[0] <= 'z') || strings.HasPrefix(raw, `\\`))
}

func recurringSubcommand(command shellcmd.Command, event asymptoteobserve.Event, projectPath string, commandDir recurringCommandDir) (string, string) {
	program := command.ProgramIndex()
	if program < 0 || program+1 >= len(command.Argv) {
		return "", ""
	}
	type recurringArgument struct {
		value      string
		unknownKey string
		keyText    string
	}
	args := make([]recurringArgument, 0, len(command.Argv)-program-1)
	for _, word := range command.Argv[program+1:] {
		value := word.Text
		if recurringRawWindowsPath(word.Raw) {
			value = word.Raw
		}
		arg := recurringArgument{value: strings.ReplaceAll(value, "\n", " "), keyText: value}
		if !word.Known {
			arg.keyText = word.Unquoted
			arg.unknownKey = recurringOperandKey(word.Unquoted, event, projectPath, commandDir)
		}
		args = append(args, arg)
	}
	var runnerVerb string
	programName := strings.ToLower(strings.TrimSpace(command.Name()))
	for i := 0; i < len(args); i++ {
		arg := args[i].value
		switch {
		case arg == "" && runnerVerb != "" && args[i].unknownKey != "":
			return runnerVerb, args[i].unknownKey
		case arg == "":
		case recurringInlineProgramFlag(programName, arg):
			if i+1 < len(args) {
				return runnerVerb, recurringLiteralOperandKey(args[i+1].keyText)
			}
			return runnerVerb, ""
		case recurringValueFlag(programName, arg):
			i++
		case recurringAttachedValueFlag(arg):
		case strings.HasPrefix(arg, "+"):
		case strings.HasPrefix(arg, "-"):
		default:
			identity, operandKey := recurringOperandIdentity(arg, event, projectPath, commandDir)
			if runnerVerb != "" {
				if identity == "" {
					return runnerVerb, operandKey
				}
				return runnerVerb + " " + identity, operandKey
			}
			if identity == "" || !recurringRunnerVerb(identity) {
				return identity, operandKey
			}
			runnerVerb = identity
		}
	}
	return runnerVerb, ""
}

func recurringOperandIdentity(arg string, event asymptoteobserve.Event, projectPath string, commandDir recurringCommandDir) (string, string) {
	display := safeRecurringText(arg)
	if display == "" {
		return "", ""
	}
	if recurringPathLike(display) {
		return "<path>", recurringOperandKey(arg, event, projectPath, commandDir)
	}
	if recurringSimpleIdentifier.MatchString(display) {
		return display, ""
	}
	return "", recurringOperandKey(arg, event, projectPath, commandDir)
}

func recurringPathLike(value string) bool {
	return strings.ContainsAny(value, `/\\.`) || strings.HasPrefix(value, "~")
}

func recurringOperandKey(arg string, event asymptoteobserve.Event, projectPath string, commandDir recurringCommandDir) string {
	normalized := recurringSanitizedOperand(arg)
	if recurringPathLike(normalized) {
		normalized = recurringNormalizedOperandPath(normalized, event, projectPath, commandDir)
	}
	return recurringHashedOperandKey(normalized)
}

func recurringLiteralOperandKey(arg string) string {
	return recurringHashedOperandKey(recurringSanitizedOperand(arg))
}

func recurringSanitizedOperand(arg string) string {
	normalized := asymptoteobserve.RedactString(arg)
	normalized = strings.ToValidUTF8(normalized, "�")
	normalized = stripRecurringANSI(normalized)
	normalized = stripHiddenText(normalized)
	normalized = asymptoteobserve.RedactString(normalized)
	return strings.TrimSpace(normalized)
}

func recurringHashedOperandKey(normalized string) string {
	sum := sha256.Sum256([]byte(normalized))
	return fmt.Sprintf("%x", sum[:6])
}

func recurringNormalizedOperandPath(operand string, event asymptoteobserve.Event, projectPath string, commandDir recurringCommandDir) string {
	cleaned := path.Clean(strings.ReplaceAll(operand, `\`, "/"))
	workingDirectory := ""
	if event.Session != nil {
		workingDirectory = strings.ReplaceAll(strings.TrimSpace(event.Session.WorkingDirectory), `\`, "/")
	}
	roots := []string{projectPath, event.Repository}
	if !asymptoteobserve.IsRootedPath(cleaned) {
		if commandDir.unknown {
			return "?unknown-dir\x00" + cleaned
		}
		directory := path.Clean(strings.ReplaceAll(strings.TrimSpace(commandDir.path), `\`, "/"))
		switch {
		case asymptoteobserve.IsRootedPath(directory):
			cleaned = path.Join(directory, cleaned)
		case directory != "" && directory != "." && asymptoteobserve.IsRootedPath(workingDirectory):
			cleaned = path.Join(workingDirectory, directory, cleaned)
		case directory != "" && directory != "." && asymptoteobserve.IsRootedPath(event.Repository):
			cleaned = path.Join(strings.ReplaceAll(event.Repository, `\`, "/"), directory, cleaned)
		case directory != "" && directory != "." && asymptoteobserve.IsRootedPath(projectPath):
			cleaned = path.Join(strings.ReplaceAll(projectPath, `\`, "/"), directory, cleaned)
		case directory != "" && directory != ".":
			cleaned = path.Join(directory, cleaned)
		case asymptoteobserve.IsRootedPath(workingDirectory):
			cleaned = path.Join(workingDirectory, cleaned)
		case asymptoteobserve.IsRootedPath(event.Repository):
			cleaned = path.Join(strings.ReplaceAll(event.Repository, `\`, "/"), cleaned)
		case asymptoteobserve.IsRootedPath(projectPath):
			cleaned = path.Join(strings.ReplaceAll(projectPath, `\`, "/"), cleaned)
		}
	}
	if asymptoteobserve.IsRootedPath(cleaned) {
		for _, base := range roots {
			base = path.Clean(strings.ReplaceAll(strings.TrimSpace(base), `\`, "/"))
			if recurringPathsEqual(cleaned, base) {
				return "."
			}
			if relative, ok := recurringRelativePath(cleaned, base); ok {
				return recurringNormalizeRelativePathCase(relative, base)
			}
		}
	}
	return recurringNormalizePathCase(cleaned)
}

func recurringPathsEqual(left, right string) bool {
	if len(right) >= 2 && right[1] == ':' {
		return strings.EqualFold(left, right)
	}
	return left == right
}

func recurringNormalizeRelativePathCase(value, base string) string {
	base = strings.TrimSpace(strings.ReplaceAll(base, `\`, "/"))
	if len(base) >= 2 && base[1] == ':' {
		return strings.ToLower(value)
	}
	return value
}

func recurringNormalizePathCase(value string) string {
	if len(value) >= 2 && value[1] == ':' {
		return strings.ToLower(value)
	}
	return value
}

func recurringValueFlag(program, arg string) bool {
	switch arg {
	case "-c", "-p":
		return !recurringInlineProgramFlag(program, arg)
	case "--prefix", "-C", "--filter", "--manifest-path", "--git-dir", "--work-tree", "--namespace", "--config-env":
		return true
	}
	return false
}

func recurringInlineProgramFlag(program, arg string) bool {
	// Keep these interpreter/inline-program pairs aligned with the canonical language table in
	// pkg/asymptoteobserve/shellcmd/scripts.go. Perl uses the same -e form as Ruby.
	switch {
	case strings.HasPrefix(program, "python"), strings.HasPrefix(program, "pypy"):
		return arg == "-c"
	case program == "node", program == "bun":
		return arg == "-e" || arg == "-p"
	case program == "ruby", program == "perl":
		return arg == "-e"
	case program == "php":
		return arg == "-r"
	case program == "deno":
		return arg == "eval"
	}
	return false
}

func recurringAttachedValueFlag(arg string) bool {
	for _, prefix := range []string{"--prefix=", "--filter=", "--manifest-path=", "--git-dir=", "--work-tree=", "--namespace=", "--config-env="} {
		if strings.HasPrefix(arg, prefix) {
			return true
		}
	}
	return false
}

func recurringRunnerVerb(arg string) bool {
	switch strings.ToLower(arg) {
	case "run", "exec", "compose", "mod", "x", "dlx", "workspace":
		return true
	}
	return false
}

func recurringPrefixCommand(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "cd", "pushd", "popd", "source", ".", "export", "env", "set":
		return true
	}
	return false
}

func recurringTrivialCommand(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "echo", "printf", "true", "false", "exit", ":", "sleep":
		return true
	}
	return false
}

func recurringInputFeeder(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "cat", "echo", "printf":
		return true
	}
	return false
}

func recurringOutput(event asymptoteobserve.Event) string {
	if event.Command != nil && strings.TrimSpace(event.Command.Output) != "" {
		return event.Command.Output
	}
	if event.GenAI != nil && event.GenAI.Tool != nil && event.GenAI.Tool.Call != nil {
		return asymptoteobserve.ToolResultPlainText(event.GenAI.Tool.Call.Result)
	}
	return ""
}

func recurringFailureLine(event asymptoteobserve.Event) string {
	// Redaction deliberately precedes every normalization step. A secret must not
	// influence a signature even transiently.
	redacted := asymptoteobserve.RedactString(recurringOutput(event))
	redacted = strings.ToValidUTF8(redacted, "�")
	redacted = stripRecurringANSI(redacted)
	redacted = strings.ReplaceAll(redacted, "\r\n", "\n")
	redacted = strings.ReplaceAll(redacted, "\r", "\n")
	redacted = stripHiddenText(redacted)
	redacted = asymptoteobserve.RedactString(redacted)
	lines := strings.Split(redacted, "\n")
	pythonTraceback := false
	for _, line := range lines {
		if strings.EqualFold(strings.TrimSpace(line), "Traceback (most recent call last):") {
			pythonTraceback = true
			break
		}
	}
	var first, matched string
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.EqualFold(line, "Traceback (most recent call last):") {
			continue
		}
		if first == "" {
			first = line
		}
		if recurringErrorLine.MatchString(line) {
			matched = line
			if !pythonTraceback {
				break
			}
		}
	}
	if matched != "" {
		first = matched
	}
	return normalizeRecurringError(first)
}

func normalizeRecurringError(line string) string {
	line = recurringRFC3339.ReplaceAllString(line, "<timestamp>")
	line = recurringClock.ReplaceAllString(line, "<timestamp>")
	line = recurringWindowsPath.ReplaceAllString(line, "<path>")
	line = recurringPOSIXPath.ReplaceAllStringFunc(line, func(value string) string {
		prefix := ""
		if len(value) > 0 && value[0] != '/' {
			prefix, value = value[:1], value[1:]
		}
		return prefix + "<path>"
	})
	line = recurringPathLine.ReplaceAllString(line, "${1}:<line>")
	line = recurringRelativePathLine.ReplaceAllString(line, "${1}:<line>")
	line = recurringLineNumber.ReplaceAllString(line, "line <n>")
	line = recurringHexID.ReplaceAllString(line, "<id>")
	line = recurringDuration.ReplaceAllString(line, "<duration>")
	return safeRecurringText(line)
}

func recurringResolution(phases []asymptoteobserve.PhaseView, failedAt int, command recurringCommand, errorLine, projectPath string) (recurringRecord, []int, bool) {
	var record recurringRecord
	var retries []int
	var resolutionIdentities []string
	pendingEdits := map[string]bool{}
	flushEdits := func() {
		if len(pendingEdits) == 0 {
			return
		}
		paths := make([]string, 0, len(pendingEdits))
		for path := range pendingEdits {
			paths = append(paths, path)
		}
		sort.Strings(paths)
		record.resolution, resolutionIdentities = appendResolutionStep(record.resolution, resolutionIdentities, "edit "+strings.Join(paths, ", "), "")
		clear(pendingEdits)
	}
	for i := failedAt + 1; i < len(phases); i++ {
		phase := phases[i]
		if recurringBookkeeping(phase.Event.Event.Action) {
			continue
		}
		identity := recurringCommandIdentityForProject(phase.Event, projectPath)
		if identity.key() == command.key() && recurringFailurePhase(phase) {
			if recurringFailureLine(phase.Event) == errorLine {
				retries = append(retries, i)
				record.addEvidence(phase)
			}
			continue
		}
		if recurringFailurePhase(phase) {
			continue
		}
		if identity.key() == command.key() && phase.Outcome == asymptoteobserve.OutcomeSucceeded {
			flushEdits()
			record.resolution, resolutionIdentities = appendResolutionStep(record.resolution, resolutionIdentities, "run "+recurringCommandDisplay(command)+" successfully", command.key())
			record.addEvidence(phase)
			record.resolutionKey = recurringResolutionKey(record.resolution, resolutionIdentities)
			return record, retries, record.resolutionKey != ""
		}
		if !recurringFinishedPhase(phase) {
			continue
		}
		if asymptoteobserve.EventWroteFile(&phase.Event) {
			for _, path := range recurringEditPaths(phase, projectPath) {
				pendingEdits[path] = true
			}
			record.addEvidence(phase)
			continue
		}
		if identity.name != "" && !recurringReadOnlyStep(phase.Event, identity.name) {
			flushEdits()
			record.resolution, resolutionIdentities = appendResolutionStep(record.resolution, resolutionIdentities, "run "+recurringCommandDisplay(identity), identity.key())
			record.addEvidence(phase)
		}
	}
	return recurringRecord{}, retries, false
}

func recurringEditPaths(phase asymptoteobserve.PhaseView, projectPath string) []string {
	reports := phase.Reports
	if len(reports) == 0 {
		reports = []asymptoteobserve.Event{phase.Event}
	}
	seen := map[string]bool{}
	for _, event := range reports {
		if !asymptoteobserve.EventWroteFile(&event) || event.File == nil {
			continue
		}
		if normalized := recurringEditPath(event, projectPath); normalized != "" {
			seen[normalized] = true
		}
	}
	paths := make([]string, 0, len(seen))
	for path := range seen {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	return paths
}

func recurringEditPath(event asymptoteobserve.Event, projectPath string) string {
	if event.File == nil {
		return ""
	}
	raw := strings.TrimSpace(event.File.Path)
	if strings.HasPrefix(raw, "file:") {
		raw = asymptoteobserve.FilePathFromURI(raw)
	}
	cleaned := path.Clean(strings.ReplaceAll(raw, `\`, "/"))
	if cleaned == "." || cleaned == "" {
		return ""
	}
	bases := []string{projectPath, event.Repository}
	workingDirectory := ""
	if event.Session != nil {
		workingDirectory = event.Session.WorkingDirectory
	}
	if !asymptoteobserve.IsRootedPath(cleaned) {
		if asymptoteobserve.IsRootedPath(workingDirectory) {
			absolute := path.Join(strings.ReplaceAll(workingDirectory, `\`, "/"), cleaned)
			for _, base := range bases {
				if rel, ok := recurringRelativePath(absolute, base); ok {
					return safeRecurringComposedText(rel)
				}
			}
			return safeRecurringComposedText(cleaned)
		}
		if asymptoteobserve.IsRootedPath(event.Repository) {
			absolute := path.Join(strings.ReplaceAll(event.Repository, `\`, "/"), cleaned)
			for _, base := range bases {
				if rel, ok := recurringRelativePath(absolute, base); ok {
					return safeRecurringComposedText(rel)
				}
			}
			return safeRecurringComposedText(cleaned)
		}
		for _, base := range bases {
			if asymptoteobserve.IsRootedPath(strings.TrimSpace(base)) {
				return safeRecurringComposedText(cleaned)
			}
		}
		return safeRecurringComposedText(path.Base(cleaned))
	}
	bases = append(bases, workingDirectory)
	for _, base := range bases {
		if rel, ok := recurringRelativePath(cleaned, base); ok {
			return safeRecurringComposedText(rel)
		}
	}
	return safeRecurringComposedText(path.Base(cleaned))
}

func recurringRelativePath(file, base string) (string, bool) {
	base = path.Clean(strings.ReplaceAll(strings.TrimSpace(base), `\`, "/"))
	if !asymptoteobserve.IsRootedPath(base) || base == "." {
		return "", false
	}
	fileCompare, baseCompare := file, base
	if len(base) >= 2 && base[1] == ':' {
		fileCompare = strings.ToLower(fileCompare)
		baseCompare = strings.ToLower(baseCompare)
	}
	if fileCompare == baseCompare {
		return "", false
	}
	prefix := strings.TrimSuffix(baseCompare, "/") + "/"
	if !strings.HasPrefix(fileCompare, prefix) {
		return "", false
	}
	return file[len(prefix):], true
}

func recurringFinishedPhase(phase asymptoteobserve.PhaseView) bool {
	return phase.Outcome != "" || phase.Event.Command != nil && phase.Event.Command.ExitCode != nil
}

func recurringReadOnlyStep(event asymptoteobserve.Event, name string) bool {
	action := strings.ToLower(strings.TrimSpace(event.Event.Action))
	if action == "file.read" {
		return true
	}
	if asymptoteobserve.EventWroteFile(&event) {
		return false
	}
	name = strings.ToLower(strings.TrimSpace(name))
	switch name {
	case "read", "grep", "glob", "cat", "head", "tail", "less", "more", "ls", "dir", "pwd", "find", "fd", "rg", "wc", "which", "where", "type", "env", "todowrite", "todoread", "websearch", "webfetch", "notebookread", "task", "taskcreate", "taskupdate", "tasklist", "taskget", "agent", "plan", "update_plan", "enterplanmode", "exitplanmode":
		return true
	case "sed":
		line := shellcmd.Read(recurringCommandText(event))
		selected := recurringSelectedCommand(line.Commands, false)
		if selected != nil && recurringShellCommand(selected.Name()) {
			selected = recurringSelectedCommand(line.Commands, true)
		}
		return selected != nil && strings.Contains("\n"+selected.ArgsText()+"\n", "\n-n\n")
	case "git":
		identity := recurringCommandIdentity(event)
		switch strings.ToLower(identity.subcommand) {
		case "branch", "rev-parse", "show", "log", "diff", "status", "remote":
			return true
		}
	}
	return false
}

func appendResolutionStep(steps, identities []string, step, identity string) ([]string, []string) {
	step = safeRecurringComposedText(step)
	if step == "" {
		return steps, identities
	}
	if len(steps) == 0 || steps[len(steps)-1] != step || identities[len(identities)-1] != identity {
		return append(steps, step), append(identities, identity)
	}
	return steps, identities
}

func recurringResolutionKey(steps, identities []string) string {
	var material strings.Builder
	for i, step := range steps {
		material.WriteString(step)
		material.WriteByte(0)
		if i < len(identities) {
			material.WriteString(identities[i])
		}
		material.WriteByte(0)
	}
	sum := sha256.Sum256([]byte(material.String()))
	return fmt.Sprintf("%x", sum[:])
}

func recurringSession(event asymptoteobserve.Event) (string, asymptoteobserve.LearningSessionRefV1, bool) {
	if event.Session == nil || strings.TrimSpace(event.Session.ID) == "" {
		return "", asymptoteobserve.LearningSessionRefV1{}, false
	}
	harness := asymptoteobserve.HarnessFamily(asymptoteobserve.EventHarness(&event))
	id := strings.TrimSpace(event.Session.ID)
	ref := asymptoteobserve.LearningSessionRefV1{Harness: harness, ID: id}
	return harness + "\x00" + id, ref, true
}

func (r *recurringRecord) addEvidence(phase asymptoteobserve.PhaseView) {
	if r.evidence == nil {
		r.evidence = map[string][]string{}
	}
	reports := phase.Reports
	if len(reports) == 0 {
		reports = []asymptoteobserve.Event{phase.Event}
	}
	for _, report := range reports {
		traceID := evidenceTraceID(report)
		if _, ok := r.evidence[traceID]; !ok {
			r.evidence[traceID] = nil
		}
		r.evidence[traceID] = appendUniqueStrings(r.evidence[traceID], strings.TrimSpace(report.Event.ID))
	}
}

func recurringBookkeeping(action string) bool {
	switch strings.ToLower(strings.TrimSpace(action)) {
	case "session.shared", "session.share_requested", "session.commit_linked":
		return true
	}
	return false
}

func (g *recurringGroup) candidate(project asymptoteobserve.LearningProjectV1, sessionCount, days int) asymptoteobserve.LearningCandidateV1 {
	sort.SliceStable(g.records, func(i, j int) bool {
		if g.records[i].sessionKey != g.records[j].sessionKey {
			return g.records[i].sessionKey < g.records[j].sessionKey
		}
		if g.records[i].day != g.records[j].day {
			return g.records[i].day < g.records[j].day
		}
		return recurringEvidenceKey(g.records[i]) < recurringEvidenceKey(g.records[j])
	})
	sessions := make([]asymptoteobserve.LearningSessionRefV1, 0, sessionCount)
	sessionSeen := map[string]bool{}
	evidenceIDs := map[string][]string{}
	for _, record := range g.records {
		if !sessionSeen[record.sessionKey] {
			sessionSeen[record.sessionKey] = true
			sessions = append(sessions, record.session)
		}
		for traceID, eventIDs := range record.evidence {
			evidenceIDs[traceID] = appendUniqueStrings(evidenceIDs[traceID], eventIDs...)
		}
	}
	traceIDs := make([]string, 0, len(evidenceIDs))
	for traceID := range evidenceIDs {
		traceIDs = append(traceIDs, traceID)
	}
	sort.Strings(traceIDs)
	evidence := make([]asymptoteobserve.LearningEvidenceV1, 0, len(traceIDs))
	for _, traceID := range traceIDs {
		eventIDs := evidenceIDs[traceID]
		sort.Strings(eventIDs)
		evidence = append(evidence, asymptoteobserve.LearningEvidenceV1{
			TraceID:  traceID,
			EventIDs: eventIDs,
			Summary:  fmt.Sprintf("Recurring %s failure and observed resolution", g.command),
			Redacted: true,
		})
	}
	resolution := recurringDisplayResolution(g.records[0].resolution)
	title := safeRecurringText(fmt.Sprintf("Recurring %s failure: %s", g.command, g.errorLine))
	body := safeRecurringComposedText(fmt.Sprintf("The %s command was resolved %s across %s on %s after the recurring error %q. Each session used the same observed resolution: %s. Review the linked evidence before approving this lesson.", g.command, countNoun(len(g.records), "time", "times"), countNoun(sessionCount, "session", "sessions"), countNoun(days, "day", "days"), g.errorLine, resolution))
	applicability := safeRecurringText(fmt.Sprintf("When the %s command fails with %s in this project", g.command, g.errorLine))
	candidate := asymptoteobserve.LearningCandidateV1{
		SchemaVersion:   asymptoteobserve.LearningSchemaVersion,
		State:           asymptoteobserve.LearningCandidateStateCandidate,
		Kind:            asymptoteobserve.LearningMemoryKindDebuggingPattern,
		Title:           title,
		Body:            body,
		Applicability:   applicability,
		Tags:            []string{"beacon", "debugging_pattern", "recurring_failure"},
		Project:         project,
		Source:          RecurringFailureSource,
		Signature:       g.signature,
		Sessions:        sessions,
		OccurrenceCount: len(g.records),
		SessionCount:    sessionCount,
		DistinctDays:    days,
		Evidence:        evidence,
	}
	candidate.ID = idFor("candidate", project.ID, "from-failures", g.matchKey)
	return candidate
}

func recurringDisplayResolution(steps []string) string {
	displaySteps := make([]string, 0, len(steps))
	for _, step := range steps {
		if step = safeRecurringText(step); step != "" {
			displaySteps = append(displaySteps, step)
		}
	}
	resolution := safeRecurringComposedText(strings.Join(displaySteps, ", then "))
	if utf8.RuneCountInString(resolution) <= recurringResolutionLimit {
		return resolution
	}
	runes := []rune(resolution)
	return string(runes[:recurringResolutionLimit-1]) + "…"
}

func recurringEvidenceKey(record recurringRecord) string {
	traceIDs := make([]string, 0, len(record.evidence))
	for traceID := range record.evidence {
		traceIDs = append(traceIDs, traceID)
	}
	sort.Strings(traceIDs)
	var parts []string
	for _, traceID := range traceIDs {
		eventIDs := append([]string(nil), record.evidence[traceID]...)
		sort.Strings(eventIDs)
		parts = append(parts, traceID, strings.Join(eventIDs, "\x00"))
	}
	return strings.Join(parts, "\x00")
}

func appendUniqueStrings(values []string, additions ...string) []string {
	seen := make(map[string]bool, len(values)+len(additions))
	for _, value := range values {
		seen[value] = true
	}
	for _, value := range additions {
		if value != "" && !seen[value] {
			seen[value] = true
			values = append(values, value)
		}
	}
	return values
}

func safeRecurringText(value string) string {
	value = safeRecurringComposedText(value)
	if utf8.RuneCountInString(value) <= recurringTextLimit {
		return value
	}
	runes := []rune(value)
	return string(runes[:recurringTextLimit-1]) + "…"
}

func safeRecurringComposedText(value string) string {
	value = asymptoteobserve.RedactString(value)
	value = strings.ToValidUTF8(value, "�")
	value = stripRecurringANSI(value)
	value = stripHiddenText(value)
	value = asymptoteobserve.RedactString(value)
	value = strings.TrimSpace(value)
	value = strings.Join(strings.Fields(value), " ")
	return value
}

func stripRecurringANSI(value string) string {
	value = recurringANSIOSC.ReplaceAllString(value, "")
	return recurringANSICSI.ReplaceAllString(value, "")
}
