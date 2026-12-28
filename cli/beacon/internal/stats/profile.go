package stats

import (
	"fmt"
	"io"
	"math"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/gitlink"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/shellcmd"
)

const (
	ProfileSchemaVersion = "beacon.memory.profile/v1"
	defaultProfileLimit  = 10
	unsafeProfileTarget  = "\x00"
)

var profileCategoryOrder = map[string]int{"build": 0, "test": 1, "lint": 2, "run": 3}

var profileReadCommandLine = shellcmd.Read
var profilePathIsAbs = filepath.IsAbs
var profileRuntimeGOOS = runtime.GOOS

type ProfileOptions struct {
	Repository string
	Since      time.Time
	Limit      int
}

type ProfileReport struct {
	SchemaVersion  string           `json:"schema_version"`
	Project        string           `json:"project"`
	Since          *time.Time       `json:"since,omitempty"`
	Commands       []ProfileCommand `json:"commands"`
	UsuallyFailing []ProfileFailure `json:"usually_failing"`
	Files          []ChangedPath    `json:"files"`
	Directories    []ChangedPath    `json:"directories"`
}

type ProfileCommand struct {
	Category     string  `json:"category"`
	Command      string  `json:"command"`
	Successes    int     `json:"successes"`
	Failures     int     `json:"failures"`
	Unknown      int     `json:"unknown"`
	SuccessRate  float64 `json:"success_rate"`
	Observations int     `json:"observations"`
}

type ProfileFailure struct {
	Category     string  `json:"category"`
	Command      string  `json:"command"`
	Successes    int     `json:"successes"`
	Failures     int     `json:"failures"`
	Unknown      int     `json:"unknown"`
	FailureRate  float64 `json:"failure_rate"`
	Observations int     `json:"observations"`
	Variant      string  `json:"succeeding_variant,omitempty"`
}

type ChangedPath struct {
	Path    string `json:"path"`
	Changes int    `json:"changes"`
}

type profileCommandKey struct {
	category string
	command  string
	family   string
}

type profileCommandCount struct {
	profileCommandKey
	successes int
	failures  int
	unknown   int
}

type parsedProfileCommand struct {
	profileCommandKey
	attributable bool
}

type profileOutcome uint8

const (
	profileUnknown profileOutcome = iota
	profileSuccess
	profileFailure
)

// Profile derives one project's command and file profile from runtime-log events. It projects
// capture-path repeats before counting and never retains prompt text, command output, or diffs.
func Profile(events []schema.Event, opts ProfileOptions) ProfileReport {
	limit := opts.Limit
	if limit <= 0 {
		limit = defaultProfileLimit
	}
	repository := filepath.Clean(opts.Repository)
	report := ProfileReport{
		SchemaVersion: ProfileSchemaVersion,
		Project:       safeProfileText(repository),
		Commands:      []ProfileCommand{}, UsuallyFailing: []ProfileFailure{},
		Files: []ChangedPath{}, Directories: []ChangedPath{},
	}
	if !opts.Since.IsZero() {
		since := opts.Since
		report.Since = &since
	}

	projectEvents := profileProjectEvents(events, repository)
	matcher := newRepositoryMatcher(repository, profileRuntimeGOOS, filepath.EvalSymlinks)
	counts := map[profileCommandKey]*profileCommandCount{}
	files := map[string]int{}
	fileSpellings := map[string]string{}
	directories := map[string]int{}
	directorySpellings := map[string]string{}
	for _, action := range asymptoteobserve.Project(projectEvents) {
		if !profileActionSince(action, opts.Since) {
			continue
		}
		event := asymptoteobserve.SanitizeEvent(action.Event, asymptoteobserve.DefaultMaxEventBytes)
		if action.Outcome != asymptoteobserve.OutcomeFailed {
			written := map[string]bool{}
			for _, report := range action.Reports {
				report = asymptoteobserve.SanitizeEvent(report, asymptoteobserve.DefaultMaxEventBytes)
				if !asymptoteobserve.EventWroteFile(&report) || report.File == nil {
					continue
				}
				if file, ok := profileRelativePath(report.File.Path, report.Session, matcher); ok && !written[profilePathKey(file, matcher.foldCase)] {
					fileKey := profilePathKey(file, matcher.foldCase)
					written[fileKey] = true
					if _, seen := fileSpellings[fileKey]; !seen {
						fileSpellings[fileKey] = file
					}
					files[fileKey]++
					if directory := path.Dir(file); directory != "." {
						directoryKey := profilePathKey(directory, matcher.foldCase)
						if _, seen := directorySpellings[directoryKey]; !seen {
							directorySpellings[directoryKey] = directory
						}
						directories[directoryKey]++
					}
				}
			}
		}
		if event.Command == nil || strings.TrimSpace(event.Command.Command) == "" {
			continue
		}
		if action.Kind != asymptoteobserve.ActionKindToolCall {
			// Unkeyed calls can still carry a command. Approval and policy records also
			// carry the command they decided on, even without a call ID.
			if action.Kind != "" || event.Approval != nil || event.Policy != nil ||
				asymptoteobserve.EventKind(event) == asymptoteobserve.EventKindApproval ||
				asymptoteobserve.InferEventCategory(event.Event.Action) == "approval" {
				continue
			}
		}
		workingDirectory, ok := profileWorkingDirectory(event.Session, matcher)
		if !ok {
			continue
		}
		line := event.Command.Command
		outcome, exitCode := profileCommandOutcome(action)
		parsed := parseProfileCommands(line, exitCode, workingDirectory, matcher)
		if len(parsed) == 0 {
			continue
		}
		for _, command := range parsed {
			count := counts[command.profileCommandKey]
			if count == nil {
				count = &profileCommandCount{profileCommandKey: command.profileCommandKey}
				counts[command.profileCommandKey] = count
			}
			switch {
			case !command.attributable || outcome == profileUnknown:
				count.unknown++
			case outcome == profileSuccess:
				count.successes++
			case outcome == profileFailure:
				count.failures++
			}
		}
	}

	successful := make(map[string][]*profileCommandCount)
	var failures []*profileCommandCount
	for _, count := range counts {
		known := count.successes + count.failures
		if known == 0 {
			continue
		}
		switch {
		case count.successes > count.failures:
			report.Commands = append(report.Commands, ProfileCommand{
				Category: count.category, Command: count.command,
				Successes: count.successes, Failures: count.failures, Unknown: count.unknown,
				SuccessRate: float64(count.successes) / float64(known), Observations: known + count.unknown,
			})
			successful[count.family] = append(successful[count.family], count)
		case count.failures > count.successes:
			failures = append(failures, count)
		}
	}
	sortProfileCommands(report.Commands)
	for _, count := range failures {
		known := count.successes + count.failures
		report.UsuallyFailing = append(report.UsuallyFailing, ProfileFailure{
			Category: count.category, Command: count.command,
			Successes: count.successes, Failures: count.failures, Unknown: count.unknown,
			FailureRate: float64(count.failures) / float64(known), Observations: known + count.unknown,
			Variant: succeedingProfileVariant(count, successful[count.family]),
		})
	}
	sortProfileFailures(report.UsuallyFailing)
	report.Commands = limitProfileByCategory(report.Commands, limit, func(command ProfileCommand) string { return command.Category })
	report.UsuallyFailing = limitProfileByCategory(report.UsuallyFailing, limit, func(failure ProfileFailure) string { return failure.Category })
	report.Files = topChangedPaths(files, fileSpellings, limit)
	report.Directories = topChangedPaths(directories, directorySpellings, limit)
	return report
}

func profileProjectEvents(events []schema.Event, repository string) []schema.Event {
	matcher := newRepositoryMatcher(repository, profileRuntimeGOOS, filepath.EvalSymlinks)
	matchedSessions := map[sessionKey]struct{}{}
	for _, event := range events {
		if key, ok := compareSessionKey(event); ok && eventMatchesRepository(event, matcher) {
			matchedSessions[key] = struct{}{}
		}
	}
	project := make([]schema.Event, 0, len(events))
	for _, event := range events {
		if key, ok := compareSessionKey(event); ok {
			if _, matched := matchedSessions[key]; matched {
				project = append(project, event)
			}
			continue
		}
		if eventMatchesRepository(event, matcher) {
			project = append(project, event)
		}
	}
	return project
}

func profileActionSince(action asymptoteobserve.ActionView, since time.Time) bool {
	if since.IsZero() {
		return true
	}
	at, err := asymptoteobserve.ParseTimestamp(action.Event.Timestamp)
	return err == nil && !at.Before(since)
}

func profileCommandOutcome(action asymptoteobserve.ActionView) (profileOutcome, *int) {
	claude := asymptoteobserve.EventHarness(&action.Event) == asymptoteobserve.HarnessClaudeCode
	bash := claude && profileClaudeBash(action.Reports)
	var zeroExit, nonzeroExit *int
	completed := false
	for _, report := range action.Reports {
		if claude && profileClaudeIncomplete(report) {
			return profileUnknown, nil
		}
		if report.Command == nil {
			continue
		}
		exit := report.Command.ExitCode
		if bash {
			completed = completed || profileClaudeBashCompleted(report)
			if exit == nil && report.Harness.CollectionMethod == schema.CollectionMethodPoll && report.Event.Action == "tool.failed" {
				exit = profileClaudePollExit(report.Command.Output)
			}
		}
		switch {
		case exit == nil:
		case *exit == 0:
			zeroExit = exit
		default:
			nonzeroExit = exit
		}
	}
	switch {
	case action.Outcome == asymptoteobserve.OutcomeFailed && nonzeroExit != nil:
		return profileFailure, nonzeroExit
	case action.Outcome == asymptoteobserve.OutcomeSucceeded && nonzeroExit == nil:
		if zeroExit != nil {
			return profileSuccess, zeroExit
		}
		if completed {
			// A completed Bash result has no exit code on success. Use zero
			// for attribution only so the shell rules still apply.
			return profileSuccess, new(0)
		}
	}
	return profileUnknown, nil
}

// Require a Bash name somewhere in the call's reports and agreement among
// every report that names the tool.
func profileClaudeBash(reports []schema.Event) bool {
	named := false
	for _, report := range reports {
		var tool, genAITool string
		if report.Tool != nil {
			tool = report.Tool.Name
		}
		if report.GenAI != nil && report.GenAI.Tool != nil {
			genAITool = report.GenAI.Tool.Name
		}
		for _, name := range []string{tool, genAITool} {
			name = strings.TrimSpace(name)
			if name == "" {
				continue
			}
			if !strings.EqualFold(name, "Bash") {
				return false
			}
			named = true
		}
	}
	return named
}

var profileClaudeExitLine = regexp.MustCompile(`^Exit code (-?\d+)$`)

// Session sync keeps Bash's error header in the output. Match it the same way
// the Claude Bash hook does, before considering any subsequent output.
func profileClaudePollExit(output string) *int {
	first, _, _ := strings.Cut(output, "\n")
	match := profileClaudeExitLine.FindStringSubmatch(strings.TrimSpace(first))
	if match == nil {
		return nil
	}
	code, err := strconv.Atoi(match[1])
	if err != nil {
		return nil
	}
	return &code
}

func profileClaudeBashCompleted(report schema.Event) bool {
	if report.Event.Action != "command.executed" {
		return false
	}
	// Fitting a line or stripping it to metadata can erase Bash's raw
	// background and interruption markers.
	if report.Truncated || (report.Content != nil && report.Content.Retention == schema.ContentRetentionMetadata) {
		return false
	}
	switch report.Harness.CollectionMethod {
	case schema.CollectionMethodHook:
		return true
	case schema.CollectionMethodPoll:
		// A normal sync result retains the call arguments even when Bash is
		// silent. Metadata-only strips both arguments and output, and sync
		// may carry no content marker.
		return report.Command.Output != "" ||
			(report.GenAI != nil && report.GenAI.Tool != nil && report.GenAI.Tool.Call != nil &&
				report.GenAI.Tool.Call.Arguments != nil)
	default:
		// OTLP can report command.executed even when success is absent.
		return false
	}
}

func profileClaudeIncomplete(report schema.Event) bool {
	if report.Raw["claude_interrupted"] == true || report.Raw["claude_background"] == true {
		return true
	}
	// Older sync and OTLP reports can still carry the original launch flag.
	if report.GenAI != nil && report.GenAI.Tool != nil && report.GenAI.Tool.Call != nil {
		args, _ := asymptoteobserve.DecodeToolArguments(report.GenAI.Tool.Call.Arguments).(map[string]interface{})
		if args["run_in_background"] == true {
			return true
		}
	}
	attrs, _ := report.Raw["attributes"].(map[string]interface{})
	for _, key := range []string{"tool_input", "tool_parameters"} {
		args, _ := asymptoteobserve.DecodeToolArguments(attrs[key]).(map[string]interface{})
		if args["run_in_background"] == true {
			return true
		}
	}
	return false
}

func parseProfileCommands(line string, exitCode *int, workingDirectory string, matcher *repositoryMatcher) (out []parsedProfileCommand) {
	defer func() {
		if recover() != nil {
			out = nil
		}
	}()
	judged, attributableOffset, allAttributable := gitlink.CommandOutcomeAttribution(line, exitCode)
	if judged != line && !profileRepresentedShellOuter(line) {
		return nil
	}
	parsed := profileReadCommandLine(judged)
	if parsed.Incomplete {
		return nil
	}
	seen := map[profileCommandKey]bool{}
	environmentChanged := false
	for i, command := range parsed.Commands {
		if command.Nested || command.InScript {
			continue
		}
		if environmentChanged {
			continue
		}
		if profileChangesEnvironment(command) {
			environmentChanged = true
			continue
		}
		directory, ok := profileCommandDirectory(parsed, i, workingDirectory, matcher)
		if !ok {
			continue
		}
		words := profileWords(command)
		if len(words) == 0 {
			continue
		}
		if profileHasUnsupportedFlag(words) {
			continue
		}
		words = profileResolveAbsoluteWords(words, directory, matcher)
		if len(words) == 0 {
			continue
		}
		category, verb, target := classifyProfileCommand(words, gitlink.IsParsedTestCommand(command, nil), directory, matcher.foldCase)
		if category == "" || target == unsafeProfileTarget {
			continue
		}
		if verb == "run" && oneOfProfile(strings.ToLower(words[0]), "npm", "pnpm", "yarn", "bun") && target == "" {
			continue
		}
		identity := profileCommandIdentity(words[0], verb, target, directory)
		if identity == "" {
			continue
		}
		key := profileCommandKey{category: category, command: identity, family: category + "\x00" + strings.ToLower(words[0]) + "\x00" + strings.ToLower(verb) + "\x00" + directory}
		if seen[key] {
			continue
		}
		seen[key] = true
		attributable := allAttributable || attributableOffset >= 0 && command.Offset == attributableOffset
		out = append(out, parsedProfileCommand{profileCommandKey: key, attributable: attributable})
	}
	return out
}

func profileRepresentedShellOuter(line string) bool {
	parsed := profileReadCommandLine(line)
	if parsed.Incomplete {
		return false
	}
	for _, command := range parsed.Commands {
		if command.Nested || command.InScript {
			continue
		}
		return len(command.Env) == 0 && command.ProgramIndex() == 0
	}
	return false
}

func profileChangesEnvironment(command shellcmd.Command) bool {
	start := command.ProgramIndex()
	if start < 0 {
		return len(command.Env) > 0
	}
	return start == 0 && oneOfProfile(command.Name(), "export", "source", ".", "unset", "set")
}

func profileCommandDirectory(line shellcmd.Line, index int, workingDirectory string, matcher *repositoryMatcher) (string, bool) {
	command := line.Commands[index]
	if relative, ok := line.RelativeDir(index); ok {
		return cleanProfileDirectory(path.Join(workingDirectory, relative))
	}
	if command.Dir != "" {
		return profileRelativeDirectory(command.Dir, matcher)
	}
	if command.DirChanged() {
		return "", false
	}
	return workingDirectory, true
}

func cleanProfileDirectory(value string) (string, bool) {
	value = path.Clean(value)
	if value == "." {
		return "", true
	}
	if value == ".." || strings.HasPrefix(value, "../") || path.IsAbs(value) {
		return "", false
	}
	value = safeProfileTarget(value)
	return value, value != ""
}

func profileWords(command shellcmd.Command) []string {
	start := command.ProgramIndex()
	name := command.Name()
	if start < 0 || start >= len(command.Argv) || name == "" {
		return nil
	}
	// Environment assignments and wrappers can change command behavior but are not represented
	// in a profile identity. Skip them instead of folding their result into the bare command.
	if len(command.Env) > 0 {
		return nil
	}
	// Keep the one wrapper spelling that the profile represents explicitly. Requiring exactly
	// two prefix words excludes an outer wrapper such as sudo bundle exec rspec.
	if start == 2 && strings.EqualFold(name, "rspec") && command.Argv[0].Known && command.Argv[1].Known &&
		strings.EqualFold(filepath.Base(command.Argv[0].Text), "bundle") && strings.EqualFold(command.Argv[1].Text, "exec") {
		words := []string{"bundle", "exec", "rspec"}
		for _, word := range command.Argv[start+1:] {
			if !word.Known {
				return nil
			}
			words = append(words, word.Text)
		}
		return words
	}
	if start > 0 {
		return nil
	}
	// Name is the parser's normalized base program after wrappers. It avoids exposing an
	// executable's absolute path and makes /usr/bin/go and go one command family.
	words := make([]string, 0, len(command.Argv)-start)
	words = append(words, name)
	for _, word := range command.Argv[start+1:] {
		if !word.Known {
			return nil
		}
		value := word.Text
		if looksLikeRawWindowsPath(word.Raw) {
			value = strings.Trim(word.Raw, `"'`)
		}
		words = append(words, value)
	}
	return words
}

func profileResolveAbsoluteWords(words []string, directory string, matcher *repositoryMatcher) []string {
	resolved := append([]string(nil), words...)
	base := directory
	if base == "" {
		base = "."
	}
	for i := 1; i < len(resolved); i++ {
		native := filepath.FromSlash(resolved[i])
		if profilePathIsAbs(native) {
			repositoryPath, ok := profileRepositoryRelative(native, "", matcher)
			if !ok {
				return nil
			}
			relative, err := filepath.Rel(filepath.FromSlash(base), filepath.FromSlash(repositoryPath))
			if err != nil {
				return nil
			}
			relative = filepath.ToSlash(relative)
			if relative != "." && relative != ".." && !strings.HasPrefix(relative, "../") {
				relative = "./" + relative
			}
			resolved[i] = relative
			continue
		}
		if strings.HasPrefix(native, "/") || strings.HasPrefix(native, `\`) {
			return nil
		}
	}
	return resolved
}

func looksLikeRawWindowsPath(value string) bool {
	value = strings.Trim(value, `"'`)
	return strings.HasPrefix(value, `\\`) || len(value) >= 3 && value[1] == ':' && (value[2] == '\\' || value[2] == '/')
}

func profileHasUnsupportedFlag(words []string) bool {
	name := strings.ToLower(words[0])
	if name == "go" {
		return false
	}
	for i, word := range words[1:] {
		if !strings.HasPrefix(word, "-") || word == "-" {
			continue
		}
		structural := i == 0 && (oneOfProfile(name, "python", "python3", "py") && word == "-m" ||
			name == "cmake" && word == "--build" ||
			oneOfProfile(name, "ruff", "prettier", "black") && word == "--check")
		if !structural {
			return true
		}
	}
	return false
}

func classifyProfileCommand(words []string, testCommand bool, directory string, foldCase bool) (category, verb, target string) {
	name := strings.ToLower(words[0])
	args := words[1:]
	arg := func(index int) string {
		if index < 0 || index >= len(args) {
			return ""
		}
		return args[index]
	}
	lower := func(index int) string { return strings.ToLower(arg(index)) }
	runner := name == "npm" || name == "pnpm" || name == "yarn" || name == "bun"

	switch {
	case name == "go" && lower(0) == "build":
		return "build", "build", profileGoTarget(args[1:], directory, foldCase)
	case name == "go" && lower(0) == "install":
		return "build", "install", profileGoTarget(args[1:], directory, foldCase)
	case runner && lower(0) == "run" && profileTargetKind(lower(1)) == "build":
		return "build", "run", profileRunnerTarget(args, 1)
	case name == "cargo" && lower(0) == "build":
		return "build", "build", profilePathTarget(args[1:], directory, foldCase)
	case (name == "make" || name == "gmake") && profileTargetKind(lower(0)) == "build":
		return "build", "", profileMakeTarget(args)
	case (name == "mvn" || name == "mvnw") && oneOfProfile(lower(0), "compile", "package", "install"):
		return "build", lower(0), profileNoTarget(args, 1)
	case (name == "gradle" || name == "gradlew") && oneOfProfile(lower(0), "build", "assemble"):
		return "build", lower(0), profileNoTarget(args, 1)
	case name == "dotnet" && lower(0) == "build":
		return "build", "build", profilePathTarget(args[1:], directory, foldCase)
	case name == "cmake" && lower(0) == "--build":
		return "build", "--build", profileRunnerPathTarget(args, 1, directory, foldCase)
	}

	switch {
	case name == "go" && lower(0) == "vet":
		return "lint", "vet", profileGoTarget(args[1:], directory, foldCase)
	case runner && lower(0) == "run" && profileTargetKind(lower(1)) == "lint":
		return "lint", "run", profileRunnerTarget(args, 1)
	case name == "cargo" && oneOfProfile(lower(0), "clippy", "check"):
		return "lint", lower(0), profilePathTarget(args[1:], directory, foldCase)
	case (name == "make" || name == "gmake") && profileTargetKind(lower(0)) == "lint":
		return "lint", "", profileMakeTarget(args)
	case oneOfProfile(name, "golangci-lint", "eslint", "stylelint", "shellcheck", "staticcheck", "flake8", "pylint", "mypy"):
		verb := ""
		start := 0
		if oneOfProfile(lower(0), "run", "check") {
			verb, start = lower(0), 1
		}
		return "lint", verb, profilePathTarget(args[start:], directory, foldCase)
	case oneOfProfile(name, "ruff", "prettier", "black") && oneOfProfile(lower(0), "check", "--check"):
		return "lint", lower(0), profilePathTarget(args[1:], directory, foldCase)
	}
	if runner && lower(0) == "run" && profileTargetKind(lower(1)) == "test" {
		return "test", "run", profileRunnerTarget(args, 1)
	}

	if testCommand || name == "bundle" && len(args) >= 2 && strings.EqualFold(args[0], "exec") && strings.EqualFold(args[1], "rspec") {
		verb := ""
		if len(args) > 0 {
			verb = args[0]
		}
		targetStart := 1
		if runner && strings.EqualFold(verb, "run") && len(args) > 1 {
			targetStart = 2
			return "test", verb, profileRunnerTarget(args, 1)
		}
		if oneOfProfile(name, "pytest", "phpunit", "rspec") {
			verb, targetStart = "", 0
		}
		if oneOfProfile(name, "python", "python3", "py") && len(args) >= 2 && args[0] == "-m" {
			verb, targetStart = "-m "+args[1], 2
		}
		if name == "bundle" && len(args) >= 2 && strings.EqualFold(args[0], "exec") && strings.EqualFold(args[1], "rspec") {
			verb, targetStart = "exec rspec", 2
		}
		if name == "go" {
			return "test", verb, profileGoTarget(args[targetStart:], directory, foldCase)
		}
		return "test", verb, profilePathTarget(args[targetStart:], directory, foldCase)
	}

	switch {
	case name == "go" && lower(0) == "run":
		return "run", "run", profileGoTarget(args[1:], directory, foldCase)
	case runner && oneOfProfile(lower(0), "start", "dev", "serve"):
		return "run", lower(0), profileNoTarget(args, 1)
	case runner && lower(0) == "run" && len(args) >= 2:
		return "run", "run", profileRunnerTarget(args, 1)
	case name == "cargo" && lower(0) == "run":
		return "run", "run", profilePathTarget(args[1:], directory, foldCase)
	case oneOfProfile(name, "python", "python3", "py", "node", "deno") && len(args) > 0 && !strings.HasPrefix(arg(0), "-"):
		return "run", "", profileRunnerPathTarget(args, 0, directory, foldCase)
	case (name == "make" || name == "gmake") && oneOfProfile(lower(0), "run", "start", "dev", "serve"):
		return "run", "", profileMakeTarget(args)
	case name == "docker" && lower(0) == "compose" && lower(1) == "up":
		return "run", "compose up", profileNoTarget(args, 2)
	}
	return "", "", ""
}

func profileGoTarget(args []string, directory string, foldCase bool) string {
	target := ""
	for i := 0; i < len(args); i++ {
		candidate := args[i]
		if candidate == "--" {
			if i != len(args)-1 {
				return unsafeProfileTarget
			}
			continue
		}
		if strings.HasPrefix(candidate, "-") {
			flag, hasValue := profileFlag(candidate)
			switch flag {
			case "-v", "-json", "-race":
			case "-count", "-timeout":
				if !hasValue {
					if i+1 >= len(args) {
						return unsafeProfileTarget
					}
					i++
				}
			default:
				return unsafeProfileTarget
			}
			continue
		}
		candidate = profileRepositoryCommandTarget(candidate, directory, foldCase)
		if candidate == unsafeProfileTarget {
			return unsafeProfileTarget
		}
		if target != "" {
			return unsafeProfileTarget
		}
		target = candidate
	}
	return target
}

func profileFlag(candidate string) (name string, hasValue bool) {
	name, _, hasValue = strings.Cut(strings.ToLower(candidate), "=")
	if strings.HasPrefix(name, "--") {
		name = "-" + strings.TrimPrefix(name, "--")
	}
	return name, hasValue
}

func profileRunnerTarget(args []string, index int) string {
	if index < 0 || index >= len(args) || len(args) != index+1 {
		return unsafeProfileTarget
	}
	target := safeProfileTarget(args[index])
	if target == "" {
		return unsafeProfileTarget
	}
	return target
}

func profileMakeTarget(args []string) string {
	target := profileRunnerTarget(args, 0)
	if target == unsafeProfileTarget || strings.HasPrefix(target, ".") || strings.Contains(target, "/") {
		return unsafeProfileTarget
	}
	return target
}

func profileRunnerPathTarget(args []string, index int, directory string, foldCase bool) string {
	target := profileRunnerTarget(args, index)
	if target == unsafeProfileTarget {
		return unsafeProfileTarget
	}
	return profileRepositoryCommandTarget(target, directory, foldCase)
}

func profileNoTarget(args []string, consumed int) string {
	if len(args) != consumed {
		return unsafeProfileTarget
	}
	return ""
}

func profileTargetKind(target string) string {
	base := strings.SplitN(target, ":", 2)[0]
	switch {
	case strings.Contains(base, "build") || oneOfProfile(base, "compile", "package", "assemble", "all"):
		return "build"
	case strings.Contains(base, "lint") || oneOfProfile(base, "check", "format", "fmt", "vet", "clippy"):
		return "lint"
	case strings.Contains(base, "test") || oneOfProfile(base, "spec", "ci"):
		return "test"
	}
	return ""
}

func profilePathTarget(args []string, directory string, foldCase bool) string {
	target := ""
	for _, candidate := range args {
		if strings.HasPrefix(candidate, "-") {
			return unsafeProfileTarget
		}
		if candidate != "." && candidate != ".." && !strings.ContainsAny(candidate, `/\\`) &&
			!strings.HasSuffix(candidate, ".go") && !strings.HasSuffix(candidate, ".py") &&
			!strings.HasSuffix(candidate, ".js") && !strings.HasSuffix(candidate, ".ts") {
			return unsafeProfileTarget
		}
		candidate = profileRepositoryCommandTarget(candidate, directory, foldCase)
		if candidate == unsafeProfileTarget || target != "" {
			return unsafeProfileTarget
		}
		target = candidate
	}
	return target
}

func profileRepositoryCommandTarget(candidate, directory string, foldCase bool) string {
	candidate = safeProfileTarget(candidate)
	if candidate == "" || profileRepositoryPathRooted(candidate) {
		return unsafeProfileTarget
	}
	repositoryPath := path.Clean(path.Join(directory, candidate))
	if repositoryPath == ".." || strings.HasPrefix(repositoryPath, "../") {
		return unsafeProfileTarget
	}
	if _, ok := profileUsableRepositoryRelative(repositoryPath, foldCase); !ok {
		return unsafeProfileTarget
	}
	return candidate
}

func safeProfileTarget(value string) string {
	if profileHasHiddenText(value) {
		return ""
	}
	value = safeProfileText(value)
	value = strings.ReplaceAll(value, `\`, "/")
	if value == "" || len(value) > 160 || strings.ContainsAny(value, "=\"'` ") || strings.Contains(value, "://") || looksSecretProfileValue(value) {
		return ""
	}
	for _, r := range value {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || strings.ContainsRune("._:@/+\\-~", r) {
			continue
		}
		return ""
	}
	return value
}

func profileHasHiddenText(value string) bool {
	if !utf8.ValidString(value) {
		return true
	}
	for _, r := range value {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r) || unicode.Is(unicode.Other_Default_Ignorable_Code_Point, r) {
			return true
		}
	}
	return false
}

func looksSecretProfileValue(value string) bool {
	value = strings.ToLower(value)
	for _, marker := range []string{"token", "secret", "password", "passwd", "api_key", "apikey", "credential", "private_key", "authorization"} {
		if strings.Contains(value, marker) {
			return true
		}
	}
	return false
}

func profileCommandIdentity(program, verb, target, directory string) string {
	parts := []string{safeProfileText(filepath.Base(program))}
	if verb != "" {
		parts = append(parts, safeProfileText(verb))
	}
	if target != "" {
		parts = append(parts, target)
	}
	for _, part := range parts {
		if part == "" {
			return ""
		}
	}
	identity := strings.Join(parts, " ")
	if directory != "" {
		identity = "(in " + directory + ") " + identity
	}
	return identity
}

func oneOfProfile(value string, choices ...string) bool {
	for _, choice := range choices {
		if strings.EqualFold(value, choice) {
			return true
		}
	}
	return false
}

func profileWorkingDirectory(session *schema.SessionInfo, matcher *repositoryMatcher) (string, bool) {
	if session == nil || strings.TrimSpace(session.WorkingDirectory) == "" {
		return "", true
	}
	return profileRelativeDirectory(session.WorkingDirectory, matcher)
}

func profileRelativeDirectory(value string, matcher *repositoryMatcher) (string, bool) {
	relative, ok := profileRepositoryRelative(value, "", matcher)
	if !ok {
		return "", false
	}
	if relative == "." {
		return "", true
	}
	return cleanProfileDirectory(relative)
}

func profileRelativePath(value string, session *schema.SessionInfo, matcher *repositoryMatcher) (string, bool) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", false
	}
	if strings.HasPrefix(value, "file:") {
		value = asymptoteobserve.FilePathFromURI(value)
		if value == "" {
			return "", false
		}
		value = filepath.FromSlash(value)
	}
	base := ""
	if !profilePathIsAbs(value) && session != nil {
		workingDirectory := strings.TrimSpace(session.WorkingDirectory)
		if profileRootedPath(workingDirectory) && !profilePathIsAbs(workingDirectory) {
			return "", false
		}
		if profilePathIsAbs(workingDirectory) {
			base = workingDirectory
		}
	}
	relative, ok := profileRepositoryRelative(value, base, matcher)
	if !ok || relative == "." {
		return "", false
	}
	value = safeProfileText(relative)
	return value, value != ""
}

func profileRepositoryRelative(value, base string, matcher *repositoryMatcher) (string, bool) {
	if !profilePathIsAbs(value) {
		if profileRootedPath(value) {
			return "", false
		}
		if base == "" {
			if len(matcher.repository) == 0 {
				return "", false
			}
			base = filepath.FromSlash(matcher.repository[0])
		}
		if !profilePathIsAbs(base) {
			return "", false
		}
		value = filepath.Join(base, value)
	}
	if len(matcher.repository) > 0 {
		repo := gitlink.Repo{Root: filepath.FromSlash(matcher.repository[0])}
		if relative, ok := repo.RelPath(value, base); ok {
			return profileUsableRepositoryRelative(relative, matcher.foldCase)
		}
	}
	for _, candidate := range matcher.paths(value) {
		for _, repository := range matcher.repository {
			if relative, ok := profileComparableRelative(candidate, repository, matcher.foldCase); ok {
				return relative, true
			}
		}
	}
	return "", false
}

func profileRootedPath(value string) bool {
	return strings.HasPrefix(value, "/") || strings.HasPrefix(value, `\`) ||
		len(value) >= 2 && ((value[0] >= 'a' && value[0] <= 'z') || (value[0] >= 'A' && value[0] <= 'Z')) && value[1] == ':'
}

func profileRepositoryPathRooted(value string) bool {
	return profileRootedPath(value) || profilePathIsAbs(filepath.FromSlash(value))
}

func profileComparableRelative(candidate, repository string, foldCase bool) (string, bool) {
	candidate = strings.TrimSuffix(candidate, "/")
	repository = strings.TrimSuffix(repository, "/")
	if pathEqual(candidate, repository, foldCase) {
		return ".", true
	}
	prefix := repository + "/"
	if !pathHasPrefix(candidate, prefix, foldCase) || len(candidate) <= len(prefix) {
		return "", false
	}
	relative := path.Clean(candidate[len(prefix):])
	if relative == "." || relative == ".." || strings.HasPrefix(relative, "../") || path.IsAbs(relative) {
		return "", false
	}
	return profileUsableRepositoryRelative(relative, foldCase)
}

func profileUsableRepositoryRelative(relative string, foldCase bool) (string, bool) {
	relative = path.Clean(filepath.ToSlash(relative))
	if profileRepositoryPathRooted(relative) {
		return "", false
	}
	first, _, _ := strings.Cut(relative, "/")
	if first == ".git" || foldCase && strings.EqualFold(first, ".git") {
		return "", false
	}
	return relative, true
}

func profilePathKey(value string, foldCase bool) string {
	if foldCase {
		return strings.ToLower(value)
	}
	return value
}

func safeProfileText(value string) string {
	value = strings.ToValidUTF8(value, "")
	value = strings.Map(func(r rune) rune {
		switch {
		case unicode.IsSpace(r):
			return ' '
		case unicode.IsControl(r), unicode.Is(unicode.Cf, r), unicode.Is(unicode.Zl, r), unicode.Is(unicode.Zp, r), unicode.Is(unicode.Other_Default_Ignorable_Code_Point, r):
			return -1
		}
		return r
	}, value)
	value = strings.Join(strings.Fields(value), " ")
	if utf8.RuneCountInString(value) > 256 {
		value = string([]rune(value)[:256])
	}
	return value
}

func succeedingProfileVariant(failed *profileCommandCount, choices []*profileCommandCount) string {
	choices = append([]*profileCommandCount(nil), choices...)
	sort.Slice(choices, func(i, j int) bool {
		left, right := choices[i], choices[j]
		if left.successes != right.successes {
			return left.successes > right.successes
		}
		leftKnown, rightKnown := left.successes+left.failures, right.successes+right.failures
		leftRate := float64(left.successes) / float64(leftKnown)
		rightRate := float64(right.successes) / float64(rightKnown)
		if leftRate != rightRate {
			return leftRate > rightRate
		}
		return left.command < right.command
	})
	for _, choice := range choices {
		if choice.command != failed.command {
			return choice.command
		}
	}
	return ""
}

func sortProfileCommands(commands []ProfileCommand) {
	sort.Slice(commands, func(i, j int) bool {
		left, right := commands[i], commands[j]
		if profileCategoryOrder[left.Category] != profileCategoryOrder[right.Category] {
			return profileCategoryOrder[left.Category] < profileCategoryOrder[right.Category]
		}
		if left.Successes != right.Successes {
			return left.Successes > right.Successes
		}
		if left.SuccessRate != right.SuccessRate {
			return left.SuccessRate > right.SuccessRate
		}
		return left.Command < right.Command
	})
}

func sortProfileFailures(failures []ProfileFailure) {
	sort.Slice(failures, func(i, j int) bool {
		left, right := failures[i], failures[j]
		if profileCategoryOrder[left.Category] != profileCategoryOrder[right.Category] {
			return profileCategoryOrder[left.Category] < profileCategoryOrder[right.Category]
		}
		if left.Failures != right.Failures {
			return left.Failures > right.Failures
		}
		if left.FailureRate != right.FailureRate {
			return left.FailureRate > right.FailureRate
		}
		return left.Command < right.Command
	})
}

func topChangedPaths(counts map[string]int, spellings map[string]string, limit int) []ChangedPath {
	paths := make([]ChangedPath, 0, len(counts))
	for key, count := range counts {
		paths = append(paths, ChangedPath{Path: spellings[key], Changes: count})
	}
	sort.Slice(paths, func(i, j int) bool {
		if paths[i].Changes != paths[j].Changes {
			return paths[i].Changes > paths[j].Changes
		}
		return paths[i].Path < paths[j].Path
	})
	return limitSlice(paths, limit)
}

func limitSlice[T any](values []T, limit int) []T {
	if len(values) > limit {
		return values[:limit]
	}
	return values
}

func limitProfileByCategory[T any](values []T, limit int, category func(T) string) []T {
	counts := map[string]int{}
	out := make([]T, 0, len(values))
	for _, value := range values {
		key := category(value)
		if counts[key] >= limit {
			continue
		}
		counts[key]++
		out = append(out, value)
	}
	return out
}

func RenderProfileText(out io.Writer, report ProfileReport) {
	fmt.Fprintf(out, "Project profile: %s\n", safeProfileText(report.Project))
	if report.Since != nil {
		fmt.Fprintf(out, "Since: %s\n", report.Since.Format(time.RFC3339))
	}
	fmt.Fprintln(out, "\nCommands that usually succeed:")
	if len(report.Commands) == 0 {
		fmt.Fprintln(out, "  none with known successful exits")
	} else {
		for _, command := range report.Commands {
			fmt.Fprintf(out, "  %-5s  %s  %d/%d (%.0f%%)\n", safeProfileText(command.Category), safeProfileText(command.Command), command.Successes, command.Successes+command.Failures, math.Round(command.SuccessRate*100))
		}
	}
	fmt.Fprintln(out, "\nUsually failing:")
	if len(report.UsuallyFailing) == 0 {
		fmt.Fprintln(out, "  none")
	} else {
		for _, failure := range report.UsuallyFailing {
			fmt.Fprintf(out, "  %-5s  %s  %d/%d failed", safeProfileText(failure.Category), safeProfileText(failure.Command), failure.Failures, failure.Successes+failure.Failures)
			if failure.Variant != "" {
				fmt.Fprintf(out, "; succeeds here: %s", safeProfileText(failure.Variant))
			}
			fmt.Fprintln(out)
		}
	}
	renderChangedPaths(out, "Most changed files:", report.Files)
	renderChangedPaths(out, "Most changed directories:", report.Directories)
}

func renderChangedPaths(out io.Writer, title string, paths []ChangedPath) {
	fmt.Fprintf(out, "\n%s\n", title)
	if len(paths) == 0 {
		fmt.Fprintln(out, "  none")
		return
	}
	for _, changed := range paths {
		fmt.Fprintf(out, "  %d  %s\n", changed.Changes, safeProfileText(changed.Path))
	}
}
