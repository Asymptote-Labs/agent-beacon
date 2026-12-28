package stats

import (
	"fmt"
	"io"
	"math"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/gitlink"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/pricing"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/tokens"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

const CompareSchemaVersion = "beacon.stats.compare/v1"

type CompareOptions struct {
	Repository    string
	Period        Period
	GeneratedAt   time.Time
	Pricer        *pricing.Pricer
	TokenContexts []schema.Event
	// TestCommands are beacon.testCommands globs, as for beacon git verify.
	TestCommands []string
}

type CompareReport struct {
	SchemaVersion string           `json:"schema_version"`
	GeneratedAt   time.Time        `json:"generated_at"`
	Repository    string           `json:"repository"`
	Period        Period           `json:"period"`
	Harnesses     []HarnessCompare `json:"harnesses"`
}

type HarnessCompare struct {
	Harness                      string   `json:"harness"`
	Sessions                     int      `json:"sessions"`
	LowConfidence                bool     `json:"low_confidence"`
	SpendSamples                 int      `json:"spend_samples"`
	SpendLowConfidence           bool     `json:"spend_low_confidence"`
	SpendPartial                 bool     `json:"spend_partial"`
	MedianSpendPerSessionUSD     *float64 `json:"median_spend_per_session_usd"`
	P90SpendPerSessionUSD        *float64 `json:"p90_spend_per_session_usd"`
	MedianTurnsPerSession        *float64 `json:"median_turns_per_session"`
	ToolFailureRate              *float64 `json:"tool_failure_rate"`
	TestsPassedAfterLastEditRate *float64 `json:"tests_passed_after_last_edit_rate"`
	TestsSamples                 int      `json:"tests_samples"`
	TestsLowConfidence           bool     `json:"tests_low_confidence"`
	CommitsLinkedPerSession      *float64 `json:"commits_linked_per_session"`
	CacheHitRate                 *float64 `json:"cache_hit_rate"`
	SpendUnavailableReason       string   `json:"spend_unavailable_reason,omitempty"`
	TurnsUnavailableReason       string   `json:"turns_unavailable_reason,omitempty"`
	ToolResultsUnavailableReason string   `json:"tool_results_unavailable_reason,omitempty"`
	CacheUnavailableReason       string   `json:"cache_unavailable_reason,omitempty"`
	TestsUnavailableReason       string   `json:"tests_unavailable_reason,omitempty"`
}

type sessionKey struct {
	harness string
	id      string
}

type tokenSessionKey struct {
	family string
	id     string
}

type compareAccumulator struct {
	sessions map[sessionKey]struct{}
	turns    map[sessionKey]int
	commits  map[sessionKey]map[string]struct{}
	tools    int
	failures int
	usage    tokens.Usage
	spend    []float64
	unpriced bool
	partial  bool
	// testsPassed and testsJudged count sessions whose last test after the last edit passed or
	// failed. untested, unattributed and failuresOnly note sessions that edited but could not be judged.
	testsPassed  int
	testsJudged  int
	untested     bool
	unattributed bool
	failuresOnly bool
}

// Compare aggregates sessions in one repository and reporting period. Repository membership is
// accepted from either session.working_directory or repository and includes subdirectories.
func Compare(events []schema.Event, opts CompareOptions) CompareReport {
	report := CompareReport{SchemaVersion: CompareSchemaVersion, GeneratedAt: opts.GeneratedAt, Repository: opts.Repository, Period: opts.Period, Harnesses: []HarnessCompare{}}
	contexts := opts.TokenContexts
	if contexts == nil {
		contexts = events
	}

	active := map[sessionKey]struct{}{}
	matchedSessions := map[sessionKey]struct{}{}
	byHarness := map[string]*compareAccumulator{}
	window := make([]schema.Event, 0, len(events))
	matcher := newRepositoryMatcher(opts.Repository, runtime.GOOS, filepath.EvalSymlinks)
	// Some harnesses, such as Claude Code, report an exit code only when a command fails. Counting
	// those failures without the passes would always give 0%.
	reportsSuccess := map[string]bool{}
	for _, event := range events {
		key, ok := compareSessionKey(event)
		if ok && event.Command != nil && event.Command.ExitCode != nil && *event.Command.ExitCode == 0 {
			reportsSuccess[key.harness] = true
		}
		if ok && eventMatchesRepository(event, matcher) {
			matchedSessions[key] = struct{}{}
		}
	}
	for _, event := range events {
		key, ok := compareSessionKey(event)
		if !ok {
			continue
		}
		if _, ok := matchedSessions[key]; !ok {
			continue
		}
		at, err := asymptoteobserve.ParseTimestamp(event.Timestamp)
		if err != nil || at.Before(opts.Period.Start) || !at.Before(opts.Period.End) {
			continue
		}
		window = append(window, event)
		action := strings.ToLower(strings.TrimSpace(event.Event.Action))
		if sessionBookkeeping(action) || action == "token.usage" {
			continue
		}
		active[key] = struct{}{}
	}

	get := func(harness string) *compareAccumulator {
		if byHarness[harness] == nil {
			byHarness[harness] = &compareAccumulator{sessions: map[sessionKey]struct{}{}, turns: map[sessionKey]int{}, commits: map[sessionKey]map[string]struct{}{}}
		}
		return byHarness[harness]
	}
	for key := range active {
		get(key.harness).sessions[key] = struct{}{}
	}

	toolReports := make([]schema.Event, 0, len(window))
	projector := asymptoteobserve.NewPhaseProjector(nil)
	for _, event := range events {
		repeat := event.Event.Repeat || projector.Place(event).Repeat
		key, ok := compareSessionKey(event)
		if !ok {
			continue
		}
		if _, ok := active[key]; !ok {
			continue
		}
		at, err := asymptoteobserve.ParseTimestamp(event.Timestamp)
		if err != nil || at.Before(opts.Period.Start) || !at.Before(opts.Period.End) {
			continue
		}
		action := strings.ToLower(strings.TrimSpace(event.Event.Action))
		acc := get(key.harness)
		if action == "prompt.submitted" && !repeat {
			acc.turns[key]++
		}
		if action == "session.commit_linked" && event.VCS != nil && event.VCS.Ref != nil && event.VCS.Ref.Head != nil {
			if revision := strings.TrimSpace(event.VCS.Ref.Head.Revision); revision != "" {
				if acc.commits[key] == nil {
					acc.commits[key] = map[string]struct{}{}
				}
				acc.commits[key][revision] = struct{}{}
			}
		}
		if action != "tool.completed" || !asymptoteobserve.IsPayloadlessTurnEnd(event) {
			toolReports = append(toolReports, event)
		}
	}
	sessionEvents := map[sessionKey][]schema.Event{}
	for _, event := range window {
		if key, ok := compareSessionKey(event); ok {
			if _, ok := active[key]; ok {
				sessionEvents[key] = append(sessionEvents[key], event)
			}
		}
	}
	repo := gitlink.Repo{Root: filepath.FromSlash(opts.Repository)}
	for key, events := range sessionEvents {
		acc := get(key.harness)
		switch verification := sessionTestVerdict(repo, events, opts.TestCommands); {
		case verification.Status == gitlink.VerifyPass:
			acc.testsPassed++
			acc.testsJudged++
		case verification.Status == gitlink.VerifyFail && reportsSuccess[key.harness]:
			acc.testsJudged++
		case verification.Status == gitlink.VerifyFail:
			acc.failuresOnly = true
		case verification.Test != nil:
			acc.unattributed = true
		case !verification.LastWriteAt.IsZero():
			acc.untested = true
		}
	}
	for _, action := range asymptoteobserve.Project(toolReports) {
		if action.Outcome == "" {
			continue
		}
		key, ok := compareSessionKey(action.Event)
		if !ok {
			continue
		}
		if _, ok := active[key]; !ok {
			continue
		}
		acc := get(key.harness)
		acc.tools++
		if action.Outcome == asymptoteobserve.OutcomeFailed {
			acc.failures++
		}
	}

	// Token aggregation uses the same logical session boundary as beacon stats. In particular,
	// Codex CLI live events and Codex desktop poll copies share a family and must enter the token
	// aggregator together so its live/poll preference can discard the duplicate. Distinct session
	// ids remain separate, and surviving usage is credited only to an active owner in the family.
	activeTokenSessions := map[tokenSessionKey]struct{}{}
	activeTokenOwners := map[tokenSessionKey]map[string]struct{}{}
	for key := range active {
		tokenKey := tokenSessionKey{family: asymptoteobserve.HarnessFamily(key.harness), id: key.id}
		activeTokenSessions[tokenKey] = struct{}{}
		if activeTokenOwners[tokenKey] == nil {
			activeTokenOwners[tokenKey] = map[string]struct{}{}
		}
		activeTokenOwners[tokenKey][key.harness] = struct{}{}
	}
	eventsByTokenSession := map[tokenSessionKey][]schema.Event{}
	for _, event := range events {
		if key, ok := compareTokenSessionKey(event); ok {
			if _, activeSession := activeTokenSessions[key]; activeSession {
				eventsByTokenSession[key] = append(eventsByTokenSession[key], event)
			}
		}
	}
	contextsByTokenSession := map[tokenSessionKey][]schema.Event{}
	for _, event := range contexts {
		if key, ok := compareTokenSessionKey(event); ok {
			if _, activeSession := activeTokenSessions[key]; activeSession {
				contextsByTokenSession[key] = append(contextsByTokenSession[key], event)
			}
		}
	}
	for key := range activeTokenSessions {
		usageReport := tokens.AggregateScopedWithContexts(eventsByTokenSession[key], contextsByTokenSession[key], "", tokens.Options{Since: opts.Period.Start, Until: opts.Period.End.Add(-time.Nanosecond), Pricer: opts.Pricer})
		for _, group := range usageReport.ByHarness {
			owner := activeTokenOwner(group.Key, activeTokenOwners[key])
			if owner == "" {
				continue
			}
			usage := group.Usage
			acc := get(owner)
			acc.usage.InputTokens += usage.InputTokens
			acc.usage.CacheReadInputTokens += usage.CacheReadInputTokens
			acc.usage.CacheCreationInputTokens += usage.CacheCreationInputTokens
			acc.unpriced = acc.unpriced || usage.UnpricedEvents > 0
			if usage.Events > 0 && (usage.EffectiveCostUSD > 0 || usage.UnpricedEvents == 0) {
				acc.spend = append(acc.spend, usage.EffectiveCostUSD)
				acc.partial = acc.partial || usage.UnpricedEvents > 0
			}
		}
	}

	coverage := tokens.Coverage(window, nil)
	coverageByHarness := map[string]tokens.RuntimeCoverage{}
	for _, line := range coverage.Runtimes {
		coverageByHarness[line.Harness] = line
	}
	for harness, acc := range byHarness {
		row := HarnessCompare{
			Harness: harness, Sessions: len(acc.sessions), LowConfidence: len(acc.sessions) < 5,
			SpendSamples: len(acc.spend), SpendLowConfidence: len(acc.spend) > 0 && len(acc.spend) < 5,
			SpendPartial: acc.partial,
		}
		if len(acc.spend) > 0 {
			row.MedianSpendPerSessionUSD = median(acc.spend)
			row.P90SpendPerSessionUSD = nearestRank(acc.spend, .9)
		} else {
			line := coverageByHarness[harness]
			if acc.unpriced {
				row.SpendUnavailableReason = "unpriced model"
			} else {
				row.SpendUnavailableReason = coverageReason(line, "no token usage or cost data")
			}
		}
		turnValues := make([]float64, 0, len(acc.sessions))
		if len(acc.turns) > 0 {
			for key := range acc.sessions {
				turnValues = append(turnValues, float64(acc.turns[key]))
			}
			row.MedianTurnsPerSession = median(turnValues)
		} else {
			row.TurnsUnavailableReason = "runtime recorded no prompt events"
		}
		row.ToolFailureRate = ratio(int64(acc.failures), int64(acc.tools))
		if row.ToolFailureRate == nil {
			row.ToolResultsUnavailableReason = "runtime recorded no terminal tool results"
		}
		row.TestsPassedAfterLastEditRate = ratio(int64(acc.testsPassed), int64(acc.testsJudged))
		row.TestsSamples = acc.testsJudged
		row.TestsLowConfidence = acc.testsJudged > 0 && acc.testsJudged < 5
		switch {
		case row.TestsPassedAfterLastEditRate != nil:
		case acc.failuresOnly:
			row.TestsUnavailableReason = "runtime recorded no exit code 0, so passing tests cannot be counted"
		case acc.unattributed:
			row.TestsUnavailableReason = "runtime recorded no exit code attributable to a test run after the last edit"
		case acc.untested:
			row.TestsUnavailableReason = "no test command ran after the last edit"
		default:
			row.TestsUnavailableReason = "no recorded edit to a repository file"
		}
		commits := 0
		for _, revisions := range acc.commits {
			commits += len(revisions)
		}
		if len(acc.sessions) > 0 {
			value := float64(commits) / float64(len(acc.sessions))
			row.CommitsLinkedPerSession = &value
		}
		row.CacheHitRate = ratio(acc.usage.CacheReadInputTokens, acc.usage.InputTokens+acc.usage.CacheReadInputTokens+acc.usage.CacheCreationInputTokens)
		if row.CacheHitRate == nil {
			line := coverageByHarness[harness]
			row.CacheUnavailableReason = coverageReason(line, "no token usage or cache data")
		}
		report.Harnesses = append(report.Harnesses, row)
	}
	sort.Slice(report.Harnesses, func(i, j int) bool { return report.Harnesses[i].Harness < report.Harnesses[j].Harness })
	return report
}

// sessionTestVerdict judges a session as beacon git verify judges a commit, with every repository
// file the session wrote standing in for the commit's changed files. A test command's own output
// redirection is left out: a commit would not contain the log of its test run.
func sessionTestVerdict(repo gitlink.Repo, events []schema.Event, custom []string) gitlink.SessionVerification {
	sessionCWD := ""
	for _, event := range events {
		if event.Session != nil && filepath.IsAbs(event.Session.WorkingDirectory) {
			sessionCWD = event.Session.WorkingDirectory
			break
		}
	}
	var written []string
	for _, event := range events {
		cwd := sessionCWD
		if event.Session != nil && event.Session.WorkingDirectory != "" {
			cwd = event.Session.WorkingDirectory
		}
		line := ""
		if event.Command != nil && event.Command.Command != "" {
			line = event.Command.Command
		} else if event.Tool != nil {
			line = event.Tool.Command
		}
		output := gitlink.TestOutputPaths(line, custom)
		for _, path := range gitlink.WrittenPaths(event) {
			if slices.Contains(output, path) {
				continue
			}
			if rel, ok := repo.RelPath(path, cwd); ok {
				written = append(written, rel)
			}
		}
	}
	return gitlink.VerifySession(repo, events, written, custom, time.Time{})
}

func compareSessionKey(event schema.Event) (sessionKey, bool) {
	if event.Session == nil {
		return sessionKey{}, false
	}
	id := strings.ToLower(strings.TrimSpace(event.Session.ID))
	harness := asymptoteobserve.NormalizeHarnessName(strings.TrimSpace(asymptoteobserve.EventHarness(&event)))
	return sessionKey{harness: harness, id: id}, id != "" && harness != ""
}

func compareTokenSessionKey(event schema.Event) (tokenSessionKey, bool) {
	key, ok := compareSessionKey(event)
	if !ok {
		return tokenSessionKey{}, false
	}
	return tokenSessionKey{family: asymptoteobserve.HarnessFamily(key.harness), id: key.id}, true
}

func activeTokenOwner(harness string, owners map[string]struct{}) string {
	harness = asymptoteobserve.NormalizeHarnessName(harness)
	if _, ok := owners[harness]; ok {
		return harness
	}
	for _, member := range asymptoteobserve.HarnessFamilyMembers(harness) {
		if _, ok := owners[member]; ok {
			return member
		}
	}
	return ""
}

func eventMatchesRepository(event schema.Event, matcher *repositoryMatcher) bool {
	if event.Session != nil && matcher.matches(event.Session.WorkingDirectory) {
		return true
	}
	return matcher.matches(event.Repository)
}

type repositoryMatcher struct {
	repository []string
	candidates map[string][]string
	foldCase   bool
	eval       func(string) (string, error)
}

func newRepositoryMatcher(repository, goos string, eval func(string) (string, error)) *repositoryMatcher {
	m := &repositoryMatcher{
		candidates: map[string][]string{},
		foldCase:   foldPathsForOS(goos),
		eval:       eval,
	}
	m.repository = m.paths(repository)
	return m
}

func foldPathsForOS(goos string) bool {
	return goos == "darwin" || goos == "windows"
}

func (m *repositoryMatcher) matches(candidate string) bool {
	for _, candidatePath := range m.paths(candidate) {
		for _, repositoryPath := range m.repository {
			if pathEqual(candidatePath, repositoryPath, m.foldCase) || pathHasPrefix(candidatePath, strings.TrimSuffix(repositoryPath, "/")+"/", m.foldCase) {
				return true
			}
		}
	}
	return false
}

func pathEqual(left, right string, fold bool) bool {
	if fold {
		return strings.EqualFold(left, right)
	}
	return left == right
}

func pathHasPrefix(value, prefix string, fold bool) bool {
	if fold {
		return strings.HasPrefix(strings.ToLower(value), strings.ToLower(prefix))
	}
	return strings.HasPrefix(value, prefix)
}

func (m *repositoryMatcher) paths(value string) []string {
	if paths, ok := m.candidates[value]; ok {
		return paths
	}
	paths := comparablePaths(value, m.foldCase, m.eval)
	m.candidates[value] = paths
	return paths
}

// PathWithinRepository compares cleaned path spellings with a path boundary. Path case is folded
// only on macOS and Windows, where Beacon supports case-insensitive repository spellings.
func PathWithinRepository(candidate, repository string) bool {
	return newRepositoryMatcher(repository, runtime.GOOS, filepath.EvalSymlinks).matches(candidate)
}

func comparablePaths(value string, foldCase bool, eval func(string) (string, error)) []string {
	cleaned := cleanComparablePath(value)
	if cleaned == "" {
		return nil
	}
	paths := []string{cleaned}
	// Resolve an existing local spelling as well. This handles macOS /var -> /private/var and an
	// explicit symlinked checkout without making non-native Windows spellings platform-dependent.
	native := filepath.FromSlash(cleaned)
	if filepath.IsAbs(native) {
		if resolved, err := eval(native); err == nil {
			resolved = filepath.ToSlash(filepath.Clean(resolved))
			if !pathEqual(resolved, cleaned, foldCase) {
				paths = append(paths, resolved)
			}
		}
	}
	return paths
}

func cleanComparablePath(value string) string {
	value = strings.TrimSpace(strings.ReplaceAll(value, "\\", "/"))
	if value == "" {
		return ""
	}
	return path.Clean(value)
}

func coverageReason(line tokens.RuntimeCoverage, fallback string) string {
	if line.Status == tokens.CoverageNotInstrumented && line.Reason != "" {
		return "runtime does not expose token usage: " + line.Reason
	}
	if line.Status == tokens.CoverageSilent && line.Reason != "" {
		return "no token usage was recorded: " + line.Reason
	}
	return fallback
}

func median(values []float64) *float64 {
	if len(values) == 0 {
		return nil
	}
	copyValues := append([]float64(nil), values...)
	sort.Float64s(copyValues)
	middle := len(copyValues) / 2
	value := copyValues[middle]
	if len(copyValues)%2 == 0 {
		value = (copyValues[middle-1] + copyValues[middle]) / 2
	}
	return &value
}

func nearestRank(values []float64, q float64) *float64 {
	if len(values) == 0 {
		return nil
	}
	copyValues := append([]float64(nil), values...)
	sort.Float64s(copyValues)
	index := int(math.Ceil(q*float64(len(copyValues)))) - 1
	if index < 0 {
		index = 0
	}
	value := copyValues[index]
	return &value
}

// RenderCompareText writes the side-by-side terminal report.
func RenderCompareText(w io.Writer, report CompareReport) {
	if len(report.Harnesses) == 0 {
		fmt.Fprintf(w, "No agent sessions found for %s in %s.\n", repositoryLabel(report.Repository), periodRange(report.Period))
		return
	}
	fmt.Fprintf(w, "%s, %s\n\n", repositoryLabel(report.Repository), periodRange(report.Period))
	tw := tabwriter.NewWriter(w, 2, 4, 2, ' ', 0)
	fmt.Fprint(tw, "Metric")
	for _, row := range report.Harnesses {
		label := singleLine(row.Harness)
		if row.LowConfidence {
			label += "*"
		}
		fmt.Fprintf(tw, "\t%s", label)
	}
	fmt.Fprintln(tw)
	compareTextRow(tw, "Sample size", report.Harnesses, func(r HarnessCompare) string { return fmt.Sprint(r.Sessions) })
	compareTextRow(tw, "Median spend / session", report.Harnesses, func(r HarnessCompare) string { return spendCell(r.MedianSpendPerSessionUSD, r, false) })
	compareTextRow(tw, "P90 spend / session", report.Harnesses, func(r HarnessCompare) string { return spendCell(r.P90SpendPerSessionUSD, r, false) })
	compareTextRow(tw, "Median turns / session", report.Harnesses, func(r HarnessCompare) string { return number(r.MedianTurnsPerSession) })
	compareTextRow(tw, "Tool failure rate", report.Harnesses, func(r HarnessCompare) string { return rate(r.ToolFailureRate) })
	compareTextRow(tw, "Tests passed after last edit", report.Harnesses, func(r HarnessCompare) string { return testsCell(r, false) })
	compareTextRow(tw, "Commits linked / session", report.Harnesses, func(r HarnessCompare) string { return number(r.CommitsLinkedPerSession) })
	compareTextRow(tw, "Cache hit rate", report.Harnesses, func(r HarnessCompare) string { return rate(r.CacheHitRate) })
	_ = tw.Flush()
	fmt.Fprintln(w)
	writeCompareNotes(w, report, false)
}

func compareTextRow(w io.Writer, label string, rows []HarnessCompare, value func(HarnessCompare) string) {
	fmt.Fprint(w, label)
	for _, row := range rows {
		fmt.Fprintf(w, "\t%s", value(row))
	}
	fmt.Fprintln(w)
}

// RenderCompareMarkdown writes a single-line-safe, escaped Markdown table.
func RenderCompareMarkdown(w io.Writer, report CompareReport) {
	if len(report.Harnesses) == 0 {
		fmt.Fprintf(w, "No agent sessions found for %s in %s.\n", compareMarkdownCell(report.Repository), periodRange(report.Period))
		return
	}
	fmt.Fprintf(w, "# Agent comparison\n\nRepository: %s  \nPeriod: %s\n\n", compareMarkdownCell(report.Repository), periodRange(report.Period))
	fmt.Fprint(w, "| Metric ")
	for _, row := range report.Harnesses {
		label := compareMarkdownCell(row.Harness)
		if row.LowConfidence {
			label += `\*`
		}
		fmt.Fprintf(w, "| %s ", label)
	}
	fmt.Fprintln(w, "|")
	fmt.Fprint(w, "| --- ")
	for range report.Harnesses {
		fmt.Fprint(w, "| ---: ")
	}
	fmt.Fprintln(w, "|")
	compareMarkdownRow(w, "Sample size", report.Harnesses, func(r HarnessCompare) string { return fmt.Sprint(r.Sessions) })
	compareMarkdownSpendRow(w, "Median spend / session", report.Harnesses, func(r HarnessCompare) *float64 { return r.MedianSpendPerSessionUSD })
	compareMarkdownSpendRow(w, "P90 spend / session", report.Harnesses, func(r HarnessCompare) *float64 { return r.P90SpendPerSessionUSD })
	compareMarkdownRow(w, "Median turns / session", report.Harnesses, func(r HarnessCompare) string { return number(r.MedianTurnsPerSession) })
	compareMarkdownRow(w, "Tool failure rate", report.Harnesses, func(r HarnessCompare) string { return rate(r.ToolFailureRate) })
	fmt.Fprint(w, "| Tests passed after last edit ")
	for _, row := range report.Harnesses {
		fmt.Fprintf(w, "| %s ", testsCell(row, true))
	}
	fmt.Fprintln(w, "|")
	compareMarkdownRow(w, "Commits linked / session", report.Harnesses, func(r HarnessCompare) string { return number(r.CommitsLinkedPerSession) })
	compareMarkdownRow(w, "Cache hit rate", report.Harnesses, func(r HarnessCompare) string { return rate(r.CacheHitRate) })
	fmt.Fprintln(w)
	writeCompareNotes(w, report, true)
}

func compareMarkdownRow(w io.Writer, label string, rows []HarnessCompare, value func(HarnessCompare) string) {
	fmt.Fprintf(w, "| %s ", label)
	for _, row := range rows {
		fmt.Fprintf(w, "| %s ", compareMarkdownCell(value(row)))
	}
	fmt.Fprintln(w, "|")
}

func compareMarkdownSpendRow(w io.Writer, label string, rows []HarnessCompare, value func(HarnessCompare) *float64) {
	fmt.Fprintf(w, "| %s ", label)
	for _, row := range rows {
		fmt.Fprintf(w, "| %s ", spendCell(value(row), row, true))
	}
	fmt.Fprintln(w, "|")
}

func writeCompareNotes(w io.Writer, report CompareReport, markdown bool) {
	low := false
	partial := false
	for _, row := range report.Harnesses {
		low = low || row.LowConfidence || row.SpendLowConfidence || row.TestsLowConfidence
		partial = partial || row.SpendPartial
		for _, note := range []struct{ metric, reason string }{{"spend", row.SpendUnavailableReason}, {"turns", row.TurnsUnavailableReason}, {"tool failure rate", row.ToolResultsUnavailableReason}, {"tests passed after last edit", row.TestsUnavailableReason}, {"cache hit rate", row.CacheUnavailableReason}} {
			if note.reason == "" {
				continue
			}
			prefix := "- "
			if !markdown {
				prefix = "  "
			}
			harness := singleLine(row.Harness)
			reason := singleLine(note.reason)
			if markdown {
				harness = compareMarkdownCell(harness)
				reason = compareMarkdownCell(reason)
			}
			fmt.Fprintf(w, "%s%s %s: n/a, %s.\n", prefix, harness, note.metric, reason)
		}
	}
	if markdown && (partial || low) {
		fmt.Fprintln(w)
	}
	if partial {
		fmt.Fprintln(w, "‡ Spend includes unpriced usage; displayed dollars are partial.")
	}
	if low {
		marker := "*"
		if markdown {
			marker = `\*`
		}
		fmt.Fprintf(w, "%s Fewer than 5 contributing samples; treat the marked column or value as low confidence.\n", marker)
	}
}

func spendCell(value *float64, row HarnessCompare, markdown bool) string {
	cell := dollars(value)
	if value == nil {
		return cell
	}
	if row.SpendPartial {
		cell += "‡"
	}
	if row.SpendLowConfidence {
		if markdown {
			cell += `\*`
		} else {
			cell += "*"
		}
	}
	return cell
}

func testsCell(row HarnessCompare, markdown bool) string {
	cell := rate(row.TestsPassedAfterLastEditRate)
	if row.TestsLowConfidence {
		if markdown {
			cell += `\*`
		} else {
			cell += "*"
		}
	}
	return cell
}

func dollars(value *float64) string {
	if value == nil {
		return "n/a"
	}
	return fmt.Sprintf("$%.2f", *value)
}

func number(value *float64) string {
	if value == nil {
		return "n/a"
	}
	return fmt.Sprintf("%.1f", *value)
}

func singleLine(value string) string {
	return strings.Join(strings.Fields(value), " ")
}

func compareMarkdownCell(value string) string {
	return strings.NewReplacer(
		`\`, `\\`,
		"|", `\|`,
		"&", "&amp;",
		"<", "&lt;",
		">", "&gt;",
		"`", "\\`",
	).Replace(singleLine(value))
}
