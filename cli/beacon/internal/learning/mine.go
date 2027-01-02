package learning

import (
	"fmt"
	"path"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/threatrules"
)

// MinePattern names one of the four local outcome patterns mined from runtime traces.
type MinePattern string

const (
	MinePatternFailThenFix     MinePattern = "fail_then_fix"
	MinePatternTestsRedToGreen MinePattern = "tests_red_to_green"
	MinePatternUserCorrection  MinePattern = "user_correction"
	MinePatternDeniedApproval  MinePattern = "denied_approval"
)

const (
	mineCommandLimit  = 180
	mineErrorLimit    = 240
	minePromptLimit   = 280
	mineTitleLimit    = 140
	mineBodyLimit     = 1600
	mineMaxListedFile = 10

	mineFailLookahead  = 25
	mineTestLookahead  = 40
	mineDenyLookahead  = 15
	minCorrectionRunes = 8
)

// MineOptions controls which phases are included when mining candidates locally.
type MineOptions struct {
	// Since is an inclusive lower bound on the resolving event's timestamp.
	Since time.Time
	// Session restricts mining to a single session ID or trace ID when non-empty.
	Session string
}

// MineCounts summarizes how many occurrences of each outcome pattern were mined.
type MineCounts struct {
	FailThenFix     int `json:"fail_then_fix"`
	TestsRedToGreen int `json:"tests_red_to_green"`
	UserCorrection  int `json:"user_correction"`
	DeniedApproval  int `json:"denied_approval"`
}

// Total returns the sum of all pattern counts.
func (c MineCounts) Total() int {
	return c.FailThenFix + c.TestsRedToGreen + c.UserCorrection + c.DeniedApproval
}

type minedOccurrence struct {
	pattern          MinePattern
	kind             string
	failureSignature string
	dedupeKey        string
	title            string
	body             string
	applicability    string
	summary          string
	events           []asymptoteobserve.Event
	truncated        bool
}

type minedCandidateGroup struct {
	pattern          MinePattern
	kind             string
	failureSignature string
	dedupeKey        string
	title            string
	body             string
	applicability    string
	occurrences      int
	sessions         map[string]bool
	evidence         []asymptoteobserve.LearningEvidenceV1
}

// MineCandidates scans merged runtime phases for one project and builds reviewable candidates from
// four local outcome patterns: fail-then-fix, tests red-to-green, user correction, and denied
// approval followed by an alternative action.
//
// Mining is strictly local and offline: it never makes network requests, never approves candidates,
// and applies secret redaction, hidden-text stripping, and size limits to all copied text.
// Candidate IDs are deterministic per (project, pattern, failure_signature, lesson content) so
// re-running through Store.InsertCandidate creates no duplicates while preserving distinct lessons
// that share a coarse failure signature.
func MineCandidates(project asymptoteobserve.LearningProjectV1, phases []asymptoteobserve.PhaseView, opts MineOptions) ([]asymptoteobserve.LearningCandidateV1, MineCounts) {
	ordered := sortPhasesByTime(phases)
	sessionFilter := strings.TrimSpace(opts.Session)

	sessionOrder := make([]string, 0)
	bySession := make(map[string][]asymptoteobserve.PhaseView)
	for _, phase := range ordered {
		ev := phase.Event
		if !hasSessionOrTrace(ev) {
			continue
		}
		if sessionFilter != "" && !matchesSessionFilter(ev, sessionFilter) {
			continue
		}
		sk := evidenceSessionID(ev, evidenceTraceID(ev))
		if sk == "" {
			continue
		}
		if _, exists := bySession[sk]; !exists {
			sessionOrder = append(sessionOrder, sk)
		}
		bySession[sk] = append(bySession[sk], phase)
	}

	var counts MineCounts
	groups := make(map[string]*minedCandidateGroup)

	for _, sk := range sessionOrder {
		occurrences := mineSession(bySession[sk], opts.Since)
		for _, occ := range occurrences {
			if occ.failureSignature == "" {
				continue
			}
			key := string(occ.pattern) + "\x00" + occ.failureSignature + "\x00" + occ.dedupeKey
			group := groups[key]
			if group == nil {
				group = &minedCandidateGroup{
					pattern:          occ.pattern,
					kind:             occ.kind,
					failureSignature: occ.failureSignature,
					dedupeKey:        occ.dedupeKey,
					title:            occ.title,
					body:             occ.body,
					applicability:    occ.applicability,
					sessions:         map[string]bool{},
				}
				groups[key] = group
			}
			added := false
			for _, ev := range occ.events {
				if group.addEvidence(ev, occ.summary, occ.truncated) {
					added = true
				}
			}
			if !added {
				continue
			}
			group.occurrences++
			switch occ.pattern {
			case MinePatternFailThenFix:
				counts.FailThenFix++
			case MinePatternTestsRedToGreen:
				counts.TestsRedToGreen++
			case MinePatternUserCorrection:
				counts.UserCorrection++
			case MinePatternDeniedApproval:
				counts.DeniedApproval++
			}
		}
	}

	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	candidates := make([]asymptoteobserve.LearningCandidateV1, 0, len(keys))
	for _, k := range keys {
		group := groups[k]
		if group.occurrences == 0 || len(group.evidence) == 0 {
			continue
		}
		candidates = append(candidates, group.candidate(project))
	}
	return candidates, counts
}

func sortPhasesByTime(phases []asymptoteobserve.PhaseView) []asymptoteobserve.PhaseView {
	if len(phases) <= 1 {
		return phases
	}
	events := make([]asymptoteobserve.Event, len(phases))
	for i := range phases {
		events[i] = phases[i].Event
	}
	at := threatrules.SortOrder(events)
	if at == nil {
		return phases
	}
	out := make([]asymptoteobserve.PhaseView, len(phases))
	for i, k := range at {
		out[i] = phases[k]
	}
	return out
}

func hasSessionOrTrace(ev asymptoteobserve.Event) bool {
	if ev.Session != nil && strings.TrimSpace(ev.Session.ID) != "" {
		return true
	}
	if ev.Trace != nil && strings.TrimSpace(ev.Trace.ID) != "" {
		return true
	}
	return false
}

func matchesSessionFilter(ev asymptoteobserve.Event, filter string) bool {
	if ev.Session != nil && strings.TrimSpace(ev.Session.ID) == filter {
		return true
	}
	if ev.Trace != nil && strings.TrimSpace(ev.Trace.ID) == filter {
		return true
	}
	return evidenceTraceID(ev) == filter
}

func mineSession(phases []asymptoteobserve.PhaseView, since time.Time) []minedOccurrence {
	var out []minedOccurrence

	// Pattern 1: Tests red to green (evaluated before fail-then-fix so a test recovery is not
	// double-counted as both tests_red_to_green and fail_then_fix).
	consumedFails := make(map[int]bool)
	for i := 0; i < len(phases); i++ {
		if consumedFails[i] {
			continue
		}
		failEv := phases[i].Event
		failCmd, ok := failingCommandOf(failEv)
		if !ok || !IsTestCommand(failCmd) {
			continue
		}
		failCmds := EventParsedCommands(failEv)
		var editIndices []int
		var editFiles []string
		seenFile := map[string]bool{}
		latestFailIdx := i
		groupFailIndices := []int{i}

		limit := min(len(phases), i+1+mineTestLookahead)
		for j := i + 1; j < limit; j++ {
			ev := phases[j].Event
			if strings.TrimSpace(ev.Event.Action) == "session.ended" {
				break
			}
			// Classify failing/passing test runs BEFORE checking for file edits so tee'd or
			// redirected test commands (e.g. `go test ./... | tee test.log`) are never swallowed
			// as file edits or credited as edited source files.
			if otherFail, isFail := failingCommandOf(ev); isFail && IsTestCommand(otherFail) && commandsRelated(failCmds, EventParsedCommands(ev)) {
				groupFailIndices = append(groupFailIndices, j)
				if len(editIndices) == 0 {
					latestFailIdx = j
				}
				continue
			}
			if passCmd, isPass := succeedingCommandOf(ev); isPass && IsTestCommand(passCmd) && commandsRelated(failCmds, EventParsedCommands(ev)) {
				if len(editIndices) == 0 {
					// No file edits in between: leave to fail-then-fix (e.g. changed test flags).
					break
				}
				for _, fi := range groupFailIndices {
					consumedFails[fi] = true
				}
				events := make([]asymptoteobserve.Event, 0, 2+len(editIndices))
				events = append(events, phases[latestFailIdx].Event)
				for _, ei := range editIndices {
					events = append(events, phases[ei].Event)
				}
				events = append(events, ev)
				if occ, ok := buildTestsRedToGreen(phases[latestFailIdx].Event, ev, editFiles, events, since); ok {
					out = append(out, occ)
				}
				break
			}
			if files := editedFilesOf(ev); len(files) > 0 {
				editIndices = append(editIndices, j)
				for _, f := range files {
					if !seenFile[f] {
						seenFile[f] = true
						editFiles = append(editFiles, f)
					}
				}
			}
		}
	}

	// Pattern 2: Fail then fix.
	for i := 0; i < len(phases); i++ {
		if consumedFails[i] {
			continue
		}
		failEv := phases[i].Event
		failCmd, ok := failingCommandOf(failEv)
		if !ok {
			continue
		}
		failCmds := EventParsedCommands(failEv)
		failSig, hasSig := FailureSignatureForEvent(failEv)
		if !hasSig {
			continue
		}
		latestFailIdx := i
		groupFailIndices := []int{i}
		var betweenEditIndices []int
		var betweenEditFiles []string
		seenBetweenFile := map[string]bool{}

		limit := min(len(phases), i+1+mineFailLookahead)
		for j := i + 1; j < limit; j++ {
			ev := phases[j].Event
			if strings.TrimSpace(ev.Event.Action) == "session.ended" {
				break
			}
			// Classify failing/passing commands before recording intervening file edits so a
			// failing or passing command's own `| tee` or redirect target is never listed as an
			// edited file.
			if _, isFail := failingCommandOf(ev); isFail {
				if sig2, ok2 := FailureSignatureForEvent(ev); ok2 && sig2.String() == failSig.String() && commandsRelated(failCmds, EventParsedCommands(ev)) {
					groupFailIndices = append(groupFailIndices, j)
					if len(betweenEditIndices) == 0 {
						latestFailIdx = j
					}
					continue
				}
			}
			if _, isPass := succeedingCommandOf(ev); isPass && commandsRelated(failCmds, EventParsedCommands(ev)) {
				// Skip blind retries of the exact same command when no substantive step occurred
				// between the failure and the retry (ignoring the retry's own pre-tool phase).
				// Consume the failure and stop scanning so a later passing run cannot claim it.
				if isBlindRetry(phases, latestFailIdx, j) {
					for _, fi := range groupFailIndices {
						consumedFails[fi] = true
					}
					break
				}
				for _, fi := range groupFailIndices {
					consumedFails[fi] = true
				}
				events := make([]asymptoteobserve.Event, 0, 2+len(betweenEditIndices))
				events = append(events, phases[latestFailIdx].Event)
				for _, ei := range betweenEditIndices {
					events = append(events, phases[ei].Event)
				}
				events = append(events, ev)
				if occ, ok := buildFailThenFix(phases[latestFailIdx].Event, failCmd, ev, betweenEditFiles, events, failSig, since); ok {
					out = append(out, occ)
				}
				break
			}
			if files := editedFilesOf(ev); len(files) > 0 {
				betweenEditIndices = append(betweenEditIndices, j)
				for _, f := range files {
					if !seenBetweenFile[f] {
						seenBetweenFile[f] = true
						betweenEditFiles = append(betweenEditFiles, f)
					}
				}
			}
		}
	}

	// Pattern 3: User correction right after an agent action.
	lastActionIdx := -1
	for i := 0; i < len(phases); i++ {
		ev := phases[i].Event
		action := strings.TrimSpace(ev.Event.Action)
		switch {
		case action == "session.ended":
			lastActionIdx = -1
		case action == "prompt.submitted":
			promptText := ""
			if ev.Prompt != nil {
				promptText = strings.TrimSpace(ev.Prompt.Text)
			}
			if lastActionIdx >= 0 && isUserCorrectionPrompt(promptText) {
				if occ, ok := buildUserCorrection(phases[lastActionIdx].Event, ev, promptText, since); ok {
					out = append(out, occ)
				}
			}
			lastActionIdx = -1
		case isSubstantiveAgentAction(ev):
			lastActionIdx = i
		}
	}

	// Pattern 4: Denied approval followed by what the agent did instead.
	seenDenial := map[string]bool{}
	for i := 0; i < len(phases); i++ {
		denyEv := phases[i].Event
		if !DeniedFindingEvent(denyEv) {
			continue
		}
		tool, target := deniedToolTarget(denyEv)
		occKey := denialOccurrenceKey(phases[i], tool, target)
		if seenDenial[occKey] {
			continue
		}
		seenDenial[occKey] = true

		denyCallKey := denialCallIdentity(phases[i])
		denyCmdText := strings.TrimSpace(eventCommandText(denyEv))
		limit := min(len(phases), i+1+mineDenyLookahead)
		for j := i + 1; j < limit; j++ {
			altEv := phases[j].Event
			if strings.TrimSpace(altEv.Event.Action) == "session.ended" {
				break
			}
			if DeniedFindingEvent(altEv) || strings.HasPrefix(strings.TrimSpace(altEv.Event.Action), "approval.") {
				continue
			}
			if !isSubstantiveAgentAction(altEv) {
				continue
			}
			if denyCallKey != "" && denialCallIdentity(phases[j]) == denyCallKey {
				continue
			}
			if denyCmdText != "" && strings.TrimSpace(eventCommandText(altEv)) == denyCmdText {
				continue
			}
			if occ, ok := buildDeniedApproval(denyEv, altEv, since); ok {
				out = append(out, occ)
			}
			break
		}
	}

	return out
}

func buildTestsRedToGreen(failEv, passEv asymptoteobserve.Event, editFiles []string, events []asymptoteobserve.Event, since time.Time) (minedOccurrence, bool) {
	if !anyEventSince(events, since) {
		return minedOccurrence{}, false
	}
	sig, ok := FailureSignatureForEvent(failEv)
	if !ok {
		return minedOccurrence{}, false
	}
	failCmdText, t1 := sanitizeMineText(eventCommandText(failEv), mineCommandLimit)
	passCmdText, t2 := sanitizeMineText(eventCommandText(passEv), mineCommandLimit)
	errSnippet, t3 := sanitizeErrorSnippet(eventErrorText(failEv), mineErrorLimit)
	cleanFiles, moreFiles, t4 := sanitizeFileList(editFiles, mineMaxListedFile)
	truncated := t1 || t2 || t3 || t4

	progLabel := sig.Program
	if sig.Subcommand != "" {
		progLabel += " " + sig.Subcommand
	}
	title := fmt.Sprintf("Fix failing %s by updating %s", progLabel, shortFileSummary(cleanFiles))
	title, _ = sanitizeMineText(title, mineTitleLimit)

	var lines []string
	lines = append(lines, fmt.Sprintf("Tests went red to green for `%s` (%s).", failCmdText, exitSummary(failEv)))
	if errSnippet != "" {
		lines = append(lines, "Failure output: "+errSnippet)
	}
	if len(cleanFiles) > 0 {
		fileDesc := strings.Join(cleanFiles, ", ")
		if moreFiles > 0 {
			fileDesc += fmt.Sprintf(" (and %d more)", moreFiles)
		}
		lines = append(lines, "Edited files between runs: "+fileDesc)
	}
	lines = append(lines, fmt.Sprintf("Passing command: `%s` (exit 0).", passCmdText))

	body, bodyTrunc := truncateMineBody(strings.Join(lines, "\n"), mineBodyLimit)
	return minedOccurrence{
		pattern:          MinePatternTestsRedToGreen,
		kind:             asymptoteobserve.LearningMemoryKindDebuggingPattern,
		failureSignature: sig.String(),
		dedupeKey:        lessonDedupeKey(failCmdText, passCmdText, sortedCleanFiles(cleanFiles)),
		title:            title,
		body:             body,
		applicability:    fmt.Sprintf("When `%s` fails with %s in this project", progLabel, sig.ErrorClass),
		summary:          fmt.Sprintf("Tests red to green (%s)", sig.String()),
		events:           events,
		truncated:        truncated || bodyTrunc,
	}, true
}

func buildFailThenFix(failEv asymptoteobserve.Event, failCmd asymptoteobserve.ParsedCommand, passEv asymptoteobserve.Event, editFiles []string, events []asymptoteobserve.Event, sig FailureSig, since time.Time) (minedOccurrence, bool) {
	if !anyEventSince(events, since) {
		return minedOccurrence{}, false
	}
	failCmdText, t1 := sanitizeMineText(eventCommandText(failEv), mineCommandLimit)
	passCmdText, t2 := sanitizeMineText(eventCommandText(passEv), mineCommandLimit)
	errSnippet, t3 := sanitizeErrorSnippet(eventErrorText(failEv), mineErrorLimit)
	cleanFiles, moreFiles, t4 := sanitizeFileList(editFiles, mineMaxListedFile)
	truncated := t1 || t2 || t3 || t4

	progLabel := sig.Program
	if sig.Subcommand != "" {
		progLabel += " " + sig.Subcommand
	}
	title := fmt.Sprintf("Fix failing %s (%s)", progLabel, sig.ErrorClass)
	title, _ = sanitizeMineText(title, mineTitleLimit)

	var lines []string
	lines = append(lines, fmt.Sprintf("Failing command: `%s` (%s).", failCmdText, exitSummary(failEv)))
	if errSnippet != "" {
		lines = append(lines, "Error: "+errSnippet)
	}
	if len(cleanFiles) > 0 {
		fileDesc := strings.Join(cleanFiles, ", ")
		if moreFiles > 0 {
			fileDesc += fmt.Sprintf(" (and %d more)", moreFiles)
		}
		lines = append(lines, "Edited files between runs: "+fileDesc)
	}
	lines = append(lines, fmt.Sprintf("Working command: `%s` (exit 0).", passCmdText))

	body, bodyTrunc := truncateMineBody(strings.Join(lines, "\n"), mineBodyLimit)
	_ = failCmd
	return minedOccurrence{
		pattern:          MinePatternFailThenFix,
		kind:             asymptoteobserve.LearningMemoryKindDebuggingPattern,
		failureSignature: sig.String(),
		dedupeKey:        lessonDedupeKey(failCmdText, passCmdText, sortedCleanFiles(cleanFiles)),
		title:            title,
		body:             body,
		applicability:    fmt.Sprintf("When `%s` fails with %s in this project", progLabel, sig.ErrorClass),
		summary:          fmt.Sprintf("Fail then fix (%s)", sig.String()),
		events:           events,
		truncated:        truncated || bodyTrunc,
	}, true
}

func buildUserCorrection(prevEv, promptEv asymptoteobserve.Event, promptText string, since time.Time) (minedOccurrence, bool) {
	events := []asymptoteobserve.Event{prevEv, promptEv}
	if !anyEventSince(events, since) {
		return minedOccurrence{}, false
	}
	sig, ok := ActionSignatureForEvent(prevEv, "user_correction")
	if !ok {
		return minedOccurrence{}, false
	}
	actionDesc, t1 := describeAgentAction(prevEv)
	cleanPrompt, t2 := sanitizeMineText(promptText, minePromptLimit)
	if cleanPrompt == "" {
		return minedOccurrence{}, false
	}
	truncated := t1 || t2

	progLabel := sig.Program
	if sig.Subcommand != "" {
		progLabel += " " + sig.Subcommand
	}
	title := fmt.Sprintf("User correction after %s", progLabel)
	title, _ = sanitizeMineText(title, mineTitleLimit)

	lines := []string{
		fmt.Sprintf("Preceding agent action: %s.", actionDesc),
		fmt.Sprintf("User correction: %q", cleanPrompt),
	}
	body, bodyTrunc := truncateMineBody(strings.Join(lines, "\n"), mineBodyLimit)
	return minedOccurrence{
		pattern:          MinePatternUserCorrection,
		kind:             asymptoteobserve.LearningMemoryKindCorrection,
		failureSignature: sig.String(),
		dedupeKey:        lessonDedupeKey(actionDesc, cleanPrompt),
		title:            title,
		body:             body,
		applicability:    fmt.Sprintf("Before running %s in this project", progLabel),
		summary:          fmt.Sprintf("User correction (%s)", sig.String()),
		events:           events,
		truncated:        truncated || bodyTrunc,
	}, true
}

func buildDeniedApproval(denyEv, altEv asymptoteobserve.Event, since time.Time) (minedOccurrence, bool) {
	events := []asymptoteobserve.Event{denyEv, altEv}
	if !anyEventSince(events, since) {
		return minedOccurrence{}, false
	}
	sig, ok := ActionSignatureForEvent(denyEv, "denied")
	if !ok {
		return minedOccurrence{}, false
	}
	deniedDesc, t1 := describeAgentAction(denyEv)
	altDesc, t2 := describeAgentAction(altEv)
	truncated := t1 || t2

	progLabel := sig.Program
	if sig.Subcommand != "" {
		progLabel += " " + sig.Subcommand
	}
	title := fmt.Sprintf("Denied %s; use alternative approach", progLabel)
	title, _ = sanitizeMineText(title, mineTitleLimit)

	lines := []string{
		fmt.Sprintf("Denied action: %s.", deniedDesc),
		fmt.Sprintf("Alternative action used instead: %s.", altDesc),
	}
	body, bodyTrunc := truncateMineBody(strings.Join(lines, "\n"), mineBodyLimit)
	return minedOccurrence{
		pattern:          MinePatternDeniedApproval,
		kind:             asymptoteobserve.LearningMemoryKindGotcha,
		failureSignature: sig.String(),
		dedupeKey:        lessonDedupeKey(deniedDesc, altDesc),
		title:            title,
		body:             body,
		applicability:    fmt.Sprintf("When considering %s in this project", progLabel),
		summary:          fmt.Sprintf("Denied approval followed by alternative (%s)", sig.String()),
		events:           events,
		truncated:        truncated || bodyTrunc,
	}, true
}

func (g *minedCandidateGroup) addEvidence(event asymptoteobserve.Event, summary string, truncated bool) bool {
	traceID := evidenceTraceID(event)
	eventID := strings.TrimSpace(event.Event.ID)
	if traceID == "" || eventID == "" {
		return false
	}
	g.sessions[evidenceSessionID(event, traceID)] = true
	for i := range g.evidence {
		if g.evidence[i].TraceID != traceID {
			continue
		}
		if truncated {
			g.evidence[i].Truncated = true
		}
		if slices.Contains(g.evidence[i].EventIDs, eventID) {
			return false
		}
		g.evidence[i].EventIDs = append(g.evidence[i].EventIDs, eventID)
		return true
	}
	g.evidence = append(g.evidence, asymptoteobserve.LearningEvidenceV1{
		TraceID:   traceID,
		EventIDs:  []string{eventID},
		Summary:   summary,
		Redacted:  true,
		Truncated: truncated,
	})
	return true
}

func (g *minedCandidateGroup) candidate(project asymptoteobserve.LearningProjectV1) asymptoteobserve.LearningCandidateV1 {
	sort.Slice(g.evidence, func(i, j int) bool { return g.evidence[i].TraceID < g.evidence[j].TraceID })
	body := g.body
	if g.occurrences > 1 {
		note := fmt.Sprintf("\n\nObserved %s across %s.", countNoun(g.occurrences, "time", "times"), countNoun(len(g.sessions), "session", "sessions"))
		body, _ = truncateMineBody(body+note, mineBodyLimit)
	}
	candidate := asymptoteobserve.LearningCandidateV1{
		SchemaVersion:    asymptoteobserve.LearningSchemaVersion,
		State:            asymptoteobserve.LearningCandidateStateCandidate,
		Kind:             g.kind,
		Title:            g.title,
		Body:             body,
		Applicability:    g.applicability,
		Tags:             []string{beaconTag, g.kind, "mined", string(g.pattern)},
		Project:          project,
		FailureSignature: g.failureSignature,
		Evidence:         append([]asymptoteobserve.LearningEvidenceV1(nil), g.evidence...),
	}
	candidate.ID = idFor("candidate", project.ID, "mine", string(g.pattern), g.failureSignature, g.dedupeKey)
	return candidate
}

func lessonDedupeKey(parts ...string) string {
	norm := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.ToLower(strings.TrimSpace(p))
		p = strings.Join(strings.Fields(p), " ")
		p = strings.TrimRight(p, ".,;:!?")
		if p != "" {
			norm = append(norm, p)
		}
	}
	return strings.Join(norm, "\x00")
}

func sortedCleanFiles(files []string) string {
	if len(files) == 0 {
		return ""
	}
	cp := append([]string(nil), files...)
	sort.Strings(cp)
	return strings.Join(cp, ",")
}

// isBlindRetry reports whether phases[passIdx] simply re-ran the exact same command as
// phases[failIdx] without any intervening substantive action (ignoring non-substantive lifecycle
// phases and any pre-tool invocation phase belonging to the retry or failure call itself).
func isBlindRetry(phases []asymptoteobserve.PhaseView, failIdx, passIdx int) bool {
	failCmd := strings.TrimSpace(eventCommandText(phases[failIdx].Event))
	passCmd := strings.TrimSpace(eventCommandText(phases[passIdx].Event))
	if failCmd == "" || failCmd != passCmd {
		return false
	}
	failCall := denialCallIdentity(phases[failIdx])
	passCall := denialCallIdentity(phases[passIdx])
	for k := failIdx + 1; k < passIdx; k++ {
		ev := phases[k].Event
		if !isSubstantiveAgentAction(ev) {
			continue
		}
		midCall := denialCallIdentity(phases[k])
		if midCall != "" && (midCall == passCall || midCall == failCall) {
			continue
		}
		// Some runtimes emit a pre-tool `tool.invoked` phase without a call ID right before the
		// retry's `command.executed` result; treat an identical-command invocation with no exit
		// code as part of the retry itself.
		if strings.EqualFold(strings.TrimSpace(ev.Event.Action), "tool.invoked") &&
			(ev.Command == nil || ev.Command.ExitCode == nil) &&
			strings.TrimSpace(eventCommandText(ev)) == passCmd {
			continue
		}
		return false
	}
	return true
}

func failingCommandOf(ev asymptoteobserve.Event) (asymptoteobserve.ParsedCommand, bool) {
	if DeniedFindingEvent(ev) || isBenignExitOne(ev) {
		return asymptoteobserve.ParsedCommand{}, false
	}
	cmd, ok := PrimaryParsedCommand(ev)
	if !ok {
		return asymptoteobserve.ParsedCommand{}, false
	}
	code, hasCode := commandExitCode(ev)
	if hasCode && code != 0 {
		return cmd, true
	}
	if !hasCode && isFailedEventAction(ev) {
		return cmd, true
	}
	return asymptoteobserve.ParsedCommand{}, false
}

func succeedingCommandOf(ev asymptoteobserve.Event) (asymptoteobserve.ParsedCommand, bool) {
	if DeniedFindingEvent(ev) || isFailedEventAction(ev) || ev.Error != nil {
		return asymptoteobserve.ParsedCommand{}, false
	}
	code, hasCode := commandExitCode(ev)
	if !hasCode || code != 0 {
		return asymptoteobserve.ParsedCommand{}, false
	}
	return PrimaryParsedCommand(ev)
}

// commandsRelated reports whether two parsed command lines are related by sharing a primary
// program (with matching subcommand when both carry one), belonging to the same tool family with
// a matching subcommand, overlapping meaningful arguments, or targeting the same file path.
func commandsRelated(a, b []asymptoteobserve.ParsedCommand) bool {
	pa, okA := primaryFromParsed(a)
	pb, okB := primaryFromParsed(b)
	if !okA || !okB {
		return false
	}
	progA := normalizeSignatureToken(pa.Name)
	progB := normalizeSignatureToken(pb.Name)
	subA, subB := commandSubcommand(pa), commandSubcommand(pb)
	if progA != "" && progA == progB {
		if subA != "" && subB != "" {
			// Require matching subcommands for the same subcommand-oriented program so e.g. a
			// failed `git push` is never paired with `git status` or `go test` with `go vet`.
			return subA == subB
		}
		if subA == "" && subB == "" {
			return true
		}
	}
	if sameToolFamily(progA, progB) {
		if subA != "" && subA == subB {
			return true
		}
	}
	wordsA := meaningfulCommandWords(a)
	wordsB := meaningfulCommandWords(b)
	for w := range wordsA {
		if wordsB[w] {
			return true
		}
	}
	targetsA := commandTargets(a)
	targetsB := commandTargets(b)
	for t := range targetsA {
		if targetsB[t] {
			return true
		}
	}
	return false
}

func meaningfulCommandWords(cmds []asymptoteobserve.ParsedCommand) map[string]bool {
	out := map[string]bool{}
	for _, c := range cmds {
		if shellSetupBuiltins[normalizeSignatureToken(c.Name)] {
			continue
		}
		for _, raw := range parsedCommandArgs(c) {
			w := strings.ToLower(strings.TrimSpace(raw))
			if len(w) < 3 || strings.HasPrefix(w, "-") || commonCommandWords[w] {
				continue
			}
			out[w] = true
		}
	}
	return out
}

func commandTargets(cmds []asymptoteobserve.ParsedCommand) map[string]bool {
	out := map[string]bool{}
	add := func(p string) {
		p = normalizeFileToken(p)
		if p != "" {
			out[p] = true
		}
	}
	for _, c := range cmds {
		for _, r := range c.FileReads {
			add(r.Path)
		}
		for _, w := range c.FileWrites {
			add(w.Path)
		}
		for _, raw := range parsedCommandArgs(c) {
			if strings.ContainsAny(raw, `/\.`) && !strings.HasPrefix(raw, "-") {
				add(raw)
			}
		}
	}
	return out
}

func normalizeFileToken(p string) string {
	p = strings.TrimSpace(strings.ReplaceAll(p, `\`, "/"))
	p = strings.TrimPrefix(p, "./")
	if p == "" || p == "." || p == "/" || p == "..." {
		return ""
	}
	return strings.ToLower(path.Clean(p))
}

func editedFilesOf(ev asymptoteobserve.Event) []string {
	var files []string
	action := strings.ToLower(strings.TrimSpace(ev.Event.Action))
	if ev.File != nil && strings.TrimSpace(ev.File.Path) != "" {
		op := strings.ToLower(strings.TrimSpace(ev.File.Operation))
		if isFileEditAction(action) || op == "write" || op == "modify" || op == "edit" || op == "create" || op == "delete" || op == "patch" {
			files = append(files, strings.TrimSpace(ev.File.Path))
		}
	}
	if len(files) == 0 && isFileEditAction(action) && ev.Tool != nil && strings.TrimSpace(ev.Tool.Path) != "" {
		files = append(files, strings.TrimSpace(ev.Tool.Path))
	}
	if len(files) == 0 {
		cmds := EventParsedCommands(ev)
		if primary, ok := primaryFromParsed(cmds); ok && IsTestCommand(primary) {
			return nil
		}
		for _, cmd := range cmds {
			// Skip trailing `| tee <log>` output captures; they record command output rather than
			// editing project files.
			if cmd.Stage > 0 && normalizeSignatureToken(cmd.Name) == "tee" {
				continue
			}
			for _, w := range cmd.FileWrites {
				if p := strings.TrimSpace(w.Path); p != "" {
					files = append(files, p)
				}
			}
		}
	}
	return files
}

func isFileEditAction(action string) bool {
	switch action {
	case "file.modified", "file.created", "file.deleted", "file.written", "file.edited", "file.patched":
		return true
	default:
		return false
	}
}

func isSubstantiveAgentAction(ev asymptoteobserve.Event) bool {
	action := strings.ToLower(strings.TrimSpace(ev.Event.Action))
	if action == "" || strings.HasPrefix(action, "session.") || strings.HasPrefix(action, "model.") || strings.HasPrefix(action, "agent.") || action == "prompt.submitted" {
		return false
	}
	if asymptoteobserve.IsPayloadlessTurnEnd(ev) {
		return false
	}
	if eventCommandText(ev) != "" {
		return true
	}
	if ev.File != nil && strings.TrimSpace(ev.File.Path) != "" {
		return true
	}
	if ev.MCP != nil && (strings.TrimSpace(ev.MCP.Server) != "" || strings.TrimSpace(ev.MCP.Tool) != "") {
		return true
	}
	if ev.Tool != nil && strings.TrimSpace(ev.Tool.Name) != "" {
		return true
	}
	return false
}

// isUserCorrectionPrompt conservatively detects user prompts that immediately correct a preceding
// agent action (e.g. "no, use ...", "don't ...", "instead ...").
func isUserCorrectionPrompt(text string) bool {
	trimmed := strings.TrimSpace(text)
	if utf8.RuneCountInString(trimmed) < minCorrectionRunes {
		return false
	}
	lower := strings.ToLower(trimmed)
	for _, prefix := range correctionPrefixes {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	if strings.Contains(lower, " instead") && (strings.HasPrefix(lower, "use ") || strings.HasPrefix(lower, "please use ") || strings.HasPrefix(lower, "run ") || strings.HasPrefix(lower, "try ")) {
		return true
	}
	if strings.Contains(lower, " rather than ") {
		return true
	}
	return false
}

var correctionPrefixes = []string{
	"no,",
	"no.",
	"no —",
	"no -",
	"no use ",
	"no don't ",
	"no do not ",
	"no stop ",
	"no please ",
	"no keep ",
	"no revert ",
	"no undo ",
	"nope,",
	"nope ",
	"don't ",
	"dont ",
	"do not ",
	"please don't ",
	"please do not ",
	"stop ",
	"never ",
	"instead,",
	"instead ",
	"actually,",
	"actually ",
	"that's wrong",
	"that is wrong",
	"wrong,",
	"wrong ",
	"not that",
	"not `",
	"not \"",
	"revert ",
	"undo ",
}

func denialCallIdentity(phase asymptoteobserve.PhaseView) string {
	if phase.CallKey != "" {
		return phase.CallKey
	}
	if id := asymptoteobserve.ToolCallID(&phase.Event); id != "" {
		return id
	}
	if phase.ActionID != "" {
		return phase.ActionID
	}
	if phase.Event.Action != nil {
		return strings.TrimSpace(phase.Event.Action.ID)
	}
	return ""
}

func describeAgentAction(ev asymptoteobserve.Event) (string, bool) {
	if cmd := eventCommandText(ev); cmd != "" {
		clean, trunc := sanitizeMineText(cmd, mineCommandLimit)
		return fmt.Sprintf("command `%s`", clean), trunc
	}
	if ev.MCP != nil {
		name := strings.Trim(strings.TrimSpace(ev.MCP.Server)+"."+strings.TrimSpace(ev.MCP.Tool), ".")
		if name != "" {
			clean, trunc := sanitizeMineText(name, mineCommandLimit)
			return fmt.Sprintf("MCP tool `%s`", clean), trunc
		}
	}
	if ev.File != nil && strings.TrimSpace(ev.File.Path) != "" {
		p, trunc := sanitizeMineText(ev.File.Path, mineCommandLimit)
		op := strings.TrimSpace(ev.File.Operation)
		if op == "" {
			op = strings.TrimPrefix(strings.TrimSpace(ev.Event.Action), "file.")
		}
		if op == "" {
			op = "access"
		}
		return fmt.Sprintf("file %s on `%s`", op, p), trunc
	}
	if ev.Tool != nil && strings.TrimSpace(ev.Tool.Name) != "" {
		name, t1 := sanitizeMineText(ev.Tool.Name, 60)
		if strings.TrimSpace(ev.Tool.Path) != "" {
			p, t2 := sanitizeMineText(ev.Tool.Path, mineCommandLimit)
			return fmt.Sprintf("tool `%s` on `%s`", name, p), t1 || t2
		}
		return fmt.Sprintf("tool `%s`", name), t1
	}
	action, trunc := sanitizeMineText(ev.Event.Action, 60)
	return action, trunc
}

func exitSummary(ev asymptoteobserve.Event) string {
	if code, ok := commandExitCode(ev); ok {
		return fmt.Sprintf("exit %d", code)
	}
	return "failed"
}

func anyEventSince(events []asymptoteobserve.Event, since time.Time) bool {
	if since.IsZero() {
		return true
	}
	for _, ev := range events {
		at, err := asymptoteobserve.ParseTimestamp(ev.Timestamp)
		if err == nil && !at.Before(since) {
			return true
		}
	}
	return false
}

func sanitizeMineText(value string, limit int) (string, bool) {
	// Strip terminal-hidden characters BEFORE secret redaction so a credential split by a
	// zero-width or bidi rune cannot evade RedactString and reassemble afterward.
	value = stripHiddenText(normalizeLineEndings(strings.TrimSpace(value)))
	value = asymptoteobserve.RedactString(value)
	value = stripHiddenText(value)
	value = strings.Join(strings.Fields(value), " ")
	if limit <= 0 || utf8.RuneCountInString(value) <= limit {
		return value, false
	}
	runes := []rune(value)
	if limit <= 1 {
		return string(runes[:limit]), true
	}
	return string(runes[:limit-1]) + "…", true
}

func sanitizeErrorSnippet(output string, limit int) (string, bool) {
	output = stripHiddenText(normalizeLineEndings(output))
	output = asymptoteobserve.RedactString(output)
	output = stripHiddenText(output)
	lines := strings.Split(output, "\n")
	chosen := ""
	for _, line := range lines {
		trimmed := strings.Join(strings.Fields(line), " ")
		if trimmed == "" {
			continue
		}
		lower := strings.ToLower(trimmed)
		if strings.Contains(lower, "error") || strings.Contains(lower, "fail") ||
			strings.Contains(lower, "denied") || strings.Contains(lower, "not found") ||
			strings.Contains(lower, "cannot ") || strings.Contains(lower, "undefined:") ||
			strings.Contains(lower, "unknown flag") || strings.Contains(lower, "exception") {
			chosen = trimmed
			break
		}
		if chosen == "" {
			chosen = trimmed
		}
	}
	if chosen == "" {
		return "", false
	}
	return sanitizeMineText(chosen, limit)
}

func sanitizeFileList(files []string, maxFiles int) ([]string, int, bool) {
	var clean []string
	truncated := false
	more := 0
	for _, f := range files {
		c, t := sanitizeMineText(f, 120)
		if c == "" {
			continue
		}
		if t {
			truncated = true
		}
		if len(clean) >= maxFiles {
			more++
			truncated = true
			continue
		}
		clean = append(clean, c)
	}
	return clean, more, truncated
}

func shortFileSummary(files []string) string {
	if len(files) == 0 {
		return "project files"
	}
	first := path.Base(strings.ReplaceAll(files[0], `\`, "/"))
	if len(files) == 1 {
		return first
	}
	return fmt.Sprintf("%s and %d more", first, len(files)-1)
}

func truncateMineBody(body string, limit int) (string, bool) {
	body = stripHiddenText(normalizeLineEndings(body))
	body = asymptoteobserve.RedactString(body)
	body = stripHiddenText(body)
	if limit <= 0 || utf8.RuneCountInString(body) <= limit {
		return body, false
	}
	runes := []rune(body)
	return string(runes[:limit-1]) + "…", true
}

func sameToolFamily(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	fa, okA := toolFamilies[a]
	fb, okB := toolFamilies[b]
	return okA && okB && fa == fb
}

var toolFamilies = map[string]string{
	"npm": "js-pkg", "pnpm": "js-pkg", "yarn": "js-pkg", "bun": "js-pkg",
	"pip": "py-pkg", "pip3": "py-pkg", "uv": "py-pkg", "poetry": "py-pkg",
	"python": "python", "python3": "python", "py": "python",
	"docker": "container", "podman": "container",
	"terraform": "iac", "tofu": "iac",
}

var commonCommandWords = map[string]bool{
	"run": true, "all": true, "true": true, "false": true, "yes": true, "and": true, "the": true,
	"for": true, "from": true, "with": true, "into": true, "out": true, "tmp": true, "dev": true,
	"null": true, "test": true, "build": true, "src": true, "bin": true, "lib": true, "./...": true, "...": true,
}
