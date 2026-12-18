package selfhost

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/dashboard"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/detect"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/learning"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/shellcmd"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/threatrules"
)

// generateCandidates runs only on an admin's request. Read the retained log once,
// including archives, and keep the scan local even if a CLI evaluator is configured.
func (s *Server) generateCandidates(ctx context.Context) (string, error) {
	if !s.generateMu.TryLock() {
		return "", errors.New("a scan is already running. Reload Memory in a moment to see its results")
	}
	defer s.generateMu.Unlock()
	rules, err := detect.LoadScanRules(true, "")
	var noRules *detect.NoRulesError
	if err != nil && !errors.As(err, &noRules) {
		return "", err
	}
	reports, err := dashboard.ReadScanEventsWithFallbackIDs(s.logPath, "")
	if err != nil {
		return "", err
	}
	if len(reports) == 0 {
		return "No recorded activity to scan yet.", nil
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	var report detect.ScanReport
	var phases []asymptoteobserve.PhaseView
	if rules != nil {
		report, phases = rules.JudgeWithPhases(reports)
	} else {
		phases = asymptoteobserve.ProjectPhases(reports)
	}
	drafts := generateDrafts(report.Findings, phases)
	if err := ctx.Err(); err != nil {
		return "", err
	}
	added, err := s.memory.InsertCandidates(drafts)
	if err != nil {
		return "", err
	}
	notice := fmt.Sprintf("Scanned %d recorded actions. ", len(phases))
	switch added {
	case 0:
		notice += "No new candidates found."
	case 1:
		notice += "Added 1 candidate for review."
	default:
		notice += fmt.Sprintf("Added %d candidates for review.", added)
	}
	if existing := len(drafts) - added; existing > 0 {
		notice += fmt.Sprintf(" Already in the queue or reviewed: %d.", existing)
	}
	if rules == nil || len(report.Invalid)+len(report.Skipped)+len(report.Failed) > 0 {
		notice += " Some security checks were unavailable. See Findings for details."
	}
	return notice, nil
}

type draftGroup struct {
	project  asymptoteobserve.LearningProjectV1
	findings []threatrules.Finding
	denials  []asymptoteobserve.PhaseView
	// One citation per distinct session for each check. Repeated attempts
	// within the same session do not establish a project workflow.
	checks map[string]map[string]asymptoteobserve.LearningEvidenceV1
}

// Use the server's repository keys across machines. Never fall back to the
// server's own working directory for a session with no project information.
func draftRepository(e asymptoteobserve.Event) string {
	name := lastSegment(e.Repository)
	if name == "" && e.Session != nil {
		name = lastSegment(e.Session.WorkingDirectory)
	}
	switch name {
	case "", ".", "..", "~":
		return ""
	}
	return strings.ToLower(name)
}

func generateDrafts(findings []threatrules.Finding, phases []asymptoteobserve.PhaseView) []asymptoteobserve.LearningCandidateV1 {
	groups := make(map[string]*draftGroup)
	groupFor := func(name string) *draftGroup {
		if groups[name] == nil {
			groups[name] = &draftGroup{project: projectFor(name, "", ""), checks: make(map[string]map[string]asymptoteobserve.LearningEvidenceV1)}
		}
		return groups[name]
	}
	for _, finding := range findings {
		if len(finding.Events) == 0 {
			continue
		}
		name := draftRepository(finding.Events[0])
		if name == "" || slices.ContainsFunc(finding.Events, func(e asymptoteobserve.Event) bool {
			return draftRepository(e) != name
		}) {
			continue
		}
		group := groupFor(name)
		group.findings = append(group.findings, finding)
	}
	for _, phase := range phases {
		e := phase.Event
		if learning.DeniedFindingEvent(e) {
			if repo := draftRepository(e); repo != "" {
				group := groupFor(repo)
				group.denials = append(group.denials, phase)
			}
			continue
		}
		if e.Event.Action != "command.executed" || e.Command == nil || e.Event.ID == "" ||
			e.Session == nil || e.Session.ID == "" || (e.Command.ExitCode != nil && *e.Command.ExitCode != 0) {
			continue
		}
		repo := draftRepository(e)
		if repo == "" {
			continue
		}
		line := shellcmd.Read(e.Command.Command)
		if line.Incomplete {
			continue
		}
		for _, command := range line.Commands {
			check := projectCheck(command)
			if check == "" {
				continue
			}
			group := groupFor(repo)
			if group.checks[check] == nil {
				group.checks[check] = make(map[string]asymptoteobserve.LearningEvidenceV1)
			}
			session := asymptoteobserve.SessionTraceID(asymptoteobserve.EventHarness(&e), e.Session.ID)
			group.checks[check][session] = asymptoteobserve.LearningEvidenceV1{
				TraceID: asymptoteobserve.TraceProjectionID(e), EventIDs: []string{e.Event.ID},
				Summary: "Recorded project check: " + check, Redacted: true,
			}
		}
	}
	var drafts []asymptoteobserve.LearningCandidateV1
	for _, name := range slices.Sorted(maps.Keys(groups)) {
		group := groups[name]
		gotchas, _ := learning.CandidatesFromFindings(group.project, group.findings, group.denials)
		drafts = append(drafts, gotchas...)
		for _, check := range slices.Sorted(maps.Keys(group.checks)) {
			sessions := group.checks[check]
			if len(sessions) < 2 {
				continue
			}
			draft := asymptoteobserve.LearningCandidateV1{
				Project: group.project, Kind: asymptoteobserve.LearningMemoryKindWorkflow,
				Title:         "Check changes with " + check,
				Body:          fmt.Sprintf("Multiple sessions used %s to check changes. Run it in the affected package or module and inspect the result before reporting that the change is verified.", check),
				Applicability: "When validating changes in this repository",
				Tags:          []string{"workflow", "verification"},
			}
			// Keep the same ID when another session uses this check.
			draft.ID = learning.CandidateID(draft)
			for _, session := range slices.Sorted(maps.Keys(sessions)) {
				draft.Evidence = append(draft.Evidence, sessions[session])
			}
			drafts = append(drafts, draft)
		}
	}
	return drafts
}

// Only use recognized command names and fixed targets. Never copy arbitrary
// arguments, credentials, shell fragments, or output into proposed guidance.
func projectCheck(cmd shellcmd.Command) string {
	i := cmd.ProgramIndex()
	if i < 0 || cmd.InScript {
		return ""
	}
	args := cmd.Argv[i+1:]
	name := cmd.Name()
	if name == "pytest" {
		return name
	}
	if len(args) == 0 || !args[0].Known {
		return ""
	}
	target := args[0].Text
	switch name {
	case "go", "cargo", "make":
		switch name + " " + target {
		case "go test", "go build", "go vet", "cargo check", "cargo test", "cargo build", "make test", "make check", "make build", "make lint":
			return name + " " + target
		}
	case "npm", "pnpm", "yarn", "bun":
		if target == "run" && len(args) > 1 && args[1].Known {
			name += " run"
			target = args[1].Text
		}
		switch target {
		case "test", "build", "lint", "check", "typecheck":
			return name + " " + target
		}
	}
	return ""
}
