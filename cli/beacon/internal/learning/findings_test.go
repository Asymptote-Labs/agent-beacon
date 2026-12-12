package learning

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/threatrules"
)

func TestCandidatesFromFindingsGroupsRuleAcrossSessionsAndRedacts(t *testing.T) {
	project := findingTestProject()
	secret := "sk-abcdefghijklmnopqrstuvwxyz012345"
	one := findingTestEvent("one", "event-one")
	one.Command = &asymptoteobserve.CommandInfo{Command: "cat ~/.aws/credentials " + secret}
	two := findingTestEvent("two", "event-two")
	findings := []threatrules.Finding{
		{ID: "finding-one", RuleID: "credential-file-read", Title: "Credential file read", Events: []asymptoteobserve.Event{one}},
		{ID: "finding-two", RuleID: "credential-file-read", Title: "Credential file read", Events: []asymptoteobserve.Event{two}},
	}
	candidates, counts := CandidatesFromFindings(project, findings, nil)
	if len(candidates) != 1 {
		t.Fatalf("candidates = %#v, want one", candidates)
	}
	candidate := candidates[0]
	if counts.Findings != 2 || candidate.Kind != asymptoteobserve.LearningMemoryKindGotcha || candidate.Title != "Scan rule credential-file-read fired in 2 sessions" || !strings.Contains(candidate.Body, "fired 2 times across 2 sessions") {
		t.Fatalf("candidate = %#v", candidate)
	}
	if strings.Contains(candidate.Body, secret) || strings.Contains(candidate.Title, secret) {
		t.Fatalf("candidate leaked matched content: %#v", candidate)
	}
	if len(candidate.Evidence) != 2 || candidate.Evidence[0].TraceID != "session:codex_cli:one" || candidate.Evidence[1].TraceID != "session:codex_cli:two" {
		t.Fatalf("evidence = %#v", candidate.Evidence)
	}
	if !candidate.Evidence[0].Redacted || len(candidate.Evidence[0].EventIDs) != 1 {
		t.Fatalf("evidence does not record redaction and event ids: %#v", candidate.Evidence)
	}
}

func TestCandidatesFromFindingsGroupsApprovalAndPolicyDenials(t *testing.T) {
	project := findingTestProject()
	one := findingTestEvent("one", "deny-one")
	one.Event.Action = "approval.denied"
	one.Tool = &asymptoteobserve.ToolInfo{Name: "Read", Path: `C:\Users\dev\秘密.txt`}
	two := findingTestEvent("two", "deny-two")
	two.Event.Action = "tool.invoked"
	two.Tool = &asymptoteobserve.ToolInfo{Name: "Read", Path: `C:\Users\dev\秘密.txt`}
	two.Policy = &asymptoteobserve.PolicyInfo{Decision: "DENY", Enforcement: "Enforce"}

	candidates, counts := CandidatesFromFindings(project, nil, findingDenialPhases(one, two, two))
	if len(candidates) != 1 {
		t.Fatalf("candidates = %#v, want one", candidates)
	}
	if counts.Denials != 2 || !strings.Contains(candidates[0].Body, "denied 2 attempts") || !strings.Contains(candidates[0].Body, `C:\Users\dev\秘密.txt`) {
		t.Fatalf("body = %q", candidates[0].Body)
	}
	if len(candidates[0].Evidence) != 2 {
		t.Fatalf("evidence = %#v", candidates[0].Evidence)
	}
}

func TestCandidatesFromFindingsUsesStableGroupIDWhenEvidenceGrows(t *testing.T) {
	project := findingTestProject()
	one := threatrules.Finding{ID: "one", RuleID: "credential-file-read", Title: "Credential file read", Events: []asymptoteobserve.Event{findingTestEvent("one", "event-one")}}
	two := threatrules.Finding{ID: "two", RuleID: "credential-file-read", Title: "Credential file read", Events: []asymptoteobserve.Event{findingTestEvent("two", "event-two")}}
	first, _ := CandidatesFromFindings(project, []threatrules.Finding{one}, nil)
	grown, _ := CandidatesFromFindings(project, []threatrules.Finding{one, two}, nil)
	if len(first) != 1 || len(grown) != 1 || first[0].ID != grown[0].ID {
		t.Fatalf("group id changed as evidence grew: %#v / %#v", first, grown)
	}
	if first[0].Body == grown[0].Body {
		t.Fatalf("test did not exercise a changed snapshot: %q", first[0].Body)
	}
}

func TestCandidatesFromFindingsGuardsIncompleteAndDuplicateInput(t *testing.T) {
	project := findingTestProject()
	valid := findingTestEvent("one", "event-one")
	findings := []threatrules.Finding{
		{},
		{RuleID: "no-events"},
		{RuleID: "credential-file-read", Title: strings.Repeat("界", 500), Events: []asymptoteobserve.Event{valid}},
		{RuleID: "credential-file-read", Title: strings.Repeat("界", 500), Events: []asymptoteobserve.Event{valid}},
	}
	candidates, counts := CandidatesFromFindings(project, findings, findingDenialPhases(asymptoteobserve.Event{Event: asymptoteobserve.EventInfo{Action: "approval.denied"}}))
	if len(candidates) != 1 {
		t.Fatalf("candidates = %#v, want only the evidenced rule", candidates)
	}
	if counts.Findings != 1 || counts.DroppedFindings != 2 || !strings.Contains(candidates[0].Body, "fired 1 time") || candidates[0].Title != "Scan rule credential-file-read fired in 1 session" || utf8.RuneCountInString(candidates[0].Body) > 700 {
		t.Fatalf("duplicate or huge input was not bounded: %q", candidates[0].Body)
	}
	if got, _ := CandidatesFromFindings(project, nil, nil); len(got) != 0 {
		t.Fatalf("empty input = %#v, want empty", got)
	}
}

func TestDeniedToolTargetAndEvidenceFallbacks(t *testing.T) {
	secret := "sk-abcdefghijklmnopqrstuvwxyz012345"
	tests := []struct {
		name       string
		event      asymptoteobserve.Event
		wantTool   string
		wantTarget string
	}{
		{"mcp", asymptoteobserve.Event{MCP: &asymptoteobserve.MCPInfo{Server: "github", Tool: "create_issue"}, Tool: &asymptoteobserve.ToolInfo{Command: "payload"}}, "github.create_issue", "payload"},
		{"command", asymptoteobserve.Event{Command: &asymptoteobserve.CommandInfo{Command: "sudo /usr/bin/curl api_key=" + secret}}, "command", "curl"},
		{"file", asymptoteobserve.Event{File: &asymptoteobserve.FileInfo{Path: "README.md"}}, "file", "README.md"},
		{"empty mcp command", asymptoteobserve.Event{MCP: &asymptoteobserve.MCPInfo{}, Command: &asymptoteobserve.CommandInfo{Command: "go test ./..."}}, "command", "go"},
		{"empty mcp file", asymptoteobserve.Event{MCP: &asymptoteobserve.MCPInfo{}, File: &asymptoteobserve.FileInfo{Path: "README.md"}}, "file", "README.md"},
		{"unparsed command", asymptoteobserve.Event{Command: &asymptoteobserve.CommandInfo{Command: "'"}}, "command", "unknown command"},
		{"unknown", asymptoteobserve.Event{}, "unknown tool", "unspecified target"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tool, target := deniedToolTarget(tc.event)
			if tool != tc.wantTool || target != tc.wantTarget {
				t.Fatalf("got (%q, %q), want (%q, %q)", tool, target, tc.wantTool, tc.wantTarget)
			}
		})
	}

	traceEvent := findingTestEvent("session", "event")
	traceEvent.Trace = &asymptoteobserve.TraceInfo{ID: "trace-id"}
	if got := evidenceTraceID(traceEvent); got != "trace:trace-id" {
		t.Fatalf("trace evidence id = %q", got)
	}
	eventOnly := asymptoteobserve.Event{Event: asymptoteobserve.EventInfo{ID: "event-only"}}
	if got := evidenceTraceID(eventOnly); got != "event:event-only" {
		t.Fatalf("event evidence id = %q", got)
	}
	if got := evidenceTraceID(asymptoteobserve.Event{}); got != "" {
		t.Fatalf("empty evidence id = %q", got)
	}
	if got := evidenceSessionID(findingTestEvent("session", "event"), "fallback"); got != "codex_cli\x00session" {
		t.Fatalf("session evidence id = %q", got)
	}
	if got := evidenceSessionID(eventOnly, "fallback"); got != "fallback" {
		t.Fatalf("session evidence fallback = %q", got)
	}
}

func TestDeniedFindingEventMatchesDashboardApprovalOutcomes(t *testing.T) {
	for _, decision := range []string{"deny", "rejected", "abort", "timeout", "cancelled"} {
		event := asymptoteobserve.Event{Approval: &asymptoteobserve.ApprovalInfo{Decision: decision}}
		if !DeniedFindingEvent(event) {
			t.Errorf("decision %q was not denied", decision)
		}
	}
	if !DeniedFindingEvent(asymptoteobserve.Event{Event: asymptoteobserve.EventInfo{Action: "approval.rejected"}}) {
		t.Fatal("approval action suffix was not resolved")
	}
	if DeniedFindingEvent(asymptoteobserve.Event{Event: asymptoteobserve.EventInfo{Action: "approval.denied"}, Approval: &asymptoteobserve.ApprovalInfo{Decision: "approve"}}) {
		t.Fatal("action suffix overrode the recorded approval decision")
	}
	if !DeniedFindingEvent(asymptoteobserve.Event{Policy: &asymptoteobserve.PolicyInfo{Decision: "DENY", Enforcement: "ENFORCE"}}) ||
		DeniedFindingEvent(asymptoteobserve.Event{Policy: &asymptoteobserve.PolicyInfo{Decision: "deny", Enforcement: "audit"}}) {
		t.Fatal("policy denial classification did not require enforcement")
	}
}

func TestCandidatesFromFindingsDeduplicatesDenialPhasesByCall(t *testing.T) {
	project := findingTestProject()
	approval := findingTestEvent("one", "approval")
	approval.Event.Action = "approval.denied"
	approval.Tool = &asymptoteobserve.ToolInfo{Name: "Bash"}
	approval.GenAI = &asymptoteobserve.GenAIInfo{Tool: &asymptoteobserve.GenAIToolInfo{Call: &asymptoteobserve.GenAIToolCallInfo{ID: "call-1"}}}
	policy := approval
	policy.Event.ID = "policy"
	policy.Event.Action = "tool.invoked"
	policy.Approval = nil
	policy.Policy = &asymptoteobserve.PolicyInfo{Decision: "deny", Enforcement: "enforce"}
	policy.Command = &asymptoteobserve.CommandInfo{Command: "git status --short"}

	candidates, counts := CandidatesFromFindings(project, nil, findingDenialPhases(approval, policy))
	if counts.Denials != 1 || len(candidates) != 1 || !strings.Contains(candidates[0].Body, "denied 1 attempt") || len(candidates[0].Evidence) != 1 || len(candidates[0].Evidence[0].EventIDs) != 2 {
		t.Fatalf("candidates = %#v counts = %#v", candidates, counts)
	}
	for _, text := range []string{candidates[0].Title, candidates[0].Body, candidates[0].Applicability} {
		if strings.Contains(text, "status --short") {
			t.Fatalf("candidate copied the full command: %q", text)
		}
	}
}

func TestCandidatesFromFindingsScopesToolCallIDsToSessions(t *testing.T) {
	denial := func(session, eventID string) asymptoteobserve.Event {
		event := findingTestEvent(session, eventID)
		event.Event.Action = "approval.denied"
		event.Tool = &asymptoteobserve.ToolInfo{Name: "Read", Path: "README.md"}
		event.GenAI = &asymptoteobserve.GenAIInfo{Tool: &asymptoteobserve.GenAIToolInfo{Call: &asymptoteobserve.GenAIToolCallInfo{ID: "call-1"}}}
		return event
	}
	candidates, counts := CandidatesFromFindings(findingTestProject(), nil, findingDenialPhases(denial("one", "one"), denial("two", "two")))
	if counts.Denials != 2 || len(candidates) != 1 || len(candidates[0].Evidence) != 2 {
		t.Fatalf("candidates = %#v counts = %#v", candidates, counts)
	}
}

func TestCandidatesFromFindingsKeepsDenialsOfAReusedIDApartByUID(t *testing.T) {
	// Oh My Pi issues one call id again for a later call and names each call and approval by a uid
	// of its own, so two denials under one id are two attempts.
	denial := func(eventID, uid, command string) asymptoteobserve.Event {
		event := findingTestEvent("one", eventID)
		event.Harness = asymptoteobserve.HarnessInfo{Name: "omp"}
		event.Event.Action = "approval.denied"
		event.Tool = &asymptoteobserve.ToolInfo{Name: "bash"}
		event.Command = &asymptoteobserve.CommandInfo{Command: command}
		event.GenAI = &asymptoteobserve.GenAIInfo{Tool: &asymptoteobserve.GenAIToolInfo{Call: &asymptoteobserve.GenAIToolCallInfo{ID: "call-1", UID: uid}}}
		return event
	}
	candidates, counts := CandidatesFromFindings(findingTestProject(), nil, findingDenialPhases(denial("one", "uid-1", "rm -rf build"), denial("two", "uid-2", "curl example.com")))
	if counts.Denials != 2 || len(candidates) != 2 {
		t.Fatalf("candidates = %#v counts = %#v", candidates, counts)
	}
	for _, candidate := range candidates {
		if !strings.Contains(candidate.Body, "denied 1 attempt") || len(candidate.Evidence) != 1 || len(candidate.Evidence[0].EventIDs) != 1 {
			t.Fatalf("candidate = %#v", candidate)
		}
	}
}

func TestCandidatesFromFindingsFallsBackToActionIDForDenialDedup(t *testing.T) {
	one := findingTestEvent("one", "one")
	one.Event.Action = "approval.denied"
	one.Action = &asymptoteobserve.ActionInfo{ID: "action-1", Kind: asymptoteobserve.ActionKindApproval}
	one.File = &asymptoteobserve.FileInfo{Path: "README.md"}
	two := one
	two.Event.ID = "two"
	two.Policy = &asymptoteobserve.PolicyInfo{Decision: "deny", Enforcement: "enforce"}
	candidates, counts := CandidatesFromFindings(findingTestProject(), nil, findingDenialPhases(one, two))
	if counts.Denials != 1 || len(candidates) != 1 || len(candidates[0].Evidence[0].EventIDs) != 2 {
		t.Fatalf("candidates = %#v counts = %#v", candidates, counts)
	}
}

func TestCandidatesFromFindingsReportsFindingWithoutEvidence(t *testing.T) {
	finding := threatrules.Finding{RuleID: "rule", Events: []asymptoteobserve.Event{{}}}
	candidates, counts := CandidatesFromFindings(findingTestProject(), []threatrules.Finding{finding}, nil)
	if len(candidates) != 0 || counts.DroppedFindings != 1 {
		t.Fatalf("candidates = %#v counts = %#v", candidates, counts)
	}
}

func findingTestProject() asymptoteobserve.LearningProjectV1 {
	return asymptoteobserve.LearningProjectV1{ID: "sha256:project", Path: "/repo"}
}

func findingTestEvent(session, eventID string) asymptoteobserve.Event {
	return asymptoteobserve.Event{
		Timestamp: "2026-12-10T10:00:00Z",
		Event:     asymptoteobserve.EventInfo{ID: eventID, Action: "file.read"},
		Harness:   asymptoteobserve.HarnessInfo{Name: "codex"},
		Session:   &asymptoteobserve.SessionInfo{ID: session, WorkingDirectory: "/repo"},
	}
}

func findingDenialPhases(events ...asymptoteobserve.Event) []asymptoteobserve.PhaseView {
	return asymptoteobserve.ProjectPhases(events)
}
