package asymptoteobserve

import "testing"

// Each runtime's own decision words resolve to the outcome the runtime meant, so a writer that
// records the word verbatim and a reader that resolves it agree on whether the call ran.
func TestApprovalOutcomeReadsEveryRuntimesWords(t *testing.T) {
	for _, tc := range []struct {
		decision, outcome string
	}{
		{"allow", ApprovalOutcomeAllowed},    // Beacon's pre-tool inference
		{"approve", ApprovalOutcomeAllowed},  // Pi-family hooks
		{"accept", ApprovalOutcomeAllowed},   // Claude Code tool_decision
		{"approved", ApprovalOutcomeAllowed}, // Codex and Kimi Code
		{"approved_for_session", ApprovalOutcomeAllowed},
		{"approved_with_amendment", ApprovalOutcomeAllowed},
		{"approved_mcp_policy_amendment", ApprovalOutcomeAllowed},
		{"approved_with_network_policy_allow", ApprovalOutcomeAllowed},
		{"once", ApprovalOutcomeAllowed}, // opencode and Hermes
		{"session", ApprovalOutcomeAllowed},
		{"always", ApprovalOutcomeAllowed},
		{" Allowed ", ApprovalOutcomeAllowed},
		{"deny", ApprovalOutcomeDenied},
		{"reject", ApprovalOutcomeDenied},
		{"timeout", ApprovalOutcomeDenied},
		{"timed_out", ApprovalOutcomeDenied},
		{"denied_with_network_policy_deny", ApprovalOutcomeDenied},
		{"cancelled", ApprovalOutcomeDenied}, // Kimi Code: the call did not run
		{"error", ApprovalOutcomeDenied},
		{"abort", ApprovalOutcomeDenied},
		{"BLOCK", ApprovalOutcomeDenied},
		{"", ApprovalOutcomeRequested},
		{"requested", ApprovalOutcomeRequested},
		{"unknown", ApprovalOutcomeRequested},
		{"deferred", ApprovalOutcomeRequested}, // a word no runtime has defined is not guessed at
	} {
		if got := ApprovalOutcome(tc.decision); got != tc.outcome {
			t.Errorf("ApprovalOutcome(%q) = %q, want %q", tc.decision, got, tc.outcome)
		}
		if got, want := ApprovalAction(tc.decision), "approval."+tc.outcome; got != want {
			t.Errorf("ApprovalAction(%q) = %q, want %q", tc.decision, got, want)
		}
	}
}

// The words Beacon writes when a runtime states none must resolve to what they say.
func TestApprovalDecisionConstantsResolve(t *testing.T) {
	for decision, outcome := range map[string]string{
		ApprovalDecisionAllow:     ApprovalOutcomeAllowed,
		ApprovalDecisionDeny:      ApprovalOutcomeDenied,
		ApprovalDecisionRequested: ApprovalOutcomeRequested,
		ApprovalDecisionUnknown:   ApprovalOutcomeRequested,
	} {
		if got := ApprovalOutcome(decision); got != outcome {
			t.Errorf("ApprovalOutcome(%q) = %q, want %q", decision, got, outcome)
		}
	}
}
