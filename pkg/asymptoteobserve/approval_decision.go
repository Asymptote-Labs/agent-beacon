package asymptoteobserve

import "strings"

// The three outcomes an approval can have. They are the suffix of the approval.* action a writer
// records, and the one vocabulary every reader -- the dashboard's denied count, the approvals lens,
// the Elastic pipeline's event.outcome -- resolves a decision word into.
const (
	ApprovalOutcomeAllowed   = "allowed"
	ApprovalOutcomeDenied    = "denied"
	ApprovalOutcomeRequested = "requested"
)

// The decision words a writer records in approval.decision when the runtime stated none of its own:
// an inferred pre-tool allow, a policy deny (the words policy.decision already uses), a
// request nobody has answered yet, and a resolution payload that arrived without a decision.
//
// When the runtime does state a decision, approval.decision is that word verbatim, and the outcome
// lives in event.action (ApprovalAction). Rewriting the runtime's word into one of these would erase
// facts the word carries and the action cannot: Kimi Code's "cancelled" and "error" are denials no
// person made, and Hermes' and opencode's "once", "session" and "always" say how far an allow
// reaches. Detections match on approval.decision, so those distinctions stay where rules can see
// them.
const (
	ApprovalDecisionAllow     = "allow"
	ApprovalDecisionDeny      = "deny"
	ApprovalDecisionRequested = "requested"
	ApprovalDecisionUnknown   = "unknown"
)

// approvalDecisionOutcomes maps every decision word a runtime or Beacon itself is known to write
// onto the outcome it means. A word that is not here is a request: guessing it into allow or deny
// would be a claim about whether a tool ran that nothing stated.
//
// Where the words come from:
//   - Beacon's own: allow, deny (pre-tool inference, policy denies, Oh My Pi's boolean answer),
//     approve (what Oh My Pi's answer was recorded as in logs written before that), allowed, denied
//     (the Grok collector), block (goose's policy answer and the Grok collector).
//   - Claude Code's tool_decision: accept, reject.
//   - Codex's ReviewDecision: approved, approved_for_session, denied, abort, timed_out (its automatic
//     reviewer did not answer in time, and the call did not run), and the answers that also change a
//     policy: approved_with_amendment, approved_mcp_policy_amendment,
//     approved_with_network_policy_allow, denied_with_network_policy_deny.
//   - opencode's permission replies: once, always, reject, plus timeout, accepted and rejected.
//   - Hermes' post_approval_response choice: once, session, always, deny, timeout. Hermes itself
//     grants every choice that is not deny or timeout; Beacon grants only the ones it has seen, so a
//     new choice reads as a request until it is added here.
//   - Kimi Code's PermissionResult: approved, rejected, cancelled (withdrawn by an interrupt or an
//     ended turn) and error (the runtime failing to ask). The last two are denials because the call
//     did not run, and a reader counting blocked calls should count them.
//   - Devin CLI's rejection: reject.
//   - Spellings the approvals lens has always accepted: grant, granted, yes, decline, declined, no,
//     blocked.
//
// A timeout is a denial on every runtime that reports one: the call did not run, and silence is
// not consent.
var approvalDecisionOutcomes = map[string]string{
	"allow":                              ApprovalOutcomeAllowed,
	"allowed":                            ApprovalOutcomeAllowed,
	"approve":                            ApprovalOutcomeAllowed,
	"approved":                           ApprovalOutcomeAllowed,
	"approved_for_session":               ApprovalOutcomeAllowed,
	"approved_with_amendment":            ApprovalOutcomeAllowed,
	"approved_mcp_policy_amendment":      ApprovalOutcomeAllowed,
	"approved_with_network_policy_allow": ApprovalOutcomeAllowed,
	"accept":                             ApprovalOutcomeAllowed,
	"accepted":                           ApprovalOutcomeAllowed,
	"grant":                              ApprovalOutcomeAllowed,
	"granted":                            ApprovalOutcomeAllowed,
	"yes":                                ApprovalOutcomeAllowed,
	"once":                               ApprovalOutcomeAllowed,
	"session":                            ApprovalOutcomeAllowed,
	"always":                             ApprovalOutcomeAllowed,

	"deny":                            ApprovalOutcomeDenied,
	"denied":                          ApprovalOutcomeDenied,
	"reject":                          ApprovalOutcomeDenied,
	"rejected":                        ApprovalOutcomeDenied,
	"block":                           ApprovalOutcomeDenied,
	"blocked":                         ApprovalOutcomeDenied,
	"decline":                         ApprovalOutcomeDenied,
	"declined":                        ApprovalOutcomeDenied,
	"no":                              ApprovalOutcomeDenied,
	"timeout":                         ApprovalOutcomeDenied,
	"timed_out":                       ApprovalOutcomeDenied,
	"denied_with_network_policy_deny": ApprovalOutcomeDenied,
	"cancelled":                       ApprovalOutcomeDenied,
	"error":                           ApprovalOutcomeDenied,
	"abort":                           ApprovalOutcomeDenied,
}

// ApprovalOutcome resolves an approval decision word, as any runtime or Beacon writes it, into
// allowed, denied or requested. Case and surrounding space are ignored. An empty, unknown or
// "requested" word is a request, never a guess at either answer.
func ApprovalOutcome(decision string) string {
	if outcome, ok := approvalDecisionOutcomes[strings.ToLower(strings.TrimSpace(decision))]; ok {
		return outcome
	}
	return ApprovalOutcomeRequested
}

// ApprovalAction is the event action an approval with this decision is recorded under:
// approval.allowed, approval.denied or approval.requested. Every writer derives its action from the
// decision it records through this, so the action and the decision cannot disagree.
func ApprovalAction(decision string) string {
	return "approval." + ApprovalOutcome(decision)
}

// ApprovalOutcomeOf is how the approval event records was decided, "" for an event that records no
// approval: the one answer the dashboard's denied count, `beacon packages scan` and the trace
// projection read, so a line no two of them read alike cannot exist.
//
//   - The decision word, where the table resolves it to an answer (allowed or denied): it is the
//     runtime's own statement.
//   - Otherwise the action: approval.allowed or approval.denied, which a writer derived from a
//     decision (ApprovalAction) or a runtime named itself, and policy.blocked. A line whose word
//     the table does not know but whose action says denied is denied.
//   - Otherwise an enforcing policy's deny: the call did not run. A monitoring policy's deny
//     blocked nothing.
//   - Otherwise, for an event that is an approval at all (an approval block, an approval.* or
//     policy.* action), a request. A policy block alone on another event is the policy's verdict
//     on it, not an approval.
func ApprovalOutcomeOf(event Event) string {
	if event.Approval != nil {
		if outcome := ApprovalOutcome(event.Approval.Decision); outcome != ApprovalOutcomeRequested {
			return outcome
		}
	}
	action := strings.ToLower(strings.TrimSpace(event.Event.Action))
	switch action {
	case "approval." + ApprovalOutcomeAllowed:
		return ApprovalOutcomeAllowed
	case "approval." + ApprovalOutcomeDenied, "policy.blocked":
		return ApprovalOutcomeDenied
	}
	if event.Policy != nil && ApprovalOutcome(event.Policy.Decision) == ApprovalOutcomeDenied &&
		strings.EqualFold(strings.TrimSpace(event.Policy.Enforcement), "enforce") {
		return ApprovalOutcomeDenied
	}
	if event.Approval != nil || strings.HasPrefix(action, "approval.") || strings.HasPrefix(action, "policy.") {
		return ApprovalOutcomeRequested
	}
	return ""
}

// ApprovalDecisionAliases returns every decision word that resolves to allowed or denied, keyed by
// its lowercase spelling. It is a copy, for readers that cannot call ApprovalOutcome -- the Elastic
// ingest pipeline and the approvals lens carry the table themselves -- so a test can hold their
// tables to this one.
func ApprovalDecisionAliases() map[string]string {
	out := make(map[string]string, len(approvalDecisionOutcomes))
	for word, outcome := range approvalDecisionOutcomes {
		out[word] = outcome
	}
	return out
}
