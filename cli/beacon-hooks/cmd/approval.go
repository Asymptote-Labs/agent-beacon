package cmd

import (
	"strings"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// setApproval writes the approval block onto fields and returns the action the event is recorded
// under.
//
// Every hook writer that records an approval goes through here, so the block has one key set --
// required, decision, and reason when one was given -- and the action is derived from the decision
// it carries rather than chosen beside it. Before, each runtime spelled both by hand, and they
// disagreed: one wrote "approve" where another wrote "allow", one mapped a word to allowed that
// another left as a request, and nothing stopped an action from contradicting its own decision.
//
// decision is the runtime's own word when it stated one, verbatim, or one of the
// asymptoteobserve.ApprovalDecision* words when it did not; asymptoteobserve.ApprovalAction says
// what each means. A blank decision is recorded as unknown: an approval payload that arrived
// without an answer is a request, and recording it as one is the honest reading. A blank reason is
// left out rather than written empty, so a reader can tell "no reason given" from a reason.
func setApproval(fields map[string]interface{}, decision, reason string) string {
	decision = strings.TrimSpace(decision)
	if decision == "" {
		decision = asymptoteobserve.ApprovalDecisionUnknown
	}
	approval := map[string]interface{}{"required": true, "decision": decision}
	if reason = strings.TrimSpace(reason); reason != "" {
		approval["reason"] = reason
	}
	fields["approval"] = approval
	return asymptoteobserve.ApprovalAction(decision)
}
