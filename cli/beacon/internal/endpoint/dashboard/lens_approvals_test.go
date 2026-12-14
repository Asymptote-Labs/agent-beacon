package dashboard

import (
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// The approvals and MCP lenses count a decision as allowed or denied by the trace's
// approval.outcome alone, because a lens runs in a sandboxed frame and cannot call into Go. Every
// event that records an approval must carry the outcome the dashboard's denied count gives it, or
// a lens's counts disagree with the summary on the very rows it lists: a runtime's own decision
// word, an action that says denied over a word Beacon does not know, and a policy's block that
// carries no approval block of its own.
func TestTraceApprovalOutcomeIsTheDashboards(t *testing.T) {
	approval := func(action, decision string) schema.Event {
		e := schema.Event{Event: schema.EventInfo{Action: action, Category: "approval"}}
		if decision != "" {
			e.Approval = &schema.ApprovalInfo{Required: true, Decision: decision}
		}
		return e
	}
	policy := func(action, decision, enforcement string) schema.Event {
		e := schema.Event{Event: schema.EventInfo{Action: action, Category: "approval"}}
		e.Policy = &schema.PolicyInfo{ID: "p", Decision: decision, Enforcement: enforcement}
		return e
	}
	cases := map[string]struct {
		event schema.Event
		want  string
	}{
		"claude code reject":           {approval("approval.denied", "reject"), asymptoteobserve.ApprovalOutcomeDenied},
		"denied action, unknown word":  {approval("approval.denied", "interrupted"), asymptoteobserve.ApprovalOutcomeDenied},
		"unanswered":                   {approval("approval.requested", ""), asymptoteobserve.ApprovalOutcomeRequested},
		"policy block, no approval":    {policy("policy.blocked", "deny", "enforce"), asymptoteobserve.ApprovalOutcomeDenied},
		"monitoring policy's deny":     {policy("approval.requested", "deny", "monitor"), asymptoteobserve.ApprovalOutcomeRequested},
		"hermes session-wide approval": {approval("approval.allowed", "session"), asymptoteobserve.ApprovalOutcomeAllowed},
	}
	for word, outcome := range asymptoteobserve.ApprovalDecisionAliases() {
		cases["decision "+word] = struct {
			event schema.Event
			want  string
		}{approval("approval.requested", word), outcome}
	}
	for name, tc := range cases {
		record := EventRecord{ID: "line-1", Event: tc.event}
		te := traceEventFromRecord(record, 1)
		if te.Approval == nil || te.Approval.Outcome != tc.want {
			t.Errorf("%s: trace approval = %+v, want outcome %q", name, te.Approval, tc.want)
		}
		if denied := approvalDenied(tc.event); denied != (tc.want == asymptoteobserve.ApprovalOutcomeDenied) {
			t.Errorf("%s: the summary counts it denied=%t, the trace says %q", name, denied, tc.want)
		}
	}
}
