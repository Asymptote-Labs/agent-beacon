package dashboard

import (
	"sort"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

type Count struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

type Summary struct {
	TotalEvents              int            `json:"total_events"`
	LastEventTime            string         `json:"last_event_time,omitempty"`
	ActiveSessions           int            `json:"active_sessions"`
	MalformedLines           int            `json:"malformed_lines"`
	CountsByAction           map[string]int `json:"counts_by_action"`
	CountsByHarness          map[string]int `json:"counts_by_harness"`
	CountsBySeverity         map[string]int `json:"counts_by_severity"`
	CountsByCategory         map[string]int `json:"counts_by_category"`
	CountsByApprovalDecision map[string]int `json:"counts_by_approval_decision"`
	CountsByMCPServer        map[string]int `json:"counts_by_mcp_server"`
	CountsByRepository       map[string]int `json:"counts_by_repository"`
	CountsByModel            map[string]int `json:"counts_by_model"`
	PromptEvents             int            `json:"prompt_events"`
	ToolEvents               int            `json:"tool_events"`
	CommandEvents            int            `json:"command_events"`
	FileEvents               int            `json:"file_events"`
	MCPEvents                int            `json:"mcp_events"`
	ApprovalEvents           int            `json:"approval_events"`
	HighSeverityEvents       int            `json:"high_severity_events"`
	CriticalSeverityEvents   int            `json:"critical_severity_events"`
	NeedsReviewEvents        int            `json:"needs_review_events"`
	FailedToolEvents         int            `json:"failed_tool_events"`
	DeniedApprovalEvents     int            `json:"denied_approval_events"`
	PolicyBlockedEvents      int            `json:"policy_blocked_events"`
	TopActions               []Count        `json:"top_actions"`
	TopHarnesses             []Count        `json:"top_harnesses"`
	TopModels                []Count        `json:"top_models"`
	TopRepositories          []Count        `json:"top_repositories"`
	TopMCPServers            []Count        `json:"top_mcp_servers"`
}

func BuildSummary(result EventResult) Summary {
	summary := Summary{
		TotalEvents:              result.TotalMatched,
		MalformedLines:           result.MalformedLines,
		CountsByAction:           map[string]int{},
		CountsByHarness:          map[string]int{},
		CountsBySeverity:         map[string]int{},
		CountsByCategory:         map[string]int{},
		CountsByApprovalDecision: map[string]int{},
		CountsByMCPServer:        map[string]int{},
		CountsByRepository:       map[string]int{},
		CountsByModel:            map[string]int{},
	}
	sessions := map[string]bool{}
	var lastEventAt time.Time
	for _, record := range result.Events {
		event := record.Event
		// Compared as instants rather than as strings. The two orderings agree only while
		// every timestamp has the same width: in a log that spans the move to nanosecond
		// stamping, ":05Z" sorts after ":05.500000000Z" byte-wise, because 'Z' outranks
		// '.'. An unparseable timestamp is skipped rather than compared -- it cannot be
		// the latest event if nothing can say when it happened.
		if at, err := schema.ParseTimestamp(event.Timestamp); err == nil {
			if summary.LastEventTime == "" || at.After(lastEventAt) {
				summary.LastEventTime = event.Timestamp
				lastEventAt = at
			}
		}
		if event.Event.Action != "" {
			summary.CountsByAction[event.Event.Action]++
		}
		if event.Event.Category != "" {
			summary.CountsByCategory[event.Event.Category]++
		}
		if harness := asymptoteobserve.EventHarness(&event); harness != "" {
			summary.CountsByHarness[harness]++
		}
		if event.Severity != "" {
			summary.CountsBySeverity[string(event.Severity)]++
		}
		if event.Session != nil && event.Session.ID != "" {
			sessions[event.Session.ID] = true
		}
		if event.Repository != "" {
			summary.CountsByRepository[event.Repository]++
		}
		// Counted under the canonical name for the reason the token rollups group on it: an event
		// count keyed on the raw spelling splits one model across several rows, and this summary
		// sits on the same page as a spend rollup that does not. One page disagreeing with itself
		// about how many models ran is worse than either answer alone.
		if model := asymptoteobserve.NormalizeModelName(event.Model); model != "" {
			summary.CountsByModel[model]++
		}
		if event.MCP != nil && event.MCP.Server != "" {
			summary.CountsByMCPServer[event.MCP.Server]++
		}
		if event.Approval != nil && event.Approval.Decision != "" {
			summary.CountsByApprovalDecision[event.Approval.Decision]++
		}
		// One kind per event (asymptoteobserve.EventKind), the kind the session list counts it
		// under and the trace shows it as.
		switch asymptoteobserve.EventKind(event) {
		case asymptoteobserve.EventKindUserMessage:
			summary.PromptEvents++
		case asymptoteobserve.EventKindTool:
			summary.ToolEvents++
		case asymptoteobserve.EventKindCommand:
			summary.CommandEvents++
		case asymptoteobserve.EventKindFile:
			summary.FileEvents++
		case asymptoteobserve.EventKindMCP:
			summary.MCPEvents++
		case asymptoteobserve.EventKindApproval:
			summary.ApprovalEvents++
		}
		switch event.Severity {
		case "high":
			summary.HighSeverityEvents++
		case "critical":
			summary.CriticalSeverityEvents++
		}
		if recordOutcome(record) == asymptoteobserve.OutcomeFailed {
			summary.FailedToolEvents++
		}
		if event.Event.Action == "policy.blocked" {
			summary.PolicyBlockedEvents++
		}
		if approvalDenied(event) {
			summary.DeniedApprovalEvents++
		}
		if isNeedsReview(record) {
			summary.NeedsReviewEvents++
		}
	}
	summary.ActiveSessions = len(sessions)
	summary.TopActions = topCounts(summary.CountsByAction, 5)
	summary.TopHarnesses = topCounts(summary.CountsByHarness, 5)
	summary.TopModels = topCounts(summary.CountsByModel, 5)
	summary.TopRepositories = topCounts(summary.CountsByRepository, 5)
	summary.TopMCPServers = topCounts(summary.CountsByMCPServer, 5)
	return summary
}

// isNeedsReview reports a record that needs a person's look: high or critical severity, a denied
// approval (approvalDenied), a policy block, a call that failed (recordOutcome), Beacon's own tamper
// and health alarms, or a Wazuh level of 9 or more.
func isNeedsReview(record EventRecord) bool {
	event := record.Event
	if event.Severity == "high" || event.Severity == "critical" {
		return true
	}
	switch event.Event.Action {
	case "policy.blocked", "endpoint.tamper_detected", "endpoint.health_failed":
		return true
	}
	return approvalDenied(event) || recordOutcome(record) == asymptoteobserve.OutcomeFailed || record.WazuhLevel >= 9
}

// approvalDenied reports an approval that was denied (approvalOutcome).
func approvalDenied(event schema.Event) bool {
	return approvalOutcome(event) == asymptoteobserve.ApprovalOutcomeDenied
}

// approvalOutcome is how an approval was decided (asymptoteobserve.ApprovalOutcome): by its
// decision as the runtime worded it (deny, rejected, cancelled, ...) or, for an event that carries
// no decision, by the approval.* action its writer derived from one; "" for an event that is no
// approval.
func approvalOutcome(event schema.Event) string {
	if event.Approval != nil && strings.TrimSpace(event.Approval.Decision) != "" {
		return asymptoteobserve.ApprovalOutcome(event.Approval.Decision)
	}
	if decision, ok := strings.CutPrefix(strings.ToLower(strings.TrimSpace(event.Event.Action)), "approval."); ok {
		return asymptoteobserve.ApprovalOutcome(decision)
	}
	return ""
}

func topCounts(counts map[string]int, limit int) []Count {
	values := make([]Count, 0, len(counts))
	for name, count := range counts {
		values = append(values, Count{Name: name, Count: count})
	}
	sort.Slice(values, func(i, j int) bool {
		if values[i].Count == values[j].Count {
			return values[i].Name < values[j].Name
		}
		return values[i].Count > values[j].Count
	})
	if len(values) > limit {
		values = values[:limit]
	}
	return values
}
