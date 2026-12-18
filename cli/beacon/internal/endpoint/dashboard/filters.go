package dashboard

import (
	"strings"
	"time"
)

// EventFilter is one of an event query's string filters: the name the dashboard's HTTP API, the
// MCP activity tools and a result's filters all call it, what it matches, and the EventQuery field
// that holds it. The HTTP parser, a result's active filters, the history store's check of what it
// can answer and the MCP tools' schema and parser all walk EventFilters, so a filter added here
// reaches every one of them -- they used to be seven hand-kept lists, and the MCP tools were
// missing filters the summary they serve counts by.
type EventFilter struct {
	Name        string
	Description string
	field       func(*EventQuery) *string
}

// Get is the filter's value in query.
func (f EventFilter) Get(query EventQuery) string { return *f.field(&query) }

// Set sets the filter's value in query.
func (f EventFilter) Set(query *EventQuery, value string) { *f.field(query) = value }

// EventFilters lists every string filter of an event query, in the order the MCP schema lists
// them. Since, Until, Limit and the free-text Q are a query's other terms.
func EventFilters() []EventFilter { return eventFilters }

var eventFilters = []EventFilter{
	{"harness", "Agent harness name, such as claude, cursor, or codex.", func(q *EventQuery) *string { return &q.Harness }},
	{"model", "Model name substring.", func(q *EventQuery) *string { return &q.Model }},
	{"action", "Beacon event action.", func(q *EventQuery) *string { return &q.Action }},
	{"severity", "Beacon severity, or a comma-separated list of severities.", func(q *EventQuery) *string { return &q.Severity }},
	{"category", "Event category such as prompt, tool, command, file, mcp, or approval.", func(q *EventQuery) *string { return &q.Category }},
	{"repository", "Repository substring.", func(q *EventQuery) *string { return &q.Repository }},
	{"session", "Session ID substring.", func(q *EventQuery) *string { return &q.Session }},
	{"trace", "Trace ID, span ID, or parent span ID substring.", func(q *EventQuery) *string { return &q.Trace }},
	{"file", "File path substring.", func(q *EventQuery) *string { return &q.File }},
	{"command", "Command or tool command substring.", func(q *EventQuery) *string { return &q.Command }},
	{"mcp", "MCP server or tool substring.", func(q *EventQuery) *string { return &q.MCP }},
	{"approval", "Approval decision or reason substring.", func(q *EventQuery) *string { return &q.Approval }},
	{"outcome", "How a tool call ended or an approval was decided: failed lists the failed tool events and denied the denied approval events the summary counts. Use denied_or_blocked to include policy blocks.", func(q *EventQuery) *string { return &q.Outcome }},
	{"decision", "Approval or policy decision substring.", func(q *EventQuery) *string { return &q.Decision }},
	{"policy", "Policy ID, name, decision, or reason substring.", func(q *EventQuery) *string { return &q.Policy }},
	{"review", "Set true to return events needing review.", func(q *EventQuery) *string { return &q.Review }},
	{"wazuh_level", "Wazuh rule level, as the Beacon Wazuh rules rank the event.", func(q *EventQuery) *string { return &q.WazuhLevel }},
	{"session_state", "Sessions in a state: empty (no visible activity), captured, or recurring (one user's same first prompt in the same harness and repository in two or more sessions).", func(q *EventQuery) *string { return &q.SessionState }},
}

// activeFilters is the query's set filters and time bounds by name, as a result reports them; nil
// when none is set.
func activeFilters(query EventQuery) map[string]string {
	filters := map[string]string{}
	for _, filter := range eventFilters {
		if value := strings.TrimSpace(filter.Get(query)); value != "" {
			filters[filter.Name] = value
		}
	}
	if !query.Since.IsZero() {
		filters["since"] = query.Since.Format(time.RFC3339)
	}
	if !query.Until.IsZero() {
		filters["until"] = query.Until.Format(time.RFC3339)
	}
	if len(filters) == 0 {
		return nil
	}
	return filters
}

// hasEventFilter reports whether the query sets any filter or time bound, everything but its
// free text and limit.
func hasEventFilter(query EventQuery) bool {
	if !query.Since.IsZero() || !query.Until.IsZero() {
		return true
	}
	for _, filter := range eventFilters {
		if filter.Get(query) != "" {
			return true
		}
	}
	return false
}
