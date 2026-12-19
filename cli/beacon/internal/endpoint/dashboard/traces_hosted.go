package dashboard

import (
	"encoding/json"
	"strings"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// The self-hosted Beacon server (internal/selfhost) answers its MCP tools from one pass over the
// log. These two readers give it the trace projection the dashboard itself uses, without paging.

// TraceSummaries returns every trace the query selects, newest first, with no page limit.
func TraceSummaries(path string, query TraceQuery) ([]TraceSummaryV1, error) {
	traces, err := readTraceAggregates(path, withoutFreeText(query.EventQuery))
	if err != nil {
		return nil, err
	}
	filtered := filterTraceSummaries(traces, query)
	if needle := query.Q; needle != "" {
		matched := make([]TraceSummaryV1, 0, len(filtered))
		for _, summary := range filtered {
			if traceAggregateMatches(traces[summary.ID], needle) {
				matched = append(matched, summary)
			}
		}
		filtered = matched
	}
	sortTraceSummaries(filtered)
	return filtered, nil
}

// GrepTraces calls match with the searchable text of every event of every trace the query selects,
// newest trace first, and returns the events it accepts, up to limit, with how many it accepted in
// all. match returns the excerpt to show for an event it accepts. keep, when set, decides which
// traces are searched at all.
func GrepTraces(path string, query TraceQuery, keep func(TraceSummaryV1) bool, match func(text string) (excerpt string, ok bool), limit int) ([]TraceEventMatchV1, int, error) {
	traces, err := readTraceAggregates(path, withoutFreeText(query.EventQuery))
	if err != nil {
		return nil, 0, err
	}
	filtered := filterTraceSummaries(traces, query)
	sortTraceSummaries(filtered)
	var out []TraceEventMatchV1
	total := 0
	for _, summary := range filtered {
		if keep != nil && !keep(summary) {
			continue
		}
		agg := traces[summary.ID]
		for _, event := range filterTraceEvents(agg.events, query.EventTypes) {
			excerpt, ok := match(hostedGrepText(event))
			if !ok {
				continue
			}
			total++
			if len(out) < limit {
				if excerpt == "" {
					excerpt = hostedSnippet(event)
				}
				out = append(out, TraceEventMatchV1{Trace: agg.summary, Event: event, Snippet: excerpt, Score: 1})
			}
		}
	}
	return out, total, nil
}

func hostedSnippet(event TraceEventV1) string {
	for _, candidate := range []string{
		valueOrEmpty(event.Content, func(c *TraceContentV1) string { return c.Text }),
		valueOrEmpty(event.Command, func(c *TraceCommandV1) string { return c.Command }),
		valueOrEmpty(event.File, func(f *TraceFileV1) string { return f.Path }),
		event.Summary,
		event.Title,
	} {
		if candidate != "" {
			return asymptoteobserve.TruncateUTF8(candidate, 240)
		}
	}
	return ""
}

// hostedGrepText is what a regular expression is matched against for one event: its content,
// one field to a line and each value once, so a match and the excerpt around it read as the
// text the agent saw or wrote. (traceEventHaystack is for substring search: it runs every field
// together, ids and absent values included.)
func hostedGrepText(event TraceEventV1) string {
	var parts []string
	seen := map[string]bool{}
	add := func(values ...string) {
		for _, value := range values {
			if value = strings.TrimSpace(value); value != "" && !seen[value] {
				seen[value] = true
				parts = append(parts, value)
			}
		}
	}
	text := func(content *TraceContentV1) string {
		if content == nil {
			return ""
		}
		return content.Text
	}
	add(text(event.Content))
	if tool := event.Tool; tool != nil {
		add(tool.Name, tool.Command, tool.Path, hostedValueText(tool.Arguments), hostedValueText(tool.Result))
	}
	if command := event.Command; command != nil {
		add(command.Command, text(command.Output))
	}
	if file := event.File; file != nil {
		add(file.Path, text(file.Diff))
	}
	if mcp := event.MCP; mcp != nil {
		add(mcp.Server, mcp.Tool, mcp.Method, mcp.ResourceURI)
	}
	if approval := event.Approval; approval != nil {
		add(approval.Decision, approval.Reason)
	}
	add(event.Summary, event.Title)
	return strings.Join(parts, "\n")
}

func hostedValueText(value interface{}) string {
	switch typed := value.(type) {
	case nil:
		return ""
	case string:
		return typed
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return ""
	}
	return string(encoded)
}
