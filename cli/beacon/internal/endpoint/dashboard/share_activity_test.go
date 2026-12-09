package dashboard

import (
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
)

// Under a call id the runtime reuses, the share call's completion is the next report of the id on
// its path; a later call under the same id is new activity, not the share's completion. Under a
// unique id, or one no key contract covers, a later report of the id stays the share call's.
func TestShareActivityMatchesTheShareCallsCompletion(t *testing.T) {
	report := func(harness, action, command string) schema.Event {
		return schema.Event{
			Event:   schema.EventInfo{Action: action, Category: "tool"},
			Harness: schema.HarnessInfo{Name: harness, CollectionMethod: "hook"},
			Session: &schema.SessionInfo{ID: "s1"},
			GenAI:   &schema.GenAIInfo{Tool: &schema.GenAIToolInfo{Call: &schema.GenAIToolCallInfo{ID: "call_1"}}},
			Tool:    &schema.ToolInfo{Name: "Bash", Command: command},
		}
	}
	for name, tc := range map[string]struct {
		harness string
		want    []bool
	}{
		"reused id":   {"devin-cli", []bool{false, false, true}},
		"unique id":   {"claude_code", []bool{false, false, false}},
		"no contract": {"factory", []bool{false, false, false}},
	} {
		var s shareActivity
		events := []schema.Event{
			report(tc.harness, "tool.invoked", "beacon share --current"),
			report(tc.harness, "tool.completed", ""),
			report(tc.harness, "tool.completed", ""),
		}
		for i, event := range events {
			if got := s.counts(event); got != tc.want[i] {
				t.Errorf("%s: event %d counts = %t, want %t", name, i, got, tc.want[i])
			}
		}
	}
}
