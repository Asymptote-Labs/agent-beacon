package dashboard

import (
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// The share call's completion is not activity. Under a call id the runtime reuses, a later call
// under the id is another call, and new activity; under a unique id, or one no key contract covers,
// every report of the id stays the share call's. The phases are read as every reader lists them
// (ProjectPhases), with the call each is part of.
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
		"reused id":   {"devin-cli", []bool{false, false, true, true}},
		"unique id":   {"claude_code", []bool{false, false, false, false}},
		"no contract": {"kiro", []bool{false, false, false, false}},
	} {
		var s shareActivity
		phases := asymptoteobserve.ProjectPhases([]schema.Event{
			report(tc.harness, "tool.invoked", "beacon share --current"),
			report(tc.harness, "tool.completed", ""),
			report(tc.harness, "tool.invoked", "ls"),
			report(tc.harness, "tool.completed", ""),
		})
		if len(phases) != len(tc.want) {
			t.Fatalf("%s: %d phases, want %d", name, len(phases), len(tc.want))
		}
		for i, phase := range phases {
			if got := s.counts(phase.Event, phase.CallKey); got != tc.want[i] {
				t.Errorf("%s: phase %d (call %q) counts = %t, want %t", name, i, phase.CallKey, got, tc.want[i])
			}
		}
	}
}
