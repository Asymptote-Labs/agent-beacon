package cmd

import (
	"strings"
	"testing"

	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
)

// --claude-metrics-temporality reaches the lifecycle on install and repair; without it the option is
// empty, which keeps the recorded setting.
func TestEndpointInstallAndRepairPassTheClaudeMetricsTemporality(t *testing.T) {
	for _, repair := range []bool{false, true} {
		// The first recorded run restores every endpoint option when the test ends.
		endpointOpts.claudeMetricsTemporality = ""
		if opts := runRecordedEndpointCommand(t, repair, "claude"); opts.ClaudeMetricsTemporality != "" {
			t.Fatalf("repair=%t: temporality %q without the flag, want empty", repair, opts.ClaudeMetricsTemporality)
		}
		endpointOpts.claudeMetricsTemporality = " Cumulative "
		if opts := runRecordedEndpointCommand(t, repair, "claude"); opts.ClaudeMetricsTemporality != endpointconfig.ClaudeMetricsCumulative {
			t.Fatalf("repair=%t: temporality %q, want cumulative", repair, opts.ClaudeMetricsTemporality)
		}
	}
}

// The per-person children get the flag only for a temporality other than the default, so their
// command lines are unchanged for everyone else.
func TestPerPersonChildrenGetTheMetricsTemporality(t *testing.T) {
	if got := appendMetricsTemporalityArg([]string{"x"}, endpointconfig.ClaudeMetricsDelta); strings.Join(got, " ") != "x" {
		t.Fatalf("delta: %v", got)
	}
	if got := appendMetricsTemporalityArg([]string{"x"}, endpointconfig.ClaudeMetricsCumulative); strings.Join(got, " ") != "x --claude-metrics-temporality cumulative" {
		t.Fatalf("cumulative: %v", got)
	}
}
