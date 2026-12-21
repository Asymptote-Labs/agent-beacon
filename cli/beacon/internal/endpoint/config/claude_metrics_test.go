package config

import "testing"

func TestParseClaudeMetricsTemporality(t *testing.T) {
	for value, want := range map[string]string{"": "", " Cumulative ": ClaudeMetricsCumulative, "delta": ClaudeMetricsDelta} {
		got, err := ParseClaudeMetricsTemporality(value)
		if err != nil || got != want {
			t.Errorf("ParseClaudeMetricsTemporality(%q) = %q, %v; want %q", value, got, err, want)
		}
	}
	if _, err := ParseClaudeMetricsTemporality("cumulative-ish"); err == nil {
		t.Error("an unknown temporality was accepted")
	}
}

// Delta stays the default, and anything but cumulative reads as it.
func TestClaudeMetricsTemporalityMode(t *testing.T) {
	for value, want := range map[string]string{"": ClaudeMetricsDelta, "nonsense": ClaudeMetricsDelta, "CUMULATIVE": ClaudeMetricsCumulative} {
		if got := (Config{ClaudeMetricsTemporality: value}).ClaudeMetricsTemporalityMode(); got != want {
			t.Errorf("mode for %q = %q, want %q", value, got, want)
		}
	}
}
