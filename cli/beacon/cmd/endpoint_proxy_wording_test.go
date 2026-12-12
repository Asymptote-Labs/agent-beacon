package cmd

import (
	"strings"
	"testing"
)

// The help examples say sudo on macOS and an elevated shell on Windows.
func TestNetdExamplesNamePlatform(t *testing.T) {
	old := netdGOOS
	t.Cleanup(func() { netdGOOS = old })
	netdGOOS = func() string { return "darwin" }
	if got := netdExample("endpoint proxy disable --system"); got != "  sudo beacon endpoint proxy disable --system" {
		t.Fatalf("macOS example %q", got)
	}
	netdGOOS = func() string { return "windows" }
	got := netdExample("endpoint proxy enable --system", "endpoint proxy disable --system")
	if strings.Contains(got, "sudo") || !strings.Contains(got, "elevated shell") ||
		!strings.Contains(got, "\n  beacon endpoint proxy disable --system") {
		t.Fatalf("Windows example %q", got)
	}
}
