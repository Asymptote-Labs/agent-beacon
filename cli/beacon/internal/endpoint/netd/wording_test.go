package netd

import (
	"strings"
	"testing"
)

// ErrNotEnabled names sudo on macOS and an elevated shell on Windows.
func TestNotEnabledMessageNamesPlatform(t *testing.T) {
	if m := notEnabledMessage("darwin"); !strings.Contains(m, "sudo beacon endpoint proxy enable --system") {
		t.Fatalf("macOS: %q", m)
	}
	if m := notEnabledMessage("windows"); strings.Contains(m, "sudo") || !strings.Contains(m, "elevated shell") {
		t.Fatalf("Windows: %q", m)
	}
}
