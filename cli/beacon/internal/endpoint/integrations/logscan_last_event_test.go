package integrations

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Issue #1509: status reports the newest event a runtime sent, and its harness. Not the last line,
// which a session sync fills with older events, and not one of Beacon's own records about a
// session, which carries the session's harness and the time Beacon wrote it.
func TestLastEvent(t *testing.T) {
	write := func(t *testing.T, lines ...string) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), "runtime.jsonl")
		if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	for _, tc := range []struct {
		name        string
		lines       []string
		wantAt      string
		wantHarness string
	}{
		{
			name: "a sync appends older events after the newest",
			lines: []string{
				`{"timestamp":"2026-12-07T09:00:00Z","event":{"action":"command.executed"},"harness":{"name":"claude_code","collection_method":"hook"}}`,
				`{"timestamp":"2026-11-20T09:00:00Z","event":{"action":"prompt.submitted"},"harness":{"name":"pi_cli","collection_method":"poll"}}`,
			},
			wantAt: "2026-12-07T09:00:00Z", wantHarness: "claude_code",
		},
		{
			name: "Beacon's own records are not a runtime's events",
			lines: []string{
				`{"timestamp":"2026-11-27T12:00:00Z","event":{"action":"command.executed"},"harness":{"name":"claude_code","collection_method":"hook"}}`,
				`{"timestamp":"2026-12-07T11:00:00Z","event":{"action":"session.commit_linked"},"harness":{"name":"claude_code"}}`,
				`{"timestamp":"2026-12-07T11:30:00Z","event":{"action":"session.shared"},"harness":{"name":"claude_code"}}`,
			},
			wantAt: "2026-11-27T12:00:00Z", wantHarness: "claude_code",
		},
		{
			name: "offset timestamps compare as instants, and the harness is canonical",
			lines: []string{
				`{"timestamp":"2026-12-07T10:30:00+01:00","event":{"action":"tool.invoked"},"harness":{"name":"claude"}}`,
				`{"timestamp":"2026-12-07T09:00:00Z","event":{"action":"tool.invoked"},"harness":{"name":"codex_cli"}}`,
			},
			wantAt: "2026-12-07T09:30:00Z", wantHarness: "claude_code",
		},
		{
			name: "untimed and malformed lines are skipped",
			lines: []string{
				`{"timestamp":"2026-12-07T09:00:00Z","event":{"action":"tool.invoked"}}`,
				`{"event":{"action":"tool.invoked"},"harness":{"name":"cursor"}}`,
				`{"timestamp":"yesterday","harness":{"name":"cursor"}}`,
				`not json`,
			},
			wantAt: "2026-12-07T09:00:00Z",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			at, name, ok := LastEvent(write(t, tc.lines...))
			if !ok || at.UTC().Format(time.RFC3339) != tc.wantAt || name != tc.wantHarness {
				t.Fatalf("LastEvent = (%s, %q, %v), want (%s, %q, true)", at.UTC().Format(time.RFC3339), name, ok, tc.wantAt, tc.wantHarness)
			}
		})
	}
	t.Run("nothing to report", func(t *testing.T) {
		for name, path := range map[string]string{
			"missing log":           filepath.Join(t.TempDir(), "missing.jsonl"),
			"only Beacon's records": write(t, `{"timestamp":"2026-12-07T11:00:00Z","event":{"action":"session.commit_linked"},"harness":{"name":"claude_code"}}`),
			"only untimed events":   write(t, `{"harness":{"name":"cursor"}}`),
		} {
			if at, harnessName, ok := LastEvent(path); ok {
				t.Errorf("%s: LastEvent = (%s, %q), want nothing", name, at, harnessName)
			}
		}
	})
}
