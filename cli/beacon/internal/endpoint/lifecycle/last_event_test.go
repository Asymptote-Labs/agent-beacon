package lifecycle

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLastEventMetadata(t *testing.T) {
	// Without a log to stat, the time comes from the event itself.
	missing := filepath.Join(t.TempDir(), "missing.jsonl")
	for _, tc := range []struct {
		name        string
		line        string
		wantAt      string
		wantHarness string
	}{
		{name: "hook event", line: `{"timestamp":"2026-12-07T09:00:00.123Z","harness":{"name":"claude_code"}}`, wantAt: "2026-12-07T09:00:00.123Z", wantHarness: "claude_code"},
		{name: "offset timestamp is reported in UTC", line: `{"timestamp":"2026-12-07T10:00:00+01:00","harness":{"name":"codex_cli"}}`, wantAt: "2026-12-07T09:00:00Z", wantHarness: "codex_cli"},
		{name: "harness name is canonical", line: `{"timestamp":"2026-12-07T09:00:00Z","harness":{"name":"claude"}}`, wantAt: "2026-12-07T09:00:00Z", wantHarness: "claude_code"},
		{name: "no harness", line: `{"timestamp":"2026-12-07T09:00:00Z"}`, wantAt: "2026-12-07T09:00:00Z"},
		{name: "unparseable timestamp", line: `{"timestamp":"yesterday","harness":{"name":"cursor"}}`, wantHarness: "cursor"},
		{name: "not JSON", line: `not an event`},
		{name: "empty", line: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			at, harnessName := lastEventMetadata(missing, tc.line)
			if at != tc.wantAt || harnessName != tc.wantHarness {
				t.Fatalf("lastEventMetadata = (%q, %q), want (%q, %q)", at, harnessName, tc.wantAt, tc.wantHarness)
			}
		})
	}
}

// A session sync or backfill appends events that keep the time the agent acted. The last event
// arrived when the log was written, not at that time.
func TestLastEventMetadataUsesArrivalTime(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	line := `{"timestamp":"2026-11-20T09:00:00Z","harness":{"name":"pi_cli"}}`
	if err := os.WriteFile(logPath, []byte(line+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	written := time.Date(2026, 12, 7, 11, 59, 30, 0, time.UTC)
	if err := os.Chtimes(logPath, written, written); err != nil {
		t.Fatal(err)
	}
	at, harnessName := lastEventMetadata(logPath, line)
	if at != "2026-12-07T11:59:30Z" || harnessName != "pi_cli" {
		t.Fatalf("lastEventMetadata = (%q, %q), want the log's write time and pi_cli", at, harnessName)
	}
	// An empty log has no last event, whatever its modification time.
	if at, harnessName := lastEventMetadata(logPath, ""); at != "" || harnessName != "" {
		t.Fatalf("lastEventMetadata(empty) = (%q, %q), want nothing", at, harnessName)
	}
}
