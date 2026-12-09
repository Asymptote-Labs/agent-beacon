package cmd

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/diagnostics"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/harness"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/lifecycle"
)

// Issue #1509: status says how long ago the last event arrived and from which harness, instead of
// only that the log has one.
func TestEndpointStatusShowsLastEventAgeAndHarness(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name    string
		at      string
		harness string
		want    string
	}{
		{name: "seconds", at: "2026-12-07T11:59:30Z", harness: "claude_code", want: "just now (claude_code)"},
		{name: "minutes", at: "2026-12-07T11:15:00Z", harness: "codex_cli", want: "45m ago (codex_cli)"},
		{name: "hours", at: "2026-12-07T09:00:00Z", harness: "claude_code", want: "3h ago (claude_code)"},
		{name: "days", at: "2026-11-27T12:00:00Z", harness: "cursor", want: "10d ago (cursor)"},
		{name: "ahead of the clock", at: "2026-12-07T12:05:00Z", harness: "cursor", want: "just now (cursor)"},
		{name: "no harness", at: "2026-12-07T09:00:00Z", want: "3h ago"},
		{name: "control characters dropped", at: "2026-12-07T09:00:00Z", harness: "evil\x1b[2Jname", want: "3h ago (evil[2Jname)"},
		{name: "no timestamp", harness: "claude_code", want: "present"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status := lifecycle.Status{LastEvent: "{}", LastEventAt: tc.at, LastEventHarness: tc.harness}
			if got := lastEventSummary(status, now); got != tc.want {
				t.Fatalf("lastEventSummary = %q, want %q", got, tc.want)
			}
		})
	}

	status := lifecycle.Status{
		Version:          "test",
		LastEvent:        `{"timestamp":"x"}`,
		LastEventAt:      time.Now().Add(-3*time.Hour - time.Minute).UTC().Format(time.RFC3339Nano),
		LastEventHarness: "claude_code",
	}
	var out bytes.Buffer
	if err := writeEndpointStatus(&out, status); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Last event: 3h ago (claude_code)\n") {
		t.Fatalf("status output missing the last event's age:\n%s", out.String())
	}
	encoded, err := json.Marshal(status)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"last_event_at":"` + status.LastEventAt + `"`, `"last_event_harness":"claude_code"`} {
		if !strings.Contains(string(encoded), want) {
			t.Errorf("JSON missing %s: %s", want, encoded)
		}
	}
}

// Issue #1509: doctor warns when a configured harness has gone quiet, not only when it was never
// seen, and stays ok while its events are recent.
func TestHarnessCheckWarnsWhenConfiguredHarnessIsStale(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	h := harness.Harness{Name: "claude_code", DisplayName: "Claude Code", Detected: true, TelemetryStatus: harness.TelemetryEnabled}
	writeLog := func(t *testing.T, lines ...string) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), "runtime.jsonl")
		if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	event := func(name, ts string) string {
		return `{"timestamp":"` + ts + `","harness":{"name":"` + name + `","collection_method":"hook"}}`
	}

	t.Run("recent event", func(t *testing.T) {
		logPath := writeLog(t, event("claude_code", "2026-11-01T00:00:00Z"), event("claude_code", "2026-12-06T12:00:00Z"))
		check := harnessCheck(h, logPath, true, now)
		if check.Status != diagnostics.StatusOK || check.Evidence != "configured" {
			t.Fatalf("check = %#v, want ok", check)
		}
	})
	t.Run("stale event", func(t *testing.T) {
		// A newer event from another harness does not keep this one fresh.
		logPath := writeLog(t, event("claude_code", "2026-11-27T12:00:00Z"), event("codex_cli", "2026-12-07T11:00:00Z"))
		check := harnessCheck(h, logPath, true, now)
		if check.Name != "harness_observed" || check.Status != diagnostics.StatusWarn || check.Evidence != "observed_stale" {
			t.Fatalf("check = %#v, want a stale warning", check)
		}
		if !strings.Contains(check.Message, "10 days old (last 2026-11-27T12:00:00Z)") {
			t.Fatalf("message = %q, want the age and time of the last event", check.Message)
		}
		if check.Action != "run Claude Code once, then check beacon endpoint hooks status" {
			t.Fatalf("action = %q", check.Action)
		}
	})
	t.Run("Beacon's own records about the harness", func(t *testing.T) {
		// A commit linked to a Claude Code session, a share of one, and `beacon endpoint discover`
		// noting that Claude Code is installed are written now under its name; none is an event
		// from Claude Code.
		logPath := writeLog(t, event("claude_code", "2026-11-27T12:00:00Z"),
			`{"timestamp":"2026-12-07T11:00:00Z","event":{"action":"session.commit_linked"},"harness":{"name":"claude_code"}}`,
			`{"timestamp":"2026-12-07T11:30:00Z","event":{"action":"session.shared"},"harness":{"name":"claude_code"}}`,
			`{"timestamp":"2026-12-07T11:45:00Z","event":{"action":"agent.detected"},"harness":{"name":"claude_code"}}`)
		if check := harnessCheck(h, logPath, true, now); check.Evidence != "observed_stale" {
			t.Fatalf("check = %#v, want observed_stale", check)
		}
		only := writeLog(t, `{"timestamp":"2026-12-07T11:00:00Z","event":{"action":"session.commit_linked"},"harness":{"name":"claude_code"}}`)
		if check := harnessCheck(h, only, true, now); check.Evidence != "configured_not_observed" {
			t.Fatalf("check = %#v, want configured_not_observed", check)
		}
	})
	t.Run("just inside the threshold", func(t *testing.T) {
		logPath := writeLog(t, event("claude_code", now.Add(-harnessStaleAfter+time.Minute).Format(time.RFC3339)))
		if check := harnessCheck(h, logPath, true, now); check.Status != diagnostics.StatusOK {
			t.Fatalf("check = %#v, want ok", check)
		}
	})
	t.Run("event without a timestamp", func(t *testing.T) {
		logPath := writeLog(t, `{"harness":{"name":"claude_code","collection_method":"hook"}}`)
		if check := harnessCheck(h, logPath, true, now); check.Status != diagnostics.StatusOK {
			t.Fatalf("check = %#v, want ok: an untimed event cannot be called stale", check)
		}
	})
	t.Run("never observed", func(t *testing.T) {
		logPath := writeLog(t, event("codex_cli", "2026-12-07T11:00:00Z"))
		if check := harnessCheck(h, logPath, true, now); check.Evidence != "configured_not_observed" {
			t.Fatalf("check = %#v, want configured_not_observed", check)
		}
	})
}
