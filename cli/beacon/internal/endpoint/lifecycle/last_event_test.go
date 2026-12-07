package lifecycle

import "testing"

func TestLastEventMetadata(t *testing.T) {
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
			at, harnessName := lastEventMetadata(tc.line)
			if at != tc.wantAt || harnessName != tc.wantHarness {
				t.Fatalf("lastEventMetadata = (%q, %q), want (%q, %q)", at, harnessName, tc.wantAt, tc.wantHarness)
			}
		})
	}
}
