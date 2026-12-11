package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The summary groups by runtime, so every name one runtime is logged under is one row, and it
// counts reports, so a line delivered twice is one report and does not make its action merged.
func TestSummarizeActionsKeysRuntimesCanonicallyAndCountsDistinctReports(t *testing.T) {
	call := `{"timestamp":"2026-08-02T18:00:01.000000000Z","vendor":"beacon","product":"endpoint-agent","schema_version":"1.0","event":{"id":"evt-call-1","kind":"agent_runtime","action":"command.executed","category":"command"},"severity":"info","harness":{"name":"claude_code","collection_method":"hook"},"session":{"id":"s1"},"tool":{"name":"Bash"},"gen_ai":{"tool":{"call":{"id":"toolu_1"}}},"command":{"command":"ls"}}`
	note := func(id, harness string) string {
		return `{"timestamp":"2026-08-02T18:00:02.000000000Z","vendor":"beacon","product":"endpoint-agent","schema_version":"1.0","event":{"id":"` + id + `","kind":"agent_runtime","action":"session.started","category":"session"},"severity":"info","harness":{"name":"` + harness + `","collection_method":"hook"},"session":{"id":"s2"}}`
	}
	path := filepath.Join(t.TempDir(), "runtime.jsonl")
	lines := []string{call, call, note("evt-devin-1", "devin"), note("evt-devin-2", "devin-cli")}
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	rows, err := summarizeActions(path)
	if err != nil {
		t.Fatal(err)
	}
	byHarness := map[string]actionSummaryRow{}
	for _, row := range rows {
		if _, dup := byHarness[row.Harness]; dup {
			t.Fatalf("runtime %q has more than one row: %+v", row.Harness, rows)
		}
		byHarness[row.Harness] = row
	}
	if _, ok := byHarness["devin"]; ok {
		t.Errorf("devin is Devin CLI's alias and must not get a row of its own: %+v", rows)
	}
	if got := byHarness["devin-cli"]; got.Reports != 2 || got.Actions != 2 {
		t.Errorf("devin-cli row = %+v, want both runtimes' names' reports and actions", got)
	}
	if got := byHarness["claude_code"]; got.Reports != 1 || got.Actions != 1 || got.Merged != 0 {
		t.Errorf("claude_code row = %+v, want one report of one unmerged action: a redelivered line is the same report", got)
	}
}
