package dashboard

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
)

// Writers keep every capture path's report of a call. Claude Code's hook and export both report
// the Bash call's command.executed under one call-keyed event.id; the dashboard lists and counts it
// once, the hook's line, wherever the two lines sit across the rotated files, while the action
// layer reads both.
func TestDashboardReadsEachReportOnce(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "runtime.jsonl")
	hook := `{"timestamp":"2026-12-04T10:00:02Z","schema_version":"1","vendor":"asymptote","product":"beacon","severity":"info","event":{"id":"evt-call","action":"command.executed","category":"command"},"harness":{"name":"claude_code","collection_method":"hook"},"session":{"id":"s1"},"command":{"command":"go test ./...","output":"ok"},"gen_ai":{"tool":{"call":{"id":"toolu_1"}}}}`
	otlp := `{"timestamp":"2026-12-04T10:00:07Z","schema_version":"1","vendor":"asymptote","product":"beacon","severity":"info","event":{"id":"evt-call","action":"command.executed","category":"command"},"harness":{"name":"claude_code","collection_method":"otlp"},"session":{"id":"s1"},"command":{"command":"go test ./...","duration_ms":812},"gen_ai":{"tool":{"call":{"id":"toolu_1"}}}}`
	prompt := `{"timestamp":"2026-12-04T10:00:01Z","schema_version":"1","vendor":"asymptote","product":"beacon","severity":"info","event":{"id":"evt-prompt","action":"prompt.submitted","category":"prompt"},"harness":{"name":"claude_code","collection_method":"hook"},"session":{"id":"s1"},"prompt":{"text":"run the tests"}}`
	// The hook's report rotated into the archive; the export's arrived in the live file.
	if err := os.WriteFile(logPath+".1", []byte(prompt+"\n"+hook+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(logPath, []byte(otlp+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	result, err := ReadEvents(logPath, EventQuery{NoLimit: true})
	if err != nil {
		t.Fatal(err)
	}
	commands := 0
	for _, record := range result.Events {
		if record.Event.Event.Action == "command.executed" {
			commands++
			if record.Event.Harness.CollectionMethod != "hook" {
				t.Fatalf("listed the %s report, want the first written", record.Event.Harness.CollectionMethod)
			}
		}
	}
	if result.TotalMatched != 2 || commands != 1 {
		t.Fatalf("matched %d events with %d commands, want the prompt and one command", result.TotalMatched, commands)
	}

	var streamed, reports []string
	if err := StreamEvents(logPath, func(e schema.Event) error {
		streamed = append(streamed, e.Event.Action)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := StreamReports(logPath, func(e schema.Event) error {
		reports = append(reports, e.Event.Action+"@"+e.Harness.CollectionMethod)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if strings.Join(streamed, ",") != "prompt.submitted,command.executed" {
		t.Fatalf("streamed %v, want each report once", streamed)
	}
	if strings.Join(reports, ",") != "prompt.submitted@hook,command.executed@hook,command.executed@otlp" {
		t.Fatalf("reports %v, want every line in append order", reports)
	}
}
