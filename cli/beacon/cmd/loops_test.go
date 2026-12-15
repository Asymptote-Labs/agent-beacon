package cmd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestLoopsReportsEvidenceForThreeFailedAttempts(t *testing.T) {
	const log = `{"timestamp":"2026-12-15T10:00:00Z","event":{"id":"attempt-a","action":"command.executed"},"session":{"id":"session-one","working_directory":"/repo"},"command":{"command":"go test ./...","exit_code":1}}
{"timestamp":"2026-12-15T10:02:00Z","event":{"id":"attempt-b","action":"command.executed"},"session":{"id":"session-one","working_directory":"/repo"},"command":{"command":"go test ./...","exit_code":1}}
{"timestamp":"2026-12-15T10:04:00Z","event":{"id":"attempt-c","action":"command.executed"},"session":{"id":"session-one","working_directory":"/repo"},"command":{"command":"go test ./...","exit_code":1}}
`
	path := filepath.Join(t.TempDir(), "runtime.jsonl")
	if err := os.WriteFile(path, []byte(log), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := runBeaconCLI(t, "loops", "--json", "--since", "2026-12-15T09:00:00Z", "--log-path", path)
	if err != nil {
		t.Fatalf("beacon loops: %v\n%s", err, out)
	}
	var findings []struct {
		Count    int      `json:"count"`
		EventIDs []string `json:"event_ids"`
	}
	if err := json.Unmarshal([]byte(out), &findings); err != nil {
		t.Fatalf("decode findings: %v\n%s", err, out)
	}
	if len(findings) != 1 {
		t.Fatalf("want one retry loop, got %d\n%s", len(findings), out)
	}
	want := []string{"attempt-a", "attempt-b", "attempt-c"}
	got := findings[0].EventIDs
	slices.Sort(got)
	if findings[0].Count != 3 || !slices.Equal(got, want) {
		t.Fatalf("want three attempts with evidence %v, got count %d and evidence %v", want, findings[0].Count, got)
	}
}
