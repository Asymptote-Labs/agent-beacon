package cmd

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const threeLoopFailures = `{"timestamp":"2026-12-15T10:00:00Z","event":{"id":"attempt-a","action":"command.executed"},"session":{"id":"session-one","working_directory":"/repo"},"command":{"command":"go test ./...","exit_code":1}}
{"timestamp":"2026-12-15T10:02:00Z","event":{"id":"attempt-b","action":"command.executed"},"session":{"id":"session-one","working_directory":"/repo"},"command":{"command":"go test ./...","exit_code":1}}
{"timestamp":"2026-12-15T10:04:00Z","event":{"id":"attempt-c","action":"command.executed"},"session":{"id":"session-one","working_directory":"/repo"},"command":{"command":"go test ./...","exit_code":1}}
`

func TestLoopsReportsEvidenceForThreeFailedAttempts(t *testing.T) {
	findings := readLoopFindings(t, threeLoopFailures)
	if len(findings) != 1 {
		t.Fatalf("want one retry loop, got %+v", findings)
	}
	want := []string{"attempt-a", "attempt-b", "attempt-c"}
	got := findings[0].EventIDs
	slices.Sort(got)
	if findings[0].Count != 3 || !slices.Equal(got, want) {
		t.Fatalf("want three attempts with evidence %v, got count %d and evidence %v", want, findings[0].Count, got)
	}
}

func TestLoopsRejectsNearMisses(t *testing.T) {
	const (
		first          = `{"timestamp":"2026-12-15T10:00:00Z","event":{"id":"hook-a","action":"command.executed"},"gen_ai":{"tool":{"call":{"id":"toolu_a"}}},"harness":{"name":"claude_code","collection_method":"hook"},"session":{"id":"session-one","working_directory":"/repo"},"command":{"command":"go test ./...","exit_code":1}}` + "\n"
		copyOfFirst    = `{"timestamp":"2026-12-15T10:00:01Z","event":{"id":"poll-a","action":"command.executed"},"gen_ai":{"tool":{"call":{"id":"toolu_a"}}},"harness":{"name":"claude_code","collection_method":"poll"},"session":{"id":"session-one","working_directory":"/repo"},"command":{"command":"go test ./...","exit_code":1}}` + "\n"
		second         = `{"timestamp":"2026-12-15T10:02:00Z","event":{"id":"hook-b","action":"command.executed"},"gen_ai":{"tool":{"call":{"id":"toolu_b"}}},"harness":{"name":"claude_code","collection_method":"hook"},"session":{"id":"session-one","working_directory":"/repo"},"command":{"command":"go test ./...","exit_code":1}}` + "\n"
		third          = `{"timestamp":"2026-12-15T10:04:00Z","event":{"id":"hook-c","action":"command.executed"},"harness":{"name":"claude_code","collection_method":"hook"},"session":{"id":"session-one","working_directory":"/repo"},"command":{"command":"go test ./...","exit_code":1}}` + "\n"
		passed         = `{"timestamp":"2026-12-15T10:03:00Z","event":{"id":"passed","action":"command.executed"},"harness":{"name":"claude_code","collection_method":"hook"},"session":{"id":"session-one","working_directory":"/repo"},"command":{"command":"go test ./...","exit_code":0}}` + "\n"
		otherDirectory = `{"timestamp":"2026-12-15T10:03:00Z","event":{"id":"elsewhere","action":"command.executed"},"harness":{"name":"claude_code","collection_method":"hook"},"session":{"id":"session-one","working_directory":"/other"},"command":{"command":"go test ./...","exit_code":1}}` + "\n"
		editParser     = `{"timestamp":"2026-12-15T10:02:30Z","event":{"id":"edit-parser","action":"file.modified"},"harness":{"name":"claude_code"},"session":{"id":"session-one","working_directory":"/repo"},"file":{"path":"/repo/parser.go"}}` + "\n"
		editTest       = `{"timestamp":"2026-12-15T10:03:00Z","event":{"id":"edit-test","action":"file.modified"},"harness":{"name":"claude_code"},"session":{"id":"session-one","working_directory":"/repo"},"file":{"path":"/repo/parser_test.go"}}` + "\n"
		legacyEdit     = `{"timestamp":"2026-12-15T10:02:30Z","event":{"id":"legacy-edit","action":"file.edited"},"harness":{"name":"claude_code"},"session":{"id":"session-one","working_directory":"/repo"},"file":{"path":"/repo/parser.go"}}` + "\n"
		operationEdit  = `{"timestamp":"2026-12-15T10:02:30Z","event":{"id":"operation-edit","action":"tool.completed"},"harness":{"name":"claude_code"},"session":{"id":"session-one","working_directory":"/repo"},"file":{"path":"/repo/parser.go","operation":"write"}}` + "\n"
		failedEdit     = `{"timestamp":"2026-12-15T10:02:30Z","event":{"id":"failed-edit","action":"file.modified"},"harness":{"name":"claude_code"},"session":{"id":"session-one","working_directory":"/repo"},"file":{"path":"/repo/parser.go"},"error":{"message":"permission denied"}}` + "\n"
		unknownExit    = `{"timestamp":"2026-12-15T10:03:00Z","event":{"id":"unknown","action":"command.executed"},"harness":{"name":"claude_code","collection_method":"hook"},"session":{"id":"session-one","working_directory":"/repo"},"command":{"command":"go test ./..."}}` + "\n"
	)
	for _, tc := range []struct{ name, log string }{
		{"two attempts reported by three rows", first + copyOfFirst + second},
		{"passing attempt written late", first + second + third + passed},
		{"third attempt in another directory", first + second + otherDirectory},
		{"third attempt with unknown exit", first + second + unknownExit},
		{"two distinct files edited before third attempt", first + second + editParser + editTest + third},
		{"legacy file.edited still counts as progress", first + second + legacyEdit + editTest + third},
		{"file operation records a write", first + second + operationEdit + editTest + third},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := readLoopFindings(t, tc.log); len(got) != 0 {
				t.Fatalf("want no loop, got %+v", got)
			}
		})
	}
	t.Run("failed edit does not count as progress", func(t *testing.T) {
		got := readLoopFindings(t, first+second+failedEdit+editTest+third)
		if len(got) != 1 || !slices.Equal(got[0].EventIDs, []string{"hook-a", "hook-b", "hook-c"}) {
			t.Fatalf("want one loop with all three attempts, got %+v", got)
		}
	})
}

func TestLoopsRejectsMissingExplicitLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.jsonl")
	if out, err := runBeaconCLI(t, "loops", "--json", "--log-path", path); err == nil {
		t.Fatalf("a missing explicitly requested log must not look like a successful scan: %s", out)
	}
}

func TestLoopsWarnsAboutMalformedArchiveWithoutDroppingFindings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "runtime.jsonl")
	if err := os.WriteFile(path, []byte(threeLoopFailures), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".1", []byte("{invalid json}\n{truncated\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	out, err := runBeaconCLIWithStderr(t, &stderr, "loops", "--json", "--since", "2026-12-15T09:00:00Z", "--log-path", path)
	if err != nil {
		t.Fatalf("beacon loops: %v, stderr: %s", err, &stderr)
	}
	var findings []loopFindingJSON
	if err := json.Unmarshal([]byte(out), &findings); err != nil {
		t.Fatalf("stdout must contain only JSON, got %q: %v", out, err)
	}
	if len(findings) != 1 || !slices.Equal(findings[0].EventIDs, []string{"attempt-a", "attempt-b", "attempt-c"}) {
		t.Fatalf("want one finding with all three attempts, got %+v", findings)
	}
	if warning := stderr.String(); !strings.Contains(warning, "2 malformed or oversized log lines") || !strings.Contains(warning, "incomplete") {
		t.Fatalf("stderr must explain why results may be incomplete, got %q", warning)
	}
}

func TestLoopsNormalizesOnlyEquivalentCommandArguments(t *testing.T) {
	for _, tc := range []struct {
		name     string
		commands [3]string
		count    int
	}{
		{"literal quoting and whitespace", [3]string{"go test ./...", `go   test "./..."`, `go test './...'`}, 1},
		{"spaces inside a literal argument", [3]string{`printf 'a  b'`, `printf 'a b'`, `printf 'a b'`}, 0},
		{"literal and expanded arguments", [3]string{`printf '$HOME'`, `printf "$HOME"`, `printf "$HOME"`}, 0},
		{"missing versus empty argument", [3]string{`printf x`, `printf x ''`, `printf x ""`}, 0},
		{"different shell redirects", [3]string{`go test ./... > out`, `go test ./... >> out`, `go test ./... >> out`}, 0},
		{"literal shell keyword versus ordinary word", [3]string{`time -p go test`, `time '-p' go test`, `time '-p' go test`}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var log strings.Builder
			for i, line := range []string{
				`{"timestamp":"2026-12-15T10:00:00Z","event":{"id":"a","action":"command.executed"},"session":{"id":"one","working_directory":"/repo"},"command":{"command":ARG,"exit_code":1}}`,
				`{"timestamp":"2026-12-15T10:02:00Z","event":{"id":"b","action":"command.executed"},"session":{"id":"one","working_directory":"/repo"},"command":{"command":ARG,"exit_code":1}}`,
				`{"timestamp":"2026-12-15T10:04:00Z","event":{"id":"c","action":"command.executed"},"session":{"id":"one","working_directory":"/repo"},"command":{"command":ARG,"exit_code":1}}`,
			} {
				encoded, err := json.Marshal(tc.commands[i])
				if err != nil {
					t.Fatal(err)
				}
				log.WriteString(strings.Replace(line, "ARG", string(encoded), 1) + "\n")
			}
			if got := readLoopFindings(t, log.String()); len(got) != tc.count {
				t.Fatalf("want %d findings, got %+v", tc.count, got)
			}
		})
	}
}

func TestLoopsReportsAgainOnlyAfterTheStreakBreaks(t *testing.T) {
	const log = `{"timestamp":"2026-12-15T10:00:00Z","event":{"id":"a","action":"command.executed"},"session":{"id":"one","working_directory":"/repo"},"command":{"command":"go test ./...","exit_code":1}}
{"timestamp":"2026-12-15T10:01:00Z","event":{"id":"b","action":"command.executed"},"session":{"id":"one","working_directory":"/repo"},"command":{"command":"go test ./...","exit_code":1}}
{"timestamp":"2026-12-15T10:02:00Z","event":{"id":"c","action":"command.executed"},"session":{"id":"one","working_directory":"/repo"},"command":{"command":"go test ./...","exit_code":1}}
{"timestamp":"2026-12-15T10:03:00Z","event":{"id":"d","action":"command.executed"},"session":{"id":"one","working_directory":"/repo"},"command":{"command":"go test ./...","exit_code":1}}
{"timestamp":"2026-12-15T10:14:00Z","event":{"id":"e","action":"command.executed"},"session":{"id":"one","working_directory":"/repo"},"command":{"command":"go test ./...","exit_code":1}}
{"timestamp":"2026-12-15T10:15:00Z","event":{"id":"f","action":"command.executed"},"session":{"id":"one","working_directory":"/repo"},"command":{"command":"go test ./...","exit_code":1}}
{"timestamp":"2026-12-15T10:16:00Z","event":{"id":"g","action":"command.executed"},"session":{"id":"one","working_directory":"/repo"},"command":{"command":"go test ./...","exit_code":1}}
`
	findings := readLoopFindings(t, log)
	if len(findings) != 2 {
		t.Fatalf("want two independent findings, got %+v", findings)
	}
	for i, want := range [][]string{{"a", "b", "c"}, {"e", "f", "g"}} {
		got := findings[i].EventIDs
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Fatalf("finding %d: want evidence %v, got %v", i+1, want, got)
		}
	}
}

type loopFindingJSON struct {
	Count    int      `json:"count"`
	EventIDs []string `json:"event_ids"`
}

func readLoopFindings(t *testing.T, log string) []loopFindingJSON {
	t.Helper()
	path := filepath.Join(t.TempDir(), "runtime.jsonl")
	if err := os.WriteFile(path, []byte(log), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := runBeaconCLI(t, "loops", "--json", "--since", "2026-12-15T09:00:00Z", "--log-path", path)
	if err != nil {
		t.Fatalf("beacon loops: %v\n%s", err, out)
	}
	var findings []loopFindingJSON
	if err := json.Unmarshal([]byte(out), &findings); err != nil {
		t.Fatalf("decode findings: %v\n%s", err, out)
	}
	return findings
}
