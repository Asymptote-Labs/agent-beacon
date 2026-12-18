package cmd

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/stats"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
)

func memoryProfileFixtureEvent(timestamp, session, repository, action, command, callID string, exit *int) schema.Event {
	event := schema.Event{
		Timestamp:  timestamp,
		Event:      schema.EventInfo{Action: action, Category: "command"},
		Harness:    schema.HarnessInfo{Name: "codex_cli", CollectionMethod: schema.CollectionMethodHook},
		Session:    &schema.SessionInfo{ID: session, WorkingDirectory: repository},
		Repository: repository,
		Command:    &schema.CommandInfo{Command: command, ExitCode: exit, Output: "never print this"},
		GenAI:      &schema.GenAIInfo{Tool: &schema.GenAIToolInfo{Call: &schema.GenAIToolCallInfo{ID: callID}}},
	}
	return event
}

func writeMemoryProfileFixture(t *testing.T, events []schema.Event) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "runtime.jsonl")
	var data []byte
	for _, event := range events {
		line, err := json.Marshal(event)
		if err != nil {
			t.Fatal(err)
		}
		data = append(data, line...)
		data = append(data, '\n')
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func runMemoryProfileCommand(t *testing.T, project, logPath string, jsonOutput bool, since string) (string, error) {
	t.Helper()
	testenv.SetHome(t, t.TempDir())
	memoryProfileOpts = memoryProfileOptions{
		userMode: true, project: project, logPath: logPath, jsonOutput: jsonOutput, since: since,
	}
	var out, errOut bytes.Buffer
	memoryProfileCmd.SetOut(&out)
	memoryProfileCmd.SetErr(&errOut)
	t.Cleanup(func() {
		memoryProfileCmd.SetOut(nil)
		memoryProfileCmd.SetErr(nil)
	})
	err := runMemoryProfile(memoryProfileCmd, nil)
	return out.String() + errOut.String(), err
}

func TestMemoryProfileFixtureJSONIsStableAndUsesNativeProjectPaths(t *testing.T) {
	project := t.TempDir()
	other := t.TempDir()
	if err := os.Mkdir(filepath.Join(project, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	exit0, exit1 := 0, 1
	logPath := writeMemoryProfileFixture(t, []schema.Event{
		memoryProfileFixtureEvent("2026-12-12T10:00:00Z", "pass", project, "command.executed", "go test ./...", "pass", &exit0),
		memoryProfileFixtureEvent("2026-12-12T10:01:00Z", "fail", project, "command.executed", "go test ./broken/...", "fail", &exit1),
		memoryProfileFixtureEvent("2026-12-12T10:02:00Z", "foreign", other, "command.executed", "go test ./foreign/...", "foreign", &exit0),
	})

	first, err := runMemoryProfileCommand(t, project, logPath, true, "")
	if err != nil {
		t.Fatal(err)
	}
	second, err := runMemoryProfileCommand(t, project, logPath, true, "")
	if err != nil {
		t.Fatal(err)
	}
	if first != second {
		t.Fatalf("stable JSON changed:\n%s\n%s", first, second)
	}
	var report stats.ProfileReport
	if err := json.Unmarshal([]byte(first), &report); err != nil {
		t.Fatalf("decode JSON: %v\n%s", err, first)
	}
	if report.SchemaVersion != stats.ProfileSchemaVersion || report.Project != filepath.Clean(project) {
		t.Fatalf("profile header = %#v", report)
	}
	if got, want := report.Commands, []stats.ProfileCommand{{Category: "test", Command: "go test ./...", Successes: 1, SuccessRate: 1, Observations: 1}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("successful commands = %#v, want %#v", got, want)
	}
	if len(report.UsuallyFailing) != 1 || report.UsuallyFailing[0].Command != "go test ./broken/..." || report.UsuallyFailing[0].Variant != "go test ./..." {
		t.Fatalf("usually failing = %#v", report.UsuallyFailing)
	}
	if report.Files == nil || report.Directories == nil {
		t.Fatalf("empty path rankings must be stable JSON arrays: %#v", report)
	}
}

func TestMemoryProfileTextSeparatesSuccessfulAndFailingCommands(t *testing.T) {
	project := t.TempDir()
	if err := os.Mkdir(filepath.Join(project, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	exit0, exit1 := 0, 1
	logPath := writeMemoryProfileFixture(t, []schema.Event{
		memoryProfileFixtureEvent("2026-12-12T10:00:00Z", "pass", project, "command.executed", "go test ./...", "pass", &exit0),
		memoryProfileFixtureEvent("2026-12-12T10:01:00Z", "fail", project, "command.executed", "go test ./broken/...", "fail", &exit1),
	})
	output, err := runMemoryProfileCommand(t, project, logPath, false, "")
	if err != nil {
		t.Fatal(err)
	}
	sections := strings.Split(output, "Usually failing:")
	if len(sections) != 2 || !strings.Contains(sections[0], "go test ./...") || strings.Contains(sections[0], "go test ./broken/...") || !strings.Contains(sections[1], "go test ./broken/...") {
		t.Fatalf("text did not separate successful and failing commands:\n%s", output)
	}
	for _, forbidden := range []string{"never print this", "TOKEN=", "password"} {
		if strings.Contains(output, forbidden) {
			t.Fatalf("text leaked %q:\n%s", forbidden, output)
		}
	}
}

func TestMemoryProfileDefaultsToCurrentGitRootAndValidatesSince(t *testing.T) {
	project := t.TempDir()
	subdir := filepath.Join(project, "pkg")
	if err := os.Mkdir(filepath.Join(project, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(subdir, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Chdir(subdir)
	exit0 := 0
	logPath := writeMemoryProfileFixture(t, []schema.Event{
		memoryProfileFixtureEvent("2026-12-12T10:00:00Z", "pass", project, "command.executed", "go test ./...", "pass", &exit0),
	})
	output, err := runMemoryProfileCommand(t, "", logPath, true, "2026-12-12T09:00:00Z")
	if err != nil {
		t.Fatal(err)
	}
	var report stats.ProfileReport
	if err := json.Unmarshal([]byte(output), &report); err != nil {
		t.Fatal(err)
	}
	if report.Project != filepath.Clean(project) || report.Since == nil {
		t.Fatalf("default project/since = %#v", report)
	}
	if _, err := runMemoryProfileCommand(t, "", logPath, true, "yesterday"); err == nil || !strings.Contains(err.Error(), "since must be RFC3339") {
		t.Fatalf("invalid --since error = %v", err)
	}
}

func TestMemoryProfileCommandIsRegisteredWithScopedFlags(t *testing.T) {
	command, _, err := rootCmd.Find([]string{"memory", "profile"})
	if err != nil {
		t.Fatal(err)
	}
	if command != memoryProfileCmd {
		t.Fatalf("memory profile resolves to %v", command)
	}
	for _, name := range []string{"json", "project", "since", "log-path", "user", "system"} {
		if command.Flags().Lookup(name) == nil {
			t.Errorf("memory profile missing --%s", name)
		}
	}
}
