package cmd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestContextPreviewShowsOnlyRecentLocalWorkInThisRepository(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "repo")
	subdir := filepath.Join(repo, "src")
	nested := filepath.Join(repo, "nested")
	outside := filepath.Join(root, "repo-other")
	for _, dir := range []string{filepath.Join(repo, ".git"), subdir, filepath.Join(nested, ".git"), outside} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	pathJSON := func(path string) string {
		encoded, err := json.Marshal(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(encoded)
	}
	const recorded = `{"timestamp":"2026-12-15T09:48:00Z","origin":"local","event":{"action":"prompt.submitted"},"harness":{"name":"codex"},"session":{"id":"previous","working_directory":REPO},"prompt":{"text":"Older local work"}}
{"timestamp":"2026-12-15T10:00:00Z","origin":"local","event":{"action":"prompt.submitted"},"harness":{"name":"codex"},"session":{"id":"last","working_directory":SUBDIR},"prompt":{"text":"Fix the rotation tests"}}
{"timestamp":"2026-12-15T10:02:00Z","origin":"local","event":{"action":"command.executed"},"harness":{"name":"codex"},"session":{"id":"last","working_directory":SUBDIR},"command":{"command":"go test ./writer","exit_code":1}}
{"timestamp":"2026-12-15T10:03:00Z","origin":"local","event":{"action":"approval.denied"},"harness":{"name":"codex"},"session":{"id":"last","working_directory":SUBDIR}}
{"timestamp":"2026-12-15T10:20:00Z","origin":"local","event":{"action":"prompt.submitted"},"harness":{"name":"codex"},"session":{"id":"outside","working_directory":OUTSIDE},"prompt":{"text":"Another repository"}}
{"timestamp":"2026-12-15T10:21:00Z","origin":"local","event":{"action":"prompt.submitted"},"harness":{"name":"codex"},"session":{"id":"nested","working_directory":NESTED},"prompt":{"text":"A nested repository"}}
{"timestamp":"2026-12-15T10:22:00Z","origin":"cloud","event":{"action":"prompt.submitted"},"harness":{"name":"codex"},"session":{"id":"remote","working_directory":REPO},"prompt":{"text":"Someone else's session"}}
`
	paths := strings.NewReplacer("REPO", pathJSON(repo), "SUBDIR", pathJSON(subdir), "OUTSIDE", pathJSON(outside), "NESTED", pathJSON(nested))
	log := filepath.Join(root, "runtime.jsonl")
	preview := func(t *testing.T, fixture string) string {
		t.Helper()
		if err := os.WriteFile(log, []byte(paths.Replace(fixture)), 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := runBeaconCLI(t, "context", "preview", "--project", subdir, "--log-path", log, "--since", "2026-12-15T09:00:00Z")
		if err != nil {
			t.Fatalf("context preview: %v\n%s", err, out)
		}
		return out
	}
	const header = "[beacon] Last session here: Codex CLI (2026-12-15 10:03 UTC)\n"
	const prompt = "Asked: \"Fix the rotation tests\"\n"
	const denial = "An approval was denied in that session.\n"
	t.Run("reports a failure and a denial", func(t *testing.T) {
		want := header + prompt + "Last recorded command failed (exit 1): \"go test ./writer\"\n" + denial
		if got := preview(t, recorded); got != want {
			t.Fatalf("want:\n%s\ngot:\n%s", want, got)
		}
	})
	t.Run("a later success clears the failure even when written first", func(t *testing.T) {
		const success = `{"timestamp":"2026-12-15T10:02:30Z","origin":"local","event":{"action":"command.executed"},"harness":{"name":"codex"},"session":{"id":"last","working_directory":SUBDIR},"command":{"command":"go test ./writer","exit_code":0}}
`
		if got, want := preview(t, success+recorded), header+prompt+denial; got != want {
			t.Fatalf("want:\n%s\ngot:\n%s", want, got)
		}
	})
	t.Run("prints nothing without matching work", func(t *testing.T) {
		const other = `{"timestamp":"2026-12-15T10:20:00Z","origin":"local","event":{"action":"prompt.submitted"},"harness":{"name":"codex"},"session":{"id":"outside","working_directory":OUTSIDE},"prompt":{"text":"Another repository"}}
`
		if got := preview(t, other); got != "" {
			t.Fatalf("want empty stdout, got %q", got)
		}
	})
	t.Run("redacts before truncating the brief", func(t *testing.T) {
		const token = "ghp_0123456789abcdefghijklmnopqrstuvwxyz"
		longPrompt := "Use token " + token + " for the example. " + strings.Repeat("界", 1200)
		get := preview(t, strings.Replace(recorded, "Fix the rotation tests", longPrompt, 1))
		if strings.Contains(get, token) || !strings.Contains(get, "[REDACTED]") || len(get) > 1200 || !strings.Contains(get, denial) {
			t.Fatalf("want a bounded, redacted brief that retains the denial, got %d bytes: %q", len(get), get)
		}
	})
}
