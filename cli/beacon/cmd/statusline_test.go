package cmd

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
)

func TestStatuslineCommandReadsStdinAndSurvivesABadLog(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	logPath := filepath.Join(home, "runtime.jsonl")
	now := time.Now()
	line := `{"timestamp":"` + schema.FormatTimestamp(now) + `","harness":{"name":"claude_code"},"session":{"id":"from-stdin"},"model":"gpt-4o","event":{"action":"token.usage"},"gen_ai":{"usage":{"input_tokens":8}}}` + "\n"
	if err := os.WriteFile(logPath, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	statuslineStdin = strings.NewReader(`{"session_id":"from-stdin","model":{"id":"gpt-4o","display_name":"GPT-4o"},"workspace":{"current_dir":"/tmp/work"},"unknown":true}`)
	t.Cleanup(func() { statuslineStdin = nil })
	out := runStatuslineForTest(t, "--log-path", logPath, "--no-color")
	if !strings.Contains(out, "session") || strings.Contains(out, "◆ beacon\n") && strings.TrimSpace(out) == "◆ beacon" {
		t.Fatalf("output = %q", out)
	}
	if !strings.Contains(out, "$") {
		t.Fatalf("output = %q", out)
	}

	statuslineStdin = strings.NewReader(`not json`)
	out = runStatuslineForTest(t, "--log-path", logPath)
	if strings.TrimSpace(out) != "◆ beacon" {
		t.Fatalf("bad stdin output = %q", out)
	}

	dirLog := filepath.Join(home, "not-a-log")
	if err := os.Mkdir(dirLog, 0o700); err != nil {
		t.Fatal(err)
	}
	statuslineStdin = nil
	out = runStatuslineForTest(t, "--log-path", dirLog, "--session", "s")
	if strings.TrimSpace(out) != "◆ beacon" {
		t.Fatalf("directory log output = %q", out)
	}
}

func TestStatuslineKeepsSessionWhenModelIsNotAStringOrObject(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	logPath := filepath.Join(home, "runtime.jsonl")
	line := `{"timestamp":"` + schema.FormatTimestamp(time.Now()) + `","harness":{"name":"claude_code"},"session":{"id":"from-stdin"},"model":"gpt-4o","event":{"action":"token.usage"},"gen_ai":{"usage":{"input_tokens":8}}}` + "\n"
	if err := os.WriteFile(logPath, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	statuslineStdin = strings.NewReader(`{"session_id":"from-stdin","model":42}`)
	t.Cleanup(func() { statuslineStdin = nil })
	out := runStatuslineForTest(t, "--log-path", logPath, "--no-color")
	if strings.TrimSpace(out) == "◆ beacon" || !strings.Contains(out, "session") {
		t.Fatalf("output = %q", out)
	}
}

func TestStatuslineSystemKeepsTheCacheInTheUserDir(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	logPath := filepath.Join(home, "runtime.jsonl")
	line := `{"timestamp":"` + schema.FormatTimestamp(time.Now()) + `","harness":{"name":"claude_code"},"session":{"id":"s"},"event":{"action":"token.usage"},"gen_ai":{"usage":{"input_tokens":8}}}` + "\n"
	if err := os.WriteFile(logPath, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	out := runStatuslineForTest(t, "--system", "--log-path", logPath, "--session", "s", "--no-color")
	if strings.TrimSpace(out) == "◆ beacon" {
		t.Fatalf("output = %q", out)
	}
	cache := filepath.Join(home, ".beacon", "endpoint", "statusline", "cache.json")
	if _, err := os.Stat(cache); err != nil {
		t.Fatalf("user cache: %v", err)
	}
}

func TestStatuslineSystemDoesNotUseUserPricingOverrides(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	// Put a custom price for an unknown model in the user's overrides file.
	// --system must read system overrides (none here), not the user's file.
	overridesDir := filepath.Join(home, ".beacon", "endpoint", "pricing")
	if err := os.MkdirAll(overridesDir, 0o700); err != nil {
		t.Fatal(err)
	}
	overrides := `{"schema":"beacon.pricing.overrides/v1","models":{"custom-statusline-model":{"input_usd_per_mtok":100,"output_usd_per_mtok":100}}}`
	if err := os.WriteFile(filepath.Join(overridesDir, "overrides.json"), []byte(overrides), 0o600); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(home, "runtime.jsonl")
	line := `{"timestamp":"` + schema.FormatTimestamp(time.Now()) + `","harness":{"name":"codex_cli"},"session":{"id":"s"},"model":"custom-statusline-model","event":{"action":"token.usage"},"gen_ai":{"usage":{"input_tokens":100000}}}` + "\n"
	if err := os.WriteFile(logPath, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	userOut := runStatuslineForTest(t, "--log-path", logPath, "--session", "s", "--no-color")
	if !strings.Contains(userOut, "~$10.00 session") {
		t.Fatalf("user mode should use user overrides, got %q", userOut)
	}
	sysOut := runStatuslineForTest(t, "--system", "--log-path", logPath, "--session", "s", "--no-color")
	if strings.Contains(sysOut, "10.00") {
		t.Fatalf("--system used user pricing overrides: %q", sysOut)
	}
}

func TestStatuslinePricesFromTheCatalogWhenTheDefaultOverridesAreInvalid(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	overridesDir := filepath.Join(home, ".beacon", "endpoint", "pricing")
	if err := os.MkdirAll(overridesDir, 0o700); err != nil {
		t.Fatal(err)
	}
	// A half-saved edit.
	if err := os.WriteFile(filepath.Join(overridesDir, "overrides.json"), []byte(`{"schema":"beacon.pricing.overrides/v1","models":{`), 0o600); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(home, "runtime.jsonl")
	line := `{"timestamp":"` + schema.FormatTimestamp(time.Now()) + `","harness":{"name":"codex_cli"},"session":{"id":"s"},"model":"gpt-4o","event":{"action":"token.usage"},"gen_ai":{"usage":{"input_tokens":100000}}}` + "\n"
	if err := os.WriteFile(logPath, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	out := runStatuslineForTest(t, "--log-path", logPath, "--session", "s", "--no-color")
	if strings.TrimSpace(out) == "◆ beacon" || !strings.Contains(out, "session") {
		t.Fatalf("an invalid default overrides file blanked the status bar: %q", out)
	}
	// A file the user names must still be valid.
	out = runStatuslineForTest(t, "--log-path", logPath, "--session", "s", "--no-color", "--pricing-file", filepath.Join(overridesDir, "overrides.json"))
	if strings.TrimSpace(out) != "◆ beacon" {
		t.Fatalf("an invalid --pricing-file should leave the neutral line, got %q", out)
	}
}

func TestStatuslineInstallWritesClaudeSettings(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	t.Setenv("CLAUDE_CONFIG_DIR", filepath.Join(home, ".claude"))
	var out bytes.Buffer
	statuslineInstallCmd.SetOut(&out)
	defer statuslineInstallCmd.SetOut(nil)
	if err := runStatuslineInstall(statuslineInstallCmd, nil); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(home, ".claude", "settings.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "statusline") {
		t.Fatalf("settings = %s", data)
	}
	if !strings.Contains(out.String(), "Installed Beacon") {
		t.Fatalf("output = %q", out.String())
	}
}

func runStatuslineForTest(t *testing.T, args ...string) string {
	t.Helper()
	statuslineOpts = statuslineOptions{userMode: true}
	if err := statuslineCmd.Flags().Parse(args); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	statuslineCmd.SetOut(&out)
	t.Cleanup(func() { statuslineCmd.SetOut(nil) })
	if err := runStatusline(statuslineCmd, nil); err != nil {
		t.Fatalf("statusline: %v", err)
	}
	return out.String()
}
