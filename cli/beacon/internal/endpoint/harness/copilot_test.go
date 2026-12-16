package harness

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
)

func TestConfigureCopilotCLIWritesProfileAndSettings(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	clearCopilotEnv(t)
	t.Setenv("COPILOT_HOME", "")
	t.Setenv("SHELL", "/bin/zsh")

	profilePath, err := ConfigureCopilotCLI(ConfigureOptions{
		Endpoint: "http://127.0.0.1:54318",
		UserMode: true,
	})
	if err != nil {
		t.Fatalf("ConfigureCopilotCLI returned error: %v", err)
	}
	wantProfile := filepath.Join(home, ".zshrc")
	if profilePath != wantProfile {
		t.Fatalf("profilePath = %q, want %q", profilePath, wantProfile)
	}

	profileBytes, err := os.ReadFile(profilePath)
	if err != nil {
		t.Fatalf("read profile: %v", err)
	}
	profileText := string(profileBytes)
	for _, want := range []string{
		copilotOTelBlockStart,
		"export COPILOT_OTEL_ENABLED=true",
		`export OTEL_EXPORTER_OTLP_ENDPOINT="http://127.0.0.1:54318"`,
		"export OTEL_INSTRUMENTATION_GENAI_CAPTURE_CONTENT=SPAN_ONLY",
		copilotOTelBlockEnd,
	} {
		if !strings.Contains(profileText, want) {
			t.Fatalf("profile missing %q:\n%s", want, profileText)
		}
	}

	settingsPath := filepath.Join(home, ".copilot", "settings.json")
	settingsBytes, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatalf("read settings.json: %v", err)
	}
	if !copilotSettingsHasCaptureContent(string(settingsBytes)) {
		t.Fatalf("settings.json missing telemetry.captureContent=true:\n%s", settingsBytes)
	}

	status, ok := WrittenTelemetryStatus("copilot")
	if !ok || status != TelemetryEnabled {
		t.Fatalf("WrittenTelemetryStatus(copilot) = (%q, %v), want (%q, true)", status, ok, TelemetryEnabled)
	}
}

func TestConfigureCopilotCLIPreservesExistingFilesAndIsIdempotent(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	clearCopilotEnv(t)
	copilotHome := filepath.Join(home, "custom-copilot")
	t.Setenv("COPILOT_HOME", copilotHome)
	t.Setenv("SHELL", "/bin/bash")

	bashProfile := filepath.Join(home, ".bash_profile")
	if err := os.WriteFile(bashProfile, []byte("export FOO=bar\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(copilotHome, 0o755); err != nil {
		t.Fatal(err)
	}
	settingsPath := filepath.Join(copilotHome, "settings.json")
	if err := os.WriteFile(settingsPath, []byte("{\n  \"theme\": \"dark\",\n  \"telemetry\": {\n    \"custom\": 1\n  }\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	profilePath, err := ConfigureCopilotCLI(ConfigureOptions{Endpoint: "http://127.0.0.1:4318", UserMode: true})
	if err != nil {
		t.Fatalf("first ConfigureCopilotCLI: %v", err)
	}
	if profilePath != bashProfile {
		t.Fatalf("profilePath = %q, want %q", profilePath, bashProfile)
	}
	// Bash installs also write ~/.bashrc for interactive non-login shells.
	bashrcBytes, err := os.ReadFile(filepath.Join(home, ".bashrc"))
	if err != nil {
		t.Fatalf("expected ~/.bashrc to be written: %v", err)
	}
	if !strings.Contains(string(bashrcBytes), `export OTEL_EXPORTER_OTLP_ENDPOINT="http://127.0.0.1:4318"`) {
		t.Fatalf("~/.bashrc missing endpoint:\n%s", bashrcBytes)
	}

	// Re-running with an updated port replaces the managed block in place without duplicating it.
	if _, err := ConfigureCopilotCLI(ConfigureOptions{Endpoint: "http://127.0.0.1:54318", UserMode: true}); err != nil {
		t.Fatalf("second ConfigureCopilotCLI: %v", err)
	}
	data, err := os.ReadFile(bashProfile)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if !strings.Contains(text, "export FOO=bar") {
		t.Fatalf("lost pre-existing shell profile line:\n%s", text)
	}
	if strings.Count(text, copilotOTelBlockStart) != 1 {
		t.Fatalf("managed block duplicated:\n%s", text)
	}
	if strings.Contains(text, ":4318") || !strings.Contains(text, ":54318") {
		t.Fatalf("endpoint not updated in place:\n%s", text)
	}

	// Sibling keys in settings.json must survive.
	settingsData, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"theme": "dark"`, `"custom": 1`, `"captureContent": true`} {
		if !strings.Contains(string(settingsData), want) {
			t.Fatalf("settings.json missing %q:\n%s", want, settingsData)
		}
	}
}

func TestWrittenTelemetryStatusCopilotRequiresCaptureContent(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	clearCopilotEnv(t)
	t.Setenv("COPILOT_HOME", "")
	t.Setenv("SHELL", "/bin/sh")

	profile := filepath.Join(home, ".profile")
	if err := os.WriteFile(profile, []byte("export COPILOT_OTEL_ENABLED=true\nexport OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:4318\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	status, ok := WrittenTelemetryStatus("copilot")
	if !ok || status != TelemetryDisabled {
		t.Fatalf("WrittenTelemetryStatus without settings.json captureContent = (%q, %v), want (%q, true)", status, ok, TelemetryDisabled)
	}
}
