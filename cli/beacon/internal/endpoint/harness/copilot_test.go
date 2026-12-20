package harness

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/hooks"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
)

func forceUnixCopilotGOOS(t *testing.T) {
	t.Helper()
	old := copilotGOOS
	if old == "windows" {
		copilotGOOS = "linux"
		t.Cleanup(func() { copilotGOOS = old })
	}
}

func TestConfigureCopilotCLIWritesProfileAndSettings(t *testing.T) {
	forceUnixCopilotGOOS(t)
	home := t.TempDir()
	testenv.SetHome(t, home)
	clearCopilotEnv(t)
	t.Setenv("COPILOT_HOME", "")
	t.Setenv("SHELL", "/bin/zsh")
	t.Setenv("ZDOTDIR", "")

	res, err := ConfigureCopilotCLI(ConfigureOptions{
		Endpoint: "http://127.0.0.1:54318",
		UserMode: true,
	})
	if err != nil {
		t.Fatalf("ConfigureCopilotCLI returned error: %v", err)
	}
	wantProfile := filepath.Join(home, ".zshrc")
	wantSettings := filepath.Join(home, ".copilot", "settings.json")
	if res.SettingsPath != wantSettings {
		t.Fatalf("SettingsPath = %q, want %q", res.SettingsPath, wantSettings)
	}
	if len(res.ProfilePaths) != 1 || res.ProfilePaths[0] != wantProfile {
		t.Fatalf("ProfilePaths = %#v, want [%q]", res.ProfilePaths, wantProfile)
	}

	profileBytes, err := os.ReadFile(wantProfile)
	if err != nil {
		t.Fatalf("read profile: %v", err)
	}
	profileText := string(profileBytes)
	for _, want := range []string{
		copilotOTelBlockStart,
		"export COPILOT_OTEL_ENABLED=true",
		`export COPILOT_OTEL_ENDPOINT="http://127.0.0.1:54318"`,
		copilotOTelBlockEnd,
	} {
		if !strings.Contains(profileText, want) {
			t.Fatalf("profile missing %q:\n%s", want, profileText)
		}
	}
	for _, forbidden := range []string{
		"OTEL_EXPORTER_OTLP_ENDPOINT",
		"OTEL_INSTRUMENTATION_GENAI_CAPTURE_CONTENT",
	} {
		if strings.Contains(profileText, forbidden) {
			t.Fatalf("profile must not export global %s:\n%s", forbidden, profileText)
		}
	}

	settingsBytes, err := os.ReadFile(wantSettings)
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
	forceUnixCopilotGOOS(t)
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

	res, err := ConfigureCopilotCLI(ConfigureOptions{Endpoint: "http://127.0.0.1:4318", UserMode: true})
	if err != nil {
		t.Fatalf("first ConfigureCopilotCLI: %v", err)
	}
	bashrc := filepath.Join(home, ".bashrc")
	if res.SettingsPath != settingsPath {
		t.Fatalf("SettingsPath = %q, want %q", res.SettingsPath, settingsPath)
	}
	if len(res.ProfilePaths) != 2 || res.ProfilePaths[0] != bashProfile || res.ProfilePaths[1] != bashrc {
		t.Fatalf("ProfilePaths = %#v, want [%q, %q]", res.ProfilePaths, bashProfile, bashrc)
	}
	// Bash installs also write ~/.bashrc for interactive non-login shells.
	bashrcBytes, err := os.ReadFile(bashrc)
	if err != nil {
		t.Fatalf("expected ~/.bashrc to be written: %v", err)
	}
	if !strings.Contains(string(bashrcBytes), `export COPILOT_OTEL_ENDPOINT="http://127.0.0.1:4318"`) {
		t.Fatalf("~/.bashrc missing endpoint:\n%s", bashrcBytes)
	}

	// Shell profiles must NOT accumulate .beacon.*.bak snapshots.
	if matches, _ := filepath.Glob(bashProfile + ".beacon.*"); len(matches) != 0 {
		t.Fatalf("unexpected shell profile backup files: %v", matches)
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

	// User adds edits after install; RemoveCopilotCLIProfiles removes only the managed block.
	if err := os.WriteFile(bashProfile, append(data, []byte("\nexport USER_ADDED_LATER=1\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	RemoveCopilotCLIProfiles(res.ProfilePaths)
	afterRemove, err := os.ReadFile(bashProfile)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(afterRemove), copilotOTelBlockStart) || strings.Contains(string(afterRemove), "COPILOT_OTEL_ENABLED") {
		t.Fatalf("managed block still present after remove:\n%s", afterRemove)
	}
	for _, keep := range []string{"export FOO=bar", "export USER_ADDED_LATER=1"} {
		if !strings.Contains(string(afterRemove), keep) {
			t.Fatalf("user line %q lost after remove:\n%s", keep, afterRemove)
		}
	}
	afterBashrc, err := os.ReadFile(bashrc)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(afterBashrc), copilotOTelBlockStart) {
		t.Fatalf("managed block still present in ~/.bashrc after remove:\n%s", afterBashrc)
	}
}

func TestConfigureCopilotCLIBashUsesExistingDotProfileWithoutShadowing(t *testing.T) {
	forceUnixCopilotGOOS(t)
	home := t.TempDir()
	testenv.SetHome(t, home)
	clearCopilotEnv(t)
	t.Setenv("COPILOT_HOME", "")
	t.Setenv("SHELL", "/bin/bash")

	dotProfile := filepath.Join(home, ".profile")
	if err := os.WriteFile(dotProfile, []byte("export PATH=\"$HOME/.local/bin:$PATH\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := ConfigureCopilotCLI(ConfigureOptions{Endpoint: "http://127.0.0.1:4318", UserMode: true})
	if err != nil {
		t.Fatalf("ConfigureCopilotCLI: %v", err)
	}
	if len(res.ProfilePaths) < 1 || res.ProfilePaths[0] != dotProfile {
		t.Fatalf("ProfilePaths = %#v, want primary %q", res.ProfilePaths, dotProfile)
	}
	if _, err := os.Stat(filepath.Join(home, ".bash_profile")); !os.IsNotExist(err) {
		t.Fatalf("must not create ~/.bash_profile when ~/.profile exists")
	}
	status, ok := WrittenTelemetryStatus("copilot")
	if !ok || status != TelemetryEnabled {
		t.Fatalf("WrittenTelemetryStatus(copilot) = (%q, %v), want (%q, true)", status, ok, TelemetryEnabled)
	}
}

func TestConfigureCopilotCLISkipsOnWindowsAndDoesNotReadDotProfile(t *testing.T) {
	oldGOOS := copilotGOOS
	copilotGOOS = "windows"
	t.Cleanup(func() { copilotGOOS = oldGOOS })

	home := t.TempDir()
	testenv.SetHome(t, home)
	clearCopilotEnv(t)
	t.Setenv("COPILOT_HOME", "")
	t.Setenv("SHELL", "")

	if reason := CopilotOTelAutoSkipReason(); !strings.Contains(reason, "Windows") {
		t.Fatalf("CopilotOTelAutoSkipReason() = %q, want Windows skip reason", reason)
	}
	if _, err := ConfigureCopilotCLI(ConfigureOptions{Endpoint: "http://127.0.0.1:4318", UserMode: true}); err == nil {
		t.Fatal("ConfigureCopilotCLI succeeded on Windows, want refusal")
	}
	if err := os.WriteFile(filepath.Join(home, ".profile"), []byte("export COPILOT_OTEL_ENABLED=true\nexport COPILOT_OTEL_ENDPOINT=http://127.0.0.1:4318\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	status, ok := WrittenTelemetryStatus("copilot")
	if !ok || status != TelemetryMissing {
		t.Fatalf("WrittenTelemetryStatus(copilot) on Windows with only ~/.profile = (%q, %v), want (%q, true)", status, ok, TelemetryMissing)
	}
}

func TestConfigureCopilotCLIChecksReadOnlyProfileBeforeWritingOrBackingUp(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("POSIX non-root read-only file test")
	}
	home := t.TempDir()
	testenv.SetHome(t, home)
	clearCopilotEnv(t)
	t.Setenv("COPILOT_HOME", "")
	t.Setenv("SHELL", "/bin/zsh")
	t.Setenv("ZDOTDIR", "")

	roTarget := filepath.Join(t.TempDir(), "nix-store-zshrc")
	if err := os.WriteFile(roTarget, []byte("export PATH=/run/current-system/sw/bin\n"), 0o444); err != nil {
		t.Fatal(err)
	}
	zshrc := filepath.Join(home, ".zshrc")
	if err := os.Symlink(roTarget, zshrc); err != nil {
		t.Fatal(err)
	}

	if reason := CopilotOTelAutoSkipReason(); !strings.Contains(reason, "not writable") {
		t.Fatalf("CopilotOTelAutoSkipReason() = %q, want not-writable skip reason", reason)
	}
	if _, err := ConfigureCopilotCLI(ConfigureOptions{Endpoint: "http://127.0.0.1:4318", UserMode: true}); err == nil {
		t.Fatal("ConfigureCopilotCLI succeeded on read-only symlinked ~/.zshrc, want error")
	}
	if matches, _ := filepath.Glob(zshrc + ".beacon.*"); len(matches) != 0 {
		t.Fatalf("read-only profile check created backups: %v", matches)
	}
	if _, err := os.Stat(filepath.Join(home, ".copilot", "settings.json")); !os.IsNotExist(err) {
		t.Fatalf("must not write settings.json when shell profile is unwritable")
	}
}

func TestUpsertManagedShellBlockPreservesUserLinesWithOrphanedStartMarker(t *testing.T) {
	initial := strings.Join([]string{
		"export BEFORE=1",
		copilotOTelBlockStart,
		"export KEEP_MY_PATH=\"$HOME/bin:$PATH\"",
		"alias ll='ls -la'",
		"",
	}, "\n")
	block1 := renderCopilotOTelProfileBlock("http://127.0.0.1:4318")
	run1 := upsertManagedShellBlock(initial, copilotOTelBlockStart, copilotOTelBlockEnd, block1)
	block2 := renderCopilotOTelProfileBlock("http://127.0.0.1:54318")
	run2 := upsertManagedShellBlock(run1, copilotOTelBlockStart, copilotOTelBlockEnd, block2)

	for _, keep := range []string{"export BEFORE=1", `export KEEP_MY_PATH="$HOME/bin:$PATH"`, "alias ll='ls -la'"} {
		if !strings.Contains(run2, keep) {
			t.Fatalf("user line %q dropped after 2 runs with orphaned start marker:\nrun1:\n%s\nrun2:\n%s", keep, run1, run2)
		}
	}
	if strings.Count(run2, copilotOTelBlockStart) != 1 || strings.Count(run2, copilotOTelBlockEnd) != 1 {
		t.Fatalf("unexpected marker count after 2 runs:\n%s", run2)
	}
	if !strings.Contains(run2, ":54318") || strings.Contains(run2, ":4318") {
		t.Fatalf("endpoint not updated on run 2:\n%s", run2)
	}

	// Also verify a pre-existing file that ALREADY has an orphaned start marker followed by user
	// lines and then a valid block never deletes the user lines in between.
	alreadyBroken := strings.Join([]string{
		copilotOTelBlockStart,
		"export CRITICAL_USER_LINE=1",
		block1,
		"",
	}, "\n")
	fixed := upsertManagedShellBlock(alreadyBroken, copilotOTelBlockStart, copilotOTelBlockEnd, block2)
	if !strings.Contains(fixed, "export CRITICAL_USER_LINE=1") {
		t.Fatalf("spliced across user line after orphaned start marker:\n%s", fixed)
	}
	if !strings.Contains(fixed, ":54318") {
		t.Fatalf("valid block was not updated:\n%s", fixed)
	}
}

func TestWrittenTelemetryStatusCopilotRequiresCaptureContent(t *testing.T) {
	forceUnixCopilotGOOS(t)
	home := t.TempDir()
	testenv.SetHome(t, home)
	clearCopilotEnv(t)
	t.Setenv("COPILOT_HOME", "")
	t.Setenv("SHELL", "/bin/sh")

	profile := filepath.Join(home, ".profile")
	if err := os.WriteFile(profile, []byte("export COPILOT_OTEL_ENABLED=true\nexport COPILOT_OTEL_ENDPOINT=http://127.0.0.1:4318\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	status, ok := WrittenTelemetryStatus("copilot")
	if !ok || status != TelemetryDisabled {
		t.Fatalf("WrittenTelemetryStatus without settings.json captureContent = (%q, %v), want (%q, true)", status, ok, TelemetryDisabled)
	}
}

func TestConfigureCopilotCLIZshHonorsZDOTDIR(t *testing.T) {
	forceUnixCopilotGOOS(t)
	home := t.TempDir()
	zdotdir := filepath.Join(home, ".config", "zsh")
	if err := os.MkdirAll(zdotdir, 0o755); err != nil {
		t.Fatal(err)
	}
	testenv.SetHome(t, home)
	clearCopilotEnv(t)
	t.Setenv("COPILOT_HOME", "")
	t.Setenv("SHELL", "/bin/zsh")
	t.Setenv("ZDOTDIR", zdotdir)

	res, err := ConfigureCopilotCLI(ConfigureOptions{Endpoint: "http://127.0.0.1:54318", UserMode: true})
	if err != nil {
		t.Fatalf("ConfigureCopilotCLI with ZDOTDIR: %v", err)
	}
	wantProfile := filepath.Join(zdotdir, ".zshrc")
	if len(res.ProfilePaths) != 1 || res.ProfilePaths[0] != wantProfile {
		t.Fatalf("ProfilePaths = %#v, want [%q]", res.ProfilePaths, wantProfile)
	}
	if _, err := os.Stat(filepath.Join(home, ".zshrc")); !os.IsNotExist(err) {
		t.Fatalf("must not write ~/.zshrc when ZDOTDIR is set")
	}
	status, ok := WrittenTelemetryStatus("copilot")
	if !ok || status != TelemetryEnabled {
		t.Fatalf("WrittenTelemetryStatus(copilot) with ZDOTDIR = (%q, %v), want (%q, true)", status, ok, TelemetryEnabled)
	}
}

func TestConfigureCopilotCLISkipsUnsupportedShells(t *testing.T) {
	forceUnixCopilotGOOS(t)
	for _, shell := range []string{"/usr/bin/fish", "/bin/tcsh", "/usr/local/bin/nu"} {
		t.Run(filepath.Base(shell), func(t *testing.T) {
			home := t.TempDir()
			testenv.SetHome(t, home)
			clearCopilotEnv(t)
			t.Setenv("COPILOT_HOME", "")
			t.Setenv("SHELL", shell)

			if reason := CopilotOTelAutoSkipReason(); !strings.Contains(reason, "does not source a POSIX profile") {
				t.Fatalf("CopilotOTelAutoSkipReason(%s) = %q, want unsupported shell reason", shell, reason)
			}
			if _, err := ConfigureCopilotCLI(ConfigureOptions{Endpoint: "http://127.0.0.1:4318", UserMode: true}); err == nil {
				t.Fatalf("ConfigureCopilotCLI(%s) succeeded, want error", shell)
			}
			// Even if ~/.profile exists with Copilot exports, fish/tcsh/nu never source it, so
			// WrittenTelemetryStatus must not report TelemetryEnabled.
			if err := os.WriteFile(filepath.Join(home, ".profile"), []byte("export COPILOT_OTEL_ENABLED=true\nexport COPILOT_OTEL_ENDPOINT=http://127.0.0.1:4318\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			status, ok := WrittenTelemetryStatus("copilot")
			if !ok || status != TelemetryMissing {
				t.Fatalf("WrittenTelemetryStatus(%s) with ~/.profile = (%q, %v), want (%q, true)", shell, status, ok, TelemetryMissing)
			}
		})
	}
}

// A rollback undoes what one ConfigureCopilotCLI call did and nothing an earlier one did: a
// profile it created goes, a block it added goes, a block it rewrote gets its old text back, and a
// profile that already held the same block is not an edit at all.
func TestUndoCopilotCLIProfileEditsPutsBackWhatTheProfilesHeld(t *testing.T) {
	forceUnixCopilotGOOS(t)
	home := t.TempDir()
	testenv.SetHome(t, home)
	clearCopilotEnv(t)
	t.Setenv("COPILOT_HOME", "")
	t.Setenv("SHELL", "/bin/zsh")
	t.Setenv("ZDOTDIR", "")
	configure := func(endpoint string) CopilotConfigureResult {
		t.Helper()
		res, err := ConfigureCopilotCLI(ConfigureOptions{Endpoint: endpoint, UserMode: true})
		if err != nil {
			t.Fatalf("ConfigureCopilotCLI(%s): %v", endpoint, err)
		}
		if len(res.ProfilePaths) == 0 {
			t.Fatalf("ConfigureCopilotCLI(%s) wrote no profile", endpoint)
		}
		return res
	}
	contents := func(paths []string) map[string]string {
		t.Helper()
		got := map[string]string{}
		for _, path := range paths {
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			got[path] = string(data)
		}
		return got
	}
	same := func(step string, got, want map[string]string) {
		t.Helper()
		for path, w := range want {
			if got[path] != w {
				t.Fatalf("%s: %s =\n%s\nwant\n%s", step, path, got[path], w)
			}
		}
	}

	created := configure("http://127.0.0.1:4318")
	for _, edit := range created.Edits {
		if !edit.Created || edit.Previous != "" {
			t.Fatalf("edit of a new profile = %+v, want Created and no previous block", edit)
		}
	}
	if len(created.Edits) != len(created.ProfilePaths) {
		t.Fatalf("edits %+v do not cover profiles %v", created.Edits, created.ProfilePaths)
	}
	UndoCopilotCLIProfileEdits(created.Edits)
	for _, path := range created.ProfilePaths {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("undo left the profile it created: %s (%v)", path, err)
		}
	}

	for _, path := range created.ProfilePaths {
		if err := os.WriteFile(path, []byte("export MINE=1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	untouched := contents(created.ProfilePaths)
	added := configure("http://127.0.0.1:4318")
	UndoCopilotCLIProfileEdits(added.Edits)
	same("undo of an added block", contents(added.ProfilePaths), untouched)

	earlier := configure("http://127.0.0.1:4318")
	before := contents(earlier.ProfilePaths)
	if again := configure("http://127.0.0.1:4318"); len(again.Edits) != 0 {
		t.Fatalf("rewriting the same block reported edits %+v", again.Edits)
	}
	moved := configure("http://127.0.0.1:4320")
	for _, edit := range moved.Edits {
		if edit.Created || !strings.Contains(edit.Previous, `"http://127.0.0.1:4318"`) {
			t.Fatalf("edit of an existing block = %+v, want its previous text", edit)
		}
	}
	UndoCopilotCLIProfileEdits(moved.Edits)
	same("undo of a rewritten block", contents(moved.ProfilePaths), before)
}

func TestDiscoverCopilotCLIIgnoresManagedPolicyForDetection(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	clearCopilotEnv(t)
	t.Setenv("COPILOT_HOME", filepath.Join(home, ".copilot"))
	t.Setenv("PATH", t.TempDir())

	dir := t.TempDir()
	managedPath := filepath.Join(dir, "policy.d", "beacon-copilot.json")
	binaryPath := filepath.Join(dir, "system", "hooks", "beacon-hooks")
	t.Cleanup(hooks.ReplaceCopilotManagedForTests(managedPath, binaryPath))

	if _, err := hooks.InstallCopilotManaged(""); err != nil {
		t.Fatalf("InstallCopilotManaged: %v", err)
	}

	// Account with no copilot binary, no ~/.copilot/config.json, and no user hook file must NOT
	// be marked Detected solely because the machine has managed policy.d hooks.
	uninstalled := DiscoverCopilotCLI()
	if uninstalled.Detected {
		t.Fatalf("DiscoverCopilotCLI().Detected = true for account without Copilot CLI (managed policy only): %+v", uninstalled)
	}

	// Once the account actually has Copilot CLI (~/.copilot/config.json), discovery detects it and
	// reports telemetry enabled via the managed policy drop-in.
	if err := os.MkdirAll(filepath.Join(home, ".copilot"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".copilot", "config.json"), []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	installed := DiscoverCopilotCLI()
	if !installed.Detected {
		t.Fatalf("DiscoverCopilotCLI().Detected = false after ~/.copilot/config.json created: %+v", installed)
	}
	if installed.TelemetryStatus != TelemetryEnabled || installed.ConfigPath != managedPath {
		t.Fatalf("DiscoverCopilotCLI() = %+v, want TelemetryEnabled at %q", installed, managedPath)
	}
}
