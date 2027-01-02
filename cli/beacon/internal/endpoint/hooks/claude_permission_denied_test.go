package hooks

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
)

func setClaudeVersions(t *testing.T, versions ...string) {
	t.Helper()
	previous := installedClaudeVersions
	installedClaudeVersions = func() []string { return versions }
	t.Cleanup(func() { installedClaudeVersions = previous })
}

// A Claude Code older than the PermissionDenied hook rejects a settings file that names it, and with
// it everything the person set there, so one such install, or one of unknown version, keeps it out.
func TestPermissionDeniedOnlyWhereEveryClaudeCodeTakesIt(t *testing.T) {
	for name, tc := range map[string]struct {
		versions []string
		want     bool
	}{
		"first release with it": {[]string{"2.1.89 (Claude Code)\n"}, true},
		"newer":                 {[]string{"2.1.358", "3.0.0-darwin-arm64"}, true},
		"older":                 {[]string{"2.1.88"}, false},
		"one older beside new":  {[]string{"2.1.358", "2.1.50"}, false},
		"one unknown":           {[]string{"2.1.358", ""}, false},
		"none found":            {nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			withoutHookExtensions(t)
			testenv.SetHome(t, t.TempDir())
			setClaudeVersions(t, tc.versions...)
			path, err := claudeSettingsPath(LevelUser)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := installClaudeSettings(path, "/tmp/beacon-hooks", "/tmp/runtime.jsonl", ""); err != nil {
				t.Fatal(err)
			}
			settings, err := readSettingsHooks(path)
			if err != nil {
				t.Fatal(err)
			}
			groups := settings.hooks["PermissionDenied"]
			if got := len(groups) == 1; got != tc.want {
				t.Fatalf("PermissionDenied = %+v, want present %v", groups, tc.want)
			}
			if tc.want && (groups[0].Matcher != "*" || !strings.Contains(groups[0].Hooks[0].Command, " permission-request")) {
				t.Fatalf("PermissionDenied = %+v", groups[0])
			}

			// Installing again where it is no longer taken, and uninstalling, both remove it.
			setClaudeVersions(t, "2.1.50")
			if err := installClaudeSettings(path, "/tmp/beacon-hooks", "/tmp/runtime.jsonl", ""); err != nil {
				t.Fatal(err)
			}
			if data, _ := os.ReadFile(path); strings.Contains(string(data), "PermissionDenied") {
				t.Fatalf("PermissionDenied kept for an older Claude Code:\n%s", data)
			}
		})
	}
}

func TestPermissionDeniedOnlyInAPersonsOwnSettings(t *testing.T) {
	testenv.SetHome(t, t.TempDir())
	setClaudeVersions(t, "2.1.358")
	if takesPermissionDenied(filepath.Join(t.TempDir(), ".claude", "settings.json")) {
		t.Fatal("a project's settings, which other people's Claude Code reads, may not name the event")
	}
	if _, ok := claudeHookGroups(hookShell{})["PermissionDenied"]; ok {
		t.Fatal("the managed drop-in may not name the event")
	}
}

func TestInstalledClaudeVersions(t *testing.T) {
	testenv.RequirePOSIXExecutableFixtures(t)
	home, bin := t.TempDir(), t.TempDir()
	testenv.SetHome(t, home)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+bin)
	for _, dir := range []string{
		filepath.Join(home, ".cursor", "extensions", "anthropic.claude-code-2.1.300-darwin-arm64"),
		filepath.Join(home, "Library", "Application Support", "Claude", "claude-code", "2.1.301"),
		filepath.Join(home, ".local", "bin"),
	} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for dir, version := range map[string]string{bin: "2.1.302 (Claude Code)", filepath.Join(home, ".local", "bin"): "2.1.303 (Claude Code)"} {
		if err := os.WriteFile(filepath.Join(dir, "claude"), []byte("#!/bin/sh\necho '"+version+"'\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	want := []string{"2.1.300-darwin-arm64", "2.1.301", "2.1.302 (Claude Code)\n", "2.1.303 (Claude Code)\n"}
	if os.Geteuid() == 0 {
		// Root runs nothing another account could replace; a temp directory may or may not qualify.
		want = nil
	}
	if got := defaultInstalledClaudeVersions(); want != nil && !reflect.DeepEqual(got, want) {
		t.Fatalf("versions = %q, want %q", got, want)
	}
	defer WithoutProgramRuns()()
	if got, want := defaultInstalledClaudeVersions(), []string{"2.1.300-darwin-arm64", "2.1.301", "", ""}; !reflect.DeepEqual(got, want) {
		t.Fatalf("without program runs: versions = %q, want %q", got, want)
	}
}
