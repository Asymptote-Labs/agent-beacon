package hooks

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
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
	// The machine's own claude, in a system directory that is always searched, comes after these.
	if got := defaultInstalledClaudeVersions(); want != nil && (len(got) < len(want) || !reflect.DeepEqual(got[:len(want)], want)) {
		t.Fatalf("versions = %q, want %q first", got, want)
	}
	defer WithoutProgramRuns()()
	if got, want := defaultInstalledClaudeVersions(), []string{"2.1.300-darwin-arm64", "2.1.301", "", ""}; len(got) < len(want) || !reflect.DeepEqual(got[:len(want)], want) {
		t.Fatalf("without program runs: versions = %q, want %q", got, want)
	}
}

// An install started by launchd, sudo or runuser has a short fixed PATH. A claude only the person's
// terminal finds must still be counted, or an older one would lose its whole settings file.
func TestInstalledClaudeVersionsFindsInstallsNotOnPath(t *testing.T) {
	testenv.RequirePOSIXExecutableFixtures(t)
	for _, dir := range []string{
		".nvm/versions/node/v18.20.0/bin",
		".nvm/versions/node/v22.1.0/bin",
		".local/share/fnm/node-versions/v20.0.0/installation/bin",
		".asdf/installs/nodejs/20.0.0/bin",
		".local/share/mise/installs/claude/2.1.86",
		".npm-global/bin",
		".volta/bin",
		"custom-prefix/bin",
	} {
		t.Run(dir, func(t *testing.T) {
			home := t.TempDir()
			testenv.SetHome(t, home)
			t.Setenv("PATH", "/usr/bin:/bin")
			if err := os.MkdirAll(filepath.Join(home, ".vscode", "extensions", "anthropic.claude-code-2.1.358-linux-x64"), 0o755); err != nil {
				t.Fatal(err)
			}
			writeFile(t, filepath.Join(home, ".npmrc"), "//registry.npmjs.org/:_authToken=x\nprefix = ${HOME}/custom-prefix\n")
			// nvm's default is another version than the one this claude is in.
			writeFile(t, filepath.Join(home, ".nvm", "alias", "default"), "22.1.0\n")
			program := filepath.Join(home, filepath.FromSlash(dir), "claude")
			// As npm writes it: a script whose interpreter is beside it and not on PATH.
			writeFile(t, program, "#!/usr/bin/env beacon-test-node\n")
			writeFile(t, filepath.Join(filepath.Dir(program), "beacon-test-node"), "#!/bin/sh\necho '2.1.86 (Claude Code)'\n")
			for _, file := range []string{program, filepath.Join(filepath.Dir(program), "beacon-test-node")} {
				if err := os.Chmod(file, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			versions := defaultInstalledClaudeVersions()
			want := "2.1.86 (Claude Code)\n"
			if os.Geteuid() == 0 && !mayRunFoundProgram(program) {
				want = ""
			}
			if !slices.Contains(versions, want) {
				t.Fatalf("versions = %q, want one %q", versions, want)
			}
			previous := installedClaudeVersions
			installedClaudeVersions = defaultInstalledClaudeVersions
			defer func() { installedClaudeVersions = previous }()
			path, err := claudeSettingsPath(LevelUser)
			if err != nil {
				t.Fatal(err)
			}
			if takesPermissionDenied(path) {
				t.Fatal("PermissionDenied taken beside a Claude Code older than it")
			}
		})
	}
}

func TestClaudeProgramDirs(t *testing.T) {
	for _, dir := range []string{"/opt/homebrew/bin", "/home/linuxbrew/.linuxbrew/bin", "/usr/local/bin"} {
		if !slices.Contains(claudeProgramDirs("darwin", "", os.Getenv), dir) {
			t.Errorf("%s is not searched", dir)
		}
	}
	appData := t.TempDir()
	for _, dir := range []string{"npm", "nvm/v20.0.0"} {
		if err := os.MkdirAll(filepath.Join(appData, filepath.FromSlash(dir)), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	getenv := func(name string) string { return map[string]string{"APPDATA": appData}[name] }
	got := claudeProgramDirs("windows", "", getenv)
	if want := []string{filepath.Join(appData, "npm"), filepath.Join(appData, "nvm", "v20.0.0")}; !reflect.DeepEqual(got, want) {
		t.Errorf("Windows directories = %q, want %q", got, want)
	}
}

// The Windows hook repair runs as SYSTEM in the signed-in person's profile, where that person can
// replace claude.exe and dsh, so it runs neither and never names the event.
func TestPrivilegedWindowsRunsNoFoundProgram(t *testing.T) {
	testenv.RequirePOSIXExecutableFixtures(t)
	previous := privilegedOnWindows
	privilegedOnWindows = func() bool { return true }
	t.Cleanup(func() { privilegedOnWindows = previous })
	home := t.TempDir()
	testenv.SetHome(t, home)
	bin, ran := filepath.Join(home, ".local", "bin"), filepath.Join(home, "ran")
	t.Setenv("PATH", bin)
	for _, name := range []string{"claude", "dsh"} {
		writeFile(t, filepath.Join(bin, name), "#!/bin/sh\n: > '"+ran+"'\necho 2.1.358\n")
		if err := os.Chmod(filepath.Join(bin, name), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if versions := defaultInstalledClaudeVersions(); !slices.Contains(versions, "") {
		t.Fatalf("versions = %q, want the claude found to be unknown", versions)
	}
	if inst := defaultProbeDshInstallation(); inst.err == nil {
		t.Fatalf("dsh installation = %+v, want an error", inst)
	}
	if _, err := os.Stat(ran); !os.IsNotExist(err) {
		t.Fatalf("a program the person can replace was run: %v", err)
	}
	setClaudeVersions(t, "2.1.358")
	path, err := claudeSettingsPath(LevelUser)
	if err != nil {
		t.Fatal(err)
	}
	if takesPermissionDenied(path) {
		t.Fatal("PermissionDenied taken where no claude can be asked its version")
	}
}
