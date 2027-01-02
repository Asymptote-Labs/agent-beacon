package hooks

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/userfile"
)

// Claude Code's PermissionDenied hook reports a call auto mode refused, with the reason. It came
// with 2.1.89, and an older Claude Code must never see it: its settings schema lists the hook
// events it knows, and one it does not know fails the whole file, so the person's own permission
// rules, environment and hooks stop applying (read in 2.1.50 and 2.1.86). Beacon therefore writes
// it only into a person's own settings, and only when every Claude Code it can find takes it
// and there is at least one. A project's settings and the managed drop-in are read by installs Beacon cannot see, so
// they never get it.

// claudePermissionDeniedVersion is the first Claude Code release with the PermissionDenied hook.
var claudePermissionDeniedVersion = [3]int{2, 1, 89}

// claudeVersionTimeout bounds one `claude --version`.
const claudeVersionTimeout = 5 * time.Second

// claudeVersionsTimeout bounds all of them together, since a version manager can hold many.
const claudeVersionsTimeout = 20 * time.Second

// installedClaudeVersions lists the version of every Claude Code this account has, "" for one whose
// version is unknown. A seam for tests, which must not depend on the machine's own.
var installedClaudeVersions = defaultInstalledClaudeVersions

// takesPermissionDenied reports whether the settings file at path may name PermissionDenied.
func takesPermissionDenied(path string) bool {
	if user, err := claudeSettingsPath(LevelUser); err != nil || !sameHookPath(path, user) {
		return false
	}
	if programRunsOff.Load() || privilegedOnWindows() {
		// No claude can be asked its version, and the PATH is not the person's, so an older one
		// could go unseen.
		return false
	}
	versions := installedClaudeVersions()
	for _, version := range versions {
		if !versionAtLeast(version, claudePermissionDeniedVersion) {
			return false
		}
	}
	return len(versions) > 0
}

// addPermissionDenied adds the hook to groups. It runs permission-request, which reads from the
// payload which of the two events it was given.
func addPermissionDenied(groups map[string][]settingsHookGroup, shell hookShell) {
	added := map[string][]settingsHookGroup{
		"PermissionDenied": {{Matcher: "*", Hooks: []settingsHookRef{{Type: "command", Command: shell.prefix + " permission-request"}}}},
	}
	shell.finish(added)
	groups["PermissionDenied"] = append(groups["PermissionDenied"], added["PermissionDenied"]...)
}

// claudeExtensionVersion reads the version from an editor extension's directory name
// (anthropic.claude-code-2.1.358-darwin-arm64).
var claudeExtensionVersion = regexp.MustCompile(`^anthropic\.claude-code-(.*)$`)

// defaultInstalledClaudeVersions asks every claude on PATH and in the directories installers and
// version managers put one in (claudeProgramDirs), and reads the directory names of the copies that
// carry their version there: each editor extension's and the Claude desktop app's on macOS. All of
// them read the same settings file. A program this process may not run (mayRunFoundProgram), and
// one that does not answer in time, has no known version.
func defaultInstalledClaudeVersions() []string {
	var versions []string
	dirs := filepath.SplitList(os.Getenv("PATH"))
	home, err := os.UserHomeDir()
	if err != nil || !filepath.IsAbs(home) {
		home = ""
	}
	if home != "" {
		extensions, _ := filepath.Glob(filepath.Join(home, ".*", "extensions", "anthropic.claude-code-*"))
		for _, dir := range extensions {
			versions = append(versions, claudeExtensionVersion.FindStringSubmatch(filepath.Base(dir))[1])
		}
		desktop, _ := filepath.Glob(filepath.Join(home, "Library", "Application Support", "Claude", "claude-code", "[0-9]*"))
		for _, dir := range desktop {
			versions = append(versions, filepath.Base(dir))
		}
	}
	dirs = append(dirs, claudeProgramDirs(runtime.GOOS, home, os.Getenv)...)
	ctx, cancel := context.WithTimeout(context.Background(), claudeVersionsTimeout)
	defer cancel()
	seen := map[string]bool{}
	for _, dir := range dirs {
		if !filepath.IsAbs(dir) {
			continue
		}
		program, err := exec.LookPath(filepath.Join(dir, "claude"))
		if err != nil {
			continue
		}
		real, err := filepath.EvalSymlinks(program)
		if err != nil {
			real = program
		}
		if !seen[real] {
			seen[real] = true
			versions = append(versions, claudeProgramVersion(ctx, program))
		}
	}
	return versions
}

// claudeProgramDirs lists where a claude can be besides PATH, which need not be the one the
// person's terminal has: launchd, sudo and runuser give an install a short fixed one. Every
// installed version of a version manager counts, not only its default, because any of them can be
// the one a terminal uses. Directories that do not exist are harmless.
func claudeProgramDirs(goos, home string, getenv func(string) string) []string {
	var dirs []string
	glob := func(base string, pattern ...string) {
		if base != "" {
			matches, _ := filepath.Glob(filepath.Join(append([]string{base}, pattern...)...))
			dirs = append(dirs, matches...)
		}
	}
	if home != "" {
		dirs = append(dirs, filepath.Join(home, ".local", "bin"), filepath.Join(home, ".claude", "local"))
	}
	if prefix := npmPrefix(home); prefix != "" {
		// npm puts commands in the prefix itself on Windows.
		dirs = append(dirs, filepath.Join(prefix, "bin"), prefix)
	}
	if goos == "windows" {
		glob(getenv("APPDATA"), "npm")
		glob(getenv("APPDATA"), "nvm", "v*")
		glob(getenv("APPDATA"), "fnm", "node-versions", "*", "installation")
		glob(getenv("LOCALAPPDATA"), "Microsoft", "WinGet", "Links")
		glob(getenv("LOCALAPPDATA"), "pnpm")
		glob(getenv("LOCALAPPDATA"), "Volta", "bin")
		glob(getenv("ProgramFiles"), "nodejs")
		glob(home, "scoop", "shims")
		glob(home, ".bun", "bin")
		return dirs
	}
	for _, pattern := range []string{
		"bin",
		".npm-global/bin",
		".bun/bin",
		".volta/bin",
		".yarn/bin",
		"n/bin",
		".nix-profile/bin",
		".linuxbrew/bin",
		".asdf/shims",
		".asdf/installs/nodejs/*/bin",
		".nodenv/versions/*/bin",
		".nvm/versions/node/*/bin",
		".fnm/node-versions/*/installation/bin",
		".local/share/fnm/node-versions/*/installation/bin",
		".local/share/mise/shims",
		".local/share/mise/installs/node/*/bin",
		".local/share/mise/installs/claude*/*",
		".local/share/mise/installs/claude*/*/bin",
		".local/share/mise/installs/npm-anthropic-ai-claude-code/*/bin",
		".local/share/pnpm",
		"Library/Application Support/fnm/node-versions/*/installation/bin",
		"Library/pnpm",
	} {
		glob(home, filepath.FromSlash(pattern))
	}
	return append(dirs,
		"/opt/homebrew/bin",
		"/home/linuxbrew/.linuxbrew/bin",
		"/opt/local/bin",
		"/nix/var/nix/profiles/default/bin",
		"/run/current-system/sw/bin",
		"/usr/local/bin",
		"/usr/bin",
	)
}

// npmPrefix is the global prefix the person's ~/.npmrc sets (npm config set prefix), empty when it
// sets none.
func npmPrefix(home string) string {
	if home == "" {
		return ""
	}
	data, err := userfile.ReadFile(filepath.Join(home, ".npmrc"))
	if err != nil {
		return ""
	}
	prefix := ""
	for _, line := range strings.Split(string(data), "\n") {
		if key, value, ok := strings.Cut(line, "="); ok && strings.TrimSpace(key) == "prefix" {
			prefix = strings.Trim(strings.TrimSpace(value), `"'`)
		}
	}
	prefix = strings.ReplaceAll(prefix, "${HOME}", home)
	if rest, ok := strings.CutPrefix(prefix, "~/"); ok {
		prefix = filepath.Join(home, rest)
	}
	return prefix
}

func claudeProgramVersion(ctx context.Context, program string) string {
	if !mayRunFoundProgram(program) {
		return ""
	}
	ctx, cancel := context.WithTimeout(ctx, claudeVersionTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, program, "--version")
	// An npm-installed claude is a script that looks node up on PATH, and a version manager keeps
	// node beside it.
	cmd.Env = append(os.Environ(), "PATH="+filepath.Dir(program)+string(os.PathListSeparator)+os.Getenv("PATH"))
	// A child of the script can hold stdout open after the script is killed.
	cmd.WaitDelay = time.Second
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return string(out)
}

var leadingVersion = regexp.MustCompile(`^\s*(\d{1,9})\.(\d{1,9})\.(\d{1,9})(?:\D|$)`)

// versionAtLeast reports whether version begins with a release at or after want. Text that does not
// begin with one is not.
func versionAtLeast(version string, want [3]int) bool {
	match := leadingVersion.FindStringSubmatch(version)
	if match == nil {
		return false
	}
	for i, part := range match[1:] {
		if n, _ := strconv.Atoi(part); n != want[i] {
			return n > want[i]
		}
	}
	return true
}
