package hooks

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/rootexec"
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

// installedClaudeVersions lists the version of every Claude Code this account has, "" for one whose
// version is unknown. A seam for tests, which must not depend on the machine's own.
var installedClaudeVersions = defaultInstalledClaudeVersions

// takesPermissionDenied reports whether the settings file at path may name PermissionDenied.
func takesPermissionDenied(path string) bool {
	if user, err := claudeSettingsPath(LevelUser); err != nil || !sameHookPath(path, user) {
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

// defaultInstalledClaudeVersions asks every claude on PATH and in the two directories under the home
// directory its own installers use, and reads the directory names of the copies that carry their
// version there: each editor extension's and the Claude desktop app's on macOS. All of them read the
// same settings file. As root it runs only a program nobody else can replace (rootexec.Check), and
// none at all under WithoutProgramRuns; one it may not run has no known version.
func defaultInstalledClaudeVersions() []string {
	var versions []string
	dirs := filepath.SplitList(os.Getenv("PATH"))
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		extensions, _ := filepath.Glob(filepath.Join(home, ".*", "extensions", "anthropic.claude-code-*"))
		for _, dir := range extensions {
			versions = append(versions, claudeExtensionVersion.FindStringSubmatch(filepath.Base(dir))[1])
		}
		desktop, _ := filepath.Glob(filepath.Join(home, "Library", "Application Support", "Claude", "claude-code", "[0-9]*"))
		for _, dir := range desktop {
			versions = append(versions, filepath.Base(dir))
		}
		dirs = append(dirs, filepath.Join(home, ".local", "bin"), filepath.Join(home, ".claude", "local"))
	}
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
			versions = append(versions, claudeProgramVersion(program))
		}
	}
	return versions
}

func claudeProgramVersion(program string) string {
	if programRunsOff.Load() || (os.Geteuid() == 0 && rootexec.Check(program) != nil) {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), claudeVersionTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, program, "--version").Output()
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
