package cmd

import (
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"

	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/harness"
	endpointhooks "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/hooks"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/lifecycle"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/userfile"
)

// homePerson reports the person whose home a root run of install or repair is working in, when
// it is one: on macOS and Linux, run as root with HOME a home another account owns, which is what
// `sudo beacon endpoint install --system` does on macOS, where sudo keeps the caller's HOME.
//
// Such a run must not write that person's runtime files itself. A file root creates is root's,
// and the runtime is then locked out of its own config: a Codex installed after Beacon could not
// read the ~/.codex/config.toml root left there, or create anything beside it (#1873). The
// runtime configs and hooks are written instead by a child that has dropped to the person, as the
// per-person step of a package install already does for everyone else.
//
// ok is false when the run is not root, is on Windows (where an administrator's writes inherit the
// profile's ACL, which gives its owner full control), or is in root's own home. An error means the
// home is someone's but who cannot be settled, so nothing should be written there at all: the
// home's owner is not an account this machine can resolve, or sudo was run by someone else.
var homePerson = defaultHomePerson

func defaultHomePerson() (consoleUserInfo, bool, error) {
	if runtime.GOOS == "windows" || os.Geteuid() != 0 || !privilegedRunInPersonsHome() {
		return consoleUserInfo{}, false, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return consoleUserInfo{}, false, nil
	}
	home = filepath.Clean(home)
	info, err := os.Stat(home)
	if err != nil {
		// No home to write into: nothing of root's will land in one either.
		return consoleUserInfo{}, false, nil
	}
	uid, ok := homeOwnerUID(info)
	if !ok || uid == 0 {
		// A directory root owns is root's to write in.
		return consoleUserInfo{}, false, nil
	}
	owner, err := user.LookupId(strconv.FormatUint(uint64(uid), 10))
	if err != nil {
		return consoleUserInfo{}, false, fmt.Errorf("HOME (%s) belongs to uid %d, which is not an account on this machine", home, uid)
	}
	if sudoUser := strings.TrimSpace(os.Getenv("SUDO_USER")); sudoUser != "" && sudoUser != owner.Username {
		return consoleUserInfo{}, false, fmt.Errorf("HOME (%s) belongs to %s, but sudo was run by %s", home, owner.Username, sudoUser)
	}
	person, found, err := lookupConsoleUser(owner.Username)
	if err != nil {
		return consoleUserInfo{}, false, err
	}
	if !found {
		return consoleUserInfo{}, false, fmt.Errorf("HOME (%s) belongs to %s, which cannot be set up as a person", home, owner.Username)
	}
	// The home the run was pointed at, not the account's recorded one: the child writes exactly
	// where this process would have.
	person.HomeDir = home
	return person, true, nil
}

// homePersonSkipNote is what install and repair say when the home is someone's but who cannot be
// settled (homePerson's error): that person's runtime configs and hooks are not written.
func homePersonSkipNote(err error) string {
	return fmt.Sprintf("Warning: not writing runtime configs or hooks into this home as root: %v. Run `beacon endpoint user-config repair-installed --system` to set up the signed-in person, or run the install from root's own shell.", err)
}

// homePersonSkipNoted keeps the skip note to one per run: install and repair both write configs and
// hooks, and the reason is the same for both.
var homePersonSkipNoted = new(sync.Once)

func noteHomePersonSkip(out io.Writer, err error) {
	homePersonSkipNoted.Do(func() { fmt.Fprintln(out, homePersonSkipNote(err)) })
}

// harnessConfigWriterForHome is the lifecycle.HarnessConfigWriter for this run: nil, so lifecycle
// writes the runtime configs itself, unless this is a root run in a person's home (homePerson).
// There the configs are written by the apply-native child as that person, so every file is
// theirs. A failure there is a warning, as a hook that could not be written is: the endpoint itself
// is installed, and the per-person step of the package install, or `user-config
// repair-installed`, sets the person up again.
func harnessConfigWriterForHome(warn io.Writer) lifecycle.HarnessConfigWriter {
	person, ok, err := homePerson()
	if err != nil {
		return func(endpointconfig.Config, []string) ([]string, []string, error) {
			noteHomePersonSkip(warn, err)
			return nil, nil, nil
		}
	}
	if !ok {
		return nil
	}
	return func(cfg endpointconfig.Config, targets []string) ([]string, []string, error) {
		result, err := runNativeConfigAsUser(person, targets, nativeConfigOptions{
			GRPCPort:            cfg.Collector.GRPCPort,
			HTTPPort:            cfg.Collector.HTTPPort,
			CaptureModelContext: cfg.ClaudeCaptureModelContext,
		})
		if err != nil {
			fmt.Fprintf(warn, "Warning: could not point %s's runtimes (%s) at the collector: %v\nRetry with: beacon endpoint user-config repair-installed --system --harness %s\n",
				person.Username, strings.Join(targets, ", "), err, strings.Join(targets, ","))
		}
		var paths []string
		for _, path := range result.Paths {
			if !slices.Contains(result.CopilotProfiles, path) {
				paths = append(paths, path)
			}
		}
		return paths, result.CopilotProfiles, nil
	}
}

// installManagedHookTargets installs, here, the hook targets whose hooks go into a runtime's
// administrator layer (installManagedHookTarget), warning on out for each that fails, and returns
// the targets left, whose hooks go into a home.
func installManagedHookTargets(report, out io.Writer, targets []string, cfg endpointconfig.Config) []string {
	var rest []string
	for _, target := range targets {
		managed, err := installManagedHookTarget(report, target, cfg)
		if err != nil {
			fmt.Fprintf(out, "Warning: %s hooks were not installed: %v\n", target, err)
			continue
		}
		if !managed {
			rest = append(rest, target)
		}
	}
	return rest
}

// installHookTargetsAsHomePerson installs an install's or repair's hook targets for a root run in a
// person's home (homePerson): the managed hooks, which are root's, here, and everything that goes
// into the person's home through `endpoint hooks install` run as them, so every file is theirs.
func installHookTargetsAsHomePerson(report, out io.Writer, person consoleUserInfo, targets []string, cfg endpointconfig.Config) {
	theirs := installManagedHookTargets(report, out, targets, cfg)
	if len(theirs) == 0 {
		return
	}
	level := endpointOpts.hookLevel
	if level == "" {
		level = "user"
	}
	args := []string{"endpoint", "hooks", "install", "--harness", strings.Join(theirs, ","), "--level", level, "--log-path", cfg.LogPath}
	if err := runHookRepairAsUser(person, args...); err != nil {
		fmt.Fprintf(out, "Warning: %s hooks were not installed for %s: %v\n", strings.Join(theirs, ", "), person.Username, err)
		fmt.Fprintf(out, "The endpoint is installed without them. Retry with: beacon endpoint user-config repair-installed --system --harness %s\n", strings.Join(theirs, ","))
		return
	}
	fmt.Fprintf(report, "Hooks installed for %s: %s\n", person.Username, strings.Join(theirs, ", "))
}

// handBackRuntimeFiles gives a person back the runtime files an earlier run of Beacon, as root in
// their home, left owned by root, and lists what it gave back. Before #1873 was fixed a system
// install run with sudo on macOS wrote ~/.codex/config.toml and the like as root, and the runtime
// could not read them; every later run as the person then failed on them as well, so the steps
// that drop to the person call this first.
//
// Only what Beacon writes is looked at: each native runtime config, each hook target's user-level
// file, their .beacon*.bak backups, and the directory each sits in, when that is inside the home
// and not the home itself. userfile.HandBack decides each one, on an opened handle: only a
// directory or a single-link regular file that root owns, never a link, changes hands.
var handBackRuntimeFiles = defaultHandBackRuntimeFiles

func defaultHandBackRuntimeFiles(info consoleUserInfo) []string {
	if runtime.GOOS == "windows" || os.Geteuid() != 0 || strings.TrimSpace(info.HomeDir) == "" {
		return nil
	}
	home := filepath.Clean(info.HomeDir)
	paths, _ := withUserHome(home, func() ([]string, error) {
		paths := harness.NativeConfigPaths()
		for _, target := range endpointhooks.Targets() {
			if target.Path == nil {
				continue
			}
			if path, err := target.Path(endpointhooks.LevelUser); err == nil && path != "" {
				paths = append(paths, path)
			}
		}
		return paths, nil
	})
	inHome := func(path string) bool {
		rel, err := filepath.Rel(home, path)
		return err == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
	}
	var given []string
	seen := map[string]bool{}
	for _, path := range paths {
		path = filepath.Clean(path)
		if !inHome(path) {
			continue
		}
		candidates := []string{filepath.Dir(path), path}
		backups, _ := filepath.Glob(path + ".beacon*.bak")
		candidates = append(candidates, backups...)
		for _, candidate := range candidates {
			if seen[candidate] || !inHome(candidate) {
				continue
			}
			seen[candidate] = true
			if ok, err := userfile.HandBack(candidate); ok && err == nil {
				given = append(given, candidate)
			}
		}
	}
	return given
}

// handBackBeforeDropping runs handBackRuntimeFiles for person ahead of a step that runs as them, and
// says what it gave back.
func handBackBeforeDropping(person consoleUserInfo) {
	if given := handBackRuntimeFiles(person); len(given) > 0 {
		fmt.Fprintf(os.Stderr, "Gave %s back files an earlier Beacon install left owned by root: %s\n", person.Username, strings.Join(given, ", "))
	}
}
