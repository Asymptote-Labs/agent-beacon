// Package cliaccess restricts who may run a system endpoint's beacon CLI.
//
// With cli_access "restricted", the package's CLI (/opt/beacon/bin/beacon) is made root's alone
// (0700). A system install still runs a few steps as each person, so the files it writes in their
// home are theirs and root never writes them (endpoint user-config apply-auto and apply-native,
// endpoint hooks install and uninstall, endpoint inventory resolve-packages). Those steps run a
// copy of the CLI, the helper (<SystemBaseDir>/helper/beacon-user, root's, 0711: runnable by every
// account and readable by none), which runs those commands and refuses every other (HelperCommands).
//
// The helper is recognized by the file it is, not the path it was started by (IsHelper), so a link
// to it is still the helper. The CLI is a public release, so this is a policy control and not a
// boundary: a person who obtains another copy of beacon can run it. What keeps people from
// redirecting their agents' telemetry is the managed runtime telemetry (managedtelemetry).
//
// Linux and macOS only; on Windows DefaultPaths reports false and nothing is changed.
package cliaccess

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/rootexec"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/selfupdate"
)

// HelperCommands are the commands the helper runs, by their path below the root command: the
// per-person steps of a system install. Each changes only the files of the account that runs it.
var HelperCommands = []string{
	"endpoint user-config apply-auto",
	"endpoint user-config apply-native",
	"endpoint hooks install",
	"endpoint hooks uninstall",
	"endpoint inventory resolve-packages",
}

// HelperAllows reports whether the helper runs the command at path, the command's path below the
// root command ("endpoint hooks install").
func HelperAllows(path string) bool {
	path = strings.Join(strings.Fields(path), " ")
	for _, allowed := range HelperCommands {
		if path == allowed {
			return true
		}
	}
	return false
}

// rootsAlone is rootexec.Check: whether only root can replace a program. A variable so tests,
// which run as an ordinary account, can stand in for it.
var rootsAlone = rootexec.Check

// executable is os.Executable, a variable so tests can stand in for the running program.
var executable = os.Executable

// ownedByRoot reports whether root owns a file (fileOwnedByRoot); a variable so tests, whose files
// are their own account's, can stand in for it.
var ownedByRoot = fileOwnedByRoot

// ReplaceRootCheckForTests replaces the root-ownership check and returns the function that restores
// it.
func ReplaceRootCheckForTests(check func(string) error) func() {
	previous := rootsAlone
	rootsAlone = check
	return func() { rootsAlone = previous }
}

// Paths are the files restricted CLI access changes.
type Paths struct {
	// Program is the package's CLI, which restricted access makes root's alone.
	Program string
	// Helper is the copy of Program the per-person steps run.
	Helper string
}

var defaultPaths = func() (Paths, bool) {
	if runtime.GOOS == "windows" {
		return Paths{}, false
	}
	return Paths{
		Program: selfupdate.SystemBeaconPath(),
		Helper:  filepath.Join(endpointconfig.SystemBaseDir(), "helper", "beacon-user"),
	}, true
}

// DefaultPaths are this machine's paths; false where restricted CLI access is not supported
// (Windows, for now).
func DefaultPaths() (Paths, bool) { return defaultPaths() }

// ReplaceDefaultPathsForTests points DefaultPaths at p and returns the function that restores it,
// so tests never touch the machine's own CLI.
func ReplaceDefaultPathsForTests(p Paths, ok bool) func() {
	previous := defaultPaths
	defaultPaths = func() (Paths, bool) { return p, ok }
	return func() { defaultPaths = previous }
}

const (
	programRestrictedMode = 0o700
	programSharedMode     = 0o755
	// helperMode lets every account run the helper and none read it, so it cannot be copied to a
	// path where it would not be recognized as the helper.
	helperMode    = 0o711
	helperDirMode = 0o755
)

// Restrict writes the helper from p.Program and then makes p.Program root's alone, in that order,
// so a per-person step never finds the CLI restricted and no helper. changed reports whether
// either file changed. Root must run it: the files it writes must be root's.
func Restrict(p Paths) (changed bool, err error) {
	if _, err := os.Stat(p.Program); err != nil {
		return false, fmt.Errorf("restricted CLI access needs the Beacon package's CLI at %s: %w", p.Program, err)
	}
	// The helper runs as every person and is copied from the program: both must be root's alone.
	if err := rootsAlone(p.Program); err != nil {
		return false, fmt.Errorf("restricted CLI access needs the Beacon package's CLI: %w", err)
	}
	current, err := sameContent(p.Program, p.Helper)
	if err != nil {
		return false, err
	}
	if !current {
		if err := writeHelper(p); err != nil {
			return false, err
		}
		changed = true
	}
	if err := ensureMode(p.Helper, helperMode); err != nil {
		return changed, err
	}
	// Beacon's own directory too, so a repair opens one something else closed (a recursive chmod of
	// the system directory) even when the helper in it is current.
	if err := ensureMode(filepath.Dir(p.Helper), helperDirMode); err != nil {
		return changed, err
	}
	if err := rootsAlone(p.Helper); err != nil {
		return changed, fmt.Errorf("the per-person helper is not root's alone: %w", err)
	}
	info, err := os.Stat(p.Program)
	if err != nil {
		return changed, err
	}
	if info.Mode().Perm() != programRestrictedMode {
		if err := os.Chmod(p.Program, programRestrictedMode); err != nil {
			return changed, err
		}
		changed = true
	}
	return changed, nil
}

// Share undoes Restrict: when the helper is there, which only Restrict writes, it makes p.Program
// runnable by every account again, as the package installs it, and removes the helper. Without a
// helper Beacon never restricted the CLI, so a mode an administrator set some other way is left as
// it is. changed reports whether anything changed.
func Share(p Paths) (changed bool, err error) {
	if _, err := os.Lstat(p.Helper); errors.Is(err, fs.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	if _, err := os.Stat(p.Program); err == nil {
		if err := os.Chmod(p.Program, programSharedMode); err != nil {
			return false, err
		}
	}
	if err := os.Remove(p.Helper); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}
	// The directory is Beacon's; it goes once it is empty.
	_ = os.Remove(filepath.Dir(p.Helper))
	return true, nil
}

// writeHelper copies p.Program to p.Helper through a file in the helper's own directory, renamed
// over it, so the helper is never half written.
func writeHelper(p Paths) error {
	dir := filepath.Dir(p.Helper)
	if err := os.MkdirAll(dir, helperDirMode); err != nil {
		return err
	}
	// Beacon's own directory, so one made under a strict umask is opened up too.
	if err := os.Chmod(dir, helperDirMode); err != nil {
		return err
	}
	src, err := os.Open(p.Program)
	if err != nil {
		return err
	}
	defer src.Close()
	tmp, err := os.CreateTemp(dir, ".beacon-user-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := io.Copy(tmp, src); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(helperMode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), p.Helper)
}

func ensureMode(path string, mode fs.FileMode) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if info.Mode().Perm() == mode {
		return nil
	}
	return os.Chmod(path, mode)
}

// sameContent reports whether helper holds exactly what program does; false when helper is missing.
func sameContent(program, helper string) (bool, error) {
	hinfo, err := os.Lstat(helper)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	pinfo, err := os.Stat(program)
	if err != nil {
		return false, err
	}
	if !hinfo.Mode().IsRegular() || hinfo.Size() != pinfo.Size() {
		return false, nil
	}
	a, err := fileDigest(program)
	if err != nil {
		return false, err
	}
	b, err := fileDigest(helper)
	if err != nil {
		return false, err
	}
	return bytes.Equal(a, b), nil
}

func fileDigest(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return nil, err
	}
	return h.Sum(nil), nil
}

// runnableByOthers reports whether accounts other than the file's owner and group may run path.
func runnableByOthers(info fs.FileInfo) bool { return info.Mode().Perm()&0o001 != 0 }

// IsHelper reports whether this process is the helper. A link to the helper, symbolic or hard, is the
// same file, and so is the file a hard link kept after an upgrade renamed a new helper over it: every
// helper is root's with mode 0711, which no account but root can change, so a root-owned 0711
// program that is not the package's CLI is a helper too. The CLI is left out by identity, so a CLI
// an administrator made 0711 still runs every command.
func IsHelper() bool {
	p, ok := DefaultPaths()
	if !ok {
		return false
	}
	exe, err := executable()
	if err != nil {
		return false
	}
	self, err := os.Stat(exe)
	if err != nil {
		return false
	}
	if helper, err := os.Stat(p.Helper); err == nil && os.SameFile(helper, self) {
		return true
	}
	if self.Mode().Perm() != helperMode || !ownedByRoot(self) {
		return false
	}
	if program, err := os.Stat(p.Program); err == nil && os.SameFile(program, self) {
		return false
	}
	return true
}

// PerPersonProgram is the program a system install runs as each person: this one when every account
// may run it, and otherwise, with the CLI restricted, the helper when it is there and root's alone.
// Deciding by the file's mode rather than the setting keeps the window of a package upgrade working,
// which unpacks the CLI runnable by everyone until its postinstall restricts it again.
func PerPersonProgram() (string, error) {
	exe, err := executable()
	if err != nil {
		return "", fmt.Errorf("find the beacon executable: %w", err)
	}
	if runtime.GOOS == "windows" {
		return exe, nil
	}
	if info, err := os.Stat(exe); err == nil && runnableByOthers(info) {
		return exe, nil
	}
	if p, ok := DefaultPaths(); ok && helperUsable(p.Helper) {
		return p.Helper, nil
	}
	return exe, nil
}

// PerPersonProgramToCheck is the program doctor checks every account can reach: the one the
// scheduled jobs' setup runs as each person, decided only from what any account can tell, since
// doctor may run as one that cannot see everything root's jobs do. The CLI while other accounts may
// run it, or when this account cannot tell (checking its path names what is in the way); otherwise the
// helper unless it is known not to exist, because a helper this account cannot see is still the one
// that runs. Whether the helper is usable is cli_access's to report, not this choice's.
func PerPersonProgramToCheck(p Paths) string {
	if info, err := os.Stat(p.Program); err != nil || runnableByOthers(info) {
		return p.Program
	}
	if _, err := os.Lstat(p.Helper); errors.Is(err, fs.ErrNotExist) {
		return p.Program
	}
	return p.Helper
}

// helperUsable reports whether the helper is there, runnable by every account and root's alone.
// One another account could replace would run as each person a system install runs it for.
func helperUsable(helper string) bool {
	info, err := os.Stat(helper)
	if err != nil || !info.Mode().IsRegular() || !runnableByOthers(info) {
		return false
	}
	return rootsAlone(helper) == nil
}

// Status is what the CLI's and the helper's files are. HelperCurrent is set only when Inspect was
// asked to compare their contents.
type Status struct {
	Program        string `json:"program"`
	ProgramPresent bool   `json:"program_present"`
	ProgramMode    string `json:"program_mode,omitempty"`
	// ProgramOpen is whether accounts other than root's may run the CLI.
	ProgramOpen   bool   `json:"program_open"`
	Helper        string `json:"helper"`
	HelperPresent bool   `json:"helper_present"`
	HelperMode    string `json:"helper_mode,omitempty"`
	// HelperUsable is whether the steps run as each person can use the helper: every account may run
	// it and only root can replace it. A helper that is there but not usable leaves those steps
	// running the restricted CLI, which fails for each person.
	HelperUsable  bool  `json:"helper_usable"`
	HelperCurrent *bool `json:"helper_current,omitempty"`
	// Unreadable names what this account could not look at, with why; what it could not look at is
	// not known to be missing.
	Unreadable []string `json:"unreadable,omitempty"`
}

// Inspect reads p's files; compare also checks the helper holds what the CLI does, which reads both
// whole, so only doctor asks it.
func Inspect(p Paths, compare bool) Status {
	st := Status{Program: p.Program, Helper: p.Helper}
	unreadable := func(path string, err error) {
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			st.Unreadable = append(st.Unreadable, fmt.Sprintf("%s: %v", path, err))
		}
	}
	info, err := os.Stat(p.Program)
	unreadable(p.Program, err)
	if err == nil {
		st.ProgramPresent = true
		st.ProgramMode = fmt.Sprintf("%04o", info.Mode().Perm())
		st.ProgramOpen = runnableByOthers(info)
	}
	info, err = os.Lstat(p.Helper)
	unreadable(p.Helper, err)
	if err == nil {
		st.HelperPresent = true
		st.HelperMode = fmt.Sprintf("%04o", info.Mode().Perm())
		st.HelperUsable = helperUsable(p.Helper)
		// Comparing reads the helper, which only root can (mode 0711), so another account leaves
		// HelperCurrent unset rather than calling the helper unreadable: that is its design.
		if compare && st.ProgramPresent {
			if same, err := sameContent(p.Program, p.Helper); err == nil {
				st.HelperCurrent = &same
			}
		}
	}
	return st
}
