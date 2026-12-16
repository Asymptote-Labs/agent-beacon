package cmd

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/cliaccess"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/diagnostics"
	endpointhooks "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/hooks"
)

// What a system endpoint has every account run: the program its per-person setup runs as each person
// (the CLI, or its helper when the CLI is restricted), and the Codex hooks Codex runs for every
// account. An administrator's chmod of a directory on the way (configuration management that makes
// /etc/beacon or /opt/beacon root's alone) stops all of them for every account but root, and nothing
// said so: the setup failed with exit 126, Codex's hooks with an error in each session.

// perPersonProgram, codexManagedHookStatus and perPersonAccessPrivileged are what the check asks
// about; variables so tests can point them at files of their own and stand in for root.
var (
	perPersonProgram          = scheduledPerPersonProgram
	codexManagedHookStatus    = endpointhooks.CodexManagedHookStatus
	perPersonAccessPrivileged = func() bool { return os.Geteuid() == 0 }
)

// scheduledPerPersonProgram is the program the scheduled jobs' per-person setup runs as each person:
// the package's CLI, or its helper when the CLI is restricted, whatever binary doctor itself was
// started from. Only without the package's CLI (a Homebrew system install) is it this program's.
func scheduledPerPersonProgram() (string, error) {
	if p, ok := cliaccess.DefaultPaths(); ok {
		if _, err := os.Stat(p.Program); err == nil {
			return cliaccess.PerPersonProgramFor(p.Program), nil
		}
	}
	return cliaccess.PerPersonProgram()
}

// perPersonFile is one file every account needs, and what it needs of it.
type perPersonFile struct {
	what string
	path string
	// perm is the permission every account needs on the file itself: 0o001 to run it, 0o004 to read it.
	perm fs.FileMode
	// skipFileMode leaves the file's own mode to another check (cli_access for the CLI and helper).
	skipFileMode bool
}

// perPersonFiles lists the files a system endpoint has every account run or read.
func perPersonFiles() []perPersonFile {
	var files []perPersonFile
	if program, err := perPersonProgram(); err == nil {
		files = append(files, perPersonFile{what: "the program the per-person setup runs", path: program, perm: 0o001, skipFileMode: true})
	}
	if status := codexManagedHookStatus(); status.Installed {
		if status.BinaryPath != "" {
			files = append(files, perPersonFile{what: "the hooks binary Codex runs for every account", path: status.BinaryPath, perm: 0o001})
		}
		if status.HooksPath != "" {
			files = append(files, perPersonFile{what: "Codex's managed hooks file", path: status.HooksPath, perm: 0o004})
		}
	}
	return files
}

// blockedForOthers reports what keeps an account other than the owner's from reaching path: the
// first directory on the way it cannot search, or, unless skipFileMode, the file itself without perm
// (isFile). Links are followed first, so the real directories are checked. Group and ACL grants are
// not counted: the accounts a system install serves are every account, not a group.
func blockedForOthers(file perPersonFile) (blocker string, mode fs.FileMode, isFile bool, err error) {
	real, err := filepath.EvalSymlinks(file.path)
	if err != nil {
		return "", 0, false, err
	}
	var dirs []string
	for dir := filepath.Dir(real); ; dir = filepath.Dir(dir) {
		dirs = append(dirs, dir)
		if filepath.Dir(dir) == dir {
			break
		}
	}
	for i := len(dirs) - 1; i >= 0; i-- {
		info, err := os.Stat(dirs[i])
		if err != nil {
			return "", 0, false, err
		}
		if info.Mode().Perm()&0o001 == 0 {
			return dirs[i], info.Mode().Perm(), false, nil
		}
	}
	if file.skipFileMode {
		return "", 0, false, nil
	}
	info, err := os.Stat(real)
	if err != nil {
		return "", 0, false, err
	}
	if info.Mode().Perm()&file.perm == 0 {
		return real, info.Mode().Perm(), true, nil
	}
	return "", 0, false, nil
}

// perPersonAccessCheck is doctor's view of whether every account can reach what a system endpoint
// has them run. Only for a system endpoint on macOS and Linux: Windows grants by ACL, and a
// user-mode endpoint's files are its person's own.
func perPersonAccessCheck(userMode bool) (diagnostics.Check, bool) {
	if userMode || runtime.GOOS == "windows" {
		return diagnostics.Check{}, false
	}
	check := diagnostics.Check{Name: "per_person_access"}
	// Another account cannot see what a closed directory holds, so it cannot tell what is in other
	// accounts' way (the managed Codex hooks it cannot find read as not installed): only root can.
	if !perPersonAccessPrivileged() {
		check.Status, check.Severity, check.Evidence = diagnostics.StatusUnknown, diagnostics.SeverityLow, "permission_denied"
		check.Message = "only root can see what other accounts are kept from"
		check.Action = "run doctor with sudo"
		return check, true
	}
	files := perPersonFiles()
	if len(files) == 0 {
		return diagnostics.Check{}, false
	}
	var problems, fixes, unread []string
	seen := map[string]bool{}
	for _, file := range files {
		blocker, mode, isFile, err := blockedForOthers(file)
		if err != nil {
			unread = append(unread, fmt.Sprintf("%s (%s): %v", file.what, file.path, err))
			continue
		}
		if blocker == "" {
			continue
		}
		problems = append(problems, fmt.Sprintf("%s (%s): %s is mode %04o", file.what, file.path, blocker, mode))
		fix := "chmod o+x " + shellQuote(blocker)
		if isFile && file.perm == 0o004 {
			fix = "chmod o+r " + shellQuote(blocker)
		}
		if !seen[fix] {
			seen[fix] = true
			fixes = append(fixes, diagnostics.ElevatedCommand(fix))
		}
	}
	switch {
	case len(problems) > 0:
		check.Status, check.Severity, check.Evidence = diagnostics.StatusWarn, diagnostics.SeverityHigh, "per_person_access_blocked"
		check.Message = "accounts other than root cannot reach what this endpoint has them run, so it fails for them " +
			"(a program with exit 126): " + strings.Join(problems, "; ")
		if len(unread) > 0 {
			check.Message += "; could not check " + strings.Join(unread, "; ")
		}
		check.Action = strings.Join(fixes, "; ")
	case len(unread) > 0:
		check.Status, check.Severity, check.Evidence = diagnostics.StatusUnknown, diagnostics.SeverityLow, "per_person_access_unreadable"
		check.Message = "could not check " + strings.Join(unread, "; ")
	default:
		check.Status, check.Severity, check.Evidence = diagnostics.StatusOK, diagnostics.SeverityInfo, "per_person_access_ok"
		check.Message = "every account can reach what this endpoint has them run"
	}
	return check, true
}
