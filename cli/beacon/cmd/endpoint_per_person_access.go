package cmd

import (
	"errors"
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
//
// Any account can run the check. A closed directory is in every account's way whoever runs doctor, so
// it is reported as such; only a permission error that leaves the answer unknown (this account cannot
// see what is behind a directory others can search) asks for sudo.

// perPersonProgram and codexManagedHookBinaries are what the check asks about; variables so tests can
// point them at files of their own.
var (
	perPersonProgram           = scheduledPerPersonProgram
	codexManagedHookBinaries   = endpointhooks.CodexManagedHookBinaries
	copilotManagedHookBinaries = endpointhooks.CopilotManagedHookBinaries
	cursorManagedHookBinaries  = endpointhooks.CursorManagedHookBinaries
	grokManagedHookBinaries    = endpointhooks.GrokManagedHookBinaries
)

// scheduledPerPersonProgram is the program the scheduled jobs' per-person setup runs as each person:
// the package's CLI, or its helper when the CLI is restricted (cliaccess.PerPersonProgramToCheck),
// whatever binary doctor itself was started from and whatever this account can see. Only when the
// package's CLI is not installed (a Homebrew system install) is it this program's.
func scheduledPerPersonProgram() (string, error) {
	if p, ok := cliaccess.DefaultPaths(); ok {
		if _, err := os.Stat(p.Program); !errors.Is(err, fs.ErrNotExist) {
			return cliaccess.PerPersonProgramToCheck(p), nil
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

// uncheckedFile is a file the check could not find out about, and why.
type uncheckedFile struct {
	perPersonFile
	err error
}

// perPersonFiles lists the files a system endpoint has every account run or read, and those it could
// not find out about: a managed hooks file this account cannot read names no binary, which is not the
// same as a hooks file that names none.
func perPersonFiles() (files []perPersonFile, unchecked []uncheckedFile) {
	if program, err := perPersonProgram(); err == nil {
		files = append(files, perPersonFile{what: "the program the per-person setup runs", path: program, perm: 0o001, skipFileMode: true})
	}
	hooksPath, binaries, err := codexManagedHookBinaries()
	switch {
	case err != nil:
		unchecked = append(unchecked, uncheckedFile{perPersonFile{what: "Codex's managed hooks file", path: hooksPath, perm: 0o004}, err})
	case len(binaries) > 0:
		for _, binary := range binaries {
			files = append(files, perPersonFile{what: "the hooks binary Codex runs for every account", path: binary, perm: 0o001})
		}
		files = append(files, perPersonFile{what: "Codex's managed hooks file", path: hooksPath, perm: 0o004})
	}
	copilotPath, copilotBinaries, copilotErr := copilotManagedHookBinaries()
	switch {
	case copilotErr != nil:
		unchecked = append(unchecked, uncheckedFile{perPersonFile{what: "GitHub Copilot CLI's managed policy hooks file", path: copilotPath, perm: 0o004}, copilotErr})
	case len(copilotBinaries) > 0:
		for _, binary := range copilotBinaries {
			files = append(files, perPersonFile{what: "the hooks binary GitHub Copilot CLI runs for every account", path: binary, perm: 0o001})
		}
		files = append(files, perPersonFile{what: "GitHub Copilot CLI's managed policy hooks file", path: copilotPath, perm: 0o004})
	}
	cursorPath, cursorBinaries, cursorErr := cursorManagedHookBinaries()
	switch {
	case cursorErr != nil:
		unchecked = append(unchecked, uncheckedFile{perPersonFile{what: "Cursor's managed enterprise hooks file", path: cursorPath, perm: 0o004}, cursorErr})
	case len(cursorBinaries) > 0:
		for _, binary := range cursorBinaries {
			files = append(files, perPersonFile{what: "the hooks binary Cursor runs for every account", path: binary, perm: 0o001})
		}
		files = append(files, perPersonFile{what: "Cursor's managed enterprise hooks file", path: cursorPath, perm: 0o004})
	}
	grokPath, grokBinaries, grokErr := grokManagedHookBinaries()
	switch {
	case grokErr != nil:
		unchecked = append(unchecked, uncheckedFile{perPersonFile{what: "Grok Build CLI's managed hooks file", path: grokPath, perm: 0o004}, grokErr})
	case len(grokBinaries) > 0:
		for _, binary := range grokBinaries {
			files = append(files, perPersonFile{what: "the hooks binary Grok Build CLI runs for every account", path: binary, perm: 0o001})
		}
		files = append(files, perPersonFile{what: "Grok Build CLI's managed hooks file", path: grokPath, perm: 0o004})
	}
	return files, unchecked
}

// blockedForOthers reports what keeps every account other than the owner's from reaching file: the
// first directory on the way they cannot search, or, unless skipFileMode, the file itself without
// perm (isFile). It walks the path as written, which is what an account's process opens, and then the
// directories its links resolve through. An error with no blocker found means this account could not
// see far enough to tell. Group and ACL grants are not counted: the accounts a system install serves
// are every account, not a group.
func blockedForOthers(file perPersonFile) (blocker string, mode fs.FileMode, isFile bool, err error) {
	abs, err := filepath.Abs(file.path)
	if err != nil {
		return "", 0, false, err
	}
	if blocker, mode, err := closedDirectory(abs); blocker != "" || err != nil {
		return blocker, mode, false, err
	}
	real, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", 0, false, err
	}
	if blocker, mode, err := closedDirectory(real); blocker != "" || err != nil {
		return blocker, mode, false, err
	}
	if file.skipFileMode {
		return "", 0, false, nil
	}
	info, err := os.Stat(real)
	if err != nil {
		return "", 0, false, err
	}
	if info.Mode().Perm()&file.perm == 0 {
		// Named as written, like a directory; chmod follows its links.
		return abs, info.Mode().Perm(), true, nil
	}
	return "", 0, false, nil
}

// closedDirectory is the first directory on the way to path, from the root down, that other accounts
// cannot search. Each is looked at only once every directory above it was found open, so an account
// that cannot enter one stops at that one rather than at an error behind it.
func closedDirectory(path string) (string, fs.FileMode, error) {
	var dirs []string
	for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
		dirs = append(dirs, dir)
		if filepath.Dir(dir) == dir {
			break
		}
	}
	for i := len(dirs) - 1; i >= 0; i-- {
		info, err := os.Stat(dirs[i])
		if err != nil {
			return "", 0, err
		}
		if info.Mode().Perm()&0o001 == 0 {
			return dirs[i], info.Mode().Perm(), nil
		}
	}
	return "", 0, nil
}

// perPersonAccessCheck is doctor's view of whether every account can reach what a system endpoint
// has them run. Only for a system endpoint on macOS and Linux: Windows grants by ACL, and a
// user-mode endpoint's files are its person's own.
func perPersonAccessCheck(userMode bool) (diagnostics.Check, bool) {
	if userMode || runtime.GOOS == "windows" {
		return diagnostics.Check{}, false
	}
	files, unchecked := perPersonFiles()
	if len(files) == 0 && len(unchecked) == 0 {
		return diagnostics.Check{}, false
	}
	check := diagnostics.Check{Name: "per_person_access"}
	var problems, fixes, hidden, unread []string
	note := func(file perPersonFile, err error) {
		entry := fmt.Sprintf("%s (%s)", file.what, file.path)
		if errors.Is(err, fs.ErrPermission) {
			hidden = append(hidden, entry)
			return
		}
		unread = append(unread, fmt.Sprintf("%s: %v", entry, err))
	}
	for _, file := range unchecked {
		note(file.perPersonFile, file.err)
	}
	seen := map[string]bool{}
	for _, file := range files {
		blocker, mode, isFile, err := blockedForOthers(file)
		if err != nil {
			note(file, err)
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
		if unchecked := append(hidden, unread...); len(unchecked) > 0 {
			check.Message += "; could not check " + strings.Join(unchecked, "; ")
		}
		check.Action = strings.Join(fixes, "; ")
	case len(hidden) > 0:
		check.Status, check.Severity, check.Evidence = diagnostics.StatusUnknown, diagnostics.SeverityLow, "permission_denied"
		check.Message = "this account cannot see far enough to check " + strings.Join(hidden, "; ")
		check.Action = "run doctor with sudo"
	case len(unread) > 0:
		check.Status, check.Severity, check.Evidence = diagnostics.StatusUnknown, diagnostics.SeverityLow, "per_person_access_unreadable"
		check.Message = "could not check " + strings.Join(unread, "; ")
	default:
		check.Status, check.Severity, check.Evidence = diagnostics.StatusOK, diagnostics.SeverityInfo, "per_person_access_ok"
		check.Message = "every account can reach what this endpoint has them run"
	}
	return check, true
}
