package cmd

import (
	"errors"
	"fmt"
	"io"
	"runtime"

	endpointhooks "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/hooks"
)

// onlyLogFlag is the hidden `endpoint hooks uninstall` flag a system uninstall runs as each account:
// remove, from every hook target, only Beacon's hooks that write to the system endpoint's log.
const onlyLogFlag = "only-log"

// systemHooksRemovalSupported says whether a system uninstall removes the hooks it configured in
// each account. macOS and Linux only: there a system install writes them through a child running as
// the account (consoleUserCommand), and the uninstall does the same. On Windows the per-person
// hooks are written by SYSTEM in the console user's profile (runHookRepairInProfile), and an
// uninstall leaves them as before.
func systemHooksRemovalSupported() bool {
	return runtime.GOOS == "darwin" || runtime.GOOS == "linux"
}

// removeSystemHooksFromAccounts takes, out of every local account's runtimes, the Beacon hooks that
// write to logPath, the system endpoint's log: the ones the system install and its package's
// per-person repair wrote (repair-installed). Without it a system uninstall left every person's
// Claude Code, Codex, Cursor and other runtimes running Beacon's hooks for an endpoint that no
// longer exists. A person's own user-mode endpoint writes to a log under their home, and its hooks
// stay; so does everything in those files that is not Beacon's.
//
// Every local account is visited, not only those signed in now (localAccountNames, as
// removeReplacedCodexHooks does), because a package install configured whoever was signed in then.
// Each account's files are read and changed by a child running as that account
// (`endpoint hooks uninstall --only-log`), never by root. One account's failure is returned with
// the others' and never stops the rest. The hooks binary in each home stays: a user-mode endpoint
// of that person may run it.
func removeSystemHooksFromAccounts(report io.Writer, logPath string) []string {
	if logPath == "" || !systemHooksRemovalSupported() {
		return nil
	}
	names, err := localAccountNames()
	if err != nil {
		return []string{fmt.Sprintf("list this machine's accounts to remove the Beacon hooks that write to %s: %v", logPath, err)}
	}
	var problems []string
	for _, name := range names {
		info, ok, err := lookupConsoleUser(name)
		if err != nil {
			problems = append(problems, fmt.Sprintf("look up account %s to remove its Beacon hooks: %v", name, err))
			continue
		}
		if !ok {
			continue
		}
		if err := runHookRepairAsUser(info, "endpoint", "hooks", "uninstall", "--"+onlyLogFlag, logPath, "--level", string(endpointhooks.LevelUser)); err != nil {
			problems = append(problems, fmt.Sprintf("remove the Beacon hooks that write to %s from %s's runtimes: %v", logPath, info.Username, err))
		}
	}
	for _, problem := range problems {
		fmt.Fprintf(report, "Warning: could not %s\n", problem)
	}
	return problems
}

// uninstallHooksWritingTo removes, from every hook target at level, Beacon's hooks that write to
// logPath, and leaves every other target, and every target whose hooks write elsewhere, alone. It
// runs as the account whose runtimes it changes. A target that fails is reported with the rest and
// does not stop them.
func uninstallHooksWritingTo(report io.Writer, logPath string, level endpointhooks.Level) error {
	opts := endpointhooks.RuntimeOptions{Level: level, LogPath: logPath, UserMode: true}
	var errs []error
	for _, target := range endpointhooks.Targets() {
		if level == endpointhooks.LevelProject && target.UserScopeOnly {
			continue
		}
		path, ok := endpointhooks.TargetWritesTo(target, opts, logPath)
		if !ok {
			continue
		}
		if _, err := target.Uninstall(opts); err != nil {
			errs = append(errs, fmt.Errorf("%s (%s): %w", target.Label, path, err))
			continue
		}
		fmt.Fprintf(report, "Removed Beacon's %s that wrote to %s from %s\n", target.Label, logPath, path)
	}
	return errors.Join(errs...)
}
