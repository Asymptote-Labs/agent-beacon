package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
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
// As there, an account is first read (accountHooksWritingTo, through userfile), and a child running
// as it (`endpoint hooks uninstall --only-log`) is started only when its runtimes hold hooks that
// write to one of logs; the child, never root, changes its files. An account that cannot be looked
// up, or that has nothing to remove, is no leftover. A child's failure is returned with the others'
// and never stops the rest; incomplete reports that the accounts could not be listed at all, which
// is a warning, not a leftover. The hooks binary in each home stays: a user-mode endpoint of that
// person may run it.
func removeSystemHooksFromAccounts(report io.Writer, logs []string) (problems []string, incomplete bool) {
	if len(logs) == 0 || !systemHooksRemovalSupported() {
		return nil, false
	}
	names, err := localAccountNames()
	if err != nil {
		fmt.Fprintf(report, "Warning: could not list this machine's accounts to remove the Beacon hooks that write to %s: %v\n", strings.Join(logs, ", "), err)
		return nil, true
	}
	for _, name := range names {
		info, ok, err := lookupConsoleUser(name)
		if err != nil || !ok {
			continue
		}
		for _, logPath := range logs {
			if len(accountHooksWritingTo(info, logPath)) == 0 {
				continue
			}
			if err := runHookRepairAsUser(info, "endpoint", "hooks", "uninstall", "--"+onlyLogFlag, logPath, "--level", string(endpointhooks.LevelUser)); err != nil {
				problems = append(problems, fmt.Sprintf("remove the Beacon hooks that write to %s from %s's runtimes: %v", logPath, info.Username, err))
			}
		}
	}
	for _, problem := range problems {
		fmt.Fprintf(report, "Warning: could not %s\n", problem)
	}
	return problems, false
}

// accountHooksWritingTo lists the files in an account's home whose Beacon hooks write to logPath:
// the same question the child asks (endpointhooks.TargetWritesTo), resolved in that home. Root runs
// it, so it asks no target's Status (which reads with plain os calls and may do more than read):
// each file is found from its path alone and read through userfile, which refuses a link out of the
// home and anything but a regular file, opens without blocking, and reads at most a bound, so a
// FIFO, a device or a huge file planted at a config path cannot hang the uninstall. A seam for
// tests.
var accountHooksWritingTo = func(info consoleUserInfo, logPath string) []string {
	paths, _ := withUserHome(info.HomeDir, func() ([]string, error) {
		opts := endpointhooks.RuntimeOptions{Level: endpointhooks.LevelUser, LogPath: logPath, UserMode: true}
		var found []string
		for _, target := range endpointhooks.Targets() {
			if path, ok := endpointhooks.TargetWritesTo(target, opts, logPath); ok {
				found = append(found, path)
			}
		}
		return found, nil
	})
	return paths
}

// pendingHookRemovalPath is where a system uninstall that could not clean every account keeps the
// logs it was removing hooks for. The uninstall removes config.json before it reaches the
// accounts, so without it a rerun would know only the default log and miss the hooks of an
// endpoint installed with --log-path. A seam for tests.
var pendingHookRemovalPath = func() string {
	return filepath.Join(endpointconfig.SystemBaseDir(), "pending-hook-removal.json")
}

type pendingHookRemoval struct {
	Logs []string `json:"logs"`
}

// systemHookLogs is the logs a system uninstall removes accounts' hooks for: the endpoint's own,
// and those an earlier uninstall left accounts holding hooks for.
func systemHookLogs(current string) []string {
	logs := []string{}
	add := func(path string) {
		if path == "" {
			return
		}
		for _, have := range logs {
			if filepath.Clean(have) == filepath.Clean(path) {
				return
			}
		}
		logs = append(logs, path)
	}
	add(current)
	if data, err := os.ReadFile(pendingHookRemovalPath()); err == nil {
		var pending pendingHookRemoval
		if json.Unmarshal(data, &pending) == nil {
			for _, path := range pending.Logs {
				add(path)
			}
		}
	}
	return logs
}

// recordPendingHookRemoval keeps logs for the next uninstall while any account still holds hooks
// for them, or could not be checked, and removes the record once every account is clean.
func recordPendingHookRemoval(logs []string, pending bool) error {
	path := pendingHookRemovalPath()
	if !pending {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	data, err := json.Marshal(pendingHookRemoval{Logs: logs})
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o600)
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
		// The uninstall removes only what it recognizes as Beacon's; anything still naming the log
		// is a leftover to report, not a success.
		if _, still := endpointhooks.TargetWritesTo(target, opts, logPath); still {
			errs = append(errs, fmt.Errorf("%s (%s): still writes to %s after removal", target.Label, path, logPath))
			continue
		}
		fmt.Fprintf(report, "Removed Beacon's %s that wrote to %s from %s\n", target.Label, logPath, path)
	}
	return errors.Join(errs...)
}
