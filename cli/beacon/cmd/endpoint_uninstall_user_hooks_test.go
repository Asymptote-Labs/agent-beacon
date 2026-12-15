package cmd

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/embedded"
	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	endpointhooks "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/hooks"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/lifecycle"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
	"github.com/spf13/cobra"
)

func requireEmbeddedHooks(t *testing.T) {
	t.Helper()
	if !embedded.HasEmbeddedBinary() {
		t.Skip("no hooks binary embedded; run make build-hooks-current")
	}
	if err := embedded.ValidateArchitecture(); err != nil {
		t.Skipf("embedded hooks binary is not usable here: %v", err)
	}
	if !systemHooksRemovalSupported() {
		t.Skip("a system uninstall removes per-account hooks on macOS and Linux only")
	}
}

// installUserHooks installs targets at user level in the current home, writing to logPath, as the
// per-person repair a system install runs (or a person's own user-mode endpoint) would.
func installUserHooks(t *testing.T, logPath string, targets ...string) {
	t.Helper()
	for _, name := range targets {
		target, ok := endpointhooks.LookupTarget(name)
		if !ok {
			t.Fatalf("no hook target %q", name)
		}
		if _, err := target.Install(endpointhooks.RuntimeOptions{Level: endpointhooks.LevelUser, LogPath: logPath, UserMode: true}); err != nil {
			t.Fatalf("install %s: %v", name, err)
		}
	}
}

func hookInstalled(t *testing.T, name string) bool {
	t.Helper()
	target, _ := endpointhooks.LookupTarget(name)
	return target.Status(endpointhooks.RuntimeOptions{Level: endpointhooks.LevelUser, UserMode: true}).Installed
}

// The child a system uninstall runs as each account removes every target's hooks that write to the
// system log, and nothing else: not hooks of the person's own endpoint, not their own hooks.
func TestUninstallHooksWritingToRemovesOnlyTheSystemLogsHooks(t *testing.T) {
	requireEmbeddedHooks(t)
	home := t.TempDir()
	testenv.SetHome(t, home)
	systemLog := endpointconfig.SystemLogPath()
	ownLog := filepath.Join(home, ".beacon", "endpoint", "logs", "runtime.jsonl")

	// claude, codex and cursor as repair-installed writes them; opencode is a plugin with the log
	// in an argv array; qwen belongs to the person's own user-mode endpoint.
	installUserHooks(t, systemLog, "claude", "codex", "cursor", "opencode")
	installUserHooks(t, ownLog, "qwen")
	for _, name := range []string{"claude", "codex", "cursor", "opencode", "qwen"} {
		if !hookInstalled(t, name) {
			t.Fatalf("%s hooks were not installed", name)
		}
	}

	// A hook of the person's own beside Beacon's in Claude Code's settings.
	settingsPath := filepath.Join(home, ".claude", "settings.json")
	data, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatal(err)
	}
	own := `"Notification":[{"hooks":[{"type":"command","command":"notify-send done --log /tmp/mine.log"}]}],`
	data = []byte(strings.Replace(string(data), `"hooks": {`, `"hooks": {`+own, 1))
	if !strings.Contains(string(data), "notify-send") {
		t.Fatalf("could not add a hook of the person's own to %s", data)
	}
	if err := os.WriteFile(settingsPath, data, 0o600); err != nil {
		t.Fatal(err)
	}

	var out strings.Builder
	if err := uninstallHooksWritingTo(&out, systemLog, endpointhooks.LevelUser); err != nil {
		t.Fatalf("uninstallHooksWritingTo: %v\n%s", err, out.String())
	}
	for _, name := range []string{"claude", "codex", "cursor", "opencode"} {
		if hookInstalled(t, name) {
			t.Errorf("%s hooks writing to the system log were left in place\n%s", name, out.String())
		}
	}
	if !hookInstalled(t, "qwen") {
		t.Error("the person's own user-mode endpoint's qwen hooks were removed")
	}
	after, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(after), "notify-send done") {
		t.Errorf("the person's own Claude Code hook was removed:\n%s", after)
	}
	if !strings.Contains(out.String(), settingsPath) {
		t.Errorf("output does not name %s:\n%s", settingsPath, out.String())
	}

	// A second run finds nothing to do.
	out.Reset()
	if err := uninstallHooksWritingTo(&out, systemLog, endpointhooks.LevelUser); err != nil || out.Len() != 0 {
		t.Fatalf("second run = %v, %q", err, out.String())
	}
}

// A system uninstall visits every local account, runs the removal as each, keeps going past one
// that fails, and reports it.
func TestRemoveSystemHooksFromAccountsVisitsEveryAccount(t *testing.T) {
	requireEmbeddedHooks(t)
	systemLog := endpointconfig.SystemLogPath()
	homes := map[string]string{"alice": t.TempDir(), "bob": t.TempDir(), "carol": t.TempDir(), "dave": t.TempDir()}
	install := func(name, log string, targets ...string) {
		if _, err := withUserHome(homes[name], func() (struct{}, error) {
			installUserHooks(t, log, targets...)
			return struct{}{}, nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	install("alice", systemLog, "claude", "codex")
	install("bob", systemLog, "cursor")
	install("carol", filepath.Join(homes["carol"], ".beacon", "endpoint", "logs", "runtime.jsonl"), "claude")
	install("dave", systemLog, "claude")
	homes["broken"] = t.TempDir()
	install("broken", systemLog, "claude")
	homes["erin"] = t.TempDir() // an account with nothing of Beacon's: no child, no leftover

	prevNames, prevLookup, prevRun := localAccountNames, lookupConsoleUser, runHookRepairAsUser
	t.Cleanup(func() { localAccountNames, lookupConsoleUser, runHookRepairAsUser = prevNames, prevLookup, prevRun })
	// "broken" fails first, so the accounts after it show it stops nothing; "unreadable" cannot be
	// looked up, which is no leftover either.
	localAccountNames = func() ([]string, error) {
		return []string{"broken", "unreadable", "alice", "bob", "carol", "dave", "erin", "ghost"}, nil
	}
	lookupConsoleUser = func(name string) (consoleUserInfo, bool, error) {
		if name == "unreadable" {
			return consoleUserInfo{}, false, errors.New("directory service timed out")
		}
		home, ok := homes[name]
		return consoleUserInfo{Username: name, HomeDir: home}, ok, nil
	}
	var ran []string
	runHookRepairAsUser = func(info consoleUserInfo, args ...string) error {
		ran = append(ran, info.Username)
		if info.Username == "broken" {
			return errors.New("sudo: unknown user")
		}
		want := []string{"endpoint", "hooks", "uninstall", "--only-log", systemLog, "--level", "user"}
		if strings.Join(args, " ") != strings.Join(want, " ") {
			t.Errorf("ran %q as %s, want %q", args, info.Username, want)
		}
		// What the child runs, in that account's home.
		_, err := withUserHome(info.HomeDir, func() (struct{}, error) {
			return struct{}{}, uninstallHooksWritingTo(&strings.Builder{}, systemLog, endpointhooks.LevelUser)
		})
		return err
	}

	var report strings.Builder
	problems, incomplete := removeSystemHooksFromAccounts(&report, []string{systemLog})
	// carol's hooks are her own endpoint's and erin has none, so neither gets a child.
	if strings.Join(ran, ",") != "broken,alice,bob,dave" {
		t.Fatalf("ran as %q", ran)
	}
	if incomplete || len(problems) != 1 || !strings.Contains(problems[0], "broken") || !strings.Contains(report.String(), "sudo: unknown user") {
		t.Fatalf("problems = %q, report = %q", problems, report.String())
	}
	check := func(name, target string, want bool) {
		t.Helper()
		got, _ := withUserHome(homes[name], func() (bool, error) { return hookInstalled(t, target), nil })
		if got != want {
			t.Errorf("%s's %s hooks installed = %v, want %v", name, target, got, want)
		}
	}
	check("alice", "claude", false)
	check("alice", "codex", false)
	check("bob", "cursor", false)
	check("carol", "claude", true) // her own user-mode endpoint
	check("dave", "claude", false)
}

// `endpoint uninstall --system` removes the accounts' hooks, --keep-config included (the Linux
// package removal); a user-mode uninstall and an unprivileged one do not.
func TestEndpointUninstallRemovesAccountHooksOnlyForAPrivilegedSystemUninstall(t *testing.T) {
	if !systemHooksRemovalSupported() {
		t.Skip("macOS and Linux only")
	}
	testenv.SetHome(t, t.TempDir())
	prevOpts, prevUninstall, prevPrivileged := endpointOpts, endpointLifecycleUninstall, uninstallPrivileged
	prevNames, prevLookup, prevRun := localAccountNames, lookupConsoleUser, runHookRepairAsUser
	prevHooks, prevPending := accountHooksWritingTo, pendingHookRemovalPath
	t.Cleanup(func() {
		endpointOpts, endpointLifecycleUninstall, uninstallPrivileged = prevOpts, prevUninstall, prevPrivileged
		localAccountNames, lookupConsoleUser, runHookRepairAsUser = prevNames, prevLookup, prevRun
		accountHooksWritingTo, pendingHookRemovalPath = prevHooks, prevPending
	})
	pending := filepath.Join(t.TempDir(), "pending-hook-removal.json")
	pendingHookRemovalPath = func() string { return pending }
	// alice's runtimes hold hooks for whatever log is asked about.
	accountHooksWritingTo = func(consoleUserInfo, string) []string { return []string{"settings.json"} }
	var uninstalls []lifecycle.UninstallOptions
	endpointLifecycleUninstall = func(opts lifecycle.UninstallOptions) error {
		uninstalls = append(uninstalls, opts)
		return nil
	}
	localAccountNames = func() ([]string, error) { return []string{"alice"}, nil }
	lookupConsoleUser = func(name string) (consoleUserInfo, bool, error) {
		return consoleUserInfo{Username: name, HomeDir: "/home/" + name}, true, nil
	}
	var ran []string
	runHookRepairAsUser = func(info consoleUserInfo, args ...string) error {
		ran = append(ran, info.Username+": "+strings.Join(args, " "))
		return nil
	}
	logPath := ""
	run := func(system, privileged, keepConfig bool) error {
		ran = nil
		endpointOpts.dryRun = false
		endpointOpts.systemMode, endpointOpts.userMode = system, !system
		endpointOpts.keepConfig, endpointOpts.keepLogs = keepConfig, true
		endpointOpts.logPath = logPath
		uninstallPrivileged = func() bool { return privileged }
		cmd := &cobra.Command{Use: "uninstall"}
		_, err := captureStdout(t, func() error { return runEndpointUninstall(cmd, nil) })
		return err
	}

	if err := run(true, true, true); err != nil {
		t.Fatal(err)
	}
	want := "alice: endpoint hooks uninstall --only-log " + endpointconfig.SystemLogPath() + " --level user"
	if len(ran) != 1 || ran[0] != want {
		t.Fatalf("system uninstall --keep-config ran %q, want %q", ran, want)
	}
	if err := run(false, true, false); err != nil || len(ran) != 0 {
		t.Fatalf("user-mode uninstall ran %q (%v)", ran, err)
	}
	if err := run(true, false, false); err != nil || len(ran) != 0 {
		t.Fatalf("unprivileged system uninstall ran %q (%v)", ran, err)
	}

	if _, err := os.Stat(pending); !os.IsNotExist(err) {
		t.Fatalf("a clean uninstall left %s: %v", pending, err)
	}

	// An endpoint installed with --log-path, one account failing: a leftover is reported, and the
	// custom log is kept for the next run, which no longer has config.json to read it from.
	custom := filepath.Join(t.TempDir(), "custom", "runtime.jsonl")
	logPath = custom
	runHookRepairAsUser = func(consoleUserInfo, ...string) error { return errors.New("timed out") }
	if err := run(true, true, true); err == nil || !strings.Contains(err.Error(), "left 1 item(s) behind") {
		t.Fatalf("a failed account = %v", err)
	}
	if data, err := os.ReadFile(pending); err != nil || !strings.Contains(string(data), custom) {
		t.Fatalf("pending record = %q, %v; want it to name %s", data, err, custom)
	}

	// The rerun, with no --log-path and no config, still removes the hooks for the custom log, and
	// once clean forgets it.
	logPath = ""
	runHookRepairAsUser = func(info consoleUserInfo, args ...string) error {
		ran = append(ran, info.Username+": "+strings.Join(args, " "))
		return nil
	}
	if err := run(true, true, true); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(ran, "\n"), "--only-log "+custom+" ") {
		t.Fatalf("rerun ran %q, want the custom log %s", ran, custom)
	}
	if _, err := os.Stat(pending); !os.IsNotExist(err) {
		t.Fatalf("a clean rerun left %s: %v", pending, err)
	}

	// An account with nothing to remove gets no child.
	accountHooksWritingTo = func(consoleUserInfo, string) []string { return nil }
	if err := run(true, true, false); err != nil || len(ran) != 0 {
		t.Fatalf("an account with nothing to remove ran %q (%v)", ran, err)
	}
}

// A plugin whose home hooks binary is gone is unreachable, and its status says not installed, but
// it still names the system log and is still Beacon's: the uninstall removes it.
func TestUninstallHooksWritingToRemovesUnreachablePlugins(t *testing.T) {
	requireEmbeddedHooks(t)
	home := t.TempDir()
	testenv.SetHome(t, home)
	systemLog := endpointconfig.SystemLogPath()
	plugins := []string{"opencode", "kilo", "openclaw", "amp", "cline", "pi", "omp", "prime", "omo"}
	installUserHooks(t, systemLog, plugins...)
	binary := filepath.Join(home, ".beacon", "endpoint", "hooks", embedded.GetBinaryName())
	if err := os.Remove(binary); err != nil {
		t.Fatal(err)
	}
	opts := endpointhooks.RuntimeOptions{Level: endpointhooks.LevelUser, LogPath: systemLog, UserMode: true}
	paths := map[string]string{}
	for _, name := range plugins {
		if hookInstalled(t, name) {
			t.Fatalf("%s reports installed with its hooks binary gone; the test no longer covers an unreachable plugin", name)
		}
		target, _ := endpointhooks.LookupTarget(name)
		path, ok := endpointhooks.TargetWritesTo(target, opts, systemLog)
		if !ok {
			t.Fatalf("%s's plugin with a missing hooks binary was not found", name)
		}
		paths[name] = path
	}
	var out strings.Builder
	if err := uninstallHooksWritingTo(&out, systemLog, endpointhooks.LevelUser); err != nil {
		t.Fatalf("uninstallHooksWritingTo: %v\n%s", err, out.String())
	}
	for _, name := range plugins {
		target, _ := endpointhooks.LookupTarget(name)
		if _, ok := endpointhooks.TargetWritesTo(target, opts, systemLog); ok {
			t.Errorf("%s's plugin at %s was left in place", name, paths[name])
		}
		if !strings.Contains(out.String(), paths[name]) {
			t.Errorf("output does not name %s:\n%s", paths[name], out.String())
		}
	}
}

// Repair tears the endpoint down through lifecycle.Uninstall, not this command, and must keep every
// account's hooks.
func TestEndpointRepairLeavesAccountHooks(t *testing.T) {
	calls := recordEndpointLifecycle(t)
	prevNames, prevRun, prevUsers := localAccountNames, runHookRepairAsUser, activeConsoleUsers
	t.Cleanup(func() { localAccountNames, runHookRepairAsUser, activeConsoleUsers = prevNames, prevRun, prevUsers })
	localAccountNames = func() ([]string, error) { return []string{"alice"}, nil }
	activeConsoleUsers = func() ([]consoleUserInfo, error) { return nil, nil }
	runHookRepairAsUser = func(info consoleUserInfo, args ...string) error {
		if strings.Contains(strings.Join(args, " "), "--only-log") {
			t.Errorf("repair removed %s's hooks: %q", info.Username, args)
		}
		return nil
	}
	endpointOpts.harnesses = "claude"
	cmd := &cobra.Command{Use: "repair"}
	cmd.SetOut(&strings.Builder{})
	cmd.SetErr(&strings.Builder{})
	if _, err := captureStdout(t, func() error { return runEndpointRepair(cmd, nil) }); err != nil {
		t.Fatal(err)
	}
	if len(*calls) != 1 {
		t.Fatalf("repair made %d lifecycle calls", len(*calls))
	}
}

func TestPlannedUninstallActionsNameTheAccountsHooks(t *testing.T) {
	testenv.SetHome(t, t.TempDir())
	prevOpts := endpointOpts
	t.Cleanup(func() { endpointOpts = prevOpts })
	endpointOpts.systemMode, endpointOpts.userMode, endpointOpts.logPath = true, false, ""
	found := false
	for _, action := range plannedUninstallActions() {
		if action.Action == "remove_hook" && action.Target == endpointconfig.SystemLogPath() {
			found = true
		}
	}
	if found != systemHooksRemovalSupported() {
		t.Fatalf("planned actions name the accounts' hooks = %v on this platform", found)
	}
}
