package lifecycle

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
)

// The failure this exists to catch: `beacon endpoint uninstall --system` without privileges used to
// print "Endpoint service, config, and managed files removed." and exit 0 while the systemd unit
// stayed enabled, so the collector returned at the next reboot after the operator had been told it
// was gone. Install has always refused unprivileged system writes; uninstall never did.
func TestUninstallRefusesAnUnprivilegedSystemRemoval(t *testing.T) {
	if HasSystemPrivileges() {
		t.Skip("running as root, so the unprivileged path cannot be exercised here")
	}

	err := Uninstall(UninstallOptions{UserMode: false})
	if err == nil {
		t.Fatal("an unprivileged system uninstall returned nil, which the CLI prints as success")
	}
	if !strings.Contains(err.Error(), "elevated privileges") {
		t.Errorf("error %q should say privileges are the problem", err)
	}
	// The advice has to be runnable on the platform that printed it: sudo does not exist on Windows.
	if !strings.Contains(err.Error(), SystemPrivilegeHint()) {
		t.Errorf("error %q should carry this platform's hint (%q)", err, SystemPrivilegeHint())
	}
}

// Rotation turns one log into six files, and the local history keeps what rotation deleted. Removing only runtime.jsonl left the archives -- up to
// 50 MB of retained prompt text and command lines -- on disk after an uninstall that was not asked
// to keep logs, and invisible, because the file an operator would look for was gone.
func TestUninstallRemovesRotatedArchivesToo(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	t.Setenv("BEACON_HISTORY_DB", "")

	logDir := filepath.Join(home, ".beacon", "endpoint", "logs")
	if err := os.MkdirAll(logDir, 0o755); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(logDir, "runtime.jsonl")
	history := filepath.Join(home, ".beacon", "endpoint", "history.db")
	written := []string{logPath, logPath + ".1", logPath + ".2", logPath + ".lock", history, history + "-wal"}
	for _, p := range written {
		if err := os.WriteFile(p, []byte("{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	if err := Uninstall(UninstallOptions{UserMode: true, LogPath: logPath}); err != nil {
		t.Fatal(err)
	}

	for _, p := range written {
		if _, err := os.Stat(p); err == nil {
			t.Errorf("%s survived an uninstall that was not asked to keep logs", filepath.Base(p))
		}
	}
}

// --keep-logs has to keep all of them, not just the current one.
func TestUninstallKeepLogsKeepsTheArchives(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	t.Setenv("BEACON_HISTORY_DB", "")

	logDir := filepath.Join(home, ".beacon", "endpoint", "logs")
	if err := os.MkdirAll(logDir, 0o755); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(logDir, "runtime.jsonl")
	history := filepath.Join(home, ".beacon", "endpoint", "history.db")
	for _, p := range []string{logPath, logPath + ".1", history} {
		if err := os.WriteFile(p, []byte("{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	if err := Uninstall(UninstallOptions{UserMode: true, LogPath: logPath, KeepLogs: true}); err != nil {
		t.Fatal(err)
	}

	for _, p := range []string{logPath, logPath + ".1", history} {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("%s was removed despite --keep-logs", filepath.Base(p))
		}
	}
}

// The MSI runs `endpoint uninstall --system --keep-logs --keep-config` at the start of every upgrade.
// Disabling beacon-netd there turned it off on every upgrade, since only enable, with a person's
// consent, turns it on, so that one uninstall only stops it. Every other one disables it.
func TestOnlyThePackageUpgradeKeepsBeaconNetdEnabled(t *testing.T) {
	old := managedForwarderKeptByPackageUninstall
	managedForwarderKeptByPackageUninstall = true
	t.Cleanup(func() { managedForwarderKeptByPackageUninstall = old })
	system := endpointconfig.Config{UserMode: false}
	upgrade := UninstallOptions{KeepConfig: true, KeepLogs: true}

	t.Setenv(packageUpgradeEnv, "1")
	if !packageUpgradeUninstall(system, upgrade) {
		t.Fatal("the MSI upgrade's uninstall would disable beacon-netd")
	}
	if packageUpgradeUninstall(system, UninstallOptions{KeepLogs: true}) {
		t.Fatal("an uninstall that does not keep config kept beacon-netd enabled")
	}
	if packageUpgradeUninstall(endpointconfig.Config{UserMode: true}, upgrade) {
		t.Fatal("a user-mode uninstall counted as the package upgrade")
	}
	t.Setenv(packageUpgradeEnv, "")
	if packageUpgradeUninstall(system, upgrade) {
		t.Fatal("removing the MSI (no upgrade) kept beacon-netd enabled")
	}
	managedForwarderKeptByPackageUninstall = false
	t.Setenv(packageUpgradeEnv, "1")
	if packageUpgradeUninstall(system, upgrade) {
		t.Fatal("an uninstall off Windows counted as the MSI upgrade")
	}
}
