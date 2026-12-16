package cmd

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/cliaccess"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/diagnostics"
	endpointhooks "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/hooks"
)

// perPersonTree makes a system directory with the per-person program and the managed Codex hooks in
// it, under /tmp: a test's own temporary directory may sit under a directory only its account can
// search (macOS's per-user /var/folders), which is exactly what the check reports.
func perPersonTree(t *testing.T) (sys, program, hooksBin, hooksJSON string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the check is for macOS and Linux")
	}
	base, err := os.MkdirTemp("/tmp", "beacon-per-person-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = filepath.Walk(base, func(path string, info os.FileInfo, err error) error {
			if err == nil && info.IsDir() {
				_ = os.Chmod(path, 0o755)
			}
			return nil
		})
		_ = os.RemoveAll(base)
	})
	if err := os.Chmod(base, 0o755); err != nil {
		t.Fatal(err)
	}
	sys = filepath.Join(base, "Beacon Endpoint")
	program = filepath.Join(sys, "helper", "beacon-user")
	hooksBin = filepath.Join(sys, "hooks", "beacon-hooks")
	hooksJSON = filepath.Join(base, "codex", "hooks.json")
	for path, mode := range map[string]os.FileMode{program: 0o711, hooksBin: 0o755, hooksJSON: 0o644} {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("x"), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
	}
	prevProgram, prevCodex, prevPrivileged := perPersonProgram, codexManagedHookStatus, perPersonAccessPrivileged
	t.Cleanup(func() {
		perPersonProgram, codexManagedHookStatus, perPersonAccessPrivileged = prevProgram, prevCodex, prevPrivileged
	})
	perPersonAccessPrivileged = func() bool { return true }
	perPersonProgram = func() (string, error) { return program, nil }
	codexManagedHookStatus = func() endpointhooks.CodexStatus {
		return endpointhooks.CodexStatus{Installed: true, Managed: true, BinaryPath: hooksBin, HooksPath: hooksJSON}
	}
	return sys, program, hooksBin, hooksJSON
}

// Every account can reach what a healthy system endpoint has them run.
func TestPerPersonAccessCheckPassesWhenEveryAccountCanReachIt(t *testing.T) {
	perPersonTree(t)
	check, ok := perPersonAccessCheck(false)
	if !ok || check.Status != diagnostics.StatusOK {
		t.Fatalf("check = %+v, %v; want ok", check, ok)
	}
	if _, ok := perPersonAccessCheck(true); ok {
		t.Fatal("a user-mode endpoint's own files were checked for other accounts")
	}
}

// A directory an administrator made root's alone stops everything under it for every other account:
// doctor names it once, with the chmod that opens it, quoted for the space in its name.
func TestPerPersonAccessCheckNamesAClosedDirectory(t *testing.T) {
	sys, _, _, _ := perPersonTree(t)
	if err := os.Chmod(sys, 0o700); err != nil {
		t.Fatal(err)
	}
	check, ok := perPersonAccessCheck(false)
	if !ok || check.Status != diagnostics.StatusWarn || check.Evidence != "per_person_access_blocked" {
		t.Fatalf("check = %+v, %v", check, ok)
	}
	real, _ := filepath.EvalSymlinks(sys)
	if !strings.Contains(check.Message, real+" is mode 0700") || strings.Count(check.Action, "chmod") != 1 ||
		!strings.Contains(check.Action, "chmod o+x '"+real+"'") {
		t.Fatalf("check = %+v; want the directory named once with a quoted chmod", check)
	}
}

// A file every account must run or read that they cannot is named with the permission it lacks; the
// per-person program's own mode is cli_access's to report, so it is not named twice.
func TestPerPersonAccessCheckNamesFilesOthersCannotUse(t *testing.T) {
	_, program, hooksBin, hooksJSON := perPersonTree(t)
	for path, mode := range map[string]os.FileMode{program: 0o700, hooksBin: 0o700, hooksJSON: 0o600} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
	}
	check, _ := perPersonAccessCheck(false)
	realBin, _ := filepath.EvalSymlinks(hooksBin)
	realJSON, _ := filepath.EvalSymlinks(hooksJSON)
	if !strings.Contains(check.Action, "chmod o+x "+shellQuote(realBin)) || !strings.Contains(check.Action, "chmod o+r "+shellQuote(realJSON)) {
		t.Fatalf("action = %q", check.Action)
	}
	if strings.Contains(check.Message, "beacon-user") {
		t.Fatalf("message = %q; the program's own mode belongs to cli_access", check.Message)
	}
}

// Only root can see what a closed directory keeps from other accounts: run as anyone else, the check
// says so instead of passing what it could not see.
func TestPerPersonAccessCheckIsUnknownWithoutRoot(t *testing.T) {
	sys, _, _, _ := perPersonTree(t)
	if err := os.Chmod(sys, 0o700); err != nil {
		t.Fatal(err)
	}
	perPersonAccessPrivileged = func() bool { return false }
	check, ok := perPersonAccessCheck(false)
	if !ok || check.Status != diagnostics.StatusUnknown || check.Evidence != "permission_denied" || !strings.Contains(check.Action, "sudo") {
		t.Fatalf("check = %+v, %v; want unknown, asking for sudo", check, ok)
	}
}

// A file the check cannot resolve is reported as unchecked, never passed over as fine.
func TestPerPersonAccessCheckReportsWhatItCouldNotCheck(t *testing.T) {
	perPersonTree(t)
	perPersonProgram = func() (string, error) { return "/nonexistent/beacon", nil }
	check, _ := perPersonAccessCheck(false)
	if check.Status != diagnostics.StatusUnknown || check.Evidence != "per_person_access_unreadable" || !strings.Contains(check.Message, "/nonexistent/beacon") {
		t.Fatalf("check = %+v; want unknown naming the file", check)
	}
}

// The check asks about the program the scheduled setup runs, the package's CLI or its helper when the
// CLI is restricted, never about the binary doctor was started from.
func TestScheduledPerPersonProgramIsThePackagesNotDoctors(t *testing.T) {
	_, helper, _, _ := perPersonTree(t)
	program := filepath.Join(filepath.Dir(filepath.Dir(helper)), "bin", "beacon")
	if err := os.MkdirAll(filepath.Dir(program), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(program, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cliaccess.ReplaceDefaultPathsForTests(cliaccess.Paths{Program: program, Helper: helper}, true))
	t.Cleanup(cliaccess.ReplaceRootCheckForTests(func(string) error { return nil }))
	if got, err := scheduledPerPersonProgram(); err != nil || got != program {
		t.Fatalf("open CLI: %q, %v; want the package's CLI", got, err)
	}
	if err := os.Chmod(program, 0o700); err != nil {
		t.Fatal(err)
	}
	if got, _ := scheduledPerPersonProgram(); got != helper {
		t.Fatalf("restricted CLI: %q; want its helper", got)
	}
}

// A person's setup that failed with exit 126 is not something running it again fixes: doctor says
// so and points at what names the blocker.
func TestUserRuntimesRefreshCheckExplainsExit126(t *testing.T) {
	withRefreshRecord(t)
	record := userRuntimesRefresh{RanAt: time.Now(), Selection: "auto", Users: []userRuntimesRefreshUser{
		{User: "late3", Failures: []string{"set up runtimes for late3: env: '/opt/beacon/bin/beacon': Permission denied: exit status 126"}},
	}}
	if err := saveUserRuntimesRefresh(false, record); err != nil {
		t.Fatal(err)
	}
	check, ok := userRuntimesRefreshCheck(false)
	if !ok || check.Evidence != "user_runtimes_refresh_not_runnable" || !strings.Contains(check.Action, "per_person_access") ||
		!strings.Contains(check.Action, "repair-installed --system") {
		t.Fatalf("check = %+v, %v", check, ok)
	}
}
