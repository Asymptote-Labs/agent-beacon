package cmd

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/cliaccess"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/diagnostics"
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
	prevProgram, prevCodex := perPersonProgram, codexManagedHookBinaries
	t.Cleanup(func() { perPersonProgram, codexManagedHookBinaries = prevProgram, prevCodex })
	perPersonProgram = func() (string, error) { return program, nil }
	codexManagedHookBinaries = func() (string, []string, error) { return hooksJSON, []string{hooksBin}, nil }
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
// doctor names it once, as the path is written, with the chmod that opens it, quoted for the space in
// its name. The test runs as an ordinary account: the directory blocks whoever runs doctor.
func TestPerPersonAccessCheckNamesAClosedDirectory(t *testing.T) {
	sys, _, _, _ := perPersonTree(t)
	if err := os.Chmod(sys, 0o700); err != nil {
		t.Fatal(err)
	}
	check, ok := perPersonAccessCheck(false)
	if !ok || check.Status != diagnostics.StatusWarn || check.Evidence != "per_person_access_blocked" {
		t.Fatalf("check = %+v, %v", check, ok)
	}
	if !strings.Contains(check.Message, sys+" is mode 0700") || strings.Count(check.Action, "chmod") != 1 ||
		!strings.Contains(check.Action, "chmod o+x '"+sys+"'") {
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
	if !strings.Contains(check.Action, "chmod o+x "+shellQuote(hooksBin)) || !strings.Contains(check.Action, "chmod o+r "+shellQuote(hooksJSON)) {
		t.Fatalf("action = %q", check.Action)
	}
	if strings.Contains(check.Message, "beacon-user") {
		t.Fatalf("message = %q; the program's own mode belongs to cli_access", check.Message)
	}
}

// A directory every account can search but this one cannot leaves the answer unknown to this account,
// which says so rather than passing what it could not see. A directory closed to every account is
// reported as blocking whoever runs doctor (TestPerPersonAccessCheckNamesAClosedDirectory).
func TestPerPersonAccessCheckIsUnknownWhenThisAccountCannotSee(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root sees through every directory")
	}
	sys, _, _, _ := perPersonTree(t)
	// Others may search it; its owner, this account, may not.
	if err := os.Chmod(sys, 0o071); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(sys, 0o755) })
	check, ok := perPersonAccessCheck(false)
	if !ok || check.Status != diagnostics.StatusUnknown || check.Evidence != "permission_denied" || !strings.Contains(check.Action, "sudo") {
		t.Fatalf("check = %+v, %v; want unknown, asking for sudo", check, ok)
	}
}

// A managed hooks file this account cannot read names no binary, which is not a hooks file that names
// none: it is reported, never passed as nothing to check.
func TestPerPersonAccessCheckReportsAnUnreadableHooksFile(t *testing.T) {
	perPersonTree(t)
	codexManagedHookBinaries = func() (string, []string, error) {
		return "/etc/codex/hooks.json", nil, &fs.PathError{Op: "open", Path: "/etc/codex/hooks.json", Err: fs.ErrPermission}
	}
	if check, _ := perPersonAccessCheck(false); check.Status != diagnostics.StatusUnknown || check.Evidence != "permission_denied" {
		t.Fatalf("permission: %+v", check)
	}
	codexManagedHookBinaries = func() (string, []string, error) {
		return "/etc/codex/hooks.json", nil, errors.New("invalid character")
	}
	if check, _ := perPersonAccessCheck(false); check.Status != diagnostics.StatusUnknown || check.Evidence != "per_person_access_unreadable" {
		t.Fatalf("unparsable: %+v", check)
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
	if got, err := scheduledPerPersonProgram(); err != nil || got != program {
		t.Fatalf("open CLI: %q, %v; want the package's CLI", got, err)
	}
	if err := os.Chmod(program, 0o700); err != nil {
		t.Fatal(err)
	}
	if got, _ := scheduledPerPersonProgram(); got != helper {
		t.Fatalf("restricted CLI: %q; want its helper", got)
	}
	// Whether the helper is usable is cli_access's to say: an unusable one is still what runs.
	if err := os.Chmod(helper, 0o710); err != nil {
		t.Fatal(err)
	}
	if got, _ := scheduledPerPersonProgram(); got != helper {
		t.Fatalf("unusable helper: %q; want it checked all the same", got)
	}
	// A helper behind a directory closed to other accounts is still the one the setup runs, whether or
	// not the account running doctor can see it: the check names the directory.
	perPersonProgram = scheduledPerPersonProgram
	codexManagedHookBinaries = func() (string, []string, error) { return "", nil, nil }
	helperDir := filepath.Dir(helper)
	if err := os.Chmod(helperDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if check, _ := perPersonAccessCheck(false); check.Evidence != "per_person_access_blocked" || !strings.Contains(check.Message, helperDir+" is mode 0700") {
		t.Fatalf("closed helper directory: %+v", check)
	}
	if err := os.Chmod(helperDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// Only a helper known not to exist sends the check back to the CLI.
	if err := os.Remove(helper); err != nil {
		t.Fatal(err)
	}
	if got, _ := scheduledPerPersonProgram(); got != program {
		t.Fatalf("no helper: %q; want the CLI", got)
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
