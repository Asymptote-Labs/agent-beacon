package cliaccess

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
)

// testPaths is a program and a helper path in a directory of the test's own, with the root
// ownership check passing, since tests run as an ordinary account.
func testPaths(t *testing.T) Paths {
	t.Helper()
	testenv.RequirePOSIXFileModes(t)
	dir := t.TempDir()
	p := Paths{Program: filepath.Join(dir, "bin", "beacon"), Helper: filepath.Join(dir, "endpoint", "helper", "beacon-user")}
	writeProgram(t, p.Program, "beacon v1")
	t.Cleanup(ReplaceDefaultPathsForTests(p, true))
	t.Cleanup(ReplaceRootCheckForTests(func(string) error { return nil }))
	return p
}

func writeProgram(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o755); err != nil {
		t.Fatal(err)
	}
}

func mode(t *testing.T, path string) os.FileMode {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info.Mode().Perm()
}

func content(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestHelperRunsOnlyThePerPersonSteps(t *testing.T) {
	for path, want := range map[string]bool{
		"endpoint user-config apply-auto":     true,
		"endpoint user-config apply-native":   true,
		"endpoint hooks install":              true,
		"endpoint hooks uninstall":            true,
		"endpoint inventory resolve-packages": true,
		"endpoint  hooks   install":           true,
		"endpoint status":                     false,
		"endpoint uninstall":                  false,
		"share":                               false,
		"endpoint hooks":                      false,
		"":                                    false,
	} {
		if got := HelperAllows(path); got != want {
			t.Errorf("HelperAllows(%q) = %v, want %v", path, got, want)
		}
	}
}

// Restrict writes the helper as a copy of the CLI, runnable by everyone and readable by none, then
// makes the CLI root's alone; it rewrites the helper when the CLI changes, and does nothing when
// both are as they should be. Share puts the CLI back as the package installs it and removes the
// helper and its directory.
func TestRestrictAndShare(t *testing.T) {
	p := testPaths(t)

	changed, err := Restrict(p)
	if err != nil || !changed {
		t.Fatalf("Restrict = %v, %v", changed, err)
	}
	if content(t, p.Helper) != "beacon v1" || mode(t, p.Helper) != 0o711 || mode(t, p.Program) != 0o700 {
		t.Fatalf("after Restrict: helper %q mode %o, program mode %o", content(t, p.Helper), mode(t, p.Helper), mode(t, p.Program))
	}
	if changed, err := Restrict(p); err != nil || changed {
		t.Fatalf("Restrict again = %v, %v; want no change", changed, err)
	}

	// A package upgrade unpacks a new CLI, runnable by everyone, before its postinstall runs.
	writeProgram(t, p.Program, "beacon v2")
	if changed, err := Restrict(p); err != nil || !changed {
		t.Fatalf("Restrict after an upgrade = %v, %v", changed, err)
	}
	if content(t, p.Helper) != "beacon v2" || mode(t, p.Program) != 0o700 {
		t.Fatalf("after the upgrade: helper %q, program mode %o", content(t, p.Helper), mode(t, p.Program))
	}

	if changed, err := Share(p); err != nil || !changed {
		t.Fatalf("Share = %v, %v", changed, err)
	}
	if mode(t, p.Program) != 0o755 {
		t.Fatalf("program mode %o after Share, want 0755", mode(t, p.Program))
	}
	if _, err := os.Stat(filepath.Dir(p.Helper)); !os.IsNotExist(err) {
		t.Fatalf("helper directory left after Share: %v", err)
	}
	if changed, err := Share(p); err != nil || changed {
		t.Fatalf("Share again = %v, %v; want no change", changed, err)
	}
}

// Without a helper Beacon never restricted the CLI: a mode an administrator set some other way
// (a configuration-management chmod 700) is theirs, and Share leaves it.
func TestShareLeavesAModeBeaconDidNotSet(t *testing.T) {
	p := testPaths(t)
	if err := os.Chmod(p.Program, 0o700); err != nil {
		t.Fatal(err)
	}
	if changed, err := Share(p); err != nil || changed || mode(t, p.Program) != 0o700 {
		t.Fatalf("Share = %v, %v, program mode %o; want nothing changed", changed, err, mode(t, p.Program))
	}
}

// A CLI another account could replace must not be copied into a helper every person runs, nor be
// restricted: Restrict refuses and changes nothing.
func TestRestrictRefusesACLIOthersControl(t *testing.T) {
	p := testPaths(t)
	t.Cleanup(ReplaceRootCheckForTests(func(path string) error {
		if path == p.Program {
			return errors.New("owned by uid 501")
		}
		return nil
	}))
	if _, err := Restrict(p); err == nil {
		t.Fatal("Restrict accepted a CLI another account controls")
	}
	if _, err := os.Stat(p.Helper); !os.IsNotExist(err) || mode(t, p.Program) != 0o755 {
		t.Fatalf("Restrict changed something: helper %v, program mode %o", err, mode(t, p.Program))
	}
}

// The steps run as each person use the CLI itself while every account may run it, as after a
// package upgrade unpacks it, and the helper once it is restricted, provided the helper is there,
// runnable by everyone and root's alone.
func TestPerPersonProgram(t *testing.T) {
	p := testPaths(t)
	previous := executable
	t.Cleanup(func() { executable = previous })
	executable = func() (string, error) { return p.Program, nil }

	if got, err := PerPersonProgram(); err != nil || got != p.Program {
		t.Fatalf("open CLI: PerPersonProgram = %q, %v; want the CLI", got, err)
	}
	if _, err := Restrict(p); err != nil {
		t.Fatal(err)
	}
	if got, _ := PerPersonProgram(); got != p.Helper {
		t.Fatalf("restricted CLI: PerPersonProgram = %q, want the helper", got)
	}
	t.Cleanup(ReplaceRootCheckForTests(func(path string) error {
		if path == p.Helper {
			return errors.New("directory writable by staff")
		}
		return nil
	}))
	if got, _ := PerPersonProgram(); got != p.Program {
		t.Fatalf("helper others control: PerPersonProgram = %q, want the CLI, never that helper", got)
	}
}

// The helper is recognized by the file it is: a hard link to it, which an account could make where
// it can write, is still the helper; a different file at another path is not.
func TestIsHelperFollowsTheFileNotThePath(t *testing.T) {
	p := testPaths(t)
	if _, err := Restrict(p); err != nil {
		t.Fatal(err)
	}
	previous := executable
	t.Cleanup(func() { executable = previous })

	executable = func() (string, error) { return p.Helper, nil }
	if !IsHelper() {
		t.Fatal("the helper itself is not the helper")
	}
	link := filepath.Join(t.TempDir(), "renamed")
	if err := os.Link(p.Helper, link); err != nil {
		t.Skipf("hard links unavailable: %v", err)
	}
	executable = func() (string, error) { return link, nil }
	if !IsHelper() {
		t.Fatal("a hard link to the helper escaped the helper's command limit")
	}
	executable = func() (string, error) { return p.Program, nil }
	if IsHelper() {
		t.Fatal("the CLI was taken for the helper")
	}

	// An upgrade renames a new helper over the old one; the hard link keeps the old file, which is
	// still a helper: root's, mode 0711. The CLI made 0711 by an administrator is not.
	previousOwner := ownedByRoot
	t.Cleanup(func() { ownedByRoot = previousOwner })
	ownedByRoot = func(os.FileInfo) bool { return true }
	writeProgram(t, p.Program, "beacon v2")
	if _, err := Restrict(p); err != nil {
		t.Fatal(err)
	}
	executable = func() (string, error) { return link, nil }
	if helper, _ := os.Stat(p.Helper); func() bool { kept, _ := os.Stat(link); return os.SameFile(helper, kept) }() {
		t.Fatal("the upgrade did not replace the helper's file; the test would prove nothing")
	}
	if !IsHelper() {
		t.Fatal("a hard link kept from before an upgrade escaped the helper's command limit")
	}
	if err := os.Chmod(p.Program, 0o711); err != nil {
		t.Fatal(err)
	}
	executable = func() (string, error) { return p.Program, nil }
	if IsHelper() {
		t.Fatal("a CLI made 0711 was taken for the helper")
	}
	ownedByRoot = func(os.FileInfo) bool { return false }
	executable = func() (string, error) { return link, nil }
	if IsHelper() {
		t.Fatal("a 0711 file root does not own was taken for the helper")
	}
}

// A helper this account cannot look at is reported as such, not as missing: run by an ordinary
// account behind a directory it cannot enter, Inspect says it could not see.
func TestInspectDoesNotCallWhatItCannotSeeMissing(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root sees through every directory")
	}
	p := testPaths(t)
	if _, err := Restrict(p); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(filepath.Dir(p.Helper))
	if err := os.Chmod(dir, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })
	st := Inspect(p, true)
	if st.HelperPresent || len(st.Unreadable) != 1 || !strings.Contains(st.Unreadable[0], p.Helper) {
		t.Fatalf("status = %+v; want the helper named as unreadable", st)
	}
}

func TestInspect(t *testing.T) {
	p := testPaths(t)
	if st := Inspect(p, true); !st.ProgramPresent || !st.ProgramOpen || st.HelperPresent || st.ProgramMode != "0755" {
		t.Fatalf("before Restrict: %+v", st)
	}
	if _, err := Restrict(p); err != nil {
		t.Fatal(err)
	}
	st := Inspect(p, true)
	if st.ProgramOpen || !st.HelperPresent || !st.HelperUsable || st.HelperMode != "0711" || st.HelperCurrent == nil || !*st.HelperCurrent {
		t.Fatalf("after Restrict: %+v", st)
	}
	// A recursive chmod that takes every account's access away leaves the helper there but unusable,
	// and a repair (Restrict) opens it and its directory again.
	if err := os.Chmod(p.Helper, 0o710); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Dir(p.Helper), 0o750); err != nil {
		t.Fatal(err)
	}
	if st := Inspect(p, false); !st.HelperPresent || st.HelperUsable {
		t.Fatalf("closed helper: %+v, want present but not usable", st)
	}
	if _, err := Restrict(p); err != nil {
		t.Fatal(err)
	}
	if mode(t, p.Helper) != 0o711 || mode(t, filepath.Dir(p.Helper)) != 0o755 || !Inspect(p, false).HelperUsable {
		t.Fatalf("after repair: helper %o, directory %o", mode(t, p.Helper), mode(t, filepath.Dir(p.Helper)))
	}
	writeProgram(t, p.Program, "beacon v2")
	if st := Inspect(p, true); st.HelperCurrent == nil || *st.HelperCurrent {
		t.Fatalf("after the CLI changed: %+v, want the helper stale", st)
	}
	if st := Inspect(p, false); st.HelperCurrent != nil {
		t.Fatalf("Inspect without compare read the files: %+v", st)
	}
}
