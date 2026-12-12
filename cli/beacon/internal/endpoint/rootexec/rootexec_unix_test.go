//go:build !windows

package rootexec

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestSystemProgramsPass(t *testing.T) {
	for _, program := range []string{"/bin/sh", "/usr/bin/env"} {
		if _, err := os.Stat(program); err != nil {
			continue
		}
		if err := Check(program); err != nil {
			t.Errorf("Check(%s) = %v, want nil", program, err)
		}
	}
	// A path that does not exist yet is checked as far as it does: /usr/bin is root's.
	if err := Check("/usr/bin/beacon-test-not-installed/beacon"); err != nil {
		t.Errorf("missing program under /usr/bin: %v", err)
	}
}

// writeProgram writes an executable in a fresh directory, root's when the test runs as root.
func writeProgram(t *testing.T) (dir, program string) {
	t.Helper()
	dir = t.TempDir()
	program = filepath.Join(dir, "beacon")
	if err := os.WriteFile(program, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return dir, program
}

func wantUnsafe(t *testing.T, program, wantPath string) {
	t.Helper()
	err := Check(program)
	var unsafe *UnsafeError
	if !errors.As(err, &unsafe) {
		t.Fatalf("Check(%s) = %v, want an *UnsafeError", program, err)
	}
	if wantPath != "" && unsafe.Path != wantPath {
		t.Fatalf("Check(%s) blamed %s (%s), want %s", program, unsafe.Path, unsafe.Reason, wantPath)
	}
}

// The Homebrew case: a binary owned by an ordinary account.
func TestProgramOwnedByAnotherAccountIsRefused(t *testing.T) {
	_, program := writeProgram(t)
	if os.Geteuid() == 0 {
		if err := os.Chown(program, 4242, 4242); err != nil {
			t.Fatal(err)
		}
	}
	// Run as an ordinary account the temp directory is that account's, which is refused too.
	wantUnsafe(t, program, "")
}

func requireRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root to make files owned by root and by another account")
	}
}

func TestRootOwnedProgramInRootOwnedDirectoryPasses(t *testing.T) {
	requireRoot(t)
	_, program := writeProgram(t)
	if err := Check(program); err != nil {
		t.Fatalf("Check(%s) = %v", program, err)
	}
}

func TestDirectoryAnotherAccountControlsIsRefused(t *testing.T) {
	requireRoot(t)
	dir, program := writeProgram(t)
	if err := os.Chown(dir, 4242, 0); err != nil {
		t.Fatal(err)
	}
	wantUnsafe(t, program, dir)
}

func TestWritableDirectoryIsRefused(t *testing.T) {
	requireRoot(t)
	dir, program := writeProgram(t)
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	wantUnsafe(t, program, dir)

	// The sticky bit is what makes /tmp safe: only an entry's owner can replace it.
	if err := os.Chmod(dir, 0o777|os.ModeSticky); err != nil {
		t.Fatal(err)
	}
	if err := Check(program); err != nil {
		t.Fatalf("sticky directory: %v", err)
	}

	if err := os.Chmod(dir, 0o775); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(dir, 0, 4242); err != nil {
		t.Fatal(err)
	}
	wantUnsafe(t, program, dir)
}

func TestWritableProgramIsRefused(t *testing.T) {
	requireRoot(t)
	_, program := writeProgram(t)
	if err := os.Chmod(program, 0o757); err != nil {
		t.Fatal(err)
	}
	wantUnsafe(t, program, program)
}

// The link /opt/homebrew/bin/beacon -> ../Cellar/beacon/x/bin/beacon: the link is checked where
// it lives and its target is walked from the start.
func TestLinkToAProgramAnotherAccountOwnsIsRefused(t *testing.T) {
	requireRoot(t)
	_, target := writeProgram(t)
	if err := os.Chown(target, 4242, 4242); err != nil {
		t.Fatal(err)
	}
	linkDir := t.TempDir()
	link := filepath.Join(linkDir, "beacon")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	wantUnsafe(t, link, target)

	// And a relative link inside a directory another account controls.
	userDir := filepath.Join(t.TempDir(), "user")
	if err := os.Mkdir(userDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(userDir, 4242, 4242); err != nil {
		t.Fatal(err)
	}
	_, safe := writeProgram(t)
	relLink := filepath.Join(userDir, "beacon")
	if err := os.Symlink(safe, relLink); err != nil {
		t.Fatal(err)
	}
	wantUnsafe(t, relLink, userDir)
}

// In a sticky directory every account can create an entry and replace its own, so what lies there
// must already exist and be root's: a missing tail could be anyone's, and so could a link.
func TestStickyDirectoryTrustsOnlyRootsEntries(t *testing.T) {
	requireRoot(t)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o777|os.ModeSticky); err != nil {
		t.Fatal(err)
	}
	wantUnsafe(t, filepath.Join(dir, "missing", "beacon"), dir)

	_, safe := writeProgram(t)
	link := filepath.Join(dir, "beacon")
	if err := os.Symlink(safe, link); err != nil {
		t.Fatal(err)
	}
	if err := Check(link); err != nil {
		t.Fatalf("root's link in a sticky directory: %v", err)
	}
	if err := os.Lchown(link, 4242, 4242); err != nil {
		t.Fatal(err)
	}
	wantUnsafe(t, link, link)
}
