// Package rootexec decides whether root may run a program: whether a program a system-mode job,
// service or probe would run as root can be replaced by an account other than root.
//
// `sudo beacon endpoint install --system` runs whichever beacon is first on the caller's PATH, and
// the system jobs, the collector and the forwarders would run that binary, or one beside it, as
// root for as long as they are installed. A Homebrew beacon under /opt/homebrew is owned by the
// person who installed Homebrew, so any process of theirs could replace it and run as root at the
// next scheduled run. Check refuses such a program; the packages install under /opt/beacon/bin and
// /usr/bin, which are root's.
package rootexec

import (
	"fmt"
	"path/filepath"
	"strings"
)

// maxLinks bounds the symbolic links followed while checking one path, as the kernel does.
const maxLinks = 40

// UnsafeError says why root must not run a program.
type UnsafeError struct {
	Program string
	// Path is the file or directory that another account controls.
	Path   string
	Reason string
}

func (e *UnsafeError) Error() string {
	return fmt.Sprintf("%s would run as root, but %s %s, so another account could replace it; "+
		"use a beacon installed by the Beacon package (/opt/beacon/bin) or a program root owns in a directory only root can write",
		e.Program, e.Path, e.Reason)
}

// Check returns an *UnsafeError when program, or any directory on the way to it, symbolic links
// followed, is owned by an account other than root or writable by one: by its group other than
// root's group, or by everyone. A world-writable directory with the sticky bit, such as /tmp, is
// allowed when root owns it, since only an entry's owner can replace the entry, but then the entry
// on the way must exist and be root's, a symbolic link included. A path that does not exist yet is
// checked as far as it exists: whoever could create the rest would need to write the deepest
// directory that does, so that directory must not be one every account can write. On Windows it always returns nil: system services there run
// what the MSI installed under Program Files, which only administrators can write.
//
// A bare name with no directory is not checked: the service manager looks it up on its own PATH,
// not the caller's.
func Check(program string) error {
	if !strings.ContainsRune(program, filepath.Separator) {
		return nil
	}
	return check(program)
}

// absClean makes program absolute and clean.
func absClean(program string) (string, error) {
	abs, err := filepath.Abs(program)
	if err != nil {
		return "", err
	}
	return filepath.Clean(abs), nil
}
