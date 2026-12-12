//go:build unix

package ca

import (
	"fmt"
	"os"
	"syscall"
)

// makePrivateDir creates dir, and any missing parent, for this account alone.
func makePrivateDir(dir string) error { return os.MkdirAll(dir, 0o700) }

// setOwner leaves a file the account that wrote it.
func setOwner(string) error { return nil }

// checkPrivate refuses a path that is a link, is not a directory (dir) or regular file, is owned by
// another account, or, when private, has any permission bit for the group or others.
func checkPrivate(path string, dir, private bool) error {
	st, err := os.Lstat(path)
	if err != nil {
		return err
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	switch {
	case dir && !st.IsDir(), !dir && !st.Mode().IsRegular():
		return notPlain(path, dir)
	case !ok || int(sys.Uid) != os.Geteuid():
		return fmt.Errorf("ca: %s is owned by another account", path)
	case private && st.Mode().Perm()&0o077 != 0:
		return fmt.Errorf("ca: %s is accessible to other accounts (mode %v)", path, st.Mode().Perm())
	}
	return nil
}
