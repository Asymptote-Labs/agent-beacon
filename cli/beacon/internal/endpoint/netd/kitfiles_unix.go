//go:build !windows

package netd

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// checkPrivate refuses a path that is a link, is not a plain directory (dir) or file, is owned by
// another account, or is writable by anyone else. A private path must also be closed to everyone
// else. These are the rules beacon-netd's CA directory follows (netproxy/ca).
func checkPrivate(path string, dir, private bool) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	kind := map[bool]string{true: "directory", false: "file"}[dir]
	if fi.Mode()&os.ModeSymlink != 0 || fi.IsDir() != dir || (!dir && !fi.Mode().IsRegular()) {
		return fmt.Errorf("%s is not a plain %s", path, kind)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("cannot read the owner of " + path)
	}
	if int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("%s is owned by uid %d, not this account", path, st.Uid)
	}
	if fi.Mode().Perm()&0o022 != 0 || (private && fi.Mode().Perm()&0o077 != 0) {
		return fmt.Errorf("%s is open to other accounts (%v)", path, fi.Mode().Perm())
	}
	return nil
}
