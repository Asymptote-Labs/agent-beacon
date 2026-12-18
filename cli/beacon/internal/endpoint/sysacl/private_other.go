//go:build !windows

package sysacl

import (
	"fmt"
	"os"
	"syscall"
)

func readPrivateFile(path string, limit int64) ([]byte, error) {
	return readCheckedFile(path, limit, 0o077, "open to other accounts (mode %04o); make it readable by its owner only (chmod 600)")
}

func readTrustedFile(path string, limit int64) ([]byte, error) {
	return readCheckedFile(path, limit, 0o022, "writable by other accounts (mode %04o); make it writable by its owner only (chmod 600 or 644)")
}

func readCheckedFile(path string, limit int64, forbiddenBits os.FileMode, modeMessage string) ([]byte, error) {
	// O_NONBLOCK so a FIFO at the path cannot hold the install open.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	// The opened file is checked, not the path, so nothing can be swapped in between.
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Geteuid() {
		return nil, fmt.Errorf("%s is owned by uid %d; it must be owned by the account running this command (uid %d)", path, st.Uid, os.Geteuid())
	}
	if perm := info.Mode().Perm(); perm&forbiddenBits != 0 {
		return nil, fmt.Errorf("%s is "+modeMessage, path, perm)
	}
	return readLimited(f, path, limit)
}
