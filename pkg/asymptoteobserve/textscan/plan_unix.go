//go:build unix

package textscan

import (
	"errors"
	"os"
	"syscall"
)

// openPlan opens a plan without following a link in the last component and without blocking on
// a FIFO someone left in its place.
func openPlan(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, syscall.ELOOP) {
		return nil, &os.PathError{Op: "open", Path: path, Err: errors.New("a symbolic link, which a plan may not be")}
	}
	return f, err
}

// trustedPlanFile accepts, for the account with user id uid, a plan owned by root or by that
// account (root only accepts its own), with no write bit for group or others.
func trustedPlanFile(info os.FileInfo, uid int) error {
	if info.Mode().Perm()&0o022 != 0 {
		return errors.New("writable by group or others")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("owner unknown")
	}
	if stat.Uid != 0 && int(stat.Uid) != uid {
		return errors.New("owned by another account")
	}
	return nil
}
