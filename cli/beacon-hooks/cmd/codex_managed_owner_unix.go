//go:build !windows

package cmd

import (
	"os"
	"syscall"
)

// fileOwnedByAdministrators reports whether root owns path.
func fileOwnedByAdministrators(path string) bool {
	info, err := os.Stat(path)
	if err != nil {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid == 0
}
