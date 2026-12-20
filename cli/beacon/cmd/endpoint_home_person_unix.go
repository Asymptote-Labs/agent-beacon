//go:build !windows

package cmd

import (
	"os"
	"syscall"
)

// homeOwnerUID is the uid that owns a home directory.
func homeOwnerUID(info os.FileInfo) (uint32, bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return st.Uid, true
}
