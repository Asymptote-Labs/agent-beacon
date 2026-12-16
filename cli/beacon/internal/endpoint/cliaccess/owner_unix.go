//go:build !windows

package cliaccess

import (
	"io/fs"
	"syscall"
)

func fileOwnedByRoot(info fs.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid == 0
}
