//go:build unix

package logging

import (
	"os"
	"syscall"
)

// excludeOpenFlags opens .git/info/exclude without following a link at its name or waiting on a
// FIFO there.
const excludeOpenFlags = syscall.O_NOFOLLOW | syscall.O_NONBLOCK

// singleLink reports whether fi names a file with no other hard link, so a write to it cannot
// land in a file somewhere else.
func singleLink(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && st.Nlink == 1
}
