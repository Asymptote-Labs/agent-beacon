//go:build unix

package ca

import (
	"io/fs"
	"os"
	"syscall"
)

// posixModes says permission bits mean who else can read a file.
const posixModes = true

func ownedByMe(st fs.FileInfo) bool {
	sys, ok := st.Sys().(*syscall.Stat_t)
	return ok && int(sys.Uid) == os.Geteuid()
}
