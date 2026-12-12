//go:build !windows

package vectorcheckpoint

import (
	"fmt"
	"os"
	"syscall"
)

// DevInode is how Vector's device_and_inode fingerprint names the file at path: its device and
// inode numbers, widened to 64 bits as Rust widens them.
func DevInode(path string) ([2]uint64, error) {
	info, err := os.Stat(path)
	if err != nil {
		return [2]uint64{}, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return [2]uint64{}, fmt.Errorf("%s: no device and inode numbers", path)
	}
	return [2]uint64{uint64(st.Dev), uint64(st.Ino)}, nil
}
