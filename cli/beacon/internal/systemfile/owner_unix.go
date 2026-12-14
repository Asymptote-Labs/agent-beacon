//go:build !windows

package systemfile

import (
	"os"
	"syscall"
)

// Owner is the owner and group of an existing file.
func Owner(info os.FileInfo) *OwnerIDs {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	return &OwnerIDs{UID: int(st.Uid), GID: int(st.Gid)}
}
