//go:build !windows

package userfile

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// O_NONBLOCK keeps a FIFO planted where a file is expected from hanging the open; it changes
// nothing for a regular file.
const extraOpenFlags = syscall.O_NONBLOCK

// anchorFor walks path from the root down. Everything root owns is trusted, links included, since
// only root can change it. The first component another account owns is where that account's
// control starts: a directory becomes the anchor, and a link is refused, because its owner can
// point it anywhere. A path whose every existing component root owns is not confined.
func anchorFor(path string) (string, bool, error) {
	if os.Geteuid() != 0 {
		return "", false, nil
	}
	prefix := string(filepath.Separator)
	for _, part := range strings.Split(strings.TrimPrefix(path, prefix), string(filepath.Separator)) {
		if part == "" {
			continue
		}
		next := filepath.Join(prefix, part)
		info, err := os.Lstat(next)
		if errors.Is(err, fs.ErrNotExist) {
			return "", false, nil
		}
		if err != nil {
			return "", false, err
		}
		uid, ok := ownerOf(info)
		if !ok {
			return "", false, fmt.Errorf("cannot read the owner of %s", next)
		}
		if info.Mode()&fs.ModeSymlink != 0 {
			if uid != 0 {
				return "", false, fmt.Errorf("%s is a link another account owns", next)
			}
			// A link root made: what matters is whom the directory it leads to belongs to.
			target, err := os.Stat(next)
			if errors.Is(err, fs.ErrNotExist) {
				return "", false, nil
			}
			if err != nil {
				return "", false, err
			}
			if tuid, ok := ownerOf(target); ok && tuid != 0 {
				if !target.IsDir() {
					return prefix, true, nil
				}
				return next, true, nil
			}
			prefix = next
			continue
		}
		if uid != 0 {
			if !info.IsDir() {
				return prefix, true, nil
			}
			return next, true, nil
		}
		prefix = next
	}
	return "", false, nil
}

func ownerOf(info os.FileInfo) (uint32, bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return st.Uid, true
}

// checkOwner admits a file owned by the anchor's owner or by root (one an earlier privileged run
// created) that has no other hard link. A hard link is how a user makes a file in their own
// directory that is really a root-owned one elsewhere; neither a symlink check nor os.Root sees
// it.
func checkOwner(info, anchor os.FileInfo) error {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("cannot read the file's owner")
	}
	ast, ok := anchor.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("cannot read the owner of the directory it is in")
	}
	if st.Nlink > 1 {
		return errors.New("refusing a file with more than one hard link")
	}
	if st.Uid != ast.Uid && int(st.Uid) != os.Geteuid() {
		return errors.New("refusing a file owned by neither the directory's owner nor this account")
	}
	return nil
}
