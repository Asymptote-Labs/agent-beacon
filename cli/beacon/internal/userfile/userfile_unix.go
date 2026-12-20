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

// noFollowFlag makes an open of a link fail rather than open what it names.
const noFollowFlag = syscall.O_NOFOLLOW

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
			if target.IsDir() && target.Mode().Perm()&0o022 != 0 {
				return next, true, nil // as below: /tmp on macOS is root's link to such a directory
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
		// A directory root owns that another account can write (/tmp, a group-writable
		// directory) is no more root's than a home: a name below it may already be, or may yet
		// become, another account's link, so the access is confined to it.
		if info.IsDir() && info.Mode().Perm()&0o022 != 0 {
			return next, true, nil
		}
		prefix = next
	}
	return "", false, nil
}

// anchorInfo is the directory anchor names as anchorFor accepted it: a directory, or a link root
// owns, which only root can point elsewhere. A link another account owns is refused: the anchor
// was a directory when anchorFor examined it, and its owner has since swapped it for a link that
// os.OpenRoot would follow wherever it points.
func anchorInfo(anchor string) (os.FileInfo, error) {
	info, err := os.Lstat(anchor)
	if err != nil {
		return nil, err
	}
	if info.Mode()&fs.ModeSymlink == 0 {
		return info, nil
	}
	if uid, ok := ownerOf(info); !ok || uid != 0 {
		return nil, fmt.Errorf("%s is a link another account owns", anchor)
	}
	return os.Stat(anchor)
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

func privileged() bool { return os.Geteuid() == 0 }

// handOverOwner is the account and group what root creates under anchor is given: the anchor's
// owner, when that is an account other than root. A directory root owns that others may write
// (/tmp) is no one's to be handed anything, and a process that is not root could not change an
// owner anyway.
func handOverOwner(anchor os.FileInfo) (int, int, bool) {
	if os.Geteuid() != 0 {
		return 0, 0, false
	}
	st, ok := anchor.Sys().(*syscall.Stat_t)
	if !ok || st.Uid == 0 {
		return 0, 0, false
	}
	return int(st.Uid), int(st.Gid), true
}
