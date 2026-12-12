//go:build !windows

package rootexec

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

func check(program string) error {
	path, err := absClean(program)
	if err != nil {
		return err
	}
	links := 0
	// rest holds the components still to walk; dir is the real directory reached so far.
	dir := "/"
	root, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("checking %s: %w", dir, err)
	}
	if err := checkInfo(program, dir, root); err != nil {
		return err
	}
	// shared says dir is writable by every account (a root-owned sticky directory such as /tmp):
	// only an entry's owner can replace it there, so the next entry must exist and be root's.
	shared := worldWritable(root)
	rest := splitPath(path)
	for len(rest) > 0 {
		next := filepath.Join(dir, rest[0])
		info, err := os.Lstat(next)
		if errors.Is(err, fs.ErrNotExist) {
			if shared {
				return &UnsafeError{Program: program, Path: dir, Reason: "is writable by every account and does not hold " + rest[0]}
			}
			// dir, already checked and writable only by root, is the deepest directory that exists.
			return nil
		}
		if err != nil {
			return fmt.Errorf("checking %s: %w", next, err)
		}
		if info.Mode()&fs.ModeSymlink != 0 {
			// A link's owner can replace it in a sticky directory; anywhere else only whoever can
			// write the directory can, and that is root.
			if shared {
				if err := checkOwner(program, next, info); err != nil {
					return err
				}
			}
			links++
			if links > maxLinks {
				return fmt.Errorf("checking %s: too many symbolic links", program)
			}
			target, err := os.Readlink(next)
			if err != nil {
				return fmt.Errorf("checking %s: %w", next, err)
			}
			// The link is root's choice; what it names is walked from the start.
			if !filepath.IsAbs(target) {
				target = filepath.Join(dir, target)
			}
			rest = append(splitPath(filepath.Clean(target)), rest[1:]...)
			dir = "/"
			shared = worldWritable(root)
			continue
		}
		if err := checkInfo(program, next, info); err != nil {
			return err
		}
		dir = next
		shared = worldWritable(info)
		rest = rest[1:]
	}
	return nil
}

func splitPath(path string) []string {
	var parts []string
	for _, part := range strings.Split(path, "/") {
		if part != "" && part != "." {
			parts = append(parts, part)
		}
	}
	return parts
}

// worldWritable says every account can write a directory checkInfo accepted: one with the sticky bit.
func worldWritable(info fs.FileInfo) bool {
	return info.IsDir() && info.Mode().Perm()&0o002 != 0
}

// checkOwner refuses an entry root does not own.
func checkOwner(program, path string, info fs.FileInfo) error {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return &UnsafeError{Program: program, Path: path, Reason: "has no owner Beacon can read"}
	}
	if st.Uid != 0 {
		return &UnsafeError{Program: program, Path: path, Reason: fmt.Sprintf("is owned by uid %d", st.Uid)}
	}
	return nil
}

func checkInfo(program, path string, info fs.FileInfo) error {
	if err := checkOwner(program, path, info); err != nil {
		return err
	}
	st := info.Sys().(*syscall.Stat_t)
	mode := info.Mode()
	if mode.Perm()&0o020 != 0 && st.Gid != 0 {
		return &UnsafeError{Program: program, Path: path, Reason: fmt.Sprintf("is writable by group %d", st.Gid)}
	}
	if mode.Perm()&0o002 != 0 && !(info.IsDir() && mode&fs.ModeSticky != 0) {
		return &UnsafeError{Program: program, Path: path, Reason: "is writable by every account"}
	}
	return nil
}
