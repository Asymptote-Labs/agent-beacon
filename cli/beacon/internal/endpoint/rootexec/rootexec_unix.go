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
	if err := checkEntry(program, dir); err != nil {
		return err
	}
	rest := splitPath(path)
	for len(rest) > 0 {
		next := filepath.Join(dir, rest[0])
		info, err := os.Lstat(next)
		if errors.Is(err, fs.ErrNotExist) {
			// dir, already checked, is the deepest directory that exists.
			return nil
		}
		if err != nil {
			return fmt.Errorf("checking %s: %w", next, err)
		}
		if info.Mode()&fs.ModeSymlink != 0 {
			links++
			if links > maxLinks {
				return fmt.Errorf("checking %s: too many symbolic links", program)
			}
			target, err := os.Readlink(next)
			if err != nil {
				return fmt.Errorf("checking %s: %w", next, err)
			}
			// The link lives in dir, which only root can write, so the link itself is root's
			// choice; what it names is walked from the start.
			if !filepath.IsAbs(target) {
				target = filepath.Join(dir, target)
			}
			rest = append(splitPath(filepath.Clean(target)), rest[1:]...)
			dir = "/"
			continue
		}
		if err := checkInfo(program, next, info); err != nil {
			return err
		}
		dir = next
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

func checkEntry(program, path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("checking %s: %w", path, err)
	}
	return checkInfo(program, path, info)
}

func checkInfo(program, path string, info fs.FileInfo) error {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return &UnsafeError{Program: program, Path: path, Reason: "has no owner Beacon can read"}
	}
	if st.Uid != 0 {
		return &UnsafeError{Program: program, Path: path, Reason: fmt.Sprintf("is owned by uid %d", st.Uid)}
	}
	mode := info.Mode()
	if mode.Perm()&0o020 != 0 && st.Gid != 0 {
		return &UnsafeError{Program: program, Path: path, Reason: fmt.Sprintf("is writable by group %d", st.Gid)}
	}
	if mode.Perm()&0o002 != 0 && !(info.IsDir() && mode&fs.ModeSticky != 0) {
		return &UnsafeError{Program: program, Path: path, Reason: "is writable by every account"}
	}
	return nil
}
