package userfile

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The calls below complete the set the hook installers need besides reading and writing: looking
// a file up, listing a directory, the atomic replace (a temporary file renamed over the original)
// and the lock file beside a config. Each is the plain os call for an unprivileged process and for
// a path no other account controls, and goes through the same os.Root on the anchor otherwise.

// Stat describes path, following links that stay inside the home.
func Stat(path string) (fs.FileInfo, error) {
	c, err := confine(path, true)
	if err != nil {
		return nil, err
	}
	if c == nil {
		return os.Stat(path)
	}
	defer c.close()
	return c.root.Stat(c.rel)
}

// Lstat describes path itself; a link is described, not followed.
func Lstat(path string) (fs.FileInfo, error) {
	c, err := confine(path, false)
	if err != nil {
		return nil, err
	}
	if c == nil {
		return os.Lstat(path)
	}
	defer c.close()
	return c.root.Lstat(c.rel)
}

// ReadDir lists the directory path, sorted by name as os.ReadDir sorts it.
func ReadDir(path string) ([]fs.DirEntry, error) {
	c, err := confine(path, true)
	if err != nil {
		return nil, err
	}
	if c == nil {
		return os.ReadDir(path)
	}
	defer c.close()
	dir, err := c.root.Open(c.rel)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	entries, err := dir.ReadDir(-1)
	slices.SortFunc(entries, func(a, b fs.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	return entries, err
}

// Rename renames oldpath to newpath. A privileged rename stays inside one home: both paths must be
// confined to the same directory, or neither confined at all.
func Rename(oldpath, newpath string) error {
	from, err := confine(oldpath, false)
	if err != nil {
		return err
	}
	if from != nil {
		defer from.close()
	}
	to, err := confine(newpath, false)
	if err != nil {
		return err
	}
	if to != nil {
		defer to.close()
	}
	switch {
	case from == nil && to == nil:
		return os.Rename(oldpath, newpath)
	case from == nil || to == nil || !os.SameFile(from.anchor, to.anchor):
		return fmt.Errorf("refusing to rename %s to %s with elevated rights: %w", oldpath, newpath, ErrOutsideHome)
	}
	return from.root.Rename(from.rel, to.rel)
}

// Chmod changes the mode of path. A privileged change is made on the opened file after the checks
// every privileged open makes, so a planted hard link to another account's file is refused rather
// than re-permissioned.
func Chmod(path string, mode fs.FileMode) error {
	c, err := confine(path, true)
	if err != nil {
		return err
	}
	if c == nil {
		return os.Chmod(path, mode)
	}
	defer c.close()
	f, err := c.root.OpenFile(c.rel, os.O_RDONLY|extraOpenFlags, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := c.check(f); err != nil {
		return err
	}
	return f.Chmod(mode)
}

// OpenFile opens path as os.OpenFile does. A privileged open refuses what is not a regular file,
// and on POSIX a file another account owns or one with another hard link.
func OpenFile(path string, flag int, perm fs.FileMode) (*os.File, error) {
	c, err := confine(path, true)
	if err != nil {
		return nil, err
	}
	if c == nil {
		return os.OpenFile(path, flag, perm)
	}
	defer c.close()
	existed := c.exists(c.rel)
	f, err := c.root.OpenFile(c.rel, flag|extraOpenFlags, perm)
	if err != nil {
		return nil, err
	}
	if err := c.check(f); err != nil {
		_ = f.Close()
		return nil, err
	}
	if !existed && flag&os.O_CREATE != 0 {
		if err := c.handOver(f); err != nil {
			_ = f.Close()
			_ = c.root.Remove(c.rel)
			return nil, err
		}
	}
	return f, nil
}

// CreateTemp creates a new file in dir, as os.CreateTemp does: pattern's last "*" is replaced by a
// random string. The file's Name is a path the other calls here accept.
func CreateTemp(dir, pattern string) (*os.File, error) {
	c, err := confine(filepath.Join(dir, "x"), false)
	if err != nil {
		return nil, err
	}
	if c == nil {
		return os.CreateTemp(dir, pattern)
	}
	defer c.close()
	if strings.ContainsRune(pattern, filepath.Separator) {
		return nil, &fs.PathError{Op: "createtemp", Path: pattern, Err: errors.New("pattern contains path separator")}
	}
	prefix, suffix := pattern, ""
	if i := strings.LastIndex(pattern, "*"); i >= 0 {
		prefix, suffix = pattern[:i], pattern[i+1:]
	}
	relDir := filepath.Dir(c.rel)
	for try := 0; try < 10000; try++ {
		name := prefix + strconv.FormatInt(time.Now().UnixNano()+int64(try), 36) + suffix
		f, err := c.root.OpenFile(filepath.Join(relDir, name), os.O_RDWR|os.O_CREATE|os.O_EXCL|extraOpenFlags, 0o600)
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if err := c.handOver(f); err != nil {
			_ = f.Close()
			_ = c.root.Remove(filepath.Join(relDir, name))
			return nil, err
		}
		_ = f.Close()
		// Reopened by its full path so Name() is one the caller can rename and remove.
		return OpenFile(filepath.Join(dir, name), os.O_RDWR, 0)
	}
	return nil, &fs.PathError{Op: "createtemp", Path: filepath.Join(dir, pattern), Err: fs.ErrExist}
}
