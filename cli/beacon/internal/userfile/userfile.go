// Package userfile reads and writes files in a user's home directory on behalf of a process that
// may be more privileged than that user.
//
// The harness configuration writers (Claude Code, Codex, Gemini and VS Code settings, their
// backups, and the restore on uninstall) run in-process as root or SYSTEM on some paths: a system
// install or repair, the MSI's user-config custom action on Windows, an install rollback. The home
// directory they write into belongs to someone else, who can plant a symlink, a junction or a hard
// link where Beacon is about to read or write. Ordinary file calls follow them, so a root writer
// would copy a root-only file into the user's home or overwrite a system file with content the user
// chose.
//
// What a privileged process creates there (a new file, a backup, a directory a config lives in) is
// handed to the account that owns the directory it is confined to, on POSIX by fchown on the handle
// it was created through, so no name is looked up again and no link is followed: a root-owned
// ~/.codex left by an install that ran before the runtime did locked the runtime out of its own
// config (#1873). A file that already existed keeps its owner. On Windows the profile's inherited
// ACL already gives its owner full control, so nothing changes hands there.
//
// So a privileged process (root on POSIX, LocalSystem or an elevated token on Windows) works out,
// for every path, the directory another account controls that the path lies in: on POSIX the
// first directory down the path that root does not own (the user's home, say), on Windows the
// user profile the path is in. Every operation on such a path goes through an os.Root opened on
// that directory: no link (symlink, junction or other reparse point) may lead out of it, and on
// POSIX a file that is not a regular file, has another hard link, or belongs to neither that
// directory's owner nor root is refused before anything is read or written. A path no other
// account controls, and every path of an unprivileged process, takes the plain os call: a process
// writing its own account's files gains nothing by being stopped at a link that account made, and
// may follow a CODEX_HOME or CLAUDE_CONFIG_DIR it set outside its home.
package userfile

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Anchor reports the directory that accesses to path are confined to, and whether they are: false
// for an unprivileged process and for a path no other account controls. A variable so tests can
// take the confined path without being root.
var Anchor = anchorFor

// ReadFile reads path.
func ReadFile(path string) ([]byte, error) {
	return ReadFileLimit(path, -1)
}

// ErrTooLarge is ReadFileLimit's answer for a file longer than its limit.
var ErrTooLarge = errors.New("file is larger than the limit")

// ReadFileLimit reads path, refusing with ErrTooLarge a file longer than limit bytes (no limit when
// limit is negative). The bound is on what is read, not on a size taken beforehand, so a file
// replaced or grown after a caller's own check is still not read past it.
func ReadFileLimit(path string, limit int64) ([]byte, error) {
	c, err := confine(path, true)
	if err != nil {
		return nil, err
	}
	var f *os.File
	if c == nil {
		f, err = os.Open(path)
	} else {
		defer c.close()
		f, err = c.root.OpenFile(c.rel, os.O_RDONLY|extraOpenFlags, 0)
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if c != nil {
		if err := c.check(f); err != nil {
			return nil, err
		}
	}
	if limit < 0 {
		return io.ReadAll(f)
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, &fs.PathError{Op: "read", Path: path, Err: ErrTooLarge}
	}
	return data, nil
}

// WriteFile replaces the contents of path, creating it with perm if it does not exist.
func WriteFile(path string, data []byte, perm os.FileMode) error {
	c, err := confine(path, true)
	if err != nil {
		return err
	}
	if c == nil {
		return os.WriteFile(path, data, perm)
	}
	defer c.close()
	existed := c.exists(c.rel)
	// Not O_TRUNC: the file is checked before anything in it changes.
	f, err := c.root.OpenFile(c.rel, os.O_WRONLY|os.O_CREATE|extraOpenFlags, perm)
	if err != nil {
		return err
	}
	if err := c.check(f); err != nil {
		_ = f.Close()
		return err
	}
	if !existed {
		if err := c.handOver(f); err != nil {
			// Not left behind: an empty root-owned file is what the hand-over is there to prevent,
			// and the next write would find it existing and never hand it over.
			_ = f.Close()
			_ = c.root.Remove(c.rel)
			return err
		}
	}
	if err := f.Truncate(0); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// CreateExclusive creates path with data and perm, failing with an error matching fs.ErrExist when
// anything, a link included, is already there.
func CreateExclusive(path string, data []byte, perm os.FileMode) error {
	c, err := confine(path, false)
	if err != nil {
		return err
	}
	var f *os.File
	if c == nil {
		f, err = os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	} else {
		defer c.close()
		f, err = c.root.OpenFile(c.rel, os.O_WRONLY|os.O_CREATE|os.O_EXCL|extraOpenFlags, perm)
	}
	if err != nil {
		return err
	}
	if c != nil {
		if err := c.handOver(f); err != nil {
			_ = f.Close()
			_ = c.root.Remove(c.rel)
			return err
		}
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// MkdirAll creates the directory path and any parents it lacks.
func MkdirAll(path string, perm os.FileMode) error {
	c, err := confine(path, true)
	if err != nil {
		return err
	}
	if c == nil {
		return os.MkdirAll(path, perm)
	}
	defer c.close()
	missing := c.missingDirs(c.rel)
	if err := c.root.MkdirAll(c.rel, perm); err != nil {
		return err
	}
	for _, dir := range missing {
		if err := c.handOverDir(dir); err != nil {
			// Remove the directories this call created, deepest first, so none is left root's.
			for i := len(missing) - 1; i >= 0; i-- {
				_ = c.root.Remove(missing[i])
			}
			return err
		}
	}
	return nil
}

// Remove removes path. A link is removed itself, never what it points at.
func Remove(path string) error {
	c, err := confine(path, false)
	if err != nil {
		return err
	}
	if c == nil {
		return os.Remove(path)
	}
	defer c.close()
	return c.root.Remove(c.rel)
}

// CheckWritable verifies that path can be safely written by WriteFile without creating or
// modifying path. On privileged runs it confines the check inside the user's anchor (refusing
// symlinks that escape the anchor, non-regular files such as FIFOs or devices, hard links, and
// files owned by another account) and opens non-blocking so a planted FIFO cannot hang the caller.
func CheckWritable(path string) error {
	c, err := confine(path, true)
	if err != nil {
		return err
	}
	if c != nil {
		defer c.close()
		f, openErr := c.root.OpenFile(c.rel, os.O_WRONLY|extraOpenFlags, 0)
		if openErr == nil {
			checkErr := c.check(f)
			_ = f.Close()
			return checkErr
		}
		if !errors.Is(openErr, fs.ErrNotExist) {
			return openErr
		}
		// Reject a dangling symlink at the target name (including an absolute in-home link whose
		// target was rewritten by inside() before OpenFile saw ENOENT).
		if linfo, lerr := c.root.Lstat(c.rel); lerr == nil && linfo.Mode()&fs.ModeSymlink != 0 {
			return &fs.PathError{Op: "open", Path: path, Err: errors.New("dangling symlink")}
		}
		if nf, nfErr := confine(path, false); nfErr == nil && nf != nil {
			linfo, lerr := nf.root.Lstat(nf.rel)
			nf.close()
			if lerr == nil && linfo.Mode()&fs.ModeSymlink != 0 {
				return &fs.PathError{Op: "open", Path: path, Err: errors.New("dangling symlink")}
			}
		}
		dir := filepath.Dir(c.rel)
		if dir != "" && dir != "." {
			dirInfo, dirErr := c.root.Stat(dir)
			if dirErr != nil && !errors.Is(dirErr, fs.ErrNotExist) {
				return dirErr
			}
			if dirErr == nil && !dirInfo.IsDir() {
				return &fs.PathError{Op: "open", Path: path, Err: errors.New("parent is not a directory")}
			}
		}
		return nil
	}

	// Unprivileged process: verify non-blocking open for existing regular files, or parent dir
	// writability when the file does not exist yet.
	info, err := os.Stat(path)
	if err == nil {
		if !info.Mode().IsRegular() {
			return &fs.PathError{Op: "open", Path: path, Err: errors.New("not a regular file")}
		}
		f, openErr := os.OpenFile(path, os.O_WRONLY|extraOpenFlags, 0)
		if openErr != nil {
			return openErr
		}
		finfo, statErr := f.Stat()
		_ = f.Close()
		if statErr != nil {
			return statErr
		}
		if !finfo.Mode().IsRegular() {
			return &fs.PathError{Op: "open", Path: path, Err: errors.New("not a regular file")}
		}
		return nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if linfo, lerr := os.Lstat(path); lerr == nil && linfo.Mode()&fs.ModeSymlink != 0 {
		return &fs.PathError{Op: "open", Path: path, Err: errors.New("dangling symlink")}
	}
	dir := filepath.Dir(path)
	dirInfo, dirErr := os.Stat(dir)
	if dirErr != nil {
		if errors.Is(dirErr, fs.ErrNotExist) {
			return nil
		}
		return dirErr
	}
	if !dirInfo.IsDir() {
		return &fs.PathError{Op: "open", Path: path, Err: errors.New("parent is not a directory")}
	}
	if dirInfo.Mode().Perm()&0222 == 0 {
		return &fs.PathError{Op: "open", Path: path, Err: os.ErrPermission}
	}
	return nil
}

// ErrOutsideHome is returned, wrapped, for a privileged access to a path outside every directory
// it could be confined to.
var ErrOutsideHome = errors.New("path is outside the home directory")

type confined struct {
	root   *os.Root
	rel    string
	path   string
	anchor os.FileInfo
}

// confine opens the directory path's accesses are confined to, or returns nil when they are not.
// followLast is false for an operation on the final name itself (Remove, CreateExclusive), whose
// absolute in-home link is then left as written rather than replaced by its target.
func confine(path string, followLast bool) (*confined, error) {
	clean, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	anchor, ok, err := Anchor(clean)
	if err != nil {
		return nil, fmt.Errorf("refusing to access %s with elevated rights: %w", path, err)
	}
	if !ok {
		return nil, nil
	}
	anchor = filepath.Clean(anchor)
	rel, err := filepath.Rel(anchor, clean)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return nil, fmt.Errorf("refusing to access %s with elevated rights: %w %s", path, ErrOutsideHome, anchor)
	}
	// The directory examined, as the anchor is allowed to be (anchorInfo): a user-owned link
	// there is refused rather than followed, and a Windows profile that is a junction is the
	// folder it leads to.
	before, err := anchorInfo(anchor)
	if err != nil {
		return nil, fmt.Errorf("refusing to access %s with elevated rights: %w", path, err)
	}
	root, err := os.OpenRoot(anchor)
	if err != nil {
		return nil, err
	}
	info, err := root.Stat(".")
	if err != nil {
		_ = root.Close()
		return nil, err
	}
	// The directory opened must be the one examined: a directory the user owns whose parent they
	// can also write could have been swapped for a link in between.
	if !os.SameFile(before, info) {
		_ = root.Close()
		return nil, fmt.Errorf("refusing to access %s with elevated rights: %s changed while it was opened", path, anchor)
	}
	c := &confined{root: root, rel: rel, path: path, anchor: info}
	if c.rel, err = c.inside(anchor, rel, followLast); err != nil {
		_ = root.Close()
		return nil, fmt.Errorf("refusing to access %s with elevated rights: %w", path, err)
	}
	return c, nil
}

// maxLinks bounds the links inside follows, as the kernel bounds a lookup's.
const maxLinks = 40

// inside rewrites rel so os.Root can follow it: os.Root refuses every absolute link, even one
// whose target is in the anchor (a dotfiles setup's ~/.claude/settings.json ->
// /Users/me/dotfiles/claude.json), so each absolute link on the way is replaced by its target
// relative to the anchor. A link whose target is outside the anchor is left for os.Root to
// refuse. Nothing here widens what os.Root allows: the rewritten path is still opened through it,
// so a link changed after it was read can no more leave the anchor than before. Without
// followLast, the final component is never rewritten: removing or exclusively creating a link
// must act on the link, not on the file it names.
func (c *confined) inside(anchor, rel string, followLast bool) (string, error) {
	anchors := []string{anchor}
	if resolved, err := filepath.EvalSymlinks(anchor); err == nil && resolved != anchor {
		anchors = append(anchors, resolved)
	}
	parts := strings.Split(rel, string(filepath.Separator))
	for hops, i := 0, 0; i < len(parts); i++ {
		if !followLast && i == len(parts)-1 {
			break
		}
		prefix := filepath.Join(parts[:i+1]...)
		info, err := c.root.Lstat(prefix)
		if err != nil || info.Mode()&fs.ModeSymlink == 0 {
			if err != nil && !errors.Is(err, fs.ErrNotExist) {
				return "", err
			}
			if err != nil {
				break // the rest does not exist yet: nothing more to follow
			}
			continue
		}
		target, err := c.root.Readlink(prefix)
		if err != nil || !filepath.IsAbs(target) {
			continue // a relative link os.Root follows itself, or one it will refuse
		}
		if hops++; hops > maxLinks {
			return "", fmt.Errorf("too many links in %s", c.path)
		}
		var into string
		ok := false
		for _, a := range anchors {
			if r, err := filepath.Rel(a, filepath.Clean(target)); err == nil && r != ".." && !strings.HasPrefix(r, ".."+string(filepath.Separator)) && !filepath.IsAbs(r) {
				into, ok = r, true
				break
			}
		}
		if !ok {
			continue // leads out of the anchor: os.Root refuses it
		}
		rest := append(strings.Split(into, string(filepath.Separator)), parts[i+1:]...)
		if into == "." {
			rest = parts[i+1:]
		}
		parts, i = rest, -1
	}
	if len(parts) == 0 {
		return ".", nil
	}
	return filepath.Join(parts...), nil
}

func (c *confined) close() { _ = c.root.Close() }

// check refuses an opened file that a privileged writer must not touch.
func (c *confined) check(f *os.File) error {
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return &fs.PathError{Op: "open", Path: c.path, Err: errors.New("refusing a file that is not a regular file")}
	}
	if err := checkOwner(info, c.anchor); err != nil {
		return &fs.PathError{Op: "open", Path: c.path, Err: err}
	}
	return nil
}

// exists reports whether rel names anything, a link included, inside the anchor.
func (c *confined) exists(rel string) bool {
	_, err := c.root.Lstat(rel)
	return err == nil
}

// missingDirs lists, parent first, the directories on the way to rel (rel included) that do not
// exist yet: the ones MkdirAll is about to create.
func (c *confined) missingDirs(rel string) []string {
	if rel == "." || rel == "" {
		return nil
	}
	parts := strings.Split(rel, string(filepath.Separator))
	var missing []string
	for i := range parts {
		dir := filepath.Join(parts[:i+1]...)
		if len(missing) > 0 || !c.exists(dir) {
			missing = append(missing, dir)
		}
	}
	return missing
}

// handOver gives f, which this process has just created, to the account that owns the anchor
// (handOverOwner). It acts on the open handle, so nothing is looked up by name again, and only on a
// file this process's account owns: a file another account put there first is already theirs.
func (c *confined) handOver(f *os.File) error {
	uid, gid, ok := handOverOwner(c.anchor)
	if !ok {
		return nil
	}
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if owner, known := ownerOf(info); !known || int(owner) != os.Geteuid() {
		return nil
	}
	if err := chownFile(f, uid, gid); err != nil {
		return &fs.PathError{Op: "chown", Path: c.path, Err: err}
	}
	return nil
}

// chownFile is (*os.File).Chown. A seam for tests: a filesystem that refuses root's chown (vfat,
// some NFS and CIFS mounts) is not one a test can count on.
var chownFile = func(f *os.File, uid, gid int) error { return f.Chown(uid, gid) }

// handOverDir hands over a directory MkdirAll created. It is opened through the root, and only a
// directory is changed: a directory cannot be another name for a file elsewhere, as a hard link
// can, so whatever was swapped in under that name since it was made, nothing outside the anchor
// changes owner.
func (c *confined) handOverDir(rel string) error {
	if _, _, ok := handOverOwner(c.anchor); !ok {
		return nil
	}
	f, err := c.root.OpenFile(rel, os.O_RDONLY|extraOpenFlags, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return nil
	}
	return c.handOver(f)
}

// HandBack gives path, a file or directory root created in another account's home, to the account
// that owns that home, and reports whether it did. It is for files an earlier run of Beacon left
// root's there before handOver existed (#1873): a root-owned ~/.codex/config.toml the runtime
// cannot read.
//
// The final name is opened without following a link, and only a directory, or a regular file with
// no other hard link, that root owns changes hands, through the opened handle: a link, a FIFO, a
// file another account owns, or a second name for a file elsewhere is left alone. Nothing changes
// for an unprivileged process, on Windows, or for a path no other account controls.
func HandBack(path string) (bool, error) {
	c, err := confine(path, false)
	if err != nil || c == nil {
		return false, err
	}
	defer c.close()
	if c.rel == "." {
		return false, nil // the home itself is its owner's already
	}
	if _, _, ok := handOverOwner(c.anchor); !ok {
		return false, nil
	}
	f, err := c.root.OpenFile(c.rel, os.O_RDONLY|noFollowFlag|extraOpenFlags, 0)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return false, err
	}
	switch {
	case info.IsDir():
	case info.Mode().IsRegular():
		if err := c.check(f); err != nil {
			return false, nil
		}
	default:
		return false, nil
	}
	if owner, known := ownerOf(info); !known || int(owner) != os.Geteuid() {
		return false, nil
	}
	if err := c.handOver(f); err != nil {
		return false, err
	}
	return true, nil
}

// Privileged reports whether this process's accesses to a home another account controls are
// confined: root on POSIX, LocalSystem or an elevated token on Windows.
func Privileged() bool { return privileged() }
