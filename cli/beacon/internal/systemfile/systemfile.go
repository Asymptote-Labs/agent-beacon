// Package systemfile reads and writes machine-wide configuration files that a root (or SYSTEM)
// process maintains for runtimes that run as each person: Claude Code's managed settings, Codex's
// /etc/codex files. A file is replaced atomically, keeps its owner, group and mode, is created
// readable by every account, and is never written through a symlink.
package systemfile

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// Write replaces path atomically with text, readable by every account: these are
// configuration files the runtimes read as whichever person runs them. An existing file keeps its
// mode. A symlink is refused rather than replaced or followed, because it means another tool
// manages that file.
func Write(path, text string) error {
	mode := os.FileMode(0o644)
	var owner *OwnerIDs
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%s is a symlink; Beacon does not write through it", path)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("%s is not a regular file", path)
		}
		mode = info.Mode().Perm()
		owner = Owner(info)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	dir := filepath.Dir(path)
	if err := MkdirReadable(dir); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".beacon-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.WriteString(text); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	// The replacement keeps the file's owner and group as well as its mode: a fleet that made the
	// Codex system config root:developers 0640 must not find it root:root after a push, unreadable
	// to the people Codex runs as. Chown before chmod, which a chown may clear setuid bits after.
	if owner != nil {
		if err := Chown(tmpName, owner.UID, owner.GID); err != nil {
			return fmt.Errorf("keep the owner of %s: %w", path, err)
		}
	}
	if err := os.Chmod(tmpName, mode); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

// MkdirReadable creates dir and any missing parents as 0755 whatever the umask: a hardened root
// umask (027, 077) would otherwise leave /etc/claude-code/managed-settings.d untraversable, and
// Claude Code, run as each person, would silently never read Beacon's drop-in. Directories that
// already exist keep their mode.
func MkdirReadable(dir string) error {
	var missing []string
	for d := dir; ; d = filepath.Dir(d) {
		if _, err := os.Stat(d); err == nil {
			break
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		missing = append(missing, d)
		if filepath.Dir(d) == d {
			break
		}
	}
	for i := len(missing) - 1; i >= 0; i-- {
		if err := os.Mkdir(missing[i], 0o755); err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
		if err := os.Chmod(missing[i], 0o755); err != nil {
			return err
		}
	}
	return nil
}

// OwnerIDs is a file's numeric owner and group.
type OwnerIDs struct{ UID, GID int }

// Chown is os.Chown; tests replace it, since only root may give a file to another account.
var Chown = os.Chown

// Read returns a file's text, or "" and false when it does not exist.
func Read(path string) (string, bool, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", false, fmt.Errorf("%s is a symlink; Beacon does not write through it", path)
	}
	if !info.Mode().IsRegular() {
		return "", false, fmt.Errorf("%s is not a regular file", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", false, err
	}
	return string(data), true, nil
}
