//go:build windows

package userfile

import (
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const extraOpenFlags = 0

// noFollowFlag is unused on Windows, where HandBack has nothing to hand over.
const noFollowFlag = 0

// anchorFor confines LocalSystem (how the MSI's custom actions and the system jobs run) and an
// elevated token to the user profile a path is in, when that profile is not the token's own:
// withUserHome points the profile variables at the console user's, and an uninstall restores
// backups by the absolute paths the manifest recorded. A path in no other account's profile is
// not confined.
func anchorFor(path string) (string, bool, error) {
	token := windows.GetCurrentProcessToken()
	user, err := token.GetTokenUser()
	if err != nil {
		return "", false, err
	}
	if !token.IsElevated() && !user.User.Sid.IsWellKnown(windows.WinLocalSystemSid) {
		return "", false, nil
	}
	if own, err := token.GetUserProfileDirectory(); err == nil && within(own, path) {
		return "", false, nil
	}
	if profiles, err := profilesDirectory(); err == nil {
		if rel, ok := relWithin(profiles, path); ok && rel != "." {
			return filepath.Join(profiles, strings.SplitN(rel, string(filepath.Separator), 2)[0]), true, nil
		}
	}
	if home, err := os.UserHomeDir(); err == nil && within(home, path) {
		return home, true, nil
	}
	return "", false, nil
}

// profilesDirectory is where Windows creates user profiles, C:\Users by default.
func profilesDirectory() (string, error) {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList`, registry.QUERY_VALUE)
	if err != nil {
		return "", err
	}
	defer key.Close()
	value, _, err := key.GetStringValue("ProfilesDirectory")
	if err != nil {
		return "", err
	}
	return registry.ExpandString(value)
}

func within(base, path string) bool {
	_, ok := relWithin(base, path)
	return ok
}

// relWithin is filepath.Rel, which compares case-insensitively on Windows, for a path inside base.
func relWithin(base, path string) (string, bool) {
	if base == "" {
		return "", false
	}
	rel, err := filepath.Rel(filepath.Clean(base), path)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", false
	}
	return rel, true
}

// anchorInfo is the profile folder anchor names, as it resolves: a profile moved to another drive
// is a junction (which os.Lstat reports as irregular, not as a link) to the folder os.OpenRoot
// then opens. The folder that holds the profiles is not one an ordinary account can write, so it
// cannot swap its profile for a link of its own.
func anchorInfo(anchor string) (os.FileInfo, error) { return os.Stat(anchor) }

// checkOwner has no Windows counterpart here: os.Root already refuses symlinks and junctions out
// of the profile, and creating a hard link to a file needs write access to it.
func checkOwner(os.FileInfo, os.FileInfo) error { return nil }

func privileged() bool {
	token := windows.GetCurrentProcessToken()
	if token.IsElevated() {
		return true
	}
	user, err := token.GetTokenUser()
	return err == nil && user.User.Sid.IsWellKnown(windows.WinLocalSystemSid)
}

// handOverOwner never hands anything over on Windows: a file created in a profile inherits the
// profile's ACL, which gives its owner full control, so the person can read and replace it.
func handOverOwner(os.FileInfo) (int, int, bool) { return 0, 0, false }

// ownerOf has no numeric owner to report on Windows.
func ownerOf(os.FileInfo) (uint32, bool) { return 0, false }
