//go:build windows

package ca

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

// On Windows who may use the CA is the access list (DACL) of its directory and files, not modes.
// The directory is created with a protected DACL, so it inherits nothing from its parent, that
// grants full control to SYSTEM and the Administrators group, and to the running account only when
// it is neither (see privateDirSDDL), and to no one else; the files written into it inherit exactly
// that. Loading refuses a directory or file that
// is a link (any reparse point: a symbolic link, a junction, a mount point), is owned by anyone
// but those three, or whose DACL grants anyone else access, as the Unix check refuses another
// owner and group or other permission bits.

// makePrivateDir creates dir with the protected DACL, and any missing parent as usual. A directory
// that already exists is left as it is, for checkPrivate to judge.
func makePrivateDir(dir string) error {
	if err := os.MkdirAll(filepath.Dir(dir), 0o700); err != nil {
		return err
	}
	sddl, err := privateDirSDDL()
	if err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return fmt.Errorf("ca: build the security descriptor: %w", err)
	}
	sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(*sa))
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	err = windows.CreateDirectory(p, sa)
	runtime.KeepAlive(sd)
	if err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return &os.PathError{Op: "mkdir", Path: dir, Err: err}
	}
	return nil
}

// privateDirSDDL is the security descriptor makePrivateDir gives the directory. It must name only
// accounts that every process that loads the CA trusts, because the account that creates it is
// often not the one that uses it: the CLI, run elevated by an administrator, runs `beacon-netd init`
// before the service starts as SYSTEM, which would refuse an entry for that administrator's own
// account. So SYSTEM and an administrator (whose token has the Administrators group enabled) get a
// directory owned by and open to SYSTEM and Administrators alone; only an account that is neither,
// a development run, adds an entry for itself, since it could not otherwise read what it wrote.
func privateDirSDDL() (string, error) {
	me, err := currentUser()
	if err != nil {
		return "", err
	}
	const shared = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
	if me.IsWellKnown(windows.WinLocalSystemSid) {
		return shared, nil
	}
	if isAdmin() {
		// The owner is set too, rather than left to the token's default owner, which can be the
		// administrator's own account (setOwner does the same for the files).
		return "O:BA" + shared, nil
	}
	return shared + "(A;OICI;FA;;;" + me.String() + ")", nil
}

// isAdmin reports whether this process runs as an administrator other than SYSTEM: its token has
// the Administrators group enabled. Token 0 is the effective token of this thread; IsMember counts
// only an enabled group, so a filtered (unelevated) administrator is not one.
func isAdmin() bool {
	me, err := currentUser()
	if err != nil || me.IsWellKnown(windows.WinLocalSystemSid) {
		return false
	}
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return false
	}
	admin, err := windows.Token(0).IsMember(admins)
	return err == nil && admin
}

// setOwner makes Administrators the owner of a file an administrator wrote, as privateDirSDDL does
// for the directory. A file's owner is the token's default owner, which for an administrator is
// often the account itself (the runner's is), and SYSTEM would refuse a CA owned by it.
func setOwner(path string) error {
	if !isAdmin() {
		return nil
	}
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return fmt.Errorf("ca: name the Administrators group: %w", err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION,
		admins, nil, nil, nil); err != nil {
		return fmt.Errorf("ca: make Administrators the owner of %s: %w", path, err)
	}
	return nil
}

// checkPrivate judges path through one handle opened without following a reparse point, so what
// is judged is the object at path itself.
func checkPrivate(path string, dir, private bool) error {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	h, err := windows.CreateFile(p, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return &os.PathError{Op: "open", Path: path, Err: err}
	}
	defer windows.CloseHandle(h)
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return &os.PathError{Op: "stat", Path: path, Err: err}
	}
	isDir := info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0
	switch {
	case info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0, dir != isDir:
		return notPlain(path, dir)
	case !dir && info.NumberOfLinks > 1:
		// A hard link makes the same file reachable from a directory whose access list this check
		// never sees.
		return fmt.Errorf("ca: %s has other names (hard links)", path)
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("ca: read the security of %s: %w", path, err)
	}
	me, err := currentUser()
	if err != nil {
		return err
	}
	return judge(path, sd, dir, private, me)
}

// judge applies the rules to a security descriptor: an owner of trusted (SYSTEM, Administrators or
// me), a DACL, protected for a directory, and no entry granting anyone else access (when private)
// or any right to change the object (otherwise). An access list entry of a kind other than allow
// or deny is refused: nothing here writes one.
func judge(path string, sd *windows.SECURITY_DESCRIPTOR, dir, private bool, me *windows.SID) error {
	owner, _, err := sd.Owner()
	if err != nil || owner == nil || !trusted(owner, me) {
		return fmt.Errorf("ca: %s is owned by another account", path)
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return fmt.Errorf("ca: %s is accessible to every account (it has no access list)", path)
	}
	if dir {
		control, _, err := sd.Control()
		if err != nil || control&windows.SE_DACL_PROTECTED == 0 {
			return fmt.Errorf("ca: %s takes access from its parent directory (its access list is not protected)", path)
		}
	}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return fmt.Errorf("ca: read the access list of %s: %w", path, err)
		}
		switch ace.Header.AceType {
		case windows.ACCESS_DENIED_ACE_TYPE:
			continue
		case windows.ACCESS_ALLOWED_ACE_TYPE:
		default:
			return fmt.Errorf("ca: %s has an access list entry of an unexpected kind (%d)", path, ace.Header.AceType)
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if trusted(sid, me) {
			continue
		}
		if private || ace.Mask&changeRights != 0 {
			return fmt.Errorf("ca: %s is accessible to other accounts (%s)", path, sid.String())
		}
	}
	return nil
}

// changeRights are the access rights that change a file or directory, its access list or owner, or
// its contents.
const changeRights = windows.GENERIC_WRITE | windows.GENERIC_ALL | windows.WRITE_DAC | windows.WRITE_OWNER |
	windows.DELETE | windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA | windows.FILE_WRITE_EA |
	windows.FILE_WRITE_ATTRIBUTES | fileDeleteChild

// fileDeleteChild is FILE_DELETE_CHILD, which x/sys/windows does not name.
const fileDeleteChild = 0x40

// trusted reports whether sid is SYSTEM, the Administrators group or the running account.
func trusted(sid, me *windows.SID) bool {
	return sid.IsWellKnown(windows.WinLocalSystemSid) || sid.IsWellKnown(windows.WinBuiltinAdministratorsSid) ||
		me != nil && sid.Equals(me)
}

// currentUser is the account the process runs as.
func currentUser() (*windows.SID, error) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, fmt.Errorf("ca: read the running account: %w", err)
	}
	return u.User.Sid.Copy()
}
