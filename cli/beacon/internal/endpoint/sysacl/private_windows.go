//go:build windows

package sysacl

import (
	"fmt"
	"os"
	"strings"

	"golang.org/x/sys/windows"
)

func readPrivateFile(path string, limit int64) ([]byte, error) {
	return readCheckedFile(path, limit, ExposedTo, "open to other accounts (%s); give only SYSTEM, Administrators and its owner access to it")
}

func readTrustedFile(path string, limit int64) ([]byte, error) {
	return readCheckedFile(path, limit, WritableBy, "writable by other accounts (%s); give only SYSTEM, Administrators and its owner write access to it")
}

func readCheckedFile(path string, limit int64, check func(Object, ...string) []string, aclMessage string) ([]byte, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	// The link itself, not its target: a link is refused below rather than followed.
	h, err := windows.CreateFile(p, windows.GENERIC_READ|windows.READ_CONTROL,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(h), path)
	defer f.Close()
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return nil, &os.PathError{Op: "stat", Path: path, Err: err}
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return nil, fmt.Errorf("%s is a link", path)
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	// The opened file's security, so nothing can be swapped in between the check and the read.
	obj, err := objectFromHandle(h)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	self, err := currentUserSID()
	if err != nil {
		return nil, err
	}
	if !obj.OwnedByAdministrators() && obj.Owner != self {
		return nil, fmt.Errorf("%s is owned by %s; it must be owned by Administrators or the account running this command", path, obj.Owner)
	}
	if others := check(obj, self); len(others) > 0 {
		return nil, fmt.Errorf("%s is "+aclMessage, path, strings.Join(others, ", "))
	}
	return readLimited(f, path, limit)
}
