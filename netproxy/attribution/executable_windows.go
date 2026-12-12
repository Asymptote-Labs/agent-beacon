//go:build windows

package attribution

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

// program opens the process and reads, through that one handle, its image path and, for a program
// installed as an MSIX package, its package family name. A process ID is not reused while a handle
// to it is open, so still (which asks the kernel again who owns the connection) confirms that the
// process read is the one using the socket, not one that took over the ID of a process that has
// since exited. When it does not, nothing is named.
func program(pid int, still func() bool) (path, pkg string) {
	if pid <= 0 || uint64(pid) > uint64(^uint32(0)) {
		return "", ""
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return "", ""
	}
	defer windows.CloseHandle(h)
	path = imagePath(h)
	pkg = packageFamily(h)
	if still != nil && !still() {
		return "", ""
	}
	return path, pkg
}

// imagePath is the Win32 path of the process's program, such as
// `C:\Program Files\WindowsApps\Claude_1.0.0.0_x64__pzs8sxrjxfjjc\app\claude.exe`.
func imagePath(h windows.Handle) string {
	for n := uint32(windows.MAX_PATH); n <= 1<<15; n *= 2 {
		buf := make([]uint16, n)
		size := n
		err := windows.QueryFullProcessImageName(h, 0, &buf[0], &size)
		if err == nil {
			return windows.UTF16ToString(buf[:size])
		}
		if err != windows.ERROR_INSUFFICIENT_BUFFER {
			return ""
		}
	}
	return ""
}

// procGetPackageFamilyName is kernel32's GetPackageFamilyName (Windows 8 and later). x/sys/windows
// has no wrapper for it.
var procGetPackageFamilyName = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetPackageFamilyName")

// packageFamilyNameMax is PACKAGE_FAMILY_NAME_MAX_LENGTH plus the terminating NUL, rounded up.
const packageFamilyNameMax = 128

// packageFamily is the package family name of the process ("Claude_pzs8sxrjxfjjc"), or "" for a
// process without package identity (APPMODEL_ERROR_NO_PACKAGE) or on any failure. Every process of
// a packaged app, its helpers included, runs with the package's identity.
func packageFamily(h windows.Handle) string {
	if procGetPackageFamilyName.Find() != nil {
		return ""
	}
	buf := make([]uint16, packageFamilyNameMax)
	n := uint32(len(buf))
	r, _, _ := procGetPackageFamilyName.Call(uintptr(h), uintptr(unsafe.Pointer(&n)), uintptr(unsafe.Pointer(&buf[0])))
	if r != uintptr(windows.ERROR_SUCCESS) || n == 0 || n > uint32(len(buf)) {
		return ""
	}
	return windows.UTF16ToString(buf[:n])
}
