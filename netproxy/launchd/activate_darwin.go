//go:build darwin && cgo

package launchd

/*
#include <launch.h>
#include <stdlib.h>
*/
import "C"

import (
	"errors"
	"os"
	"syscall"
	"unsafe"
)

// activate calls launch_activate_socket(3), which returns the descriptors launchd bound for the
// job's socket entry name.
func activate(name string) ([]*os.File, error) {
	cname := C.CString(name)
	defer C.free(unsafe.Pointer(cname))
	var fds *C.int
	var count C.size_t
	if rc := C.launch_activate_socket(cname, &fds, &count); rc != 0 {
		err := syscall.Errno(rc)
		if errors.Is(err, syscall.ESRCH) || errors.Is(err, syscall.ENOENT) {
			return nil, ErrNotLaunched
		}
		return nil, err
	}
	defer C.free(unsafe.Pointer(fds))
	files := make([]*os.File, 0, int(count))
	for _, fd := range unsafe.Slice(fds, int(count)) {
		files = append(files, fileFor(int(fd), name))
	}
	return files, nil
}
