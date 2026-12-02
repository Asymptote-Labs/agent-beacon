//go:build unix

package sink

import (
	"errors"
	"os"
	"syscall"
)

// openOutput opens path for appending without following a symbolic link at it: the kernel refuses
// the link itself, so nothing can swap one in between a check and the open.
func openOutput(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if errors.Is(err, syscall.ELOOP) {
		return nil, errSymlink
	}
	return f, err
}
