//go:build !unix

package sink

import "os"

// openOutput opens path for appending, refusing a symbolic link at it. Without O_NOFOLLOW the
// check comes before the open.
func openOutput(path string) (*os.File, error) {
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return nil, errSymlink
	}
	return os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_RDWR, 0o600)
}
