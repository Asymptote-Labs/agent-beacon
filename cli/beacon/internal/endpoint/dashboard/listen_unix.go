//go:build !windows

package dashboard

import (
	"errors"
	"syscall"
)

// isAddrInUse reports whether a listen failed because another socket holds the address.
func isAddrInUse(err error) bool {
	return errors.Is(err, syscall.EADDRINUSE)
}
