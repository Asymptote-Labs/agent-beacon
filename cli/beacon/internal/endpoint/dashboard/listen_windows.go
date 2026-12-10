//go:build windows

package dashboard

import (
	"errors"

	"golang.org/x/sys/windows"
)

// isAddrInUse reports whether a listen failed because another socket holds the address. Winsock
// reports WSAEADDRINUSE, which Go does not map to syscall.EADDRINUSE.
func isAddrInUse(err error) bool {
	return errors.Is(err, windows.WSAEADDRINUSE)
}
