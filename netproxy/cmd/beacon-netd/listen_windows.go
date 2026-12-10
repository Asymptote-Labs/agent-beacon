//go:build windows

package main

import (
	"net"
	"syscall"

	"golang.org/x/sys/windows"
)

// listenConfig binds with SO_EXCLUSIVEADDRUSE. Every account's proxy settings point at this port,
// and on Windows a socket that sets SO_REUSEADDR could otherwise bind the same address while the
// daemon holds it and take connections meant for it; with this set, no other socket can bind it
// until the daemon closes its own.
func listenConfig() *net.ListenConfig {
	return &net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			serr = windows.SetsockoptInt(windows.Handle(fd), windows.SOL_SOCKET, soExclusiveAddrUse, 1)
		}); err != nil {
			return err
		}
		return serr
	}}
}

// soExclusiveAddrUse is SO_EXCLUSIVEADDRUSE, defined in winsock2.h as ~SO_REUSEADDR, which
// x/sys/windows does not name.
const soExclusiveAddrUse = ^windows.SO_REUSEADDR
