//go:build windows

package main

import (
	"context"
	"errors"
	"net"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

// listen binds addr with SO_EXCLUSIVEADDRUSE (see listenConfig). An exclusive bind fails while
// connections the previous listener on the port accepted are still in TIME_WAIT, which closing
// them on a stop leaves behind for TcpTimedWaitDelay (120 seconds by default, at most 240 by
// default policy), so a restart or upgrade soon after the service served connections would find
// the port in use. listen therefore tries again every bindRetryEvery until bindRetryFor has passed
// or ctx is done; any other error is returned at once.
func listen(ctx context.Context, addr string) (net.Listener, error) {
	deadline := time.Now().Add(bindRetryFor)
	for {
		l, err := listenConfig().Listen(ctx, "tcp", addr)
		if err == nil || !errors.Is(err, windows.WSAEADDRINUSE) || !time.Now().Before(deadline) {
			return l, err
		}
		select {
		case <-ctx.Done():
			return nil, err
		case <-time.After(bindRetryEvery):
		}
	}
}

// bindRetryFor covers the longest default TIME_WAIT; bindRetryEvery is how often listen tries.
var (
	bindRetryFor   = 4*time.Minute + 10*time.Second
	bindRetryEvery = time.Second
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
