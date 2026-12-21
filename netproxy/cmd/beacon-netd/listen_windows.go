//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	iphlpapi                               = windows.NewLazySystemDLL("iphlpapi.dll")
	procLookupPersistentTcpPortReservation = iphlpapi.NewProc("LookupPersistentTcpPortReservation")
)

// listen binds addr with SO_EXCLUSIVEADDRUSE and, when a persistent TCP port reservation exists
// for the port (created by `beacon endpoint proxy enable --system`), associates the socket with
// that reservation token via SIO_ASSOCIATE_PORT_RESERVATION before binding. The persistent
// reservation blocks unprivileged processes from claiming the port while the service is stopped,
// crashed, restarting, or upgrading.
//
// An exclusive bind still fails while connections the previous listener on the port accepted are
// still in TIME_WAIT, which closing them on a stop leaves behind for TcpTimedWaitDelay (120
// seconds by default, at most 240 by default policy), so listen tries again every bindRetryEvery
// until bindRetryFor has passed or ctx is done; any other error is returned at once.
func listen(ctx context.Context, addr string) (net.Listener, error) {
	var token uint64
	var hasToken bool
	if _, portStr, err := net.SplitHostPort(addr); err == nil {
		if p, err := strconv.ParseUint(portStr, 10, 16); err == nil && p > 0 {
			token, hasToken, err = lookupPortReservation(uint16(p))
			if err != nil {
				return nil, fmt.Errorf("looking up persistent TCP port reservation for %d: %w", p, err)
			}
		}
	}

	deadline := time.Now().Add(bindRetryFor)
	for {
		l, err := listenConfig(token, hasToken).Listen(ctx, "tcp", addr)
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

// listenConfig binds with SO_EXCLUSIVEADDRUSE and, when hasToken is true, associates the socket
// with the persistent TCP port reservation token before bind().
func listenConfig(token uint64, hasToken bool) *net.ListenConfig {
	return &net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			h := windows.Handle(fd)
			if err := windows.SetsockoptInt(h, windows.SOL_SOCKET, soExclusiveAddrUse, 1); err != nil {
				serr = err
				return
			}
			if hasToken {
				t := token
				var returned uint32
				if err := windows.WSAIoctl(h, sioAssociatePortReservation,
					(*byte)(unsafe.Pointer(&t)), uint32(unsafe.Sizeof(t)),
					nil, 0, &returned, nil, 0); err != nil {
					serr = err
				}
			}
		}); err != nil {
			return err
		}
		return serr
	}}
}

// lookupPortReservation looks up a single-port persistent TCP reservation created for port.
// ERROR_NOT_FOUND (no reservation, e.g. dev mode) and ERROR_ACCESS_DENIED (unprivileged dev run)
// return (0, false, nil) so development builds continue to bind directly with SO_EXCLUSIVEADDRUSE.
func lookupPortReservation(port uint16) (uint64, bool, error) {
	if err := procLookupPersistentTcpPortReservation.Find(); err != nil {
		return 0, false, err
	}
	var token uint64
	r, _, _ := procLookupPersistentTcpPortReservation.Call(
		uintptr(htons(port)),
		1,
		uintptr(unsafe.Pointer(&token)),
	)
	switch windows.Errno(r) {
	case 0:
		return token, true, nil
	case windows.ERROR_NOT_FOUND, windows.ERROR_ACCESS_DENIED:
		return 0, false, nil
	default:
		return 0, false, windows.Errno(r)
	}
}

func htons(port uint16) uint16 { return (port << 8) | (port >> 8) }

const (
	// soExclusiveAddrUse is SO_EXCLUSIVEADDRUSE, defined in winsock2.h as ~SO_REUSEADDR, which
	// x/sys/windows does not name.
	soExclusiveAddrUse = ^windows.SO_REUSEADDR
	// sioAssociatePortReservation is SIO_ASSOCIATE_PORT_RESERVATION (_WSAIOW(IOC_VENDOR, 102)).
	sioAssociatePortReservation uint32 = 0x98800066
)
