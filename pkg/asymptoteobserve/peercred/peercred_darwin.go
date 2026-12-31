//go:build darwin

package peercred

import (
	"errors"
	"fmt"
	"net"

	"golang.org/x/sys/unix"
)

// pcbListSysctl is the TCP socket table netstat(1) reads. It covers IPv4 and IPv6 pcbs alike (xnu
// keeps one tcbinfo for both), carries the owning uid of each socket (so_uid, from the credential
// that created it), and needs no cgo, which the collector is built without. Any account can read it,
// but from macOS 27 it may then hold only the reader's own connections (procsockets_darwin.go).
const pcbListSysctl = "net.inet.tcp.pcblist_n"

// readPCBList is the sysctl read; a var so tests could stand in for it.
var readPCBList = func() ([]byte, error) {
	var err error
	// The kernel sizes the first call with room for an eighth more pcbs; a table that grew past
	// that between the two calls answers ENOMEM, and asking again sizes it afresh.
	for attempt := 0; attempt < 3; attempt++ {
		var buf []byte
		buf, err = unix.SysctlRaw(pcbListSysctl)
		if err == nil {
			return buf, nil
		}
		if !errors.Is(err, unix.ENOMEM) {
			break
		}
	}
	return nil, err
}

// lookup reads the whole TCP table and picks out exactly the connection client -> server.
//
// macOS has no exact lookup by four-tuple like Linux's sock_diag, so this costs one table read per
// export, proportional to the number of TCP sockets on the machine. The table is a snapshot taken
// under the kernel's pcb lock, and the connection this export arrived on is open while the
// processor runs, so it is in it, unless the kernel has left it out for this reader: then the
// processes' own open files are searched, which takes a millisecond or two.
func lookup(client, server *net.TCPAddr) (Owner, error) {
	buf, err := readPCBList()
	if err != nil {
		return Owner{}, fmt.Errorf("read %s: %w", pcbListSysctl, err)
	}
	owner, err := pcbListOwner(buf, client, server)
	if errors.Is(err, ErrNotFound) {
		return procSocketOwner(client, server)
	}
	return owner, err
}
