//go:build !linux && !darwin && !windows

package peercred

import "net"

func lookup(_, _ *net.TCPAddr) (Owner, error) {
	return Owner{}, ErrUnsupported
}
