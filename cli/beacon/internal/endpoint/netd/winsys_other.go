//go:build !windows

package netd

import (
	"errors"
	"fmt"
	"net"
)

// Off Windows there is no registry or certificate store: windowsPlatform runs only against the
// tests' fakes there, and these stand in for the real ones.

var errNotWindows = errors.New("only on Windows")

var (
	winReg    = func() winRegistry { return unavailableRegistry{} }
	winCerts  = func() winCertStore { return unavailableCertStore{} }
	winNotify = func() error { return nil }
	// winReservePort and winReleasePort manage the Windows persistent TCP port reservation that
	// keeps unprivileged processes from claiming the PAC/proxy port while BeaconNetd is stopped.
	winReservePort = func(port uint16) (bool, error) { return false, nil }
	winReleasePort = func(port uint16) error { return nil }
	// portListener names the process listening on the daemon's port. It knows of none off Windows,
	// where binding the port is the test.
	portListener = func() (pid uint32, who string, err error) { return 0, "", nil }
	// portHolder names a process other than the daemon's service listening on its port.
	portHolder = func() string { return "" }
	// onlyServiceHoldsPort reports whether every listener on Port across all addresses is ours.
	onlyServiceHoldsPort = func() bool { return false }
	// noPortListeners reports whether zero listeners hold Port across all addresses.
	noPortListeners = func() bool { return false }
)

func probePortFree(port int) error {
	l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return err
	}
	return l.Close()
}

type unavailableRegistry struct{}

func (unavailableRegistry) value(string, string) (regValue, bool, error) {
	return regValue{}, false, errNotWindows
}
func (unavailableRegistry) setValue(string, string, regValue) error { return errNotWindows }
func (unavailableRegistry) deleteValue(string, string) error        { return errNotWindows }
func (unavailableRegistry) subkeys(string) ([]string, error)        { return nil, errNotWindows }
func (unavailableRegistry) valueNames(string) ([]string, error)     { return nil, errNotWindows }

type unavailableCertStore struct{}

func (unavailableCertStore) add([]byte) error              { return errNotWindows }
func (unavailableCertStore) remove([]byte) error           { return errNotWindows }
func (unavailableCertStore) contains([]byte) (bool, error) { return false, errNotWindows }
