//go:build !windows

package netd

import "errors"

// Off Windows there is no registry or certificate store: windowsPlatform runs only against the
// tests' fakes there, and these stand in for the real ones.

var errNotWindows = errors.New("only on Windows")

var (
	winReg    = func() winRegistry { return unavailableRegistry{} }
	winCerts  = func() winCertStore { return unavailableCertStore{} }
	winNotify = func() error { return nil }
	// portListener names the process listening on the daemon's port. It knows of none off Windows,
	// where binding the port is the test.
	portListener = func() (pid uint32, who string, err error) { return 0, "", nil }
	// portHolder names a process other than the daemon's service listening on its port.
	portHolder = func() string { return "" }
)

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
