//go:build windows

package netd

import "errors"

// checkPrivate: an MDM kit is for macOS. Windows needs none: an elevated `enable --system --yes`
// run by the MDM already trusts the CA and sets the proxy without a person.
func checkPrivate(path string, dir, private bool) error {
	return errors.New("an MDM kit is for macOS")
}
