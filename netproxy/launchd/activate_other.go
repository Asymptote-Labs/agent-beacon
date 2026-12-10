//go:build !darwin || !cgo

package launchd

import "os"

// activate has no launchd to ask: elsewhere, or in a macOS build without cgo, the program binds
// its own listener.
func activate(string) ([]*os.File, error) { return nil, ErrNotLaunched }
