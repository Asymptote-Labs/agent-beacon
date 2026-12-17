//go:build windows

package cmd

import "os"

// homeOwnerUID has no numeric owner to report on Windows, where homePerson never asks.
func homeOwnerUID(os.FileInfo) (uint32, bool) { return 0, false }
