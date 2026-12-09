//go:build !unix

package ca

import "io/fs"

// Platforms without Unix file ownership and modes have nothing to compare here; the proxy runs on
// macOS.
const posixModes = false

func ownedByMe(fs.FileInfo) bool { return true }
