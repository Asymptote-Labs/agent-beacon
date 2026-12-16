package cliaccess

import "io/fs"

// fileOwnedByRoot is never true on Windows, where Beacon does not restrict the CLI (DefaultPaths).
func fileOwnedByRoot(fs.FileInfo) bool { return false }
