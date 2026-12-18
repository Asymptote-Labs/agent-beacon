//go:build !windows

package hooks

// secureManagedCursorPaths has nothing to do on Unix: /Library/Application Support and /etc belong
// to root, and systemfile creates missing directories under them as root (0755) and refuses symlinks.
func secureManagedCursorPaths(string, string) error { return nil }
