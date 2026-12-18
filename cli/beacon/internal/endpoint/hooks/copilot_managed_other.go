//go:build !windows

package hooks

// secureManagedCopilotPaths has nothing to do on Unix: /etc belongs to root, and systemfile creates
// missing directories under it as root with mode 0755 and refuses symlinks.
func secureManagedCopilotPaths(string, string) error { return nil }
