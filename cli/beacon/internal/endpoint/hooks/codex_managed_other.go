//go:build !windows

package hooks

// secureManagedCodexPaths has nothing to do outside Windows: systemfile creates the managed hooks
// file and its folder readable and unwritable by other accounts, and root owns both.
func secureManagedCodexPaths(hooksDir, logPath string) error { return nil }
