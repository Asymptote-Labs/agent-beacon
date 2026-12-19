//go:build !windows

package hooks

// secureManagedCodexPaths has nothing to do outside Windows: systemfile creates the managed hooks
// file and its folder readable and unwritable by other accounts, and root owns both.
func secureManagedCodexPaths(hooksDir, logPath string) error { return nil }

// secureManagedFolder has nothing to do outside Windows either: root owns the folders systemfile
// creates, and other accounts cannot write them.
func secureManagedFolder(what, dir, logPath string, own []string) error { return nil }
