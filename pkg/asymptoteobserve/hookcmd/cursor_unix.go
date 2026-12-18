//go:build !windows

package hookcmd

import "runtime"

// CursorManagedHooksPath is Cursor's (and Grok Build desktop's) enterprise hooks file on macOS and
// Linux. Cursor loads it unconditionally for every account at highest priority above team, project
// and user hooks.
func CursorManagedHooksPath() string {
	switch runtime.GOOS {
	case "darwin":
		return "/Library/Application Support/Cursor/hooks.json"
	case "linux":
		return "/etc/cursor/hooks.json"
	}
	return ""
}
