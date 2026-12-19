//go:build !windows

package hookcmd

import "runtime"

// ClaudeManagedSettingsDir is the directory of Claude Code's file-based managed settings
// (managed-settings.json and managed-settings.d) on the platforms where Beacon writes them; "" on
// any other. It never comes from the environment: what it holds is an administrator's.
func ClaudeManagedSettingsDir() string {
	switch runtime.GOOS {
	case "darwin":
		return "/Library/Application Support/ClaudeCode"
	case "linux":
		return "/etc/claude-code"
	}
	return ""
}
