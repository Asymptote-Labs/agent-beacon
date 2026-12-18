package hookcmd

import "runtime"

// ClaudeManagedDropInName is the file Beacon owns in Claude Code's managed-settings.d: its
// telemetry settings and, for a system endpoint that pins them, its Claude Code hooks.
const ClaudeManagedDropInName = "beacon-telemetry.json"

// ClaudeManagedSettingsDir is the directory of Claude Code's file-based managed settings
// (managed-settings.json and managed-settings.d) on the platforms where Beacon writes them, macOS
// and Linux; "" elsewhere. It never comes from the environment: what it holds is an administrator's.
func ClaudeManagedSettingsDir() string {
	switch runtime.GOOS {
	case "darwin":
		return "/Library/Application Support/ClaudeCode"
	case "linux":
		return "/etc/claude-code"
	}
	return ""
}

// ClaudeManagedPrefsPath is the macOS managed preferences plist a com.anthropic.claudecode
// configuration profile delivers; "" elsewhere.
func ClaudeManagedPrefsPath() string {
	if runtime.GOOS == "darwin" {
		return "/Library/Managed Preferences/com.anthropic.claudecode.plist"
	}
	return ""
}
