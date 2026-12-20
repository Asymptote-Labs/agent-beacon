package hookcmd

import "runtime"

// ClaudeManagedDropInName is the file Beacon owns in Claude Code's managed-settings.d: its
// telemetry settings and, for a system endpoint that pins them, its Claude Code hooks.
const ClaudeManagedDropInName = "beacon-telemetry.json"

// ClaudeManagedPrefsPath is the macOS managed preferences plist a com.anthropic.claudecode
// configuration profile delivers; "" elsewhere.
func ClaudeManagedPrefsPath() string {
	if runtime.GOOS == "darwin" {
		return "/Library/Managed Preferences/com.anthropic.claudecode.plist"
	}
	return ""
}
