//go:build !windows

package hookcmd

// CopilotManagedHooksPath is Beacon's policy hooks drop-in for GitHub Copilot CLI on macOS and
// Linux: a root-owned JSON file under /etc/github-copilot/policy.d/ (mode 0644, not group- or
// world-writable). Copilot CLI loads policy hooks before user, project and plugin hooks for every
// account and ignores disableAllHooks and disabledHooks for them.
func CopilotManagedHooksPath() string { return "/etc/github-copilot/policy.d/beacon-copilot.json" }
