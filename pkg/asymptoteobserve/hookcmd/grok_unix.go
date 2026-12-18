//go:build !windows

package hookcmd

import "runtime"

// GrokManagedHooksPath is Grok Build CLI's root-owned managed configuration file on macOS and Linux
// (/etc/grok/managed_config.toml). Grok Build treats hooks defined here as enforced policy hooks:
// they carry a [policy] badge, cannot be disabled via /hooks or ~/.grok/disabled-hooks, and keep
// running even when allow_managed_hooks_only = true is set.
func GrokManagedHooksPath() string {
	switch runtime.GOOS {
	case "darwin", "linux":
		return "/etc/grok/managed_config.toml"
	}
	return ""
}
