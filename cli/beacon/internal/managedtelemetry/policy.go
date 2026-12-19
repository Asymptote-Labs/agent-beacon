package managedtelemetry

import (
	"path/filepath"
	"strings"
)

// The HKLM registry keys an administrator's Windows policy configures Claude Code and Codex with.
const (
	ClaudePolicyKey = `SOFTWARE\Policies\ClaudeCode`
	CodexPolicyKey  = `SOFTWARE\Policies\OpenAI\Codex`
)

// readPolicyValue reads the string value name of the HKLM key, expanded when it is a REG_EXPAND_SZ,
// from the 64-bit view the runtimes read. ok is false when the key or value is not there. A variable
// so tests on any platform can stand in for the registry.
var readPolicyValue = readMachinePolicyValue

// policySource names a registry value as conflicts report it.
func policySource(key, name string) string {
	return `HKLM\` + key + `\` + name
}

// samePath reports whether a and b name one file to Windows, which compares paths without case.
func samePath(a, b string) bool {
	return strings.EqualFold(filepath.Clean(strings.TrimSpace(a)), filepath.Clean(b))
}
