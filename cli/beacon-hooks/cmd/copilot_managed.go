package cmd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/hookcmd"
)

// copilotManagedHooksPath is Beacon's drop-in under Copilot CLI's policy.d directory. Tests point
// it at a temp file.
var copilotManagedHooksPath = hookcmd.CopilotManagedHooksPath

// isManagedCopilotRun reports whether this process was invoked from Copilot CLI's
// administrator-managed policy.d drop-in rather than a user, repository, or VS Code hook file.
//
// System-mode per-person and repo hooks run the same binary as the managed drop-in
// (endpointHookBinaryPath(false)), so binary identity cannot distinguish them. Instead Beacon tags
// policy.d commands with --managed, and Copilot CLI also sets COPILOT_HOOK_DIR to the policy.d
// directory when spawning policy hooks. A managed run NEVER stands down — no user-writable hook
// file (such as ~/.copilot/hooks/beacon.json) or disableAllHooks setting can silence it.
func isManagedCopilotRun() bool {
	if !runsUnderCopilotCLI() {
		return false
	}
	if managedFlag {
		return true
	}
	path := copilotManagedHooksPath()
	hookDir := strings.TrimSpace(os.Getenv("COPILOT_HOOK_DIR"))
	if path == "" || hookDir == "" {
		return false
	}
	return sameHookDirectory(hookDir, filepath.Dir(path))
}

func sameHookDirectory(a, b string) bool {
	cleanA := filepath.Clean(a)
	cleanB := filepath.Clean(b)
	if resolved, err := filepath.EvalSymlinks(cleanA); err == nil {
		cleanA = resolved
	}
	if resolved, err := filepath.EvalSymlinks(cleanB); err == nil {
		cleanB = resolved
	}
	if runtime.GOOS == "windows" {
		return strings.EqualFold(cleanA, cleanB)
	}
	return cleanA == cleanB
}

// duplicateOfManagedCopilotHook reports whether this Copilot CLI hook run is a redundant user,
// repository or VS Code hook copy while the machine's administrator-owned policy.d drop-in already
// runs this subcommand feeding the same endpoint.
//
// Security invariant: the managed policy run NEVER stands down — isManagedCopilotRun() returns true
// before any user or repository file is consulted, only an administrator-owned policy.d file
// (ownedByAdministrators) can suppress a non-managed run, and only under Copilot CLI
// (runsUnderCopilotCLI) so VS Code's own ~/.copilot/hooks/beacon.json and beacon-copilot.json runs
// are never affected.
func duplicateOfManagedCopilotHook(subcommand string, input map[string]interface{}) bool {
	if !runsUnderCopilotCLI() || isManagedCopilotRun() {
		return false
	}
	path := copilotManagedHooksPath()
	event := copilotHookEventFor(subcommand, input)
	if path == "" || event == "" || !ownedByAdministrators(path) {
		return false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	var file struct {
		Hooks map[string][]struct {
			Command    string `json:"command"`
			Bash       string `json:"bash"`
			PowerShell string `json:"powershell"`
			Windows    string `json:"windows"`
			Matcher    string `json:"matcher"`
		} `json:"hooks"`
	}
	if json.Unmarshal(data, &file) != nil {
		return false
	}
	for _, ref := range file.Hooks[event] {
		if matcher := strings.TrimSpace(ref.Matcher); matcher != "" && matcher != "*" {
			continue
		}
		cmdText := copilotHookEntryCommand("copilot", ref.Command, ref.Bash, ref.PowerShell, ref.Windows)
		if cmdText == "" || !hookcmd.Runs(cmdText, "copilot", subcommand) {
			continue
		}
		if !feedsThisEndpoint(cmdText) {
			continue
		}
		if info, err := os.Stat(hookcmd.Executable(cmdText)); err == nil && info.Mode().IsRegular() {
			return true
		}
	}
	return false
}
