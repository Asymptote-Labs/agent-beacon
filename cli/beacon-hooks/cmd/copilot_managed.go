package cmd

import (
	"encoding/json"
	"os"
	"strings"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/hookcmd"
)

// copilotManagedHooksPath is Beacon's drop-in under Copilot CLI's policy.d directory. Tests point
// it at a temp file.
var copilotManagedHooksPath = hookcmd.CopilotManagedHooksPath

// duplicateOfManagedCopilotHook reports whether this Copilot CLI hook run is a redundant user,
// repository or VS Code hook copy while the machine's administrator-owned policy.d drop-in already
// runs this subcommand through another binary feeding the same endpoint.
//
// Security invariant: the managed policy run NEVER stands down — only an administrator-owned
// policy.d file (ownedByAdministrators) can suppress a non-managed run, and only under Copilot CLI
// (runsUnderCopilotCLI) so VS Code's own ~/.copilot/hooks/beacon.json runs are never affected.
func duplicateOfManagedCopilotHook(subcommand string, input map[string]interface{}) bool {
	if !runsUnderCopilotCLI() {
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
	hasOtherManagedEntry := false
	for _, ref := range file.Hooks[event] {
		if matcher := strings.TrimSpace(ref.Matcher); matcher != "" && matcher != "*" {
			continue
		}
		cmdText := copilotHookEntryCommand("copilot", ref.Command, ref.Bash, ref.PowerShell, ref.Windows)
		if cmdText == "" || !hookcmd.Runs(cmdText, "copilot", subcommand) {
			continue
		}
		if entryRunsThisBinary(cmdText) {
			// This process IS the managed policy hook run: never stand down.
			return false
		}
		if !feedsThisEndpoint(cmdText) {
			continue
		}
		if info, err := os.Stat(hookcmd.Executable(cmdText)); err == nil && info.Mode().IsRegular() {
			hasOtherManagedEntry = true
		}
	}
	return hasOtherManagedEntry
}
