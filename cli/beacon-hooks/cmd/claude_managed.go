package cmd

import (
	"encoding/json"
	"os"
	"path/filepath"

	"github.com/asymptote-labs/agent-beacon/cli/beacon-hooks/internal/state"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/hookcmd"
)

// Where the managed Claude Code settings are. Tests point it at a directory of their own.
var claudeManagedSettingsDir = hookcmd.ClaudeManagedSettingsDir

// claudeHookFile is the part of a Claude Code settings file the guard reads.
type claudeHookFile struct {
	Hooks map[string][]struct {
		Matcher string `json:"matcher"`
		Hooks   []struct {
			Command string `json:"command"`
		} `json:"hooks"`
	} `json:"hooks"`
}

func readClaudeHookFile(path string) (claudeHookFile, bool) {
	var file claudeHookFile
	data, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(data, &file) != nil {
		return claudeHookFile{}, false
	}
	return file, true
}

// duplicateOfManagedClaudeHook reports whether this run is a person's legacy copy of a Beacon
// Claude Code hook that the machine's administrator-managed drop-in is already recording for this
// session.
//
// The managed copy never stands down — no file a monitored person owns can silence an
// administrator's managed hooks. When the managed copy runs, it marks the session in local state
// so any un-refreshed per-person copy running a separate hooks binary (e.g. ~/.beacon/endpoint/hooks)
// can stand down once it verifies an administrator-owned drop-in covers this event and endpoint.
//
// Requiring the session marker before a person's copy stands down keeps older Claude Code releases
// (before managed-settings.d), server-managed settings, and macOS MDM profiles without
// `managedSourcesBehavior: "merge"` recording normally: when Claude Code does not execute the
// drop-in, the marker is never set and the person's own hooks continue recording every event.
// Refreshed homes share the drop-in's exact command string, so Claude Code deduplicates them
// natively before spawning a second process.
func duplicateOfManagedClaudeHook(subcommand string, input map[string]interface{}) bool {
	dir := claudeManagedSettingsDir()
	event := getFirstStr(input, "hook_event_name")
	if dir == "" || event == "" {
		return false
	}
	dropIn := filepath.Join(dir, "managed-settings.d", hookcmd.ClaudeManagedDropInName)
	// Only an administrator's file counts as the managed drop-in.
	if !ownedByAdministrators(dropIn) {
		return false
	}
	managed, ok := readClaudeHookFile(dropIn)
	if !ok {
		return false
	}
	sessionID := resolveSessionID(input, "claude")
	hasOtherManagedEntry := false
	for _, group := range managed.Hooks[event] {
		for _, hook := range group.Hooks {
			if !hookcmd.Runs(hook.Command, "claude", subcommand) {
				continue
			}
			if entryRunsThisBinary(hook.Command) {
				// This process is the managed copy (or a refreshed per-person copy running the
				// same administrator-owned binary). Never stand down; record that the managed
				// hook executed for this session.
				if sessionID != "" {
					_ = state.NewSessionState(sessionID, "claude").MarkManagedClaudeSeen()
				}
				return false
			}
			if !feedsThisEndpoint(hook.Command) {
				continue
			}
			if info, err := os.Stat(hookcmd.Executable(hook.Command)); err == nil && info.Mode().IsRegular() {
				hasOtherManagedEntry = true
			}
		}
	}
	if !hasOtherManagedEntry || sessionID == "" {
		return false
	}
	return state.NewSessionState(sessionID, "claude").HasManagedClaudeSeen()
}
