package cmd

import (
	"encoding/json"
	"os"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/hookcmd"
)

// cursorManagedHooksPath is Cursor's enterprise hooks.json path. Tests point it at a temp file.
var cursorManagedHooksPath = hookcmd.CursorManagedHooksPath

// duplicateOfManagedCursorHook reports whether this Cursor hook run is a person's un-refreshed
// ~/.cursor/hooks.json or project copy while Cursor's administrator-owned enterprise hooks.json
// already runs this subcommand for the same event, tool matcher and endpoint.
//
// Security invariant: the enterprise managed run (tagged with --managed) NEVER stands down — only
// an administrator-owned enterprise hooks.json (ownedByAdministrators) can suppress a non-managed
// copy, even when both share the system hooks binary.
func duplicateOfManagedCursorHook(subcommand string, input map[string]interface{}) bool {
	if managedFlag {
		return false
	}
	path := cursorManagedHooksPath()
	events := hookcmd.CursorEvents[subcommand]
	if path == "" || len(events) == 0 || !ownedByAdministrators(path) {
		return false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	var file struct {
		Hooks map[string][]struct {
			Command string `json:"command"`
			Matcher string `json:"matcher"`
		} `json:"hooks"`
	}
	if json.Unmarshal(data, &file) != nil {
		return false
	}
	tool := getFirstStr(input, "tool_name", "toolName")
	payloadEvent := getFirstStr(input, "hook_event_name", "hookEventName")
	for _, event := range events {
		if payloadEvent != "" && event != payloadEvent {
			continue
		}
		for _, entry := range file.Hooks[event] {
			if !hookcmd.Runs(entry.Command, "cursor", subcommand) || !cursorMatcherSelects(entry.Matcher, tool) {
				continue
			}
			if !feedsThisEndpoint(entry.Command) {
				continue
			}
			if info, err := os.Stat(hookcmd.Executable(entry.Command)); err == nil && info.Mode().IsRegular() {
				return true
			}
		}
	}
	return false
}

// managedCursorRecordsThisHook reports whether an administrator-owned Cursor enterprise hooks.json
// runs subcommand for this Cursor payload and feeds the same endpoint (used when Cursor runs
// Beacon's Claude Code hook beside its enterprise hooks).
func managedCursorRecordsThisHook(subcommand string, input map[string]interface{}) bool {
	path := cursorManagedHooksPath()
	events := hookcmd.CursorEvents[subcommand]
	if path == "" || len(events) == 0 || !ownedByAdministrators(path) {
		return false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	var file struct {
		Hooks map[string][]struct {
			Command string `json:"command"`
			Matcher string `json:"matcher"`
		} `json:"hooks"`
	}
	if json.Unmarshal(data, &file) != nil {
		return false
	}
	tool := getFirstStr(input, "tool_name", "toolName")
	for _, event := range events {
		for _, entry := range file.Hooks[event] {
			if !hookcmd.Runs(entry.Command, "cursor", subcommand) || !cursorMatcherSelects(entry.Matcher, tool) {
				continue
			}
			if !feedsThisEndpoint(entry.Command) {
				continue
			}
			if info, err := os.Stat(hookcmd.Executable(entry.Command)); err == nil && info.Mode().IsRegular() {
				return true
			}
		}
	}
	return false
}
