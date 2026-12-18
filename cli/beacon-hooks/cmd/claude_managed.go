package cmd

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/hookcmd"
)

// Where the managed Claude Code settings are. Tests point them at files of their own.
var (
	claudeManagedSettingsDir = hookcmd.ClaudeManagedSettingsDir
	claudeManagedPrefsPath   = hookcmd.ClaudeManagedPrefsPath
)

// claudeHookFile is the part of a Claude Code settings file the guard reads.
type claudeHookFile struct {
	Hooks map[string][]struct {
		Matcher string `json:"matcher"`
		Hooks   []struct {
			Command string `json:"command"`
		} `json:"hooks"`
	} `json:"hooks"`
	DisableAllHooks       *bool           `json:"disableAllHooks"`
	AllowManagedHooksOnly *bool           `json:"allowManagedHooksOnly"`
	StrictPluginOnly      json.RawMessage `json:"strictPluginOnlyCustomization"`
}

func readClaudeHookFile(path string) (claudeHookFile, bool) {
	var file claudeHookFile
	data, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(data, &file) != nil {
		return claudeHookFile{}, false
	}
	return file, true
}

// managedClaudeRunYields reports whether this run is the managed copy of a Beacon Claude Code hook
// (the drop-in a system endpoint writes into Claude Code's managed settings) that a person's own copy
// also runs for this event. The two copies name different hooks binaries (the system's and the one
// in the person's home), so Claude Code runs both, and one has to write nothing.
//
// The managed copy is the one that stands down, never the person's: Claude Code always runs the
// hooks in a person's user settings, but may not run the managed drop-in (a release before managed
// drop-ins, server-managed settings, or a configuration profile that replaces the managed files), so
// a person's copy that stood down could leave the event unrecorded. The managed copy is what records
// a home the per-person setup has not reached yet.
//
// It stands down only when the person's copy is sure to run and to record the same calls: an entry
// for this event that runs this subcommand through another hooks binary that is there, with the same
// matcher, writing to the same log with the same config. Anything an administrator or a person set
// that keeps user hooks from running (allowManagedHooksOnly or strictPluginOnlyCustomization in a
// managed source, disableAllHooks in the user's or the project's settings) keeps the managed copy
// recording: a duplicate beats a lost event.
func managedClaudeRunYields(subcommand string, input map[string]interface{}) bool {
	dir := claudeManagedSettingsDir()
	event := getFirstStr(input, "hook_event_name")
	if dir == "" || event == "" {
		return false
	}
	dropIn := filepath.Join(dir, "managed-settings.d", hookcmd.ClaudeManagedDropInName)
	// Only an administrator's file says this run is the managed one.
	if !ownedByAdministrators(dropIn) {
		return false
	}
	managed, ok := readClaudeHookFile(dropIn)
	if !ok {
		return false
	}
	matcher, isManaged := "", false
	for _, group := range managed.Hooks[event] {
		for _, hook := range group.Hooks {
			if hookcmd.Runs(hook.Command, "claude", subcommand) && entryRunsThisBinary(hook.Command) {
				matcher, isManaged = group.Matcher, true
			}
		}
	}
	if !isManaged || claudeUserHooksBlocked(dir) {
		return false
	}

	home, _ := os.UserHomeDir()
	configDir := asymptoteobserve.ClaudeConfigDir(home)
	if configDir == "" {
		return false
	}
	user, ok := readClaudeHookFile(filepath.Join(configDir, "settings.json"))
	if !ok || setTrue(user.DisableAllHooks) || projectDisablesHooks(input) {
		return false
	}
	for _, group := range user.Hooks[event] {
		if group.Matcher != matcher {
			continue
		}
		for _, hook := range group.Hooks {
			if !hookcmd.Runs(hook.Command, "claude", subcommand) || entryRunsThisBinary(hook.Command) || !feedsThisEndpoint(hook.Command) {
				continue
			}
			if info, err := os.Stat(hookcmd.Executable(hook.Command)); err == nil && info.Mode().IsRegular() {
				return true
			}
		}
	}
	return false
}

// claudeUserHooksBlocked reports whether a managed source may keep Claude Code from running a
// person's own hooks: allowManagedHooksOnly or strictPluginOnlyCustomization in managed-settings.json
// or any drop-in, or either key in the configuration profile (read as bytes: a binary plist keeps its
// keys as plain strings, and a false match only keeps the managed copy recording).
func claudeUserHooksBlocked(dir string) bool {
	paths := []string{filepath.Join(dir, "managed-settings.json")}
	if entries, err := os.ReadDir(filepath.Join(dir, "managed-settings.d")); err == nil {
		for _, entry := range entries {
			name := entry.Name()
			if !entry.IsDir() && !strings.HasPrefix(name, ".") && strings.HasSuffix(name, ".json") {
				paths = append(paths, filepath.Join(dir, "managed-settings.d", name))
			}
		}
	}
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		var file claudeHookFile
		if json.Unmarshal(data, &file) != nil {
			// Claude Code refuses to start on a managed file it cannot parse; nothing to decide.
			return true
		}
		if setTrue(file.AllowManagedHooksOnly) || strictPluginOnlyCoversHooks(file.StrictPluginOnly) {
			return true
		}
	}
	if prefs := claudeManagedPrefsPath(); prefs != "" {
		if data, err := os.ReadFile(prefs); err == nil &&
			(bytes.Contains(data, []byte("allowManagedHooksOnly")) || bytes.Contains(data, []byte("strictPluginOnlyCustomization"))) {
			return true
		}
	}
	return false
}

// strictPluginOnlyCoversHooks reports whether a strictPluginOnlyCustomization value stops user hooks:
// true, or a list that names hooks.
func strictPluginOnlyCoversHooks(raw json.RawMessage) bool {
	if len(raw) == 0 {
		return false
	}
	var all bool
	if json.Unmarshal(raw, &all) == nil {
		return all
	}
	var surfaces []string
	if json.Unmarshal(raw, &surfaces) == nil {
		for _, surface := range surfaces {
			if surface == "hooks" {
				return true
			}
		}
		return false
	}
	return true
}

// projectDisablesHooks reports whether the session's project settings set disableAllHooks, which
// turns a person's own hooks off but not managed ones.
func projectDisablesHooks(input map[string]interface{}) bool {
	root := strings.TrimSpace(os.Getenv("CLAUDE_PROJECT_DIR"))
	if root == "" {
		root = getFirstStr(input, "cwd")
	}
	if root == "" {
		return false
	}
	for _, name := range []string{"settings.json", "settings.local.json"} {
		if file, ok := readClaudeHookFile(filepath.Join(root, ".claude", name)); ok && setTrue(file.DisableAllHooks) {
			return true
		}
	}
	return false
}

func setTrue(b *bool) bool { return b != nil && *b }
