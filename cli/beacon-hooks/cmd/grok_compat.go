package cmd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/hookcmd"
)

// runsUnderGrok reports whether this hook process was started by Grok Build's hook runner.
//
// Grok Build's CLI loads the hooks in ~/.claude/settings.json and ~/.cursor/hooks.json beside its
// own ~/.grok/hooks, and runs Beacon's Claude Code hook with the payload it sends its own hooks
// (byte-identical on grok 2.0.15). Read as Claude Code, every Grok session was recorded as a
// claude_code session, and a second time as grok once Beacon's Grok hooks were installed too.
//
// GROK_HOOK_EVENT is the witness: Grok's runner sets it on every hook process it starts, and lists
// it as reserved, so a hook's `env` field cannot set it. GROK_AGENT=1 is not used even though the
// runner sets it too: Grok also sets it on every agent shell command, so a Claude Code session the
// agent started from its shell would inherit it and be relabelled.
func runsUnderGrok() bool {
	return strings.TrimSpace(os.Getenv("GROK_HOOK_EVENT")) != ""
}

// grokHomeDir is the Grok Build home whose hooks/ directory holds the user-level hook files:
// $GROK_HOME, else ~/.grok. Tests replace it.
var grokHomeDir = func() string {
	if dir := strings.TrimSpace(os.Getenv("GROK_HOME")); dir != "" {
		return dir
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".grok")
}

// grokRecordsThisHook reports whether Beacon's own Grok hooks run command for the event Grok is
// running hooks for now, so that this run -- Beacon's Claude Code or Cursor hook started by Grok --
// is a second recording of the same event.
//
// Grok loads every `*.json` in the user hooks directory and in the workspace's `.grok/hooks`. A
// project file needs folder trust, but so does every user-level hook, the Claude Code one this run
// came from included, so a run that is happening at all is in a folder whose project hooks run.
//
// Only an entry under an event Beacon's installer wires the subcommand to counts
// (hookcmd.GrokEvents), and only when that event is the one Grok names in GROK_HOOK_EVENT
// (snake_case: `post_tool_use_failure` for PostToolUseFailure). Beacon's Grok entries carry no
// matcher, so a narrowing matcher means the entry is not Beacon's and may not select this call.
// The entry must start this very binary (entryRunsThisBinary). A file that cannot be read or
// parsed counts as not installed: a duplicate beats a lost event.
func grokRecordsThisHook(command string) bool {
	current := strings.TrimSpace(os.Getenv("GROK_HOOK_EVENT"))
	event := ""
	for _, wired := range hookcmd.GrokEvents[command] {
		if grokEventEnvName(wired) == current {
			event = wired
		}
	}
	if event == "" {
		return false
	}
	var dirs []string
	if home := grokHomeDir(); home != "" {
		dirs = append(dirs, filepath.Join(home, "hooks"))
	}
	if root := strings.TrimSpace(os.Getenv("GROK_WORKSPACE_ROOT")); root != "" {
		dirs = append(dirs, filepath.Join(root, ".grok", "hooks"))
	}
	for _, dir := range dirs {
		files, _ := filepath.Glob(filepath.Join(dir, "*.json"))
		for _, path := range files {
			if grokFileRunsHook(path, event, command) {
				return true
			}
		}
	}
	return false
}

// grokFileRunsHook reports whether a Grok hook file has a matcher-less Beacon entry running command
// under event.
func grokFileRunsHook(path, event, command string) bool {
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	var file struct {
		Hooks map[string][]struct {
			Matcher string `json:"matcher"`
			Hooks   []struct {
				Command string `json:"command"`
			} `json:"hooks"`
		} `json:"hooks"`
	}
	if json.Unmarshal(data, &file) != nil {
		return false
	}
	for _, group := range file.Hooks[event] {
		if matcher := strings.TrimSpace(group.Matcher); matcher != "" && matcher != "*" {
			continue
		}
		for _, hook := range group.Hooks {
			if hookcmd.Runs(hook.Command, "grok", command) && entryRunsThisBinary(hook.Command) {
				return true
			}
		}
	}
	return false
}

// grokEventEnvName is the spelling Grok gives an event in GROK_HOOK_EVENT: the hook file's
// PascalCase name in snake_case, so PostToolUseFailure is post_tool_use_failure.
func grokEventEnvName(event string) string {
	var b strings.Builder
	for i, r := range event {
		if r >= 'A' && r <= 'Z' {
			if i > 0 {
				b.WriteByte('_')
			}
			r += 'a' - 'A'
		}
		b.WriteRune(r)
	}
	return b.String()
}
