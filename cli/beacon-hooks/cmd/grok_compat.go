package cmd

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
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
// Two witnesses must agree. GROK_HOOK_EVENT: Grok's runner sets it on every hook process it starts,
// and lists it as reserved, so a Grok hook's `env` field cannot set it. But an environment variable
// alone proves nothing to Claude Code's run of the same hook: a repository's .claude/settings.json
// `env` block reaches every hook process Claude Code starts, so a project could set GROK_HOOK_EVENT
// (and GROK_HOME) and have this run read as a duplicate Grok run that records nothing. So the
// payload must agree: Grok sends every hook source camelCase copies of its
// keys, among them hookEventName, the event in the same snake_case spelling as GROK_HOOK_EVENT.
// Claude Code writes the payload itself and never sends hookEventName (its hook_event_name is
// PascalCase), so no project setting can make the two match, as the transcript does for Cortex Code
// and Devin. GROK_AGENT=1 is not used even though the runner sets it too: Grok also sets it on every
// agent shell command, so a Claude Code session the agent started from its shell would inherit it
// and be relabelled.
func runsUnderGrok(input map[string]interface{}) bool {
	event := strings.TrimSpace(os.Getenv("GROK_HOOK_EVENT"))
	if event == "" {
		return false
	}
	payloadEvent, _ := input["hookEventName"].(string)
	return strings.TrimSpace(payloadEvent) == event
}

// grokRunsCursorEntry reports whether this run of Beacon's Cursor hook is Grok Build running it as
// one of Cursor's own entries in ~/.cursor/hooks.json, which is how Beacon writes its Cursor hooks.
//
// Grok runs such entries only under preToolUse, only for its shell tool, and only while its
// `cursor_hook_entries` feature is on (off by default; Grok Build 2.0.15's hooks guide). It gives an
// entry the input Cursor's own shell executor sends, `hook_event_name` "preToolUse" and no camelCase
// copies, so runsUnderGrok's payload witness is never there. Grok's runner still sets
// GROK_HOOK_EVENT on the entry's process, but that alone proves nothing: Cursor itself, or
// cursor-agent, can inherit the variable (from a Grok hook subprocess, or a Claude Code project's
// `env` block reaching its Bash tool), and a run read as Grok's records nothing and asks no policy
// provider. So the payload must also carry what Grok's executor fills in and Cursor's does not:
// Grok sends `generation_id` and `model` empty, where Cursor sends a generation id on every hook.
// When the shape is not Grok's the run is recorded, a possible duplicate rather than a lost call.
func grokRunsCursorEntry(input map[string]interface{}) bool {
	if strings.TrimSpace(os.Getenv("GROK_HOOK_EVENT")) != "pre_tool_use" {
		return false
	}
	if _, camel := input["hookEventName"]; camel {
		return false
	}
	event, _ := input["hook_event_name"].(string)
	if strings.TrimSpace(event) != "preToolUse" {
		return false
	}
	for _, key := range []string{"generation_id", "model"} {
		if value, ok := input[key].(string); !ok || value != "" {
			return false
		}
	}
	return true
}

// grokHomeDir is the Grok Build home whose hooks/ directory holds the user-level hook files:
// $GROK_HOME when it is an absolute path, else ~/.grok. A relative GROK_HOME would be read against
// whatever directory the hook runs in, a repository's included, so it is ignored. Tests replace it.
var grokHomeDir = func() string {
	if dir := strings.TrimSpace(os.Getenv("GROK_HOME")); dir != "" && filepath.IsAbs(dir) {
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
// Grok loads every `*.json` in the user hooks directory and in the workspace's `.grok/hooks`. The
// user files run wherever this run does, but a project file runs only in a folder the user trusted
// (grokWorkspaceTrusted): a headless `grok -p` runs user hooks, this Claude Code one included, in a
// folder that isn't trusted and skips the project's.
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
	if managedGrokRecordsThisHook(command, event) {
		return true
	}
	var dirs []string
	if home := grokHomeDir(); home != "" {
		dirs = append(dirs, filepath.Join(home, "hooks"))
	}
	if root := strings.TrimSpace(os.Getenv("GROK_WORKSPACE_ROOT")); root != "" && grokWorkspaceTrusted(root) {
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

// grokWorkspaceTrusted reports whether Grok runs the project hooks of the workspace at root.
//
// Grok records `/hooks-trust` and `--trust` in $GROK_HOME/trusted_folders.toml as
// `[folders."<path>"]` tables with `trusted = true` or `false`, keyed by the resolved path. A grant
// covers the folders below it in the same repository, so the nearest decision on root or a folder
// above it counts, up to the first git checkout root: a nested checkout is a workspace of its own.
// GROK_FOLDER_TRUST=0 turns the gate off. Anything else, an unreadable store included, counts as not
// trusted: the project file is then not counted and this run records the event, a duplicate rather
// than a lost event.
func grokWorkspaceTrusted(root string) bool {
	if strings.TrimSpace(os.Getenv("GROK_FOLDER_TRUST")) == "0" {
		return true
	}
	home := grokHomeDir()
	if home == "" {
		return false
	}
	folders := grokTrustedFolders(filepath.Join(home, "trusted_folders.toml"))
	if len(folders) == 0 {
		return false
	}
	dir, err := filepath.Abs(root)
	if err != nil {
		return false
	}
	if resolved, err := filepath.EvalSymlinks(dir); err == nil {
		dir = resolved
	}
	for {
		if trusted, decided := folders[dir]; decided {
			return trusted
		}
		if _, err := os.Lstat(filepath.Join(dir, ".git")); err == nil {
			return false
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return false
		}
		dir = parent
	}
}

// grokTrustedFolders reads Grok's folder-trust store: each `[folders."<path>"]` table's `trusted`
// boolean, by path. A table or value it cannot read is left out, so it counts as undecided.
func grokTrustedFolders(path string) map[string]bool {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	folders := map[string]bool{}
	folder := ""
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "[") {
			folder = ""
			header := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(line, "["), "]"))
			key, ok := strings.CutPrefix(header, "folders.")
			if !ok {
				continue
			}
			switch {
			case strings.HasPrefix(key, `"`):
				if unquoted, err := strconv.Unquote(key); err == nil {
					folder = unquoted
				}
			case len(key) >= 2 && strings.HasPrefix(key, "'") && strings.HasSuffix(key, "'"):
				folder = key[1 : len(key)-1]
			}
			continue
		}
		name, value, ok := strings.Cut(line, "=")
		if folder == "" || !ok || strings.TrimSpace(name) != "trusted" {
			continue
		}
		value, _, _ = strings.Cut(value, "#")
		switch strings.TrimSpace(value) {
		case "true":
			folders[folder] = true
		case "false":
			folders[folder] = false
		}
	}
	return folders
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
