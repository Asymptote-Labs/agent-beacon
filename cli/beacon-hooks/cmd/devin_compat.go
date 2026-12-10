package cmd

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/hookcmd"
)

// devinCLIPlatform is the platform a run of Beacon's Claude Code hook switches to when Devin
// started it: Devin CLI and Devin Local in Devin Desktop share one agent harness and one hook
// payload, which the devin-cli paths already read.
const devinCLIPlatform = "devin-cli"

// runsUnderDevin reports whether a hook installed for Claude Code is being run by Devin.
//
// Devin CLI, and Devin Local in Devin Desktop, load the hooks in ~/.claude/settings.json, ~/.claude.json
// and a project's .claude/settings*.json beside their own while `read_config_from.claude` is on,
// which is its default, and run them with Devin's own payloads. So once Beacon was installed for
// Claude Code, every Devin session was recorded as claude_code, and a second time as devin-cli once
// Beacon's Devin hooks were installed too.
//
// Devin sets DEVIN_PROJECT_DIR for every hook it runs; Claude Code does not. The transcript is the
// second witness, as for Cortex Code: a Claude Code session started from a Devin agent's shell
// inherits the variable, but Claude Code names its JSON Lines transcript in every payload and Devin
// sends no transcript_path at all.
func runsUnderDevin(input map[string]interface{}) bool {
	if strings.TrimSpace(os.Getenv("DEVIN_PROJECT_DIR")) == "" {
		return false
	}
	return !strings.HasSuffix(getFirstStr(input, "transcript_path", "transcriptPath"), ".jsonl")
}

// devinUserConfigPath is the user config where `beacon endpoint install` writes Beacon's Devin CLI
// hooks, under its `hooks` key: ~/.config/devin/config.json. Tests replace it.
var devinUserConfigPath = func() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".config", "devin", "config.json")
}

// devinRecordsThisHook reports whether Beacon's own Devin hooks run command for the event in
// input, so that a run of Beacon's Claude Code hook that Devin started is a second recording of
// the same event.
//
// Only the user config counts. Every Devin session reads it, so an entry there runs wherever this
// run does. A project-level install (`.devin/hooks.v1.json`) is not counted: whether Devin loads
// it depends on the workspace and its trust, which this run cannot see, and suppressing this run
// when it does not would lose the event. A duplicate beats a lost event.
//
// Only an entry under the event Beacon's installer wires the subcommand to counts
// (hookcmd.DevinEvents), matching the payload's hook_event_name when present (so a Claude-only
// event like PostToolUseFailure is never suppressed by a Devin PostToolUse entry), with no
// narrowing matcher, naming the devin-cli platform or the devin spelling older installs wrote, and
// starting this very binary (entryRunsThisBinary). A file that cannot be read or parsed counts as
// not installed.
func devinRecordsThisHook(command string, input map[string]interface{}) bool {
	event := hookcmd.DevinEvents[command]
	if event == "" {
		return false
	}
	if hookEvent := strings.TrimSpace(getFirstStr(input, "hook_event_name", "hookEventName")); hookEvent != "" && hookEvent != event {
		return false
	}
	return settingsFileRunsHook(devinUserConfigPath(), event, command, devinCLIPlatform, "devin")
}

// applyCompatHookSource tags events that arrived via a foreign hook configuration relabelled to
// devin-cli (e.g. Devin executing ~/.claude/settings.json). Session sync's LiveCoverage checks
// this marker so a session recorded only through Claude Code's matcher-narrowed hooks is not
// treated as having full native Devin hook coverage.
func applyCompatHookSource(fields map[string]interface{}) {
	if fields == nil || declaredPlatform == "" || declaredPlatform == platformFlag || platformFlag != devinCLIPlatform {
		return
	}
	fields["raw"] = mergeNested(fields["raw"], map[string]interface{}{"beacon_compat_source": declaredPlatform})
}
