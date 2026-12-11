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

// runsCascadeUnderDevin reports whether a Cascade hook (~/.codeium/windsurf/hooks.json) is being
// executed by Devin CLI or Devin Local rather than by legacy Windsurf/Cascade.
//
// Because Cascade payloads never carry a `.jsonl` transcript_path, DEVIN_PROJECT_DIR alone cannot
// distinguish a real Devin hook run from a legacy Cascade IDE launched with an inherited variable.
// Devin's hook runner always sets DEVIN_PROJECT_DIR, CLAUDE_PROJECT_DIR (to the same project path),
// and DEVIN_TRACEPARENT together (measured on Devin CLI 3000.16.16, whereas Devin's exec shell sets
// neither DEVIN_PROJECT_DIR nor CLAUDE_PROJECT_DIR). Requiring all three ensures a legacy Cascade
// session is never silently suppressed.
func runsCascadeUnderDevin() bool {
	devinDir := strings.TrimSpace(os.Getenv("DEVIN_PROJECT_DIR"))
	if devinDir == "" {
		return false
	}
	if strings.TrimSpace(os.Getenv("CLAUDE_PROJECT_DIR")) != devinDir {
		return false
	}
	return strings.TrimSpace(os.Getenv("DEVIN_TRACEPARENT")) != ""
}

// devinRecordsCascadeHook reports whether Beacon's own Devin CLI hooks in ~/.config/devin/config.json
// already record live events for the Cascade hook subcommand Devin Local (or Devin CLI) is running
// from ~/.codeium/windsurf/hooks.json.
//
// Only prompt-submit, pre-tool, and post-tool are suppressed here because Devin CLI's own hooks
// record those events live. post_cascade_response (`cascade-response`) is kept because Devin's Stop
// hook carries no assistant reply text, and is relabelled onto devin-cli (see
// relabelCascadeResponseToDevin) so the reply stays in the same devin-cli session as the turn's
// prompt and tools instead of creating a reply-only devin-desktop session.
func devinRecordsCascadeHook(command string) bool {
	switch command {
	case "prompt-submit", "pre-tool", "post-tool":
		return devinRecordsThisHook(command, nil)
	default:
		return false
	}
}

// relabelCascadeResponseToDevin reports whether a post_cascade_response run invoked via
// `--platform devin-desktop` should be recorded under devin-cli (keyed by trajectory_id, which
// Devin sets to its own session_id) so the live reply lands in the same devin-cli session as the
// turn's prompt and tools rather than splitting into an orphan devin-desktop session.
//
// Only applies when Devin's own user hooks are actually recording the turn under devin-cli; when
// only devin-desktop hooks are installed (or under legacy Cascade), the reply stays devin-desktop
// beside the kept Cascade prompt and tool events.
func relabelCascadeResponseToDevin() bool {
	return hookCommand == "cascade-response" && runsCascadeUnderDevin() &&
		(devinRecordsThisHook("prompt-submit", nil) || devinRecordsThisHook("post-tool", nil))
}
