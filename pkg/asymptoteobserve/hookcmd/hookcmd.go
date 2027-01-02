// Package hookcmd recognises the hook commands Beacon's endpoint install writes into a runtime's
// config. The installer (cli/beacon) uses it to find its own hooks for status, repair and
// uninstall; the hooks binary (cli/beacon-hooks) uses it to tell whether Beacon's Cursor hooks
// already cover an event. Both must agree, which is why it is one package.
package hookcmd

import "strings"

// Binary stems a Beacon hook command may run: the current binary and the one older versions
// installed.
const (
	BinaryStem       = "beacon-hooks"
	LegacyBinaryStem = "asym-hooks"
)

// CursorEvents names the Cursor hooks.json event(s) the installer wires each beacon-hooks
// subcommand to. The installer writes Cursor's hooks from it, and the hooks binary only trusts a
// Beacon entry for a subcommand under one of these events.
var CursorEvents = map[string][]string{
	"session-start":  {"sessionStart"},
	"prompt-submit":  {"beforeSubmitPrompt"},
	"pre-tool":       {"preToolUse"},
	"agent-thought":  {"afterAgentThought"},
	"agent-response": {"afterAgentResponse"},
	"post-tool":      {"afterFileEdit", "postToolUse", "postToolUseFailure"},
	"stop":           {"stop"},
	"session-end":    {"sessionEnd"},
}

// CortexEvents names the Snowflake Cortex Code hook event the installer wires each beacon-hooks
// subcommand to. The installer writes Cortex Code's hooks from it, and the hooks binary reads it
// to decide whether Beacon's Cortex Code hooks already record an event that Cortex Code is also
// handing to Beacon's Claude Code hook: Cortex Code runs the hooks in ~/.claude/settings.json too.
var CortexEvents = map[string]string{
	"session-start":  "SessionStart",
	"prompt-submit":  "UserPromptSubmit",
	"pre-tool":       "PreToolUse",
	"post-tool":      "PostToolUse",
	"stop":           "Stop",
	"session-end":    "SessionEnd",
	"subagent-start": "SubagentStart",
	"subagent-stop":  "SubagentStop",
	"pre-compact":    "PreCompact",
}

// GrokEvents names the Grok Build hook event(s) the installer wires each beacon-hooks subcommand
// to. The installer writes Grok's hook file from it, and the hooks binary reads it to decide
// whether Beacon's Grok hooks already record an event that Grok is also handing to Beacon's Claude
// Code or Cursor hook: Grok runs the hooks in ~/.claude/settings.json and ~/.cursor/hooks.json too.
var GrokEvents = map[string][]string{
	"session-start":  {"SessionStart"},
	"prompt-submit":  {"UserPromptSubmit"},
	"pre-tool":       {"PreToolUse"},
	"post-tool":      {"PostToolUse", "PostToolUseFailure"},
	"stop":           {"Stop"},
	"session-end":    {"SessionEnd"},
	"subagent-start": {"SubagentStart"},
	"subagent-stop":  {"SubagentStop"},
	"pre-compact":    {"PreCompact"},
	"post-compact":   {"PostCompact"},
}

// DevinEvents names the Devin CLI hook event the installer wires each beacon-hooks subcommand to.
// The installer writes Devin's hooks from it, and the hooks binary reads it to decide whether
// Beacon's Devin hooks already record an event that Devin is also handing to Beacon's Claude Code
// hook: Devin CLI, and Devin Local in Devin Desktop, run the hooks in ~/.claude/settings.json too.
var DevinEvents = map[string]string{
	"session-start":      "SessionStart",
	"prompt-submit":      "UserPromptSubmit",
	"pre-tool":           "PreToolUse",
	"permission-request": "PermissionRequest",
	"post-tool":          "PostToolUse",
	"stop":               "Stop",
	"session-end":        "SessionEnd",
}

// CodexEvents names the Codex hook event the installer wires each beacon-hooks subcommand to. The
// installer writes Codex's hooks from it, and the hooks binary reads it to decide whether the
// managed copy in Codex's system hooks file (CodexManagedHooksPath) already runs a hook that a
// person's own ~/.codex/hooks.json also runs: Codex runs both, and dedupes neither.
var CodexEvents = map[string]string{
	"codex-session-context":    "SessionStart",
	"codex-assistant-response": "Stop",
	"subagent-start":           "SubagentStart",
	"subagent-stop":            "SubagentStop",
}

// IsEndpointHook decides whether command is one an endpoint install wrote for platform ("" for
// any platform).
//
// Both directions are costly. A false negative makes repair add a second hook beside the first
// and leaves uninstall's behind; a false positive rewrites or deletes a hook somebody else
// installed.
//
// The executable has to be the hooks binary, and running it is not enough on its own: every
// command an install has written also carries endpoint settings or, for the legacy binary, the
// platform. A Beacon-named binary with neither is not something Beacon wrote -- every installer
// has named the platform since the first one -- so claiming it would only ever delete a user's
// own hook.
func IsEndpointHook(command, platform string) bool {
	fields := Fields(command)
	hasPlatform := platform == "" || hasPlatform(fields, platform)
	beacon, legacy := binaries(fields)

	if carriesEndpointSettings(fields) && beacon {
		return hasPlatform || !namesPlatform(fields)
	}
	return legacy && hasPlatform
}

// Runs reports whether command is an endpoint hook that explicitly names platform and runs
// subcommand, which every Beacon hook command ends with.
func Runs(command, platform, subcommand string) bool {
	fields := Fields(command)
	if len(fields) == 0 || fields[len(fields)-1] != subcommand || !hasPlatform(fields, platform) {
		return false
	}
	return IsEndpointHook(command, platform)
}

// HasPlatform reports whether command names platform with --platform.
func HasPlatform(command, platform string) bool {
	return hasPlatform(Fields(command), platform)
}

// CarriesEndpointSettings reports whether a command was written by an endpoint install, as
// opposed to being some other invocation of the same binary.
//
// Two spellings, because the values moved from the environment to flags. An inline
// `BEACON_ENDPOINT_MODE=1 ...` prefix is a POSIX shell construct that neither Windows shell
// accepts, so a Windows hook carries `--log`/`--config`/`--cli` instead. Both must be recognized:
// already installed POSIX hooks use the prefix, and until a repair rewrites them one machine has
// both.
func CarriesEndpointSettings(command string) bool {
	return carriesEndpointSettings(Fields(command))
}

func carriesEndpointSettings(fields []string) bool {
	for _, field := range fields {
		if field == "BEACON_ENDPOINT_MODE=1" {
			return true
		}
		// --cli is no longer written (inventory comes from the scheduled job, not the hook), but
		// it is still recognized so hooks installed by older versions are repaired and removed.
		for _, name := range []string{"--log", "--config", "--cli"} {
			if field == name || strings.HasPrefix(field, name+"=") {
				return true
			}
		}
	}
	return false
}

// binaries reports whether the command's executable is the Beacon or legacy hooks binary.
//
// Only the executable counts: the first token after an optional `env` and any `VAR=value`
// assignments, which is where every installer has put the binary. A token anywhere else that
// mentions the binary -- `echo beacon-hooks`, a log file named after it -- is an argument to some
// other program. Its basename, with either path separator and with any `.exe` dropped, must end
// with the stem, so `beacon-hooks.exe` and a renamed `old-beacon-hooks` both count while a user's
// `my-beacon-hooks-wrapper.sh` does not, and a directory named after the binary is not the binary.
func binaries(fields []string) (beacon, legacy bool) {
	name := executable(fields)
	name = name[strings.LastIndexAny(name, `/\`)+1:]
	if len(name) > len(".exe") && strings.EqualFold(name[len(name)-len(".exe"):], ".exe") {
		name = name[:len(name)-len(".exe")]
	}
	return strings.HasSuffix(name, BinaryStem), strings.HasSuffix(name, LegacyBinaryStem)
}

// FlagValue returns the value a hook command gives flag (such as "--log"), written either as
// `--log value` or `--log=value`, unquoted; "" when the command does not give it.
func FlagValue(command, flag string) string {
	fields := Fields(command)
	for i, field := range fields {
		if field == flag && i+1 < len(fields) {
			return fields[i+1]
		}
		if value, ok := strings.CutPrefix(field, flag+"="); ok {
			return value
		}
	}
	return ""
}

// Executable returns the program a hook command runs, unquoted, with the same prefixes skipped
// as executable: the path a runtime will start. It is "" when the command names no program.
func Executable(command string) string {
	return executable(Fields(command))
}

// executable returns the program a command runs, skipping the `env` and `VAR=value` prefixes
// POSIX hook commands have been written with (Hermes's were `env BEACON_ENDPOINT_MODE=1 ...`), and
// PowerShell's call operator `&`, which a Windows command for a runtime that runs hooks through
// PowerShell (Cortex Code) starts with so that the quoted path is run rather than printed.
func executable(fields []string) string {
	i := 0
	if i < len(fields) && fields[i] == "&" {
		i++
	}
	if i < len(fields) && fields[i][strings.LastIndex(fields[i], "/")+1:] == "env" {
		i++
	}
	for i < len(fields) && isAssignment(fields[i]) {
		i++
	}
	if i == len(fields) {
		return ""
	}
	return fields[i]
}

// isAssignment reports whether field is a shell `NAME=value` environment assignment.
func isAssignment(field string) bool {
	name, _, found := strings.Cut(field, "=")
	if !found || name == "" {
		return false
	}
	for i, r := range name {
		letter := r == '_' || (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z')
		if !letter && (i == 0 || r < '0' || r > '9') {
			return false
		}
	}
	return true
}

// namesPlatform reports whether a command specifies a platform at all. A command that carries
// endpoint settings but names none is treated as an any-platform install: the settings already
// show an endpoint install wrote it, and nothing ties it to one runtime. Both `--platform x` and
// `--platform=x` count.
func namesPlatform(fields []string) bool {
	for _, field := range fields {
		if field == "--platform" || strings.HasPrefix(field, "--platform=") {
			return true
		}
	}
	return false
}

func hasPlatform(fields []string, platform string) bool {
	for i, field := range fields {
		if field == "--platform" {
			return i+1 < len(fields) && fields[i+1] == platform
		}
		if value, found := strings.CutPrefix(field, "--platform="); found {
			return value == platform
		}
	}
	return false
}

// Fields splits a hook command into argv-like tokens, keeping quoted runs together.
//
// strings.Fields is not enough once paths contain spaces, as the default Windows install
// locations under %ProgramFiles% or a user profile routinely do. Quoting is stripped because
// callers compare against bare values like "cursor".
//
// Both quote characters, because the command may have been written for either shell -- POSIX
// hooks are single-quoted and Windows ones double-quoted. Backslash is not an escape: on Windows
// it is a path separator. The one exception is \' outside quotes, which is how a single quote in
// a value is written by closing the quoted run, writing \' and reopening it.
//
// A command that starts with PowerShell's call operator `&` (Cortex Code on Windows) is read with
// PowerShell's rules where they differ. Inside single quotes two quotes in a row are one literal
// quote, which is how powershellQuote writes a path such as C:\Users\o'brien.
//
// An unquoted `;` ends the command in either shell, so the `; exit $LASTEXITCODE` that passes the
// hook's exit code on (Cortex Code, and Claude Code on Windows, whose command has no `&` when it is
// written for both shells) is not taken for its arguments.
func Fields(command string) []string {
	var (
		fields  []string
		current strings.Builder
		quote   rune
		started bool
	)
	flush := func() {
		if started {
			fields = append(fields, current.String())
			current.Reset()
			started = false
		}
	}
	runes := []rune(command)
	powershell := strings.HasPrefix(strings.TrimLeft(command, " \t"), "&")
	for i := 0; i < len(runes); i++ {
		r := runes[i]
		switch {
		case powershell && quote == '\'' && r == '\'' && i+1 < len(runes) && runes[i+1] == '\'':
			current.WriteRune('\'')
			i++
		case quote == 0 && r == ';':
			flush()
			return fields
		case quote != 0:
			if r == quote {
				quote = 0
				break
			}
			current.WriteRune(r)
		case r == '\\' && i+1 < len(runes) && runes[i+1] == '\'':
			current.WriteRune('\'')
			started = true
			i++
		case r == '"' || r == '\'':
			// Marks the token as started even if the quotes turn out to be empty, so `--platform ""`
			// yields an empty value rather than dropping the argument and shifting every token after
			// it left by one.
			quote = r
			started = true
		case r == ' ' || r == '\t':
			flush()
		default:
			current.WriteRune(r)
			started = true
		}
	}
	flush()
	return fields
}
