package asymptoteobserve

import "strings"

// skillNameLimit bounds the skill name SkillName returns: it comes from a tool's arguments, which
// the model writes. A policy entry is at most 200 characters, so a cut never decides a match.
const skillNameLimit = 256

// SkillName returns the agent skill a tool call loads, or "" when the call loads none. It is the
// one reader of a skill's name, shared by the hook adapter (Event.Skill on a tool event) and the
// enforcement event (policyevent.FromEnforceRequest), so a rule on e.skill.name reads a tool call
// the same live and in history.
//
// A skill the user types (Claude Code's /name, which runs no tool) is read only live: the
// enforcement hook names it from Claude Code's UserPromptExpansion, which the telemetry hooks do
// not receive, and the prompt they record is the line as typed, which does not tell a skill from a
// built-in command. So no recorded event names it, and a backtest or `beacon rules eval` of a
// skill rule sees tool calls only.
//
//   - Claude Code's `Skill` tool names the skill in its `skill` argument. A plugin's skill is
//     `<plugin>:<skill>`, kept as written.
//   - A Pi-family runtime (Oh My Pi) reads a skill's SKILL.md, or a file it bundles, with its
//     `read` tool on `skill://<name>[/<file>]`, optionally behind the `@` mention marker. The name
//     is the URI's first segment, without a `:` line selector.
//
// The name is kept as the runtime gives it (case included), trimmed and bounded.
func SkillName(toolName string, input map[string]interface{}) string {
	var name string
	switch strings.ToLower(strings.TrimSpace(toolName)) {
	case "skill":
		name, _ = input["skill"].(string)
	case "read":
		path, _ := input["path"].(string)
		name = skillURIName(path)
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return ""
	}
	return TruncateString(name, skillNameLimit)
}

// skillURIName is the skill a `skill://<name>[/<file>]` target names, or "".
func skillURIName(target string) string {
	target = strings.TrimPrefix(strings.TrimSpace(target), "@")
	scheme, rest, ok := strings.Cut(target, "://")
	if !ok || !strings.EqualFold(scheme, "skill") {
		return ""
	}
	if i := strings.IndexAny(rest, "/?#:"); i >= 0 {
		rest = rest[:i]
	}
	return rest
}
