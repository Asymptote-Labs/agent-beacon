package controlset

import (
	"fmt"
	"regexp"
	"strings"
)

// entryPattern is what an entry may be: letters, digits and . _ : / @ + -, starting with a letter
// or digit, with an optional * at the end (a prefix). The charset holds no quote, backslash or
// bracket, which is what lets Expression quote an entry in a CEL string and escape it in a pattern.
var entryPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/@+-]*\*?$`)

// ValidEntry reports whether entry is one a control may list: entryPattern, at most
// MaxEntryLength characters.
func ValidEntry(entry string) bool {
	return len(entry) <= MaxEntryLength && entryPattern.MatchString(entry)
}

// CheckEntries says what is wrong with a list of target, as the platform stores it (repeats
// already dropped), or nil: an unknown target or list mode, an invalid entry, too many entries or
// characters (MaxEntries, MaxEntryChars), a repeat, or a denylist with no entries.
func CheckEntries(target, listMode string, entries []string) error {
	if Field(target) == "" {
		return fmt.Errorf("controlset: unknown target %q", target)
	}
	if listMode != ListAllow && listMode != ListDeny {
		return fmt.Errorf("controlset: unknown list mode %q", listMode)
	}
	if len(entries) > MaxEntries {
		return fmt.Errorf("controlset: %d entries, at most %d", len(entries), MaxEntries)
	}
	chars := 0
	seen := make(map[string]bool, len(entries))
	for _, e := range entries {
		if !ValidEntry(e) {
			return fmt.Errorf("controlset: invalid entry %q", e)
		}
		if seen[e] {
			return fmt.Errorf("controlset: repeated entry %q", e)
		}
		seen[e] = true
		chars += len(e)
	}
	if limit := MaxEntryChars(target); chars > limit {
		return fmt.Errorf("controlset: entries add up to %d characters, at most %d", chars, limit)
	}
	if listMode == ListDeny && len(entries) == 0 {
		return fmt.Errorf("controlset: a denylist needs at least one entry")
	}
	return nil
}

// Field is the event field a target's rule reads, or "" for an unknown target.
func Field(target string) string {
	switch target {
	case TargetMCPServer:
		return "e.mcp.server"
	case TargetSkill:
		return "e.skill.name"
	case TargetModel:
		return "e.model"
	case TargetHarness:
		return "e.harness.name"
	}
	return ""
}

// EventKinds are the policy event_kinds of a target's rules, one rule each with the same
// Expression: where the hooks stop the agent for it. An MCP server is stopped at its tool calls;
// a skill at the Skill tool's call and at a typed /skill, a prompt. A model or a harness is
// decided at a session's start and on a model switch, and stopped at every prompt and tool call
// of the session after that. A "session" rule looks at the whole session after the fact and
// cannot block, so it is never a control's. nil for an unknown target.
func EventKinds(target string) []string {
	switch target {
	case TargetMCPServer:
		return []string{"tool_call"}
	case TargetSkill, TargetModel, TargetHarness:
		return []string{"prompt", "tool_call"}
	}
	return nil
}

// cursorHarness is the harness.name of the events Cursor's hooks write, whose model carries the
// reasoning effort (ModelSpellings).
const cursorHarness = "cursor"

// Expression is a control as a policy rule's CEL match. It holds of an event exactly when
// Violation(target, listMode, Spellings(target, v, cursor), list) does, where v is the event's
// value of Field(target), cursor is its harness.name being "cursor", and list is entries as the
// platform matches them (an exact name, or a prefix for an entry ending in "*").
//
// Entries are taken as the platform stores them: each repeat after the first is dropped, then
// CheckEntries must pass. The rule names its field once to test that the event has a value, then
// the exact entries and the prefixes, each in the order of their first appearance:
//
//   - an MCP server, a harness, and a skill on an allowlist (its full name): F in [exact] and
//     F.startsWith(prefix);
//   - a skill on a denylist (its name and each name after a ":"): one pattern,
//     (?:^|:)(?:exact$|prefix);
//   - a model: a pattern for the exact entries followed by an optional [...] context marker, a
//     second for an exact entry with Cursor's effort and the marker, read only when the harness
//     is Cursor, and F.startsWith(prefix), which a marker or an effort never changes.
//
// A denylist is `F != "" && (...)`, an allowlist `F != "" && !(...)`, and an empty allowlist
// `F != ""`. beacon-mdr's SQL generator writes the same text for the same list (golden vectors).
func Expression(target, listMode string, entries []string) (string, error) {
	var stored []string
	seen := make(map[string]bool, len(entries))
	for _, e := range entries {
		if !seen[e] {
			seen[e] = true
			stored = append(stored, e)
		}
	}
	if err := CheckEntries(target, listMode, stored); err != nil {
		return "", err
	}
	f := Field(target)
	var exact, prefix []string
	for _, e := range stored {
		if p, ok := strings.CutSuffix(e, "*"); ok {
			prefix = append(prefix, p)
		} else {
			exact = append(exact, e)
		}
	}
	var parts []string
	switch {
	case target == TargetSkill && listMode == ListDeny:
		alts := make([]string, 0, len(stored))
		for _, e := range exact {
			alts = append(alts, patternOf(e)+"$")
		}
		for _, p := range prefix {
			alts = append(alts, patternOf(p))
		}
		parts = append(parts, f+`.matches(r"(?:^|:)(?:`+strings.Join(alts, "|")+`)")`)
	case target == TargetModel:
		if len(exact) > 0 {
			names := make([]string, len(exact))
			for i, e := range exact {
				names[i] = patternOf(e)
			}
			const marker = `(?:\[[^\[]*\])?$`
			efforts := make([]string, len(cursorEfforts))
			for i, effort := range cursorEfforts {
				efforts[i] = strings.TrimPrefix(effort, "-")
			}
			alt := "^(?:" + strings.Join(names, "|") + ")"
			parts = append(parts,
				f+`.matches(r"`+alt+marker+`")`,
				`(e.harness.name == "`+cursorHarness+`" && `+f+`.matches(r"`+alt+`-(?:`+strings.Join(efforts, "|")+`)`+marker+`"))`)
		}
		for _, p := range prefix {
			parts = append(parts, f+`.startsWith("`+p+`")`)
		}
	default:
		if len(exact) > 0 {
			parts = append(parts, f+` in ["`+strings.Join(exact, `", "`)+`"]`)
		}
		for _, p := range prefix {
			parts = append(parts, f+`.startsWith("`+p+`")`)
		}
	}
	if len(parts) == 0 {
		return f + ` != ""`, nil
	}
	not := ""
	if listMode == ListAllow {
		not = "!"
	}
	return f + ` != "" && ` + not + "(" + strings.Join(parts, " || ") + ")", nil
}

// patternOf is a valid entry (or a prefix's stem) as a literal in an RE2 pattern: of its charset
// only . and + are special there.
func patternOf(entry string) string {
	return strings.NewReplacer(".", `\.`, "+", `\+`).Replace(entry)
}
