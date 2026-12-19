// Package controlset is the shared form of an organization's agent controls: allow and deny lists
// of MCP servers, skills, models and agent harnesses.
//
// The platform decides every control: a hook sends the names an agent reported (Spellings) and
// the platform checks them against the list. So that an allowed call needs no round trip, and a
// control still holds while the platform can't be reached, the platform also gives a hook each
// control as a Table: the HMAC-SHA256 of every entry under the organization's key, never the
// entries. A hook looks a name up in its Table (Matcher) and asks the platform only when the
// answer may be a violation; it decides from the Table alone only when the platform does not
// answer. Violation is the one rule both sides apply to the spellings.
//
// The hashes keep the cached table from being a readable copy of the lists. They are not secret
// from the person at the machine, who has the key and can try likely names.
package controlset

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"
)

// The targets a control lists, and its two list modes.
const (
	TargetMCPServer = "mcp_server"
	TargetSkill     = "skill"
	TargetModel     = "model"
	TargetHarness   = "harness"

	ListAllow = "allow"
	ListDeny  = "deny"
)

// The two kinds of entry: a name, and a prefix (an entry ending in "*", hashed without it).
const (
	KindExact  = "exact"
	KindPrefix = "prefix"
)

// MaxEntryLength is the longest entry a control holds (the platform refuses longer ones), so a
// lookup never hashes a longer prefix of a name.
const MaxEntryLength = 200

// domain separates these hashes from any other use of an organization's key.
const domain = "beacon-controls/v1"

// Hash is the hex HMAC-SHA256, under key, of one entry of a target's list: its kind and name.
func Hash(key []byte, target, kind, name string) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(domain + "\x00" + target + "\x00" + kind + "\x00" + name))
	return hex.EncodeToString(mac.Sum(nil))
}

// Compile is a list's entries as a Table carries them: an entry ending in "*" is the hash of the
// prefix before it, any other the hash of the name. Each list is sorted and without repeats, so
// the order of the entries is not carried either.
func Compile(key []byte, target string, entries []string) (exact, prefix []string) {
	seenExact, seenPrefix := map[string]bool{}, map[string]bool{}
	for _, entry := range entries {
		if p, ok := strings.CutSuffix(entry, "*"); ok {
			if h := Hash(key, target, KindPrefix, p); !seenPrefix[h] {
				seenPrefix[h] = true
				prefix = append(prefix, h)
			}
			continue
		}
		if h := Hash(key, target, KindExact, entry); !seenExact[h] {
			seenExact[h] = true
			exact = append(exact, h)
		}
	}
	sort.Strings(exact)
	sort.Strings(prefix)
	return exact, prefix
}

// Table is one control as the platform gives it to a hook: what it lists and how, and the hashes
// of its entries.
type Table struct {
	PolicyID   string `json:"policy_id"`
	PolicyName string `json:"policy_name"`
	// Mode is "enforce" or "monitor".
	Mode     string `json:"mode"`
	Target   string `json:"target"`
	ListMode string `json:"list_mode"`
	// Reason is what a hook shows when it blocks by this control without the platform.
	Reason string   `json:"reason"`
	Exact  []string `json:"exact"`
	Prefix []string `json:"prefix"`
}

// Valid is false for a table no hook can decide by: an unknown target or list mode.
func (t Table) Valid() bool {
	switch t.Target {
	case TargetMCPServer, TargetSkill, TargetModel, TargetHarness:
	default:
		return false
	}
	return t.ListMode == ListAllow || t.ListMode == ListDeny
}

// Matcher answers whether a name is on one table's list.
type Matcher struct {
	key    []byte
	target string
	exact  map[string]struct{}
	prefix map[string]struct{}
}

// Matcher reads t's hashes under key.
func (t Table) Matcher(key []byte) *Matcher {
	m := &Matcher{key: key, target: t.Target, exact: make(map[string]struct{}, len(t.Exact)), prefix: make(map[string]struct{}, len(t.Prefix))}
	for _, h := range t.Exact {
		m.exact[strings.ToLower(h)] = struct{}{}
	}
	for _, h := range t.Prefix {
		m.prefix[strings.ToLower(h)] = struct{}{}
	}
	return m
}

// Lists is true when name is listed: an exact entry, or a prefix entry it starts with.
func (m *Matcher) Lists(name string) bool {
	if name == "" {
		return false
	}
	if _, ok := m.exact[Hash(m.key, m.target, KindExact, name)]; ok {
		return true
	}
	if len(m.prefix) == 0 {
		return false
	}
	for i := 1; i <= min(len(name), MaxEntryLength); i++ {
		if _, ok := m.prefix[Hash(m.key, m.target, KindPrefix, name[:i])]; ok {
			return true
		}
	}
	return false
}

// Violation decides one control on the spellings of its target's value, the value's own name
// first. A denylist is broken when any spelling is listed; an allowlist when none is, except that
// a skill is read by its full name alone on an allowlist, so allowing deploy does not let any
// plugin's deploy through. value is the spelling that decided. No spellings (the event names no
// value of the target) break nothing, and neither does an unknown list mode.
func Violation(target, listMode string, spellings []string, lists func(string) bool) (violates bool, value string) {
	if len(spellings) == 0 {
		return false, ""
	}
	switch listMode {
	case ListDeny:
		for _, s := range spellings {
			if lists(s) {
				return true, s
			}
		}
		return false, ""
	case ListAllow:
		if target == TargetSkill {
			spellings = spellings[:1]
		}
		for _, s := range spellings {
			if lists(s) {
				return false, ""
			}
		}
		return true, spellings[0]
	}
	return false, ""
}

// cursorEfforts are the reasoning efforts Cursor appends to a model's id. Never a suffix that is
// part of another model's id (gpt-5.1-codex-max, claude-4.5-sonnet-thinking).
var cursorEfforts = []string{"-minimal", "-low", "-medium", "-high", "-xhigh"}

// ModelSpellings are the distinct names one model goes by, model_id first: modelID and model as a
// harness gave them, each without a trailing [...] context marker (claude-opus-4-6[1m] is
// claude-opus-4-6). Cursor adds the reasoning effort to a model's id (grok-4.7-high at
// sessionStart, which carries no model_id; cursor-grok-4.6-medium beside model_id grok-4.6 on a
// prompt), so with cursor true model is also spelled without its effort, before model itself.
func ModelSpellings(modelID, model string, cursor bool) []string {
	var out []string
	add := func(v string) {
		if v != "" && !contains(out, v) {
			out = append(out, v)
		}
	}
	add(withoutContextMarker(modelID))
	model = withoutContextMarker(model)
	if cursor {
		add(withoutCursorEffort(model))
	}
	add(model)
	return out
}

// SkillSpellings are a skill's name and, for a nested or plugin skill (apps/web:deploy,
// plugin:deploy), the name after the last ":", which only a denylist reads (Violation).
func SkillSpellings(name string) []string {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil
	}
	out := []string{name}
	if i := strings.LastIndex(name, ":"); i >= 0 {
		if short := strings.TrimSpace(name[i+1:]); short != "" && short != name {
			out = append(out, short)
		}
	}
	return out
}

// NameSpellings is the one spelling of an MCP server's or a harness's name.
func NameSpellings(name string) []string {
	if name = strings.TrimSpace(name); name == "" {
		return nil
	}
	return []string{name}
}

func withoutContextMarker(v string) string {
	v = strings.TrimSpace(v)
	if strings.HasSuffix(v, "]") {
		if i := strings.LastIndex(v, "["); i > 0 {
			v = strings.TrimSpace(v[:i])
		}
	}
	return v
}

func withoutCursorEffort(model string) string {
	for _, effort := range cursorEfforts {
		if id := strings.TrimSuffix(model, effort); id != model && id != "" {
			return id
		}
	}
	return model
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
