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
// An MCP server's name is whatever its user called it, so a list can also name what a server runs
// (IsServerIdentity): a public package or a remote address. A hook that can tell sends it as one
// more spelling (MCPServerSpellings), and a hook that can't, or that predates it, decides by name.
//
// A control is also a policy rule (Expression), which a backtest and `beacon rules eval` run on
// recorded events. It holds of an event exactly when Violation holds of the spellings of the
// event's value (Spellings), so a control means the same in history as live, by name: an event
// does not record what a server runs.
//
// The hashes keep the cached table from being a readable copy of the lists. They are not secret
// from the person at the machine, who has the key and can try likely names.
package controlset

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"
	"unicode"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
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

// MaxEntries is the most names a control lists.
const MaxEntries = 500

// MaxEntryChars is the most characters a control's names may add up to. It keeps the control's
// rule (Expression) well under the rule engine's 100,000 code points with every character
// escaped. A model control's rule writes its names twice, once for Cursor's reasoning effort, so
// it holds half as much.
func MaxEntryChars(target string) int {
	if target == TargetModel {
		return 16000
	}
	return 32000
}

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
	// Pinned are those of Exact that name an MCP server the list also names by what it runs. On an
	// allowlist such a name counts only when the hook can't tell what the server runs, so another
	// server given the name is not allowed by it (Matcher.For).
	Pinned []string `json:"pinned,omitempty"`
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
	pinned map[string]struct{}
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
	if len(t.Pinned) > 0 {
		m.pinned = make(map[string]struct{}, len(t.Pinned))
		for _, h := range t.Pinned {
			m.pinned[strings.ToLower(h)] = struct{}{}
		}
	}
	return m
}

// For is the lists Violation takes to decide one event of these spellings: Lists, except that
// when they say what an MCP server runs, a pinned name is not listed by its own entry.
func (m *Matcher) For(spellings []string) func(name string) bool {
	if len(m.pinned) == 0 || m.target != TargetMCPServer || !slices.ContainsFunc(spellings, IsServerIdentity) {
		return m.Lists
	}
	return func(name string) bool { return m.lists(name, m.pinned) }
}

// Lists is true when name is listed: an exact entry, or a prefix entry it starts with. Every
// prefix an entry can have is looked up, the empty one (a bare "*") included.
func (m *Matcher) Lists(name string) bool { return m.lists(name, nil) }

// lists is Lists without the exact entries in except.
func (m *Matcher) lists(name string, except map[string]struct{}) bool {
	if name == "" {
		return false
	}
	hash := Hash(m.key, m.target, KindExact, name)
	if _, ok := m.exact[hash]; ok {
		if _, left := except[hash]; !left {
			return true
		}
	}
	if len(m.prefix) == 0 {
		return false
	}
	// A prefix lists what a server runs only when it names the kind itself: p* is for names, and says
	// nothing of pypi:<name>.
	shortest := 0
	if m.target == TargetMCPServer {
		shortest = len(identityScheme(name))
	}
	for i := shortest; i <= min(len(name), MaxEntryLength); i++ {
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
// value of the target) break nothing, and neither does an unknown list mode. lists is
// Matcher.For(spellings), or the platform's own reading of the list.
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

// Spellings are the spellings of an event's value of target, as the control's rule reads them
// (Expression): a model's with no model_id (ModelSpellings; cursor is the event's harness being
// Cursor), a skill's (SkillSpellings), or the one name of an MCP server or a harness.
func Spellings(target, value string, cursor bool) []string {
	switch target {
	case TargetModel:
		return ModelSpellings("", value, cursor)
	case TargetSkill:
		return SkillSpellings(value)
	case TargetMCPServer, TargetHarness:
		return NameSpellings(value)
	}
	return nil
}

// ModelSpellings are the distinct names one model goes by, model_id first: modelID and model as a
// harness gave them, each without a trailing [...] context marker (claude-opus-4-6[1m] is
// claude-opus-4-6). Cursor adds the reasoning effort to a model's id (grok-4.7-high at
// sessionStart, which carries no model_id; cursor-grok-4.6-medium beside model_id grok-4.6 on a
// prompt), so with cursor true model is also spelled without its effort, before model itself.
// Nothing else is changed, white space included: a value is read as it was recorded.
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
// plugin:deploy, plugin:group:deploy), each name after a ":", longest first, which only a
// denylist reads (Violation).
func SkillSpellings(name string) []string {
	if name == "" {
		return nil
	}
	out := []string{name}
	for i := range len(name) - 1 {
		if name[i] == ':' {
			out = append(out, name[i+1:])
		}
	}
	return out
}

// serverIdentities start what names an MCP server by what it runs, as Beacon Intel looks a
// package up (npm:<name>, pypi:<name>), or by where it is (ServerAddress).
var serverIdentities = []string{"npm:", "pypi:", "https://", "http://"}

// ServerAddress is a remote MCP server's identity: its scheme, host and any port that is not the
// scheme's own, https://<host>[:<port>] or http://…, in lower case. Never the path, the query or the
// user, which can hold a secret. It is "" for what is not a web address, for one on this machine,
// which says nothing of what answers there, and for a host written with letters an entry cannot
// have.
func ServerAddress(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return ""
	}
	scheme, port := u.Scheme, u.Port()
	switch scheme {
	case "ws":
		scheme = "http"
	case "wss":
		scheme = "https"
	case "http", "https":
	default:
		return ""
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if ip := net.ParseIP(host); host == "" || asymptoteobserve.IsLoopbackHost(host) || strings.HasSuffix(host, ".localhost") ||
		(ip != nil && ip.IsUnspecified()) || strings.ContainsFunc(host, func(r rune) bool { return r > unicode.MaxASCII }) {
		return ""
	}
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		port = ""
	}
	if port != "" {
		return scheme + "://" + net.JoinHostPort(host, port)
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return scheme + "://" + host
}

var notInToolName = regexp.MustCompile(`[^A-Za-z0-9_-]`)

// ToolServerName is an MCP server's name as most agents write it in a tool's, and so report it:
// my.server is my_server.
func ToolServerName(name string) string { return notInToolName.ReplaceAllString(name, "_") }

// identityScheme is what a server identity starts with, or "" for a name.
func identityScheme(s string) string {
	for _, scheme := range serverIdentities {
		if strings.HasPrefix(s, scheme) {
			return scheme
		}
	}
	return ""
}

// IsServerIdentity tells an MCP server entry or spelling that names what the server runs from one
// that is its name.
func IsServerIdentity(s string) bool { return identityScheme(s) != "" }

// WithheldIdentity stands for a server identity that must not be named, as a private package's: it
// says that the server runs something of this kind, and not what. No entry can be written so, which
// leaves only a prefix for the whole kind (npm:*) to list it.
func WithheldIdentity(identity string) string { return identityScheme(identity) + "?" }

// MCPServerSpellings are the name an MCP server is configured under and what the server runs, when
// that is known: its package, its address, or both for a package that bridges to a remote server.
// A name written like an identity says nothing of what runs, so it is read as most agents write it
// (ToolServerName).
func MCPServerSpellings(name string, identities ...string) []string {
	if name == "" {
		return nil
	}
	if IsServerIdentity(name) {
		name = ToolServerName(name)
	}
	spellings := []string{name}
	for _, identity := range identities {
		if IsServerIdentity(identity) && !contains(spellings, identity) {
			spellings = append(spellings, identity)
		}
	}
	return spellings
}

// NameSpellings is the one spelling of an MCP server's or a harness's name.
func NameSpellings(name string) []string {
	if name == "" {
		return nil
	}
	return []string{name}
}

func withoutContextMarker(v string) string {
	if strings.HasSuffix(v, "]") {
		if i := strings.LastIndex(v, "["); i > 0 {
			return v[:i]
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
