package controlset

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/threatrules"
)

// vectorsPath is the golden file the platform also tests against (copies in beacon-mdr's
// asymptote-edge tests and its SQL tests): the hashes of known entries under a known key, the
// tables they compile to, the decisions Violation makes, the rules Expression writes, and the
// lists it refuses. UPDATE_GOLDEN=1 rewrites it from the cases below.
var vectorsPath = filepath.Join("testdata", "vectors.json")

var vectorKey = func() []byte {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	return key
}()

type hashVector struct {
	Target string `json:"target"`
	Kind   string `json:"kind"`
	Name   string `json:"name"`
	Hash   string `json:"hash"`
}

type tableVector struct {
	Target  string   `json:"target"`
	Entries []string `json:"entries"`
	Exact   []string `json:"exact"`
	Prefix  []string `json:"prefix"`
}

type decisionVector struct {
	Name     string   `json:"name"`
	Target   string   `json:"target"`
	ListMode string   `json:"list_mode"`
	Entries  []string `json:"entries"`
	// Field is the event's value of the target the spellings are read from (Spellings), when they
	// are one recorded value's; Cursor is the event's harness being Cursor. A decision with a field
	// is also one the control's rule (Expression) makes on that event.
	Field  *string `json:"field,omitempty"`
	Cursor bool    `json:"cursor,omitempty"`
	// Pinned are the entries that count only when the spellings don't say what the server runs
	// (Table.Pinned).
	Pinned    []string `json:"pinned,omitempty"`
	Spellings []string `json:"spellings"`
	Violation bool     `json:"violation"`
	Value     string   `json:"value"`
}

// expressionVector is the rule Expression writes for a list, byte for byte, and its event_kind.
type expressionVector struct {
	Target     string   `json:"target"`
	ListMode   string   `json:"list_mode"`
	Entries    []string `json:"entries"`
	EventKinds []string `json:"event_kinds"`
	Expression string   `json:"expression"`
}

// refusedVector is a list Expression refuses, as the platform does.
type refusedVector struct {
	Name     string   `json:"name"`
	Target   string   `json:"target"`
	ListMode string   `json:"list_mode"`
	Entries  []string `json:"entries"`
}

// identityVector is an MCP server's entry or spelling, and whether it names what the server runs
// (IsServerIdentity).
type identityVector struct {
	Entry    string `json:"entry"`
	Identity bool   `json:"identity"`
}

// addressVector is a remote MCP server's URL and its identity, "" when it has none (ServerAddress).
type addressVector struct {
	URL     string `json:"url"`
	Address string `json:"address"`
}

// toolNameVector is a server's configured name and the one agents report (ToolServerName).
type toolNameVector struct {
	Name     string `json:"name"`
	ToolName string `json:"tool_name"`
}

type vectors struct {
	Comment          string             `json:"comment"`
	Domain           string             `json:"domain"`
	Key              string             `json:"key"`
	Hashes           []hashVector       `json:"hashes"`
	Tables           []tableVector      `json:"tables"`
	Decisions        []decisionVector   `json:"decisions"`
	ServerIdentities []identityVector   `json:"server_identities"`
	ServerAddresses  []addressVector    `json:"server_addresses"`
	ServerToolNames  []toolNameVector   `json:"server_tool_names"`
	Expressions      []expressionVector `json:"expressions"`
	Refused          []refusedVector    `json:"refused"`
}

var identityCases = []identityVector{
	{"npm:@playwright/mcp", true}, {"npm:@acme/*", true}, {"pypi:mcp-server-fetch", true},
	{"https://mcp.example.com", true}, {"http://mcp.internal:8080", true},
	{"github", false}, {"npm", false}, {"my-npm:x", false}, {"NPM:x", false}, {"docker:mcp/github", false},
	{"https", false}, {"plugin:tools:db", false}, {"", false},
}

var addressCases = []addressVector{
	{"https://MCP.Example.com:443/sse/s3cret?key=1#x", "https://mcp.example.com"},
	{"https://user:pass@mcp.example.com.:8443/", "https://mcp.example.com:8443"},
	{"https://mcp.example.com./x", "https://mcp.example.com"},
	{"wss://mcp.example.com/socket", "https://mcp.example.com"},
	{"ws://mcp.internal:9000", "http://mcp.internal:9000"},
	{"http://mcp.internal:80", "http://mcp.internal"},
	{"http://[2001:db8::1]/", "http://[2001:db8::1]"},
	{"https://xn--bcher-kva.example/mcp", "https://xn--bcher-kva.example"},
	{"https://bücher.example/mcp", ""},
	{"http://localhost:3000/mcp", ""},
	{"http://127.0.0.1:3000/mcp", ""},
	{"http://[::1]:3000", ""},
	{"http://0.0.0.0:3000", ""},
	{"http://app.localhost", ""},
	{"file:///etc/passwd", ""},
	{"mcp.example.com", ""},
	{"${URL}", ""},
	{"", ""},
}

var toolNameCases = []toolNameVector{
	{"github", "github"}, {"my.server", "my_server"}, {"a b", "a_b"}, {"browser-tools_2", "browser-tools_2"},
	{"npm:@playwright/mcp", "npm__playwright_mcp"}, {"claude.ai Slack", "claude_ai_Slack"},
}

var decisionCases = []decisionVector{
	{Name: "mcp allow: listed", Target: TargetMCPServer, ListMode: ListAllow, Entries: []string{"github", "linear-*"}, Field: new("github"), Spellings: []string{"github"}},
	{Name: "mcp allow: by prefix", Target: TargetMCPServer, ListMode: ListAllow, Entries: []string{"github", "linear-*"}, Field: new("linear-prod"), Spellings: []string{"linear-prod"}},
	{Name: "mcp allow: the prefix's stem is not listed", Target: TargetMCPServer, ListMode: ListAllow, Entries: []string{"github", "linear-*"}, Field: new("linear"), Spellings: []string{"linear"}, Violation: true, Value: "linear"},
	{Name: "mcp allow: unlisted", Target: TargetMCPServer, ListMode: ListAllow, Entries: []string{"github", "linear-*"}, Field: new("slack"), Spellings: []string{"slack"}, Violation: true, Value: "slack"},
	{Name: "mcp allow: case matters", Target: TargetMCPServer, ListMode: ListAllow, Entries: []string{"github", "linear-*"}, Field: new("GitHub"), Spellings: []string{"GitHub"}, Violation: true, Value: "GitHub"},
	{Name: "mcp allow: no server", Target: TargetMCPServer, ListMode: ListAllow, Entries: []string{"github", "linear-*"}, Field: new(""), Spellings: nil},
	{Name: "mcp allow: a name is read as it was recorded", Target: TargetMCPServer, ListMode: ListAllow, Entries: []string{"github", "linear-*"}, Field: new(" github"), Spellings: []string{" github"}, Violation: true, Value: " github"},
	{Name: "mcp deny: listed", Target: TargetMCPServer, ListMode: ListDeny, Entries: []string{"linear"}, Field: new("linear"), Spellings: []string{"linear"}, Violation: true, Value: "linear"},
	{Name: "mcp deny: a longer name is another server", Target: TargetMCPServer, ListMode: ListDeny, Entries: []string{"linear"}, Field: new("linear-prod"), Spellings: []string{"linear-prod"}},
	{Name: "mcp deny: a bare * lists every name", Target: TargetMCPServer, ListMode: ListDeny, Entries: []string{"*"}, Field: new("notion"), Spellings: []string{"notion"}, Violation: true, Value: "notion"},
	{Name: "mcp allow: a bare * allows every name", Target: TargetMCPServer, ListMode: ListAllow, Entries: []string{"*"}, Field: new("notion"), Spellings: []string{"notion"}},
	{Name: "model deny: listed", Target: TargetModel, ListMode: ListDeny, Entries: []string{"gpt-4o", "o1"}, Field: new("o1"), Spellings: []string{"o1"}, Violation: true, Value: "o1"},
	{Name: "model deny: case matters", Target: TargetModel, ListMode: ListDeny, Entries: []string{"gpt-4o", "o1"}, Field: new("O1"), Spellings: []string{"O1"}},
	{Name: "model deny: a context marker is not part of the name", Target: TargetModel, ListMode: ListDeny, Entries: []string{"gpt-4o", "o1"}, Field: new("o1[1m]"), Spellings: []string{"o1"}, Violation: true, Value: "o1"},
	{Name: "model deny: Cursor's effort", Target: TargetModel, ListMode: ListDeny, Entries: []string{"grok-4.6"}, Field: new("grok-4.6-high"), Cursor: true, Spellings: []string{"grok-4.6", "grok-4.6-high"}, Violation: true, Value: "grok-4.6"},
	{Name: "model deny: Cursor's effort before a marker", Target: TargetModel, ListMode: ListDeny, Entries: []string{"grok-4.6"}, Field: new("grok-4.6-xhigh[1m]"), Cursor: true, Spellings: []string{"grok-4.6", "grok-4.6-xhigh"}, Violation: true, Value: "grok-4.6"},
	{Name: "model deny: another harness's effort is part of the name", Target: TargetModel, ListMode: ListDeny, Entries: []string{"grok-4.6"}, Field: new("grok-4.6-high"), Spellings: []string{"grok-4.6-high"}},
	{Name: "model deny: a dot is a dot", Target: TargetModel, ListMode: ListDeny, Entries: []string{"grok-4.6"}, Field: new("grok-406"), Spellings: []string{"grok-406"}},
	{Name: "model allow: any spelling listed", Target: TargetModel, ListMode: ListAllow, Entries: []string{"grok-4.6"}, Spellings: []string{"grok-4.6", "cursor-grok-4.6", "cursor-grok-4.6-medium"}},
	{Name: "model allow: no spelling listed", Target: TargetModel, ListMode: ListAllow, Entries: []string{"grok-4.6"}, Field: new("grok-4.7-high"), Cursor: true, Spellings: []string{"grok-4.7", "grok-4.7-high"}, Violation: true, Value: "grok-4.7"},
	{Name: "model allow: a context marker is not part of the name", Target: TargetModel, ListMode: ListAllow, Entries: []string{"claude-opus-4-6", "gpt-5*"}, Field: new("claude-opus-4-6[1m]"), Spellings: []string{"claude-opus-4-6"}},
	{Name: "model allow: a dated id is a name of its own", Target: TargetModel, ListMode: ListAllow, Entries: []string{"claude-opus-4-6", "gpt-5*"}, Field: new("claude-opus-4-6-20260101"), Spellings: []string{"claude-opus-4-6-20260101"}, Violation: true, Value: "claude-opus-4-6-20260101"},
	{Name: "model allow: by prefix with a marker", Target: TargetModel, ListMode: ListAllow, Entries: []string{"claude-opus-4-6", "gpt-5*"}, Field: new("gpt-5.2[400k]"), Spellings: []string{"gpt-5.2"}},
	{Name: "model allow: an empty allowlist allows nothing", Target: TargetModel, ListMode: ListAllow, Entries: []string{}, Field: new("claude-sonnet-5"), Spellings: []string{"claude-sonnet-5"}, Violation: true, Value: "claude-sonnet-5"},
	{Name: "skill deny: a plugin's skill by its name", Target: TargetSkill, ListMode: ListDeny, Entries: []string{"deploy", "internal-*"}, Field: new("plugin:deploy"), Spellings: []string{"plugin:deploy", "deploy"}, Violation: true, Value: "deploy"},
	{Name: "skill deny: each name after a colon", Target: TargetSkill, ListMode: ListDeny, Entries: []string{"deploy", "internal-*"}, Field: new("plugin:group:deploy"), Spellings: []string{"plugin:group:deploy", "group:deploy", "deploy"}, Violation: true, Value: "deploy"},
	{Name: "skill deny: a nested skill by prefix", Target: TargetSkill, ListMode: ListDeny, Entries: []string{"deploy", "internal-*"}, Field: new("apps/web:internal-release"), Spellings: []string{"apps/web:internal-release", "internal-release"}, Violation: true, Value: "internal-release"},
	{Name: "skill deny: by prefix", Target: TargetSkill, ListMode: ListDeny, Entries: []string{"deploy", "internal-*"}, Field: new("internal-release"), Spellings: []string{"internal-release"}, Violation: true, Value: "internal-release"},
	{Name: "skill deny: the part before a colon is not the skill", Target: TargetSkill, ListMode: ListDeny, Entries: []string{"deploy", "internal-*"}, Field: new("deploy:notes"), Spellings: []string{"deploy:notes", "notes"}},
	{Name: "skill deny: another skill", Target: TargetSkill, ListMode: ListDeny, Entries: []string{"deploy", "internal-*"}, Field: new("review"), Spellings: []string{"review"}},
	{Name: "skill deny: an entry with a colon names a skill in a plugin", Target: TargetSkill, ListMode: ListDeny, Entries: []string{"web:deploy"}, Field: new("apps:web:deploy"), Spellings: []string{"apps:web:deploy", "web:deploy", "deploy"}, Violation: true, Value: "web:deploy"},
	{Name: "skill allow: a plugin's copy of a listed skill is another skill", Target: TargetSkill, ListMode: ListAllow, Entries: []string{"deploy"}, Field: new("plugin:deploy"), Spellings: []string{"plugin:deploy", "deploy"}, Violation: true, Value: "plugin:deploy"},
	{Name: "skill allow: listed", Target: TargetSkill, ListMode: ListAllow, Entries: []string{"deploy"}, Field: new("deploy"), Spellings: []string{"deploy"}},
	{Name: "skill allow: a plugin's skills by prefix", Target: TargetSkill, ListMode: ListAllow, Entries: []string{"plugin:*"}, Field: new("plugin:deploy"), Spellings: []string{"plugin:deploy", "deploy"}},
	{Name: "harness allow: listed", Target: TargetHarness, ListMode: ListAllow, Entries: []string{"claude_code", "cursor"}, Field: new("cursor"), Spellings: []string{"cursor"}},
	{Name: "harness allow: unlisted", Target: TargetHarness, ListMode: ListAllow, Entries: []string{"claude_code", "cursor"}, Field: new("codex_cli"), Spellings: []string{"codex_cli"}, Violation: true, Value: "codex_cli"},
	{Name: "unknown list mode decides nothing", Target: TargetHarness, ListMode: "block", Entries: []string{"cursor"}, Spellings: []string{"cursor"}},
	{Name: "mcp deny: a package under any name", Target: TargetMCPServer, ListMode: ListDeny, Entries: []string{"playwright", "npm:@playwright/mcp"}, Spellings: []string{"web", "npm:@playwright/mcp"}, Violation: true, Value: "npm:@playwright/mcp"},
	{Name: "mcp deny: the name when nothing says what runs", Target: TargetMCPServer, ListMode: ListDeny, Entries: []string{"playwright", "npm:@playwright/mcp"}, Spellings: []string{"playwright"}, Violation: true, Value: "playwright"},
	{Name: "mcp deny: the name whatever runs", Target: TargetMCPServer, ListMode: ListDeny, Entries: []string{"playwright", "npm:@playwright/mcp"}, Spellings: []string{"playwright", "npm:another"}, Violation: true, Value: "playwright"},
	{Name: "mcp deny: another name and package", Target: TargetMCPServer, ListMode: ListDeny, Entries: []string{"playwright", "npm:@playwright/mcp"}, Spellings: []string{"web", "npm:@playwright/mcp-extra"}},
	{Name: "mcp deny: a scope's packages by prefix", Target: TargetMCPServer, ListMode: ListDeny, Entries: []string{"npm:@acme/*"}, Spellings: []string{"tools", "npm:@acme/tools"}, Violation: true, Value: "npm:@acme/tools"},
	{Name: "mcp deny: a remote server by its address", Target: TargetMCPServer, ListMode: ListDeny, Entries: []string{"https://mcp.example.com"}, Spellings: []string{"notes", "https://mcp.example.com"}, Violation: true, Value: "https://mcp.example.com"},
	{Name: "mcp allow: a listed package under any name", Target: TargetMCPServer, ListMode: ListAllow, Entries: []string{"playwright", "npm:@playwright/mcp"}, Pinned: []string{"playwright"}, Spellings: []string{"web", "npm:@playwright/mcp"}},
	{Name: "mcp allow: a pinned name when nothing says what runs", Target: TargetMCPServer, ListMode: ListAllow, Entries: []string{"playwright", "npm:@playwright/mcp"}, Pinned: []string{"playwright"}, Spellings: []string{"playwright"}},
	{Name: "mcp allow: a pinned name that runs another package", Target: TargetMCPServer, ListMode: ListAllow, Entries: []string{"playwright", "npm:@playwright/mcp"}, Pinned: []string{"playwright"}, Spellings: []string{"playwright", "npm:another"}, Violation: true, Value: "playwright"},
	{Name: "mcp allow: a pinned name at a remote address", Target: TargetMCPServer, ListMode: ListAllow, Entries: []string{"playwright", "npm:@playwright/mcp"}, Pinned: []string{"playwright"}, Spellings: []string{"playwright", "https://mcp.example.com"}, Violation: true, Value: "playwright"},
	{Name: "mcp allow: a name that is not pinned allows whatever runs", Target: TargetMCPServer, ListMode: ListAllow, Entries: []string{"internal", "npm:@playwright/mcp"}, Spellings: []string{"internal", "npm:another"}},
	{Name: "mcp allow: a pinned name a prefix also allows", Target: TargetMCPServer, ListMode: ListAllow, Entries: []string{"playwright", "play*", "npm:@playwright/mcp"}, Pinned: []string{"playwright"}, Spellings: []string{"playwright", "npm:another"}},
	{Name: "mcp allow: a pinned name whose package is withheld", Target: TargetMCPServer, ListMode: ListAllow, Entries: []string{"playwright", "npm:@playwright/mcp"}, Pinned: []string{"playwright"}, Spellings: []string{"playwright", "npm:?"}, Violation: true, Value: "playwright"},
	{Name: "mcp allow: a prefix of names is not one of packages", Target: TargetMCPServer, ListMode: ListAllow, Entries: []string{"p*"}, Spellings: []string{"evil", "pypi:evil"}, Violation: true, Value: "evil"},
	{Name: "mcp allow: a prefix of names allows whatever runs", Target: TargetMCPServer, ListMode: ListAllow, Entries: []string{"p*"}, Spellings: []string{"postgres", "npm:another"}},
	{Name: "mcp allow: every package of a registry by prefix", Target: TargetMCPServer, ListMode: ListAllow, Entries: []string{"npm:*"}, Spellings: []string{"web", "npm:another"}},
	{Name: "mcp deny: a prefix of names is not one of addresses", Target: TargetMCPServer, ListMode: ListDeny, Entries: []string{"h*", "https*"}, Spellings: []string{"notes", "https://mcp.example.com"}},
	{Name: "skill deny: a prefix of a plugin named like a registry", Target: TargetSkill, ListMode: ListDeny, Entries: []string{"n*"}, Spellings: []string{"npm:deploy", "deploy"}, Violation: true, Value: "npm:deploy"},
}

// expressionLists are more lists whose rules the vectors pin, beside those of decisionCases:
// repeats and order, the characters a pattern escapes, and every form of each target.
var expressionLists = []expressionVector{
	{Target: TargetMCPServer, ListMode: ListDeny, Entries: []string{"b-*", "z", "a-*", "y", "z", "b-*"}},
	{Target: TargetMCPServer, ListMode: ListAllow, Entries: []string{"linear-*"}},
	{Target: TargetHarness, ListMode: ListDeny, Entries: []string{"devin-cli", "factory", "vscode_copilot"}},
	{Target: TargetSkill, ListMode: ListDeny, Entries: []string{"a.b+c", "x.*", "web:deploy"}},
	{Target: TargetSkill, ListMode: ListAllow, Entries: []string{}},
	{Target: TargetModel, ListMode: ListDeny, Entries: []string{"gpt-4.1", "o1+preview", "claude-*"}},
	{Target: TargetModel, ListMode: ListAllow, Entries: []string{"us.anthropic.*"}},
}

var refusedCases = []refusedVector{
	{Name: "an empty denylist", Target: TargetModel, ListMode: ListDeny, Entries: []string{}},
	{Name: "a bare *", Target: TargetMCPServer, ListMode: ListDeny, Entries: []string{"*"}},
	{Name: "a quote", Target: TargetModel, ListMode: ListDeny, Entries: []string{`a"b`}},
	{Name: "a backslash", Target: TargetSkill, ListMode: ListDeny, Entries: []string{`a\b`}},
	{Name: "a bracket", Target: TargetModel, ListMode: ListAllow, Entries: []string{"o1[1m]"}},
	{Name: "a space", Target: TargetSkill, ListMode: ListAllow, Entries: []string{"my skill"}},
	{Name: "not starting with a letter or digit", Target: TargetMCPServer, ListMode: ListAllow, Entries: []string{"-github"}},
	{Name: "a * inside", Target: TargetMCPServer, ListMode: ListAllow, Entries: []string{"a*b"}},
	{Name: "too long an entry", Target: TargetMCPServer, ListMode: ListAllow, Entries: []string{strings.Repeat("a", MaxEntryLength+1)}},
	{Name: "an unknown target", Target: "network", ListMode: ListDeny, Entries: []string{"a"}},
	{Name: "an unknown list mode", Target: TargetHarness, ListMode: "block", Entries: []string{"cursor"}},
}

var hashCases = []hashVector{
	{Target: TargetMCPServer, Kind: KindExact, Name: "github"},
	{Target: TargetMCPServer, Kind: KindPrefix, Name: "linear-"},
	{Target: TargetSkill, Kind: KindExact, Name: "github"},
	{Target: TargetModel, Kind: KindExact, Name: "claude-opus-4-6"},
	{Target: TargetHarness, Kind: KindExact, Name: "claude_code"},
}

func buildVectors() vectors {
	v := vectors{
		Comment: "agent-beacon pkg/asymptoteobserve/controlset golden vectors; regenerate with UPDATE_GOLDEN=1 go test ./controlset and copy to beacon-mdr's asymptote-edge tests unchanged",
		Domain:  domain,
		Key:     hex.EncodeToString(vectorKey),
	}
	for _, h := range hashCases {
		h.Hash = Hash(vectorKey, h.Target, h.Kind, h.Name)
		v.Hashes = append(v.Hashes, h)
	}
	seen := map[string]bool{}
	for _, d := range decisionCases {
		id := d.Target + "\x00" + strings.Join(d.Entries, "\x00")
		if seen[id] {
			continue
		}
		seen[id] = true
		exact, prefix := Compile(vectorKey, d.Target, d.Entries)
		v.Tables = append(v.Tables, tableVector{Target: d.Target, Entries: d.Entries, Exact: nonNil(exact), Prefix: nonNil(prefix)})
	}
	v.Decisions = decisionCases
	v.ServerIdentities = identityCases
	v.ServerAddresses = addressCases
	v.ServerToolNames = toolNameCases
	pinned := map[string]bool{}
	pin := func(target, listMode string, entries []string) {
		id := target + "\x00" + listMode + "\x00" + strings.Join(entries, "\x00")
		if pinned[id] {
			return
		}
		pinned[id] = true
		expr, err := Expression(target, listMode, entries)
		if err != nil {
			return
		}
		v.Expressions = append(v.Expressions, expressionVector{Target: target, ListMode: listMode, Entries: nonNil(entries), EventKinds: EventKinds(target), Expression: expr})
	}
	for _, d := range decisionCases {
		pin(d.Target, d.ListMode, d.Entries)
	}
	for _, x := range expressionLists {
		pin(x.Target, x.ListMode, x.Entries)
	}
	v.Refused = refusedCases
	return v
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func TestTheGoldenVectorsAreCurrent(t *testing.T) {
	data, err := json.MarshalIndent(buildVectors(), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	data = append(data, '\n')
	if os.Getenv("UPDATE_GOLDEN") != "" {
		if err := os.WriteFile(vectorsPath, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(vectorsPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("%s is out of date: run UPDATE_GOLDEN=1 go test ./controlset, then copy it to beacon-mdr", vectorsPath)
	}
}

// plainListsFor is plainLists for an event of these spellings (Matcher.For).
func plainListsFor(target string, entries, pinned, spellings []string) func(string) bool {
	if slices.ContainsFunc(spellings, IsServerIdentity) {
		entries = slices.DeleteFunc(slices.Clone(entries), func(e string) bool { return slices.Contains(pinned, e) })
	}
	return plainLists(target, entries)
}

// plainLists is the list itself: what the platform checks, by the entries it stores.
func plainLists(target string, entries []string) func(string) bool {
	return func(name string) bool {
		for _, e := range entries {
			if p, ok := strings.CutSuffix(e, "*"); ok {
				if strings.HasPrefix(name, p) && (target != TargetMCPServer || !IsServerIdentity(name) || IsServerIdentity(p)) {
					return true
				}
			} else if name == e {
				return true
			}
		}
		return false
	}
}

func TestATableDecidesExactlyAsItsListDoes(t *testing.T) {
	for _, d := range decisionCases {
		t.Run(d.Name, func(t *testing.T) {
			exact, prefix := Compile(vectorKey, d.Target, d.Entries)
			pinned, _ := Compile(vectorKey, d.Target, d.Pinned)
			m := Table{Target: d.Target, ListMode: d.ListMode, Exact: exact, Prefix: prefix, Pinned: pinned}.Matcher(vectorKey)
			hashed, hashedValue := Violation(d.Target, d.ListMode, d.Spellings, m.For(d.Spellings))
			plain, plainValue := Violation(d.Target, d.ListMode, d.Spellings, plainListsFor(d.Target, d.Entries, d.Pinned, d.Spellings))
			if hashed != d.Violation || hashedValue != d.Value {
				t.Errorf("by the table: %v %q, want %v %q", hashed, hashedValue, d.Violation, d.Value)
			}
			if plain != hashed || plainValue != hashedValue {
				t.Errorf("the list decides %v %q, the table %v %q", plain, plainValue, hashed, hashedValue)
			}
		})
	}
}

func TestEveryFieldIsReadIntoItsSpellings(t *testing.T) {
	for _, d := range decisionCases {
		if d.Field == nil {
			continue
		}
		if got := Spellings(d.Target, *d.Field, d.Cursor); !reflect.DeepEqual(got, d.Spellings) {
			t.Errorf("%s: Spellings(%q) = %q, the case says %q", d.Name, *d.Field, got, d.Spellings)
		}
	}
}

// eventWith is an event whose value of target is v, written by Cursor's hooks when cursor is set.
func eventWith(target, v string, cursor bool) asymptoteobserve.Event {
	var e asymptoteobserve.Event
	if cursor {
		e.Harness.Name = cursorHarness
	}
	switch target {
	case TargetMCPServer:
		e.MCP = &asymptoteobserve.MCPInfo{Server: v}
	case TargetSkill:
		e.Skill = &asymptoteobserve.SkillInfo{Name: v}
	case TargetModel:
		e.Model = v
	case TargetHarness:
		e.Harness.Name = v
	}
	return e
}

// ruleDecides evaluates the control's rule on an event whose value of target is v.
func ruleDecides(t *testing.T, expr, target, v string, cursor bool) bool {
	t.Helper()
	prog, err := threatrules.CompileMatch(expr)
	if err != nil {
		t.Fatalf("CompileMatch(%s): %v", expr, err)
	}
	got, err := threatrules.EvalMatch(prog, eventWith(target, v, cursor))
	if err != nil {
		t.Fatalf("EvalMatch(%s) on %q: %v", expr, v, err)
	}
	return got
}

func TestTheRuleDecidesEveryVectorAsTheListDoes(t *testing.T) {
	for _, d := range decisionCases {
		if d.Field == nil || CheckEntries(d.Target, d.ListMode, d.Entries) != nil {
			continue
		}
		expr, err := Expression(d.Target, d.ListMode, d.Entries)
		if err != nil {
			t.Fatal(err)
		}
		if got := ruleDecides(t, expr, d.Target, *d.Field, d.Cursor); got != d.Violation {
			t.Errorf("%s: %s on %q (cursor %v) = %v, want %v", d.Name, expr, *d.Field, d.Cursor, got, d.Violation)
		}
	}
}

// TestTheRuleDecidesEveryValueAsTheListDoes runs each target's rule, for lists of every shape,
// on values built to sit at the edges of the spellings: markers and efforts in and out of place,
// colons, characters a pattern would read as special, case, and white space. The rule must agree
// with Violation on the value's spellings every time.
func TestTheRuleDecidesEveryValueAsTheListDoes(t *testing.T) {
	lists := [][]string{
		{},
		{"deploy"},
		{"internal-*"},
		{"deploy", "internal-*", "a.b+c", "x.*"},
		{"grok-4.6", "gpt-5*", "o1+preview", "grok-4.6-high"},
		{"claude-opus-4-6", "us.anthropic.*"},
		{"web:deploy", "plugin:*", "group:x*"},
		{"cursor", "claude_code", "codex*"},
	}
	stems := []string{"", "deploy", "internal-x", "a.b+c", "aXb+c", "a.bbc", "x.y", "xzy", "grok-4.6", "grok-406",
		"gpt-5.2", "o1+preview", "o1preview", "claude-opus-4-6", "us.anthropic.claude", "web:deploy", "cursor", "codex_cli", "Deploy"}
	heads := []string{"", "plugin:", "apps/web:", "group:", ":", "a:b:", " ", "[x]", "web:"}
	tails := []string{"", "-high", "-xhigh", "-medium-high", "-low[1m]", "[1m]", "[1m]]", "[[1m]", "[a][b]", "]", "[", ":",
		":deploy", ":notes", " ", "-HIGH", "-highx", "x"}
	var values []string
	for _, h := range heads {
		for _, s := range stems {
			for _, tl := range tails {
				values = append(values, h+s+tl)
			}
		}
	}
	checked := 0
	for _, target := range []string{TargetMCPServer, TargetSkill, TargetModel, TargetHarness} {
		for _, listMode := range []string{ListAllow, ListDeny} {
			for _, entries := range lists {
				if listMode == ListDeny && len(entries) == 0 {
					continue
				}
				expr, err := Expression(target, listMode, entries)
				if err != nil {
					t.Fatalf("Expression(%s, %s, %q): %v", target, listMode, entries, err)
				}
				prog, err := threatrules.CompileMatch(expr)
				if err != nil {
					t.Fatalf("CompileMatch(%s): %v", expr, err)
				}
				for _, v := range values {
					for _, cursor := range []bool{false, true} {
						if cursor && target == TargetHarness {
							continue
						}
						want, _ := Violation(target, listMode, Spellings(target, v, cursor), plainLists(target, entries))
						got, err := threatrules.EvalMatch(prog, eventWith(target, v, cursor))
						if err != nil {
							t.Fatalf("EvalMatch(%s) on %q: %v", expr, v, err)
						}
						if got != want {
							t.Errorf("%s on %q (cursor %v) = %v, Violation says %v", expr, v, cursor, got, want)
						}
						checked++
					}
				}
			}
		}
	}
	if checked < 10000 {
		t.Fatalf("only %d decisions checked", checked)
	}
}

// The longest lists the platform takes, at MaxEntries and MaxEntryChars with every character one
// a pattern escapes, still make rules the engine compiles and evaluates.
func TestTheLongestRulesCompile(t *testing.T) {
	for _, target := range []string{TargetMCPServer, TargetSkill, TargetModel, TargetHarness} {
		limit := MaxEntryChars(target)
		for _, shape := range []struct {
			name  string
			n     int
			star  func(i int) bool
			dense string
		}{
			{"names", MaxEntries, func(int) bool { return false }, "."},
			{"prefixes", MaxEntries, func(int) bool { return true }, "+"},
			{"both", MaxEntries, func(i int) bool { return i%2 == 1 }, "."},
			{"longest names", limit / MaxEntryLength, func(int) bool { return false }, "+"},
		} {
			each := limit / shape.n
			entries := make([]string, shape.n)
			for i := range entries {
				e := fmt.Sprintf("a%03d", i)
				e += strings.Repeat(shape.dense, each-len(e))
				if shape.star(i) {
					e = e[:len(e)-1] + "*"
				}
				entries[i] = e
			}
			for _, listMode := range []string{ListAllow, ListDeny} {
				expr, err := Expression(target, listMode, entries)
				if err != nil {
					t.Fatalf("%s %s %s: %v", target, listMode, shape.name, err)
				}
				for _, v := range []string{entries[0], "plugin:" + entries[1] + "-high[1m]", strings.Repeat("a0.:", 64)} {
					ruleDecides(t, expr, target, v, true)
				}
			}
		}
	}
}

func TestTheVectorsRulesAreTheExpressions(t *testing.T) {
	v := buildVectors()
	if len(v.Expressions) < len(expressionLists) {
		t.Fatalf("%d rules pinned", len(v.Expressions))
	}
	for _, r := range v.Refused {
		if _, err := Expression(r.Target, r.ListMode, r.Entries); err == nil {
			t.Errorf("%s: Expression accepted %q", r.Name, r.Entries)
		}
	}
}

func TestExpressionTakesAListAsThePlatformStoresIt(t *testing.T) {
	a, err := Expression(TargetMCPServer, ListDeny, []string{"b-*", "z", "a-*", "y", "z", "b-*"})
	if err != nil {
		t.Fatal(err)
	}
	if want := `e.mcp.server != "" && (e.mcp.server in ["z", "y"] || e.mcp.server.startsWith("b-") || e.mcp.server.startsWith("a-"))`; a != want {
		t.Fatalf("got  %s\nwant %s", a, want)
	}
	long := make([]string, MaxEntries+1)
	for i := range long {
		long[i] = fmt.Sprintf("s%d", i)
	}
	if _, err := Expression(TargetSkill, ListAllow, long); err == nil {
		t.Error("more than MaxEntries entries")
	}
	if _, err := Expression(TargetModel, ListAllow, []string{strings.Repeat("m", 199), strings.Repeat("n", 199)}); err != nil {
		t.Errorf("a short model list: %v", err)
	}
	var model []string
	for i := range MaxEntryChars(TargetModel)/MaxEntryLength + 1 {
		model = append(model, fmt.Sprintf("m%03d", i)+strings.Repeat("x", MaxEntryLength-4))
	}
	if _, err := Expression(TargetModel, ListAllow, model); err == nil {
		t.Error("a model list past MaxEntryChars")
	}
	if _, err := Expression(TargetMCPServer, ListAllow, model); err != nil {
		t.Errorf("the same names on an MCP list: %v", err)
	}
}

func TestAHashNamesOneEntryOfOneTargetUnderOneKey(t *testing.T) {
	base := Hash(vectorKey, TargetMCPServer, KindExact, "github")
	otherKey := append([]byte{}, vectorKey...)
	otherKey[0] ^= 1
	for name, h := range map[string]string{
		"another target": Hash(vectorKey, TargetSkill, KindExact, "github"),
		"a prefix":       Hash(vectorKey, TargetMCPServer, KindPrefix, "github"),
		"another key":    Hash(otherKey, TargetMCPServer, KindExact, "github"),
		"another name":   Hash(vectorKey, TargetMCPServer, KindExact, "github-enterprise"),
	} {
		if h == base {
			t.Errorf("%s hashes like github's exact MCP entry", name)
		}
	}
	if len(base) != 64 {
		t.Errorf("a hash is the full 256 bits in hex: %q", base)
	}
}

func TestCompileCarriesNeitherOrderNorRepeats(t *testing.T) {
	a, ap := Compile(vectorKey, TargetMCPServer, []string{"github", "linear-*", "slack", "github"})
	b, bp := Compile(vectorKey, TargetMCPServer, []string{"slack", "linear-*", "github"})
	if !reflect.DeepEqual(a, b) || !reflect.DeepEqual(ap, bp) || len(a) != 2 || len(ap) != 1 {
		t.Fatalf("exact %v vs %v, prefix %v vs %v", a, b, ap, bp)
	}
}

func TestALongNameIsLookedUpByEveryPrefixAnEntryCanHave(t *testing.T) {
	stem := strings.Repeat("a", MaxEntryLength-1)
	exact, prefix := Compile(vectorKey, TargetMCPServer, []string{stem + "*"})
	m := Table{Target: TargetMCPServer, ListMode: ListDeny, Exact: exact, Prefix: prefix}.Matcher(vectorKey)
	if !m.Lists(stem + strings.Repeat("b", 500)) {
		t.Fatal("the longest prefix entry did not match a longer name")
	}
	if m.Lists(stem[:len(stem)-1] + "b") {
		t.Fatal("a name that differs inside the prefix matched")
	}
}

func TestModelSpellings(t *testing.T) {
	for _, c := range []struct {
		name           string
		modelID, model string
		cursor         bool
		want           []string
	}{
		{"Claude Code's context marker", "", "claude-opus-4-6[1m]", false, []string{"claude-opus-4-6"}},
		{"Cursor sessionStart (3.33): effort, no model_id", "", "grok-4.7-high", true, []string{"grok-4.7", "grok-4.7-high"}},
		{"Cursor prompt (3.27): model_id beside a decorated model", "grok-4.6", "cursor-grok-4.6-medium", true, []string{"grok-4.6", "cursor-grok-4.6", "cursor-grok-4.6-medium"}},
		{"Cursor tool call (3.27): the id", "", "grok-4.6", true, []string{"grok-4.6"}},
		{"a suffix that is part of the id is kept", "", "gpt-5.1-codex-max", true, []string{"gpt-5.1-codex-max"}},
		{"the effort after a kept suffix", "", "gpt-5.1-codex-max-xhigh", true, []string{"gpt-5.1-codex-max", "gpt-5.1-codex-max-xhigh"}},
		{"thinking names another model", "", "claude-4.5-sonnet-thinking", true, []string{"claude-4.5-sonnet-thinking"}},
		{"another harness's model is read as it is", "", "gpt-5-high", false, []string{"gpt-5-high"}},
		{"no model", "", "", true, nil},
	} {
		if got := ModelSpellings(c.modelID, c.model, c.cursor); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

func TestSkillAndNameSpellings(t *testing.T) {
	for name, want := range map[string][]string{
		"deploy":              {"deploy"},
		"plugin:deploy":       {"plugin:deploy", "deploy"},
		"apps/web:deploy":     {"apps/web:deploy", "deploy"},
		"plugin:group:deploy": {"plugin:group:deploy", "group:deploy", "deploy"},
		"plugin:":             {"plugin:"},
		"::":                  {"::", ":"},
		"  ":                  {"  "},
		"":                    nil,
	} {
		if got := SkillSpellings(name); !reflect.DeepEqual(got, want) {
			t.Errorf("SkillSpellings(%q) = %v, want %v", name, got, want)
		}
	}
	if got := NameSpellings(" github "); !reflect.DeepEqual(got, []string{" github "}) || NameSpellings("") != nil {
		t.Errorf("NameSpellings: %v", got)
	}
}

func TestIsServerIdentity(t *testing.T) {
	for _, c := range identityCases {
		if got := IsServerIdentity(c.Entry); got != c.Identity {
			t.Errorf("IsServerIdentity(%q) = %v", c.Entry, got)
		}
	}
}

func TestServerAddressAndToolName(t *testing.T) {
	for _, c := range addressCases {
		if got := ServerAddress(c.URL); got != c.Address {
			t.Errorf("ServerAddress(%q) = %q, want %q", c.URL, got, c.Address)
		}
		if c.Address != "" && (ServerAddress(c.Address) != c.Address || !IsServerIdentity(c.Address)) {
			t.Errorf("%q is not its own identity", c.Address)
		}
	}
	for _, c := range toolNameCases {
		if got := ToolServerName(c.Name); got != c.ToolName {
			t.Errorf("ToolServerName(%q) = %q, want %q", c.Name, got, c.ToolName)
		}
	}
}

func TestAWithheldIdentityIsOneNoEntryCanBe(t *testing.T) {
	for identity, want := range map[string]string{"npm:@acme/secret": "npm:?", "pypi:secret": "pypi:?"} {
		got := WithheldIdentity(identity)
		if got != want || !IsServerIdentity(got) || ValidEntry(got) {
			t.Errorf("WithheldIdentity(%q) = %q, identity %v, entry %v", identity, got, IsServerIdentity(got), ValidEntry(got))
		}
	}
}

func TestMCPServerSpellings(t *testing.T) {
	for _, c := range []struct {
		name       string
		identities []string
		want       []string
	}{
		{"playwright", []string{"npm:@playwright/mcp"}, []string{"playwright", "npm:@playwright/mcp"}},
		{"notes", []string{"npm:mcp-remote", "https://mcp.example.com"}, []string{"notes", "npm:mcp-remote", "https://mcp.example.com"}},
		{"playwright", nil, []string{"playwright"}},
		{"playwright", []string{"", "playwright", "docker:x"}, []string{"playwright"}},
		// A server cannot pass for a listed package by being called it.
		{"npm:@playwright/mcp", nil, []string{"npm__playwright_mcp"}},
		{"npm:@playwright/mcp", []string{"npm:another", "npm:another"}, []string{"npm__playwright_mcp", "npm:another"}},
		{"", []string{"npm:another"}, nil},
	} {
		if got := MCPServerSpellings(c.name, c.identities...); !reflect.DeepEqual(got, c.want) {
			t.Errorf("MCPServerSpellings(%q, %q) = %q, want %q", c.name, c.identities, got, c.want)
		}
	}
}

func TestTableValid(t *testing.T) {
	if !(Table{Target: TargetSkill, ListMode: ListDeny}).Valid() || (Table{Target: "network", ListMode: ListDeny}).Valid() || (Table{Target: TargetSkill, ListMode: "block"}).Valid() {
		t.Fatal("Valid")
	}
}
