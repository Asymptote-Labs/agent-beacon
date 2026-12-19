package controlset

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// vectorsPath is the golden file the platform's edge also tests against (a copy in beacon-mdr's
// asymptote-edge tests): the hashes of known entries under a known key, the tables they compile
// to, and the decisions Violation makes. UPDATE_GOLDEN=1 rewrites it from the cases below.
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
	Name      string   `json:"name"`
	Target    string   `json:"target"`
	ListMode  string   `json:"list_mode"`
	Entries   []string `json:"entries"`
	Spellings []string `json:"spellings"`
	Violation bool     `json:"violation"`
	Value     string   `json:"value"`
}

type vectors struct {
	Comment   string           `json:"comment"`
	Domain    string           `json:"domain"`
	Key       string           `json:"key"`
	Hashes    []hashVector     `json:"hashes"`
	Tables    []tableVector    `json:"tables"`
	Decisions []decisionVector `json:"decisions"`
}

var decisionCases = []decisionVector{
	{Name: "mcp allow: listed", Target: TargetMCPServer, ListMode: ListAllow, Entries: []string{"github", "linear-*"}, Spellings: []string{"github"}},
	{Name: "mcp allow: by prefix", Target: TargetMCPServer, ListMode: ListAllow, Entries: []string{"github", "linear-*"}, Spellings: []string{"linear-prod"}},
	{Name: "mcp allow: the prefix's stem is not listed", Target: TargetMCPServer, ListMode: ListAllow, Entries: []string{"github", "linear-*"}, Spellings: []string{"linear"}, Violation: true, Value: "linear"},
	{Name: "mcp allow: unlisted", Target: TargetMCPServer, ListMode: ListAllow, Entries: []string{"github", "linear-*"}, Spellings: []string{"slack"}, Violation: true, Value: "slack"},
	{Name: "mcp allow: case matters", Target: TargetMCPServer, ListMode: ListAllow, Entries: []string{"github", "linear-*"}, Spellings: []string{"GitHub"}, Violation: true, Value: "GitHub"},
	{Name: "mcp allow: no server", Target: TargetMCPServer, ListMode: ListAllow, Entries: []string{"github", "linear-*"}, Spellings: nil},
	{Name: "mcp deny: listed", Target: TargetMCPServer, ListMode: ListDeny, Entries: []string{"linear"}, Spellings: []string{"linear"}, Violation: true, Value: "linear"},
	{Name: "mcp deny: a longer name is another server", Target: TargetMCPServer, ListMode: ListDeny, Entries: []string{"linear"}, Spellings: []string{"linear-prod"}},
	{Name: "model deny: listed", Target: TargetModel, ListMode: ListDeny, Entries: []string{"gpt-4o", "o1"}, Spellings: []string{"o1"}, Violation: true, Value: "o1"},
	{Name: "model deny: case matters", Target: TargetModel, ListMode: ListDeny, Entries: []string{"gpt-4o", "o1"}, Spellings: []string{"O1"}},
	{Name: "model deny: Cursor's effort", Target: TargetModel, ListMode: ListDeny, Entries: []string{"grok-4.6"}, Spellings: []string{"grok-4.6", "grok-4.6-high"}, Violation: true, Value: "grok-4.6"},
	{Name: "model allow: any spelling listed", Target: TargetModel, ListMode: ListAllow, Entries: []string{"grok-4.6"}, Spellings: []string{"grok-4.6", "cursor-grok-4.6", "cursor-grok-4.6-medium"}},
	{Name: "model allow: no spelling listed", Target: TargetModel, ListMode: ListAllow, Entries: []string{"grok-4.6"}, Spellings: []string{"grok-4.7", "grok-4.7-high"}, Violation: true, Value: "grok-4.7"},
	{Name: "model allow: an empty allowlist allows nothing", Target: TargetModel, ListMode: ListAllow, Entries: []string{}, Spellings: []string{"claude-sonnet-5"}, Violation: true, Value: "claude-sonnet-5"},
	{Name: "skill deny: a plugin's skill by its name", Target: TargetSkill, ListMode: ListDeny, Entries: []string{"deploy", "internal-*"}, Spellings: []string{"plugin:deploy", "deploy"}, Violation: true, Value: "deploy"},
	{Name: "skill deny: by prefix", Target: TargetSkill, ListMode: ListDeny, Entries: []string{"deploy", "internal-*"}, Spellings: []string{"internal-release"}, Violation: true, Value: "internal-release"},
	{Name: "skill deny: another skill", Target: TargetSkill, ListMode: ListDeny, Entries: []string{"deploy", "internal-*"}, Spellings: []string{"review"}},
	{Name: "skill allow: a plugin's copy of a listed skill is another skill", Target: TargetSkill, ListMode: ListAllow, Entries: []string{"deploy"}, Spellings: []string{"plugin:deploy", "deploy"}, Violation: true, Value: "plugin:deploy"},
	{Name: "skill allow: listed", Target: TargetSkill, ListMode: ListAllow, Entries: []string{"deploy"}, Spellings: []string{"deploy"}},
	{Name: "skill allow: a plugin's skills by prefix", Target: TargetSkill, ListMode: ListAllow, Entries: []string{"plugin:*"}, Spellings: []string{"plugin:deploy", "deploy"}},
	{Name: "harness allow: listed", Target: TargetHarness, ListMode: ListAllow, Entries: []string{"claude_code", "cursor"}, Spellings: []string{"cursor"}},
	{Name: "harness allow: unlisted", Target: TargetHarness, ListMode: ListAllow, Entries: []string{"claude_code", "cursor"}, Spellings: []string{"codex_cli"}, Violation: true, Value: "codex_cli"},
	{Name: "unknown list mode decides nothing", Target: TargetHarness, ListMode: "block", Entries: []string{"cursor"}, Spellings: []string{"cursor"}},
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

// plainLists is the list itself: what the platform checks, by the entries it stores.
func plainLists(entries []string) func(string) bool {
	return func(name string) bool {
		for _, e := range entries {
			if p, ok := strings.CutSuffix(e, "*"); ok {
				if strings.HasPrefix(name, p) {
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
			m := Table{Target: d.Target, ListMode: d.ListMode, Exact: exact, Prefix: prefix}.Matcher(vectorKey)
			hashed, hashedValue := Violation(d.Target, d.ListMode, d.Spellings, m.Lists)
			plain, plainValue := Violation(d.Target, d.ListMode, d.Spellings, plainLists(d.Entries))
			if hashed != d.Violation || hashedValue != d.Value {
				t.Errorf("by the table: %v %q, want %v %q", hashed, hashedValue, d.Violation, d.Value)
			}
			if plain != hashed || plainValue != hashedValue {
				t.Errorf("the list decides %v %q, the table %v %q", plain, plainValue, hashed, hashedValue)
			}
		})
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
		"deploy":          {"deploy"},
		"plugin:deploy":   {"plugin:deploy", "deploy"},
		"apps/web:deploy": {"apps/web:deploy", "deploy"},
		"plugin:":         {"plugin:"},
		"  ":              nil,
	} {
		if got := SkillSpellings(name); !reflect.DeepEqual(got, want) {
			t.Errorf("SkillSpellings(%q) = %v, want %v", name, got, want)
		}
	}
	if got := NameSpellings(" github "); !reflect.DeepEqual(got, []string{"github"}) || NameSpellings("") != nil {
		t.Errorf("NameSpellings: %v", got)
	}
}

func TestTableValid(t *testing.T) {
	if !(Table{Target: TargetSkill, ListMode: ListDeny}).Valid() || (Table{Target: "network", ListMode: ListDeny}).Valid() || (Table{Target: TargetSkill, ListMode: "block"}).Valid() {
		t.Fatal("Valid")
	}
}
