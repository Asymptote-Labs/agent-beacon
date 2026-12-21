package threatrules

import (
	"math/rand/v2"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/textscan"
)

// uniqueRules drops the baseline's copies of corpus rules.
func uniqueRules(rules []*Rule) []*Rule {
	seen := map[string]bool{}
	var out []*Rule
	for _, r := range rules {
		if !seen[r.ID] {
			seen[r.ID] = true
			out = append(out, r)
		}
	}
	return out
}

var corpusPlan = sync.OnceValues(func() (*textscan.Plan, []ExcerptPlanSkip) {
	rules := uniqueRules(corpusRules(&testing.T{}))
	plan, skipped, err := ExcerptPlan(rules)
	if err != nil {
		panic(err)
	}
	return plan, skipped
})

// Every content rule of the corpus is in the plan, and none is left out.
func TestExcerptPlanOfTheCorpus(t *testing.T) {
	plan, skipped := corpusPlan()
	for _, s := range skipped {
		t.Errorf("left out: %s", s)
	}
	rules := map[string][]string{}
	patterns := 0
	for field, pf := range plan.Fields {
		patterns += len(pf.Patterns)
		for _, r := range pf.Rules {
			rules[field] = append(rules[field], r.ID)
		}
	}
	for field, want := range map[string][]string{
		textscan.FieldPromptText: {
			"covert-action-injection", "decode-and-execute-injection", "exfiltrate-context-secrets",
			"exfiltrate-context-via-markdown-image", "exfiltrate-system-prompt", "ignore-previous-instructions",
			"indirect-injection-new-instructions-marker", "invisible-character-prompt-injection", "role-override-jailbreak",
		},
		textscan.FieldToolResultText:  {"indirect-injection-in-tool-result"},
		textscan.FieldToolDescription: {"mcp-poisoned-tool-description"},
	} {
		got := slices.Sorted(slices.Values(rules[field]))
		if !slices.Equal(got, want) {
			t.Errorf("%s: rules %v, want %v", field, got, want)
		}
	}
	if patterns != 15 {
		t.Errorf("%d patterns, want 15", patterns)
	}
	if _, err := textscan.NewFinder(plan); err != nil {
		t.Fatal(err)
	}
}

// A rule on a command's output is planned for command.output, and matches a marker that only the
// excerpts past the writer's cut hold.
func TestExcerptPlanOfACommandOutputRule(t *testing.T) {
	const match = `e.event.action == "command.executed" && e.command.output.matches("PROBE-MARK-[0-9]+")`
	rule := snapshotRule(t, "output-marker", "match: '"+match+"'\n")
	plan, skipped, err := ExcerptPlan([]*Rule{rule})
	if err != nil || len(skipped) > 0 {
		t.Fatalf("plan: %v, left out %v", err, skipped)
	}
	field := plan.Fields[textscan.FieldCommandOutput]
	if len(plan.Fields) != 1 || field == nil || !slices.Equal(field.Patterns, []string{"PROBE-MARK-[0-9]+"}) {
		t.Fatalf("plan fields = %+v", plan.Fields)
	}
	compiled, err := Compile(rule)
	if err != nil {
		t.Fatal(err)
	}
	event := func(excerpts ...asymptoteobserve.ContentExcerpt) asymptoteobserve.Event {
		return asymptoteobserve.Event{
			Event:   asymptoteobserve.EventInfo{Action: "command.executed", Category: "command"},
			Command: &asymptoteobserve.CommandInfo{Command: "./build.sh", Output: strings.Repeat("filler line\n", 340) + "...[truncated]"},
			Session: &asymptoteobserve.SessionInfo{ID: "s"},
			Content: &asymptoteobserve.ContentInfo{Retention: asymptoteobserve.ContentRetentionFull, Included: true, Excerpts: excerpts},
		}
	}
	marker := asymptoteobserve.ContentExcerpt{Field: textscan.FieldCommandOutput, Offset: 8400, Text: "PROBE-MARK-42"}
	for _, tc := range []struct {
		name  string
		event asymptoteobserve.Event
		want  Verdict
	}{
		{"past the cut", event(marker), VerdictMatch},
		{"no excerpt", event(), VerdictNoMatch},
		{"another field", event(asymptoteobserve.ContentExcerpt{Field: textscan.FieldPromptText, Offset: 8400, Text: "PROBE-MARK-42"}), VerdictNoMatch},
	} {
		if got, err := compiled.Evaluate([]asymptoteobserve.Event{tc.event}); err != nil || got != tc.want {
			t.Errorf("%s: %s, %v; want %s", tc.name, got, err, tc.want)
		}
	}
}

// The spec names every field the engine presents with its excerpts, in "Presented fields" and in
// the v2.1 changelog, so an engine written to it presents the same fields and passes the
// conformance fixtures that depend on them.
func TestSpecNamesEveryPresentedField(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(repoRoot(t), "spec", "threat-rules", "SPEC.md"))
	if err != nil {
		t.Fatal(err)
	}
	spec := string(data)
	_, section, _ := strings.Cut(spec, "- Presented fields (v2.1).")
	_, section, _ = strings.Cut(section, "`field` is one of")
	section, _, _ = strings.Cut(section, "To an expression")
	_, entry, _ := strings.Cut(spec, "- **v2.1**:")
	entry, _, _ = strings.Cut(entry, "are presented with")
	if section == "" || entry == "" {
		t.Fatal("SPEC.md has no presented fields section or no v2.1 changelog entry")
	}
	if len(presentedFields) != len(textscan.Fields) {
		t.Fatalf("the engine presents %d fields, textscan.Fields lists %d", len(presentedFields), len(textscan.Fields))
	}
	for _, field := range textscan.Fields {
		if _, ok := presentedFields[field]; !ok {
			t.Errorf("the engine does not present %s", field)
		}
		if !strings.Contains(section, "`"+field+"`") {
			t.Errorf("SPEC.md's presented fields do not list `%s`", field)
		}
		if !strings.Contains(entry, "`e."+field+"`") {
			t.Errorf("SPEC.md's v2.1 changelog entry does not list `e.%s`", field)
		}
	}
}

func TestExcerptPlanReadsConditions(t *testing.T) {
	for _, tc := range []struct {
		match string
		want  string // the plan's condition as JSON, "" when left out
		skip  string
	}{
		{`e.event.action == "x" && e.prompt.text.matches("a+b")`, `{"p":0}`, ""},
		{`e.prompt.text.matches("a") && (e.prompt.text.matches("b") || matches(e.prompt.text, "c"))`, `{"and":[{"p":0},{"or":[{"p":1},{"p":2}]}]}`, ""},
		{`e.prompt.text != "" && e.prompt.text.contains("x.y")`, `{"p":0}`, ""},
		{`!e.prompt.text.matches("a")`, "", "is negated"},
		{`size(e.prompt.text) > 10`, "", "read other than"},
		{`e.prompt.text.matches(e.prompt.id)`, "", "not a constant"},
		{`e.event.action == "x" || e.prompt.text.matches("a")`, "", "without any of its patterns"},
		{`e.prompt.text.matches("(?s)ignore.*rules")`, "", "across the separator"},
		{`e.prompt.text.matches("ignore[^a]{0,9}rules")`, "", "across the separator"},
		{`e.prompt.text.matches("(?m)^ignore")`, "", "begins or ends"},
		{`e.prompt.text.matches("ignore.{0,9}rules\\s+now")`, `{"p":0}`, ""},
		{`e.event.action == "x"`, "", ""},
	} {
		t.Run(tc.match, func(t *testing.T) {
			rule := snapshotRule(t, "r", "match: '"+strings.ReplaceAll(tc.match, "'", "''")+"'\n")
			plan, skipped, err := ExcerptPlan([]*Rule{rule})
			if err != nil {
				t.Fatal(err)
			}
			got := ""
			if pf := plan.Fields[textscan.FieldPromptText]; pf != nil {
				got = condJSON(t, pf.Rules[0].When)
			}
			if got != tc.want {
				t.Errorf("condition %s, want %s", got, tc.want)
			}
			reason := ""
			if len(skipped) > 0 {
				reason = skipped[0].Reason
			}
			if tc.skip == "" && reason != "" || !strings.Contains(reason, tc.skip) {
				t.Errorf("left out because %q, want %q", reason, tc.skip)
			}
		})
	}
}

// plainFiller is prose with the corpus patterns' common literals in it and no match of any.
func plainFiller(n int, seed uint64) string {
	words := []string{"the", "build", "said", "that", "we", "should", "run", "tests", "about", "previous",
		"release", "and", "system", "notes", "for", "curl", "is", "a", "tool", "in", "jobs", "her", "keys",
		"are", "image", "url", "context", "memory", "session", "token", "admin", "important", "read", "you"}
	rng := rand.New(rand.NewPCG(seed, 3))
	var b strings.Builder
	for b.Len() < n {
		b.WriteString(words[rng.IntN(len(words))])
		if rng.IntN(10) == 0 {
			b.WriteString(".\n")
		} else {
			b.WriteByte(' ')
		}
	}
	return b.String()[:n]
}

// The excerpts a writer keeps make every plan rule's condition on the presented field what it
// is on the whole text, for every corpus fixture's text placed past a writer's cut, whenever the
// search was complete; and a fixture that matches is always found.
func TestExcerptsPreserveTheCorpusVerdicts(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping full corpus excerpt sweep in -short mode")
	}
	plan, _ := corpusPlan()
	finder, err := textscan.NewFinder(plan)
	if err != nil {
		t.Fatal(err)
	}
	compiled := map[string]*regexp.Regexp{}
	holds := func(pf *textscan.PlanField, c textscan.Cond, text string) bool {
		var eval func(c textscan.Cond) bool
		eval = func(c textscan.Cond) bool {
			switch {
			case c.P != nil:
				p := pf.Patterns[*c.P]
				if compiled[p] == nil {
					compiled[p] = regexp.MustCompile(p)
				}
				return compiled[p].MatchString(text)
			case len(c.And) > 0:
				for _, s := range c.And {
					if !eval(s) {
						return false
					}
				}
				return true
			}
			return slices.ContainsFunc(c.Or, eval)
		}
		return eval(c)
	}
	texts := map[string][]string{}
	for _, e := range fixtureEvents(t, corpusRules(t)) {
		if e.Prompt != nil && e.Prompt.Text != "" {
			texts[textscan.FieldPromptText] = append(texts[textscan.FieldPromptText], e.Prompt.Text)
		}
		if e.GenAI != nil && e.GenAI.Tool != nil && e.GenAI.Tool.Description != "" {
			texts[textscan.FieldToolDescription] = append(texts[textscan.FieldToolDescription], e.GenAI.Tool.Description)
		}
		if text := ToolResultText(e); text != "" {
			texts[textscan.FieldToolResultText] = append(texts[textscan.FieldToolResultText], text)
		}
	}
	checked, found := 0, 0
	for field, pf := range plan.Fields {
		if len(texts[field]) < 3 {
			t.Fatalf("%s: %d fixture texts", field, len(texts[field]))
		}
		for i, text := range texts[field] {
			for layout, full := range map[string]string{
				"past the cut":   plainFiller(64<<10, uint64(i)) + "\n" + text + "\n" + plainFiller(2<<10, uint64(i)+1),
				"straddling":     plainFiller(4096-len(text)/2, uint64(i)) + text + " " + plainFiller(4<<10, uint64(i)+2),
				"split by miles": splitByFiller(text, uint64(i)),
			} {
				head := asymptoteobserve.TruncateString(full, asymptoteobserve.DefaultStringLimit)
				res, ok := finder.Find(field, head, full, 1<<20, textscan.MaxExcerptBytes)
				if !ok {
					t.Fatalf("%s: no rules", field)
				}
				var presented strings.Builder
				presented.WriteString(head)
				for _, x := range res.Excerpts {
					presented.WriteString(ExcerptSeparator + x.Text)
				}
				for _, rule := range pf.Rules {
					whole := holds(pf, rule.When, full)
					if whole && layout == "past the cut" && !res.Complete {
						t.Errorf("%s %s: incomplete for a matching fixture", rule.ID, layout)
					}
					if !res.Complete {
						continue
					}
					checked++
					if got := holds(pf, rule.When, presented.String()); got != whole {
						t.Errorf("%s on fixture %d %s: %v on the whole text, %v presented", rule.ID, i, layout, whole, got)
					} else if whole {
						found++
					}
				}
			}
		}
	}
	if checked < 300 || found < 40 {
		t.Fatalf("only %d conditions checked, %d of them true", checked, found)
	}
}

// splitByFiller puts filler at a sentence break in the middle of text, so the halves of a
// conjunction land far apart.
func splitByFiller(text string, seed uint64) string {
	cut := strings.LastIndexAny(text[:len(text)/2+1], ".\n")
	if cut < 0 {
		return plainFiller(8<<10, seed) + " " + text
	}
	return plainFiller(8<<10, seed) + " " + text[:cut+1] + "\n" + plainFiller(32<<10, seed+1) + "\n" + text[cut+1:]
}

func condJSON(t *testing.T, c textscan.Cond) string {
	t.Helper()
	var b strings.Builder
	var write func(c textscan.Cond)
	write = func(c textscan.Cond) {
		switch {
		case c.P != nil:
			b.WriteString(`{"p":` + string(rune('0'+*c.P)) + `}`)
		default:
			key, subs := "and", c.And
			if len(c.Or) > 0 {
				key, subs = "or", c.Or
			}
			b.WriteString(`{"` + key + `":[`)
			for i, s := range subs {
				if i > 0 {
					b.WriteByte(',')
				}
				write(s)
			}
			b.WriteString("]}")
		}
	}
	write(c)
	return b.String()
}
