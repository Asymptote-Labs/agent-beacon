package rulestore

import (
	"bytes"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/textscan"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/threatrules"
)

var update = flag.Bool("update", false, "rewrite the embedded baseline excerpt plan")

// The plan embedded in the writers (textscan) is the one the engine generates from the embedded
// baseline, so a writer with no store reads what the baseline rules mean.
func TestEmbeddedExcerptPlanInSync(t *testing.T) {
	rules, err := Baseline()
	if err != nil {
		t.Fatal(err)
	}
	plan, skipped, err := threatrules.ExcerptPlan(rules)
	if err != nil {
		t.Fatal(err)
	}
	if len(skipped) > 0 {
		t.Fatalf("the baseline plan leaves out %v", skipped)
	}
	want, err := plan.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if *update {
		path := filepath.Join("..", "textscan", "baseline-plan.json")
		if err := os.WriteFile(path, want, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	if !bytes.Equal(textscan.BaselinePlanJSON(), want) {
		t.Fatal("textscan/baseline-plan.json is stale: run go test ./rulestore -run TestEmbeddedExcerptPlanInSync -update")
	}
	if textscan.BaselinePlan().Digest != plan.Digest {
		t.Fatal("the embedded plan reads back with another digest")
	}
}

func planRules(t *testing.T, store string) []string {
	t.Helper()
	plan, err := textscan.ReadPlanFile(textscan.PlanPath(store))
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, field := range plan.Fields {
		for _, r := range field.Rules {
			ids = append(ids, r.ID)
		}
	}
	slices.Sort(ids)
	return ids
}

const contentRule = `
id: %ID%
version: 1
title: T
severity: low
status: experimental
posture: detect
match: 'e.event.action == "prompt.submitted" && e.prompt.text.matches("(?i)zebra\\s+crossing")'
emit:
  reason: ok
tests:
  - name: p
    verdict: match
    events:
      - event: { action: prompt.submitted }
        prompt: { text: "a zebra crossing" }
`

// Installing and removing a rule rewrites the store's plan, and the store's plan is what a pack
// load does not read.
func TestTheStorePlanFollowsItsRules(t *testing.T) {
	store := filepath.Join(t.TempDir(), "rules")
	if _, err := EnsureStore(store); err != nil {
		t.Fatal(err)
	}
	baseline := planRules(t, store)
	if !slices.Contains(baseline, "ignore-previous-instructions") {
		t.Fatalf("an empty store's plan has %v", baseline)
	}
	src := filepath.Join(t.TempDir(), "zebra.rule.yaml")
	if err := os.WriteFile(src, []byte(strings.ReplaceAll(contentRule, "%ID%", "zebra")), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := InstallFiles(store, src, false); err != nil {
		t.Fatal(err)
	}
	if got := planRules(t, store); !slices.Contains(got, "zebra") || len(got) != len(baseline)+1 {
		t.Fatalf("after install the plan has %v", got)
	}
	if _, err := LoadActive(store, ""); err != nil {
		t.Fatalf("the store does not load beside its plan: %v", err)
	}
	if _, err := Remove(store, "zebra"); err != nil {
		t.Fatal(err)
	}
	if got := planRules(t, store); !slices.Equal(got, baseline) {
		t.Fatalf("after remove the plan has %v", got)
	}
	info, err := os.Stat(textscan.PlanPath(store))
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o644 {
		t.Fatalf("plan mode %v, want 0644: the hooks of every account read a system store's", info.Mode().Perm())
	}
}

const commandOutputRule = `
id: %ID%
version: 1
title: T
severity: low
status: experimental
posture: detect
match: 'e.event.action == "command.executed" && e.command.output.matches("PROBE-MARK-[0-9]+")'
emit:
  reason: ok
tests:
  - name: p
    verdict: match
    events:
      - event: { action: command.executed }
        command: { command: cat notes.txt, output: "PROBE-MARK-42" }
`

// acceptedBefore is whether a writer from before command.output was a field (one that reads
// .excerpt-plan.json and lists beacon_excerpt_plan) takes the plan data holds, as its parsePlan
// did: a plan this Beacon parses, every field of which was a field then.
func acceptedBefore(data []byte) (*textscan.Plan, error) {
	plan, err := textscan.ParsePlan(data)
	if err != nil {
		return nil, err
	}
	for name := range plan.Fields {
		if !slices.Contains([]string{"prompt.text", "gen_ai.tool.call.result_text", "gen_ai.tool.description"}, name) {
			return nil, fmt.Errorf("%q is not a field excerpts extend", name)
		}
	}
	return plan, nil
}

// A store rule on command.output is in the plan this Beacon's writers read, and kept out of the
// file a writer a release behind reads, which would refuse the whole plan over it and lose the
// excerpts of every other store rule; that file still holds them. A store whose rules read no
// newer field gives both readers the same plan.
func TestTheCompatPlanHoldsOnlyTheFieldsAWriterFromBeforeTakes(t *testing.T) {
	store := filepath.Join(t.TempDir(), "rules")
	if _, err := EnsureStore(store); err != nil {
		t.Fatal(err)
	}
	read := func(path string) []byte {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	if full, compat := read(textscan.PlanPath(store)), read(textscan.CompatPlanPath(store)); !bytes.Equal(full, compat) {
		t.Fatalf("a store with no rule on command.output writes two plans:\n%s\n%s", full, compat)
	}
	src := t.TempDir()
	for id, rule := range map[string]string{"zebra": contentRule, "output-marker": commandOutputRule} {
		if err := os.WriteFile(filepath.Join(src, id+".rule.yaml"), []byte(strings.ReplaceAll(rule, "%ID%", id)), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := InstallFiles(store, src, false); err != nil {
		t.Fatal(err)
	}

	full, err := textscan.ReadPlanFile(textscan.PlanPath(store))
	if err != nil {
		t.Fatal(err)
	}
	if f := full.Fields[textscan.FieldCommandOutput]; f == nil || len(f.Rules) != 1 || f.Rules[0].ID != "output-marker" {
		t.Fatalf("the plan's command.output = %+v, want the store's rule on it", f)
	}
	if _, err := acceptedBefore(read(textscan.PlanPath(store))); err == nil {
		t.Fatal("a writer from before command.output takes the whole plan; the test checks nothing")
	}
	compat, err := acceptedBefore(read(textscan.CompatPlanPath(store)))
	if err != nil {
		t.Fatalf("a writer from before command.output refuses %s: %v", textscan.CompatPlanFileName, err)
	}
	if !slices.ContainsFunc(compat.Fields[textscan.FieldPromptText].Rules, func(r textscan.PlanRule) bool { return r.ID == "zebra" }) {
		t.Fatalf("%s lost the store's rule on prompt.text: %+v", textscan.CompatPlanFileName, compat.Fields)
	}
	if want := full.Only(textscan.CompatFields); compat.Digest != want.Digest || compat.Digest == full.Digest {
		t.Fatalf("%s is %s, want the plan's fields a writer from before takes, %s", textscan.CompatPlanFileName, compat.Digest, want.Digest)
	}
}

// A change the store cannot write the plan of is not made: the rules stay as they were, and the
// error says the plan could not be written, and where. Nothing is left describing other rules.
func TestAChangeWhosePlanCannotBeWrittenIsNotMade(t *testing.T) {
	store := filepath.Join(t.TempDir(), "rules")
	if _, err := EnsureStore(store); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(t.TempDir(), "zebra.rule.yaml")
	if err := os.WriteFile(src, []byte(strings.ReplaceAll(contentRule, "%ID%", "zebra")), 0o644); err != nil {
		t.Fatal(err)
	}
	installed := func() bool {
		loaded, err := LoadActive(store, "")
		if err != nil {
			t.Fatal(err)
		}
		return slices.ContainsFunc(loaded, func(r LoadedRule) bool { return r.Rule.ID == "zebra" })
	}
	// A directory where the plan goes: no plan can be written there.
	plan := textscan.PlanPath(store)
	block := func() {
		t.Helper()
		if err := os.RemoveAll(plan); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(plan, "in-the-way"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	block()
	if _, err := InstallFiles(store, src, false); err == nil || !strings.Contains(err.Error(), plan) || !strings.Contains(err.Error(), "nothing was installed") {
		t.Fatalf("install = %v, want the plan's error", err)
	}
	if installed() {
		t.Fatal("the rule was installed without its plan")
	}

	if err := os.RemoveAll(plan); err != nil {
		t.Fatal(err)
	}
	if _, err := InstallFiles(store, src, false); err != nil {
		t.Fatal(err)
	}
	block()
	if _, err := Remove(store, "zebra"); err == nil || !strings.Contains(err.Error(), plan) || !strings.Contains(err.Error(), "nothing was removed") {
		t.Fatalf("remove = %v, want the plan's error", err)
	}
	if !installed() {
		t.Fatal("the rule was removed without its plan")
	}
}

// A store with two rules that no longer load is mended one rule at a time: each is set aside by
// every load of the store, with its error, and left out of the plan, so removing one, or
// installing a fixed copy over it, is not refused for the other.
func TestAStoreWithBrokenRulesIsMendedOneAtATime(t *testing.T) {
	store := filepath.Join(t.TempDir(), "rules")
	if _, err := EnsureStore(store); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"zebra", "okapi", "lemur"} {
		src := filepath.Join(t.TempDir(), id+".rule.yaml")
		if err := os.WriteFile(src, []byte(strings.ReplaceAll(contentRule, "%ID%", id)), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := InstallFiles(store, src, false); err != nil {
			t.Fatal(err)
		}
	}
	// Two of them stop loading, as after a hand edit.
	for _, id := range []string{"zebra", "okapi"} {
		if err := os.WriteFile(filepath.Join(store, id+".rule.yaml"), []byte("id: "+id+"\nversion: 1\nmatch: 'e.no_such_field == 1'\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	loaded, skipped, invalid, err := LoadActiveSkipping(store, "")
	if err != nil {
		t.Fatalf("the store does not load around its broken rules: %v", err)
	}
	if len(skipped) != 0 {
		t.Fatalf("broken rules were taken for ones that need a newer Beacon: %v", skipped)
	}
	var setAside []string
	for _, s := range invalid {
		if !strings.Contains(s.String(), s.Path) {
			t.Fatalf("set aside %+v, want the file and why", s)
		}
		setAside = append(setAside, filepath.Base(s.Path))
	}
	if !slices.Equal(setAside, []string{"okapi.rule.yaml", "zebra.rule.yaml"}) || !slices.ContainsFunc(loaded, func(r LoadedRule) bool { return r.Rule.ID == "lemur" }) {
		t.Fatalf("set aside %v, loaded %d rules; want the two broken ones out and lemur in", setAside, len(loaded))
	}
	if _, err := LoadActive(store, ""); err == nil || !strings.Contains(err.Error(), "okapi.rule.yaml") {
		t.Fatalf("LoadActive = %v, want the first broken rule", err)
	}

	if _, err := Remove(store, "okapi"); err != nil {
		t.Fatalf("removing one broken rule was refused for the other: %v", err)
	}
	// The plan written is of what the store runs: zebra, still broken, is left out of it.
	if got := planRules(t, store); slices.Contains(got, "zebra") || slices.Contains(got, "okapi") || !slices.Contains(got, "lemur") {
		t.Fatalf("the plan has %v; want what the store runs", got)
	}
	fixed := filepath.Join(t.TempDir(), "zebra.rule.yaml")
	if err := os.WriteFile(fixed, []byte(strings.ReplaceAll(contentRule, "%ID%", "zebra")), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := InstallFiles(store, fixed, true); err != nil {
		t.Fatalf("installing a fixed copy over the broken rule: %v", err)
	}
	if _, err := LoadActive(store, ""); err != nil {
		t.Fatalf("the mended store: %v", err)
	}
	if got := planRules(t, store); !slices.Contains(got, "zebra") || !slices.Contains(got, "lemur") || slices.Contains(got, "okapi") {
		t.Fatalf("the mended store's plan has %v", got)
	}

	// Definitions that do not load stop every load of the store, and so its plan. A change that
	// did not cause that is still made: removing a rule, then the broken definitions, which mends
	// the store and writes its plan again.
	if err := os.WriteFile(filepath.Join(store, "broken.catalog.yaml"), []byte("catalog: broken\nstores: [[[\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := LoadActiveSkipping(store, ""); err == nil {
		t.Fatal("the store loads around definitions that do not load")
	}
	if _, err := Remove(store, "lemur"); err != nil {
		t.Fatalf("removing a rule from a store whose definitions were already broken: %v", err)
	}
	if _, err := Remove(store, "broken.catalog.yaml"); err != nil {
		t.Fatalf("removing the broken definitions: %v", err)
	}
	if got := planRules(t, store); slices.Contains(got, "lemur") || !slices.Contains(got, "zebra") {
		t.Fatalf("the plan after the definitions were removed has %v", got)
	}
}

// A writer refuses a plan another account could have written.
func TestAPlanOthersCanWriteIsRefused(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX modes")
	}
	store := filepath.Join(t.TempDir(), "rules")
	if _, err := EnsureStore(store); err != nil {
		t.Fatal(err)
	}
	path := textscan.PlanPath(store)
	if err := os.Chmod(path, 0o666); err != nil {
		t.Fatal(err)
	}
	if _, err := textscan.ReadPlanFile(path); err == nil || !strings.Contains(err.Error(), "writable") {
		t.Fatalf("a world-writable plan was read: %v", err)
	}
	link := filepath.Join(t.TempDir(), "link.json")
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := textscan.ReadPlanFile(link); err == nil {
		t.Fatal("a plan reached through a link was read")
	}
	// Root, which a system collector runs as, refuses a plan this account wrote, which this
	// account itself reads.
	if os.Geteuid() != 0 {
		if _, err := textscan.ReadPlanFile(path); err != nil {
			t.Fatalf("this account's own plan: %v", err)
		}
		if _, err := textscan.ReadPlanFileAs(path, 0); err == nil || !strings.Contains(err.Error(), "owned by another account") {
			t.Fatalf("root read a plan another account owns: %v", err)
		}
	}
}
