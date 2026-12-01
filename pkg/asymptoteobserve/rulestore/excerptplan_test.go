package rulestore

import (
	"bytes"
	"flag"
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
