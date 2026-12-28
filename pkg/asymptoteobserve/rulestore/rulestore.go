// Package rulestore manages the open threat-rules corpus shared across Beacon
// components: it ships a small frozen baseline embedded in the binary and loads,
// installs, and removes rules in a local store directory.
//
// The engine ships in the binary; the rule corpus is external data. Only the
// frozen baseline below is embedded, so a growing corpus loaded into the store
// never enlarges the binary.
//
// A pack's definitions (the catalogs and predicate definitions its rules call, see
// threatrules.Library) are part of the corpus: they are installed into the store with
// the rules, kept beside them, and embedded with the baseline. The store's rules compile
// against the store's definitions and the baseline's against the baseline's, so a rule
// always means what the pack it came from says. The store, the baseline and a pack being
// installed are each read as a pack (threatrules.ReadPackFS): recursively, by the same
// test of what a pack file is.
//
// Unlike the cli/beacon `detect` adapter that wraps it, this package takes an
// explicit store directory rather than resolving one from endpoint config, so it
// can be imported from any module (beacon-hooks, the public CLI) without depending
// on cli/beacon internals.
package rulestore

import (
	"bytes"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/textscan"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/threatrules"
)

//go:embed baseline/*.yaml
var baselineFS embed.FS

// Source identifies where an active rule came from.
type Source string

const (
	SourceBaseline Source = "baseline"
	SourceStore    Source = "store"
)

// LoadedRule is a validated rule paired with its origin.
type LoadedRule struct {
	Rule   *threatrules.Rule
	Source Source
}

// Installed reports a file written into the store: a rule, one of a pack's definitions,
// or a framework mapping file.
type Installed struct {
	// ID is the rule's id, the name the definitions declare, or the framework id.
	ID   string
	Path string
	// Definitions is set for a definitions file rather than a rule.
	Definitions bool
	// Framework is set for a *.framework.yaml file rather than a rule.
	Framework bool
}

// EnsureStore creates the store directory if needed, writes the excerpt plan of its active
// rules (WriteExcerptPlan, whose error names the plan), and returns its path. An install or a
// package upgrade calls it, so a plan an older Beacon wrote is replaced by this engine's.
func EnsureStore(storeDir string) (string, error) {
	if _, err := ensureDir(storeDir); err != nil {
		return "", err
	}
	if err := WriteExcerptPlan(storeDir); err != nil {
		return "", err
	}
	return storeDir, nil
}

func ensureDir(storeDir string) (string, error) {
	if err := os.MkdirAll(storeDir, 0o755); err != nil {
		return "", fmt.Errorf("create rules store: %w", err)
	}
	return storeDir, nil
}

// WriteExcerptPlan writes the excerpt plan of the store's active rules, its own and the
// baseline's, to textscan.PlanPath(storeDir): what every writer of the runtime log reads to keep
// the excerpts of a cut text those rules would match on (textscan.Finder). It also writes the
// plan of the fields a Beacon from before command.output reads to textscan.CompatPlanPath, which
// such a writer reads, so a rule on a field it does not know does not cost it the store's plan
// (textscan.WriteStorePlan). The rules are the ones every reader of the store runs
// (LoadActiveSkipping): a store rule that does not load is left out of the plan as it is left out
// of a scan. The files are readable by everyone, because in a system store the hooks that read
// them run as each person at the keyboard, and they hold only the patterns of the rules. The
// error names the plan.
func WriteExcerptPlan(storeDir string) error {
	plan, err := excerptPlanOf(storeDir)
	if err != nil {
		return err
	}
	return writePlan(storeDir, plan)
}

// excerptPlanOf makes the excerpt plan of the store's active rules, or says why it cannot: the
// store does not load as a whole (its definitions do not), or no plan can be made of its rules.
func excerptPlanOf(storeDir string) (*textscan.Plan, error) {
	loaded, _, _, err := LoadActiveSkipping(storeDir, "")
	if err != nil {
		return nil, fmt.Errorf("make the excerpt plan of %s: %w", storeDir, err)
	}
	rules := make([]*threatrules.Rule, len(loaded))
	for i, r := range loaded {
		rules[i] = r.Rule
	}
	plan, _, err := threatrules.ExcerptPlan(rules)
	if err != nil {
		return nil, fmt.Errorf("make the excerpt plan of %s: %w", storeDir, err)
	}
	return plan, nil
}

// writePlan writes plan as the store's.
func writePlan(storeDir string, plan *textscan.Plan) error {
	return textscan.WriteStorePlan(storeDir, plan)
}

// A change to the store's rules and the plan of them is made whole or not at all: a change whose
// plan cannot be written, or whose rules no plan can be made of, is put back as it was, its old
// plan with it (the plan file is replaced only once it is written), and fails with why, as a rule
// that cannot be written does. A plan left describing other rules, or none left at all, would
// have every writer keep the excerpts of rules that are not the store's without anyone being
// told. Only a failure the change causes undoes it: a store whose plan could not be made before
// the change either (its definitions do not load, which every reader of the store reports) takes
// the change, so that removing or replacing what broke it mends it, and keeps its plan until a
// plan can be made. A store rule that does not load is no such failure: it is left out of the
// store's rules, and of their plan (LoadActiveSkipping).

// planBefore is what replan needs of the store before a change: why its plan could not be made,
// or nil.
func planBefore(store string) error {
	_, err := excerptPlanOf(store)
	return err
}

// replan writes the plan of the store as a change left it, and returns the failure that undoes
// the change, if there is one. before is planBefore of the store before the change.
func replan(store string, before error) error {
	plan, err := excerptPlanOf(store)
	if err != nil {
		if before != nil {
			return nil
		}
		return err
	}
	return writePlan(store, plan)
}

// removeWithPlan removes the file at target from the store and writes the plan of what is left,
// or leaves both as they were.
func removeWithPlan(store, target string) error {
	before := planBefore(store)
	aside, err := os.MkdirTemp(store, ".remove-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(aside)
	kept := filepath.Join(aside, "file")
	if err := os.Rename(target, kept); err != nil {
		return err
	}
	if err := replan(store, before); err != nil {
		if restoreErr := os.Rename(kept, target); restoreErr != nil {
			return fmt.Errorf("%w; and %s could not be put back: %v", err, target, restoreErr)
		}
		return fmt.Errorf("%w; nothing was removed", err)
	}
	return nil
}

// baseline is the embedded pack, loaded once: it never changes, and what is compiled for its
// definitions (the expressions its rules match) is kept with it for every later scan.
var baseline = sync.OnceValues(func() (*threatrules.Pack, error) {
	embedded, err := fs.Sub(baselineFS, "baseline")
	if err != nil {
		return nil, err
	}
	pack, err := threatrules.LoadPackFS(embedded)
	if err != nil {
		return nil, fmt.Errorf("baseline: %w", err)
	}
	if len(pack.Skipped) > 0 {
		return nil, fmt.Errorf("baseline: %s", pack.Skipped[0])
	}
	return pack, nil
})

// Baseline returns the embedded frozen baseline rules, validated against the definitions
// embedded with them. The rules are shared by every caller and must not be changed.
func Baseline() ([]*threatrules.Rule, error) {
	pack, err := baseline()
	if err != nil {
		return nil, err
	}
	return slices.Clone(pack.Rules), nil
}

// BaselineDefinitions returns the definitions embedded with the baseline (the catalogs and
// predicates its rules call): what an expression written outside any pack, such as a policy rule,
// compiles against. It is shared by every caller.
func BaselineDefinitions() (*threatrules.Library, error) {
	pack, err := baseline()
	if err != nil {
		return nil, err
	}
	return pack.Library, nil
}

// BaselineFrameworks returns the framework mapping files embedded with the baseline.
func BaselineFrameworks() ([]*threatrules.Framework, error) {
	pack, err := baseline()
	if err != nil {
		return nil, err
	}
	return slices.Clone(pack.Frameworks), nil
}

// LoadActiveFrameworks resolves the active framework mapping files:
//
//   - if rulesDir is non-empty, load only from that directory;
//   - else load store framework files overlaid onto the embedded baseline frameworks
//     by framework id (a store framework replaces the baseline framework of the same id).
func LoadActiveFrameworks(storeDir, rulesDir string) ([]*threatrules.Framework, error) {
	set, err := LoadActiveSet(storeDir, rulesDir)
	if err != nil {
		return nil, err
	}
	return set.Frameworks, nil
}

// LoadActive resolves the active rule set:
//
//   - if rulesDir is non-empty, load only from that directory (explicit override);
//   - else load the store rules from storeDir plus every embedded baseline rule whose
//     id the store does not define (a store rule replaces the baseline rule with the
//     same id). An empty or absent store therefore yields exactly the baseline.
//
// The baseline stays active alongside the store so that installing one rule can never
// silently switch the baseline off; a store rule overrides a baseline rule only by id.
//
// Every returned rule has passed validation (via threatrules.LoadStoreDir / Baseline). A
// rule that needs a newer spec than this engine supports, or a store rule that no longer loads,
// fails the load; LoadActiveSkipping is the variant that sets them aside instead.
func LoadActive(storeDir, rulesDir string) ([]LoadedRule, error) {
	loaded, skipped, invalid, err := LoadActiveSkipping(storeDir, rulesDir)
	if err != nil {
		return nil, err
	}
	if len(invalid) > 0 {
		return nil, invalid[0].Err
	}
	if len(skipped) > 0 {
		return nil, fmt.Errorf("%s: %w", skipped[0].Path, skipped[0].Err)
	}
	return loaded, nil
}

// LoadActiveSkipping is LoadActive, except that store or override files declaring a spec
// newer than threatrules.SupportedSpec are left out and returned in skipped, with the
// rules that call their predicates, so the rest of the corpus still runs; and a store rule that
// does not load (threatrules.LoadStoreDir) is left out and returned in invalid, with its error.
// Callers surface both as warnings, each for what it is, and fail what they run for an invalid
// rule. A directory given as rulesDir is not a store: a rule there that does not load fails the
// load. The embedded baseline is never skipped: it ships with the engine that evaluates it.
func LoadActiveSkipping(storeDir, rulesDir string) (loaded []LoadedRule, skipped []threatrules.SkippedRule, invalid []threatrules.InvalidRule, err error) {
	set, err := LoadActiveSet(storeDir, rulesDir)
	if err != nil {
		return nil, nil, nil, err
	}
	return set.Rules, set.Skipped, set.Invalid, nil
}

// ActiveSet is what one load of the active pack gives: its rules as LoadActiveSkipping returns
// them and its frameworks as LoadActiveFrameworks does.
type ActiveSet struct {
	Rules      []LoadedRule
	Skipped    []threatrules.SkippedRule
	Invalid    []threatrules.InvalidRule
	Frameworks []*threatrules.Framework
}

// LoadActiveSet loads the active pack once and returns both its rules (LoadActiveSkipping) and
// its frameworks (LoadActiveFrameworks). Loading a pack checks and plans every rule and
// definition in it, so a caller that needs both, such as a scan, should not load it twice.
func LoadActiveSet(storeDir, rulesDir string) (ActiveSet, error) {
	if rulesDir != "" {
		pack, err := threatrules.LoadPackDir(rulesDir)
		if err != nil {
			return ActiveSet{}, err
		}
		return ActiveSet{Rules: tag(pack.Rules, SourceStore), Skipped: pack.Skipped, Frameworks: pack.Frameworks}, nil
	}

	base, err := Baseline()
	if err != nil {
		return ActiveSet{}, err
	}
	baseFrameworks, err := BaselineFrameworks()
	if err != nil {
		return ActiveSet{}, err
	}
	stored, err := loadStore(storeDir)
	if err != nil {
		return ActiveSet{}, err
	}
	active := tag(stored.Rules, SourceStore)
	defined := make(map[string]bool, len(stored.Rules))
	for _, r := range stored.Rules {
		defined[r.ID] = true
	}
	for _, r := range base {
		if !defined[r.ID] {
			active = append(active, LoadedRule{Rule: r, Source: SourceBaseline})
		}
	}
	byID := make(map[string]*threatrules.Framework, len(baseFrameworks)+len(stored.Frameworks))
	for _, fw := range baseFrameworks {
		byID[fw.Framework] = fw
	}
	for _, fw := range stored.Frameworks {
		byID[fw.Framework] = fw
	}
	ids := slices.Sorted(maps.Keys(byID))
	frameworks := make([]*threatrules.Framework, 0, len(ids))
	for _, id := range ids {
		frameworks = append(frameworks, byID[id])
	}
	return ActiveSet{Rules: active, Skipped: stored.Skipped, Invalid: stored.Invalid, Frameworks: frameworks}, nil
}

// loadStore loads the store as a pack (threatrules.LoadStoreDir); an absent store is an empty
// one.
func loadStore(storeDir string) (*threatrules.Pack, error) {
	if _, err := os.Stat(storeDir); errors.Is(err, fs.ErrNotExist) {
		return &threatrules.Pack{}, nil
	}
	return threatrules.LoadStoreDir(storeDir)
}

// IsBaselineID reports whether id names a rule in the embedded baseline.
func IsBaselineID(id string) bool {
	pack, err := baseline()
	if err != nil {
		return false
	}
	return slices.ContainsFunc(pack.Rules, func(r *threatrules.Rule) bool { return r.ID == id })
}

func tag(rules []*threatrules.Rule, src Source) []LoadedRule {
	out := make([]LoadedRule, len(rules))
	for i, r := range rules {
		out[i] = LoadedRule{Rule: r, Source: src}
	}
	return out
}

// InstallFiles validates the pack found at src (a file or directory) and writes it into
// storeDir: every *.rule.yaml, and the definitions beside them. Everything is validated
// before any file is written, and an invalid rule or definition aborts the whole install.
// A rule whose id already exists in the store is rejected unless force is set, and so are
// definitions that differ from the ones the store has under the same name. Returns what
// was installed. A rule that needs a newer spec than this engine supports aborts the
// install like any other invalid rule; InstallFilesSkipping is the variant that leaves it
// out instead.
//
// The rules are validated against the definitions the store will hold afterwards: its
// own, with the source's laid over them. When the source brings definitions, the rules
// already in the store must still validate against the result, so that updating a catalog
// cannot leave behind a rule that no longer compiles. It can change what such a rule
// matches: that is what updating a definition is for.
func InstallFiles(storeDir, src string, force bool) ([]Installed, error) {
	return installFiles(storeDir, src, force, nil)
}

// InstallFilesSkipping is InstallFiles, except that a rule declaring a spec newer than
// threatrules.SupportedSpec is not installed and is returned in skipped, while the rest
// of the source installs. The store only ever holds rules this engine validated, so a
// skipped rule is picked up by re-running the install after upgrading Beacon.
func InstallFilesSkipping(storeDir, src string, force bool) ([]Installed, []threatrules.SkippedRule, error) {
	var skipped []threatrules.SkippedRule
	installed, err := installFiles(storeDir, src, force, &skipped)
	if err != nil {
		return nil, nil, err
	}
	return installed, skipped, nil
}

// pending is a file an install writes, once everything is validated.
type pending struct {
	id          string
	file        string // its path in the store
	data        []byte
	definitions bool
	framework   bool
}

// installFiles implements InstallFiles. When skipped is non-nil, rules and definitions
// needing a newer spec are appended to it rather than aborting the install.
func installFiles(storeDir, src string, force bool, skipped *[]threatrules.SkippedRule) ([]Installed, error) {
	files, err := packFilesAt(src)
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("no rule, definitions or framework files (*%s, *%s, *%s, *%s) found at %s",
			threatrules.RuleFileSuffix, threatrules.CatalogFileSuffix, threatrules.PredicatesFileSuffix, threatrules.FrameworkFileSuffix, src)
	}

	store, err := ensureDir(storeDir)
	if err != nil {
		return nil, err
	}
	held, err := readStore(store)
	if err != nil {
		return nil, err
	}

	// Validate everything first; collect the bytes + target names. Abort on any failure
	// so a partial/invalid install never lands.
	var todo []pending

	// The definitions the store will hold: its own, with the source's laid over them. A source
	// file that needs a newer spec is not laid over: the store keeps its version, which is what
	// the rules are validated against. It is still given to the library, which sets it aside and
	// with it the rules that call a predicate only it defines. Two source files that declare the
	// same definitions are both given to it, which refuses them.
	replaced := map[string]bool{}
	var definitions []threatrules.DefinitionFile
	for _, f := range files {
		if !f.Kind.Definitions() {
			continue
		}
		file, head, err := threatrules.ReadDefinitionFile(f.Path, f.Data)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f.Path, err)
		}
		name, err := head.StoreName()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f.Path, err)
		}
		definitions = append(definitions, file)
		if unsupported := head.Unsupported(); unsupported != nil {
			if skipped == nil {
				return nil, fmt.Errorf("%s: %w", f.Path, unsupported)
			}
			*skipped = append(*skipped, threatrules.SkippedRule{Path: f.Path, Err: unsupported})
			continue
		}
		dest := name
		if old, ok := held.definitions[name]; ok {
			replaced[name] = true
			dest = old.file.Name
			if bytes.Equal(old.file.Data, f.Data) {
				continue // already installed as it is
			}
			if !force {
				return nil, fmt.Errorf("definitions %q are already installed and differ (use --force to overwrite)", name)
			}
		}
		todo = append(todo, pending{id: head.Name, file: dest, data: f.Data, definitions: true})
	}
	for name, old := range held.definitions {
		if !replaced[name] {
			definitions = append(definitions, old.file)
		}
	}
	// The files it sets aside are the source's reported above, and the store's own, which every
	// load sets aside the same way.
	lib, _, err := threatrules.NewLibrary(definitions)
	if err != nil {
		return nil, fmt.Errorf("definitions: %w", err)
	}
	for _, res := range lib.Check() {
		if !res.OK() {
			return nil, fmt.Errorf("definitions: %s", res.String())
		}
	}
	changesDefinitions := slices.ContainsFunc(todo, func(p pending) bool { return p.definitions })

	staged := map[string]bool{}
	for _, f := range files {
		if f.Kind != threatrules.RuleFile {
			continue
		}
		rule, err := lib.DecodeRule(f.Data)
		if err == nil {
			_, err = checkRule(rule)
		}
		if err != nil {
			// A rule that needs a newer spec, or calls a predicate set aside for one, is set
			// aside with it.
			if unsupported, ok := threatrules.AsUnsupportedSpec(err); ok && skipped != nil {
				*skipped = append(*skipped, threatrules.SkippedRule{Path: f.Path, Err: unsupported})
				continue
			}
			return nil, fmt.Errorf("%s: %w", f.Path, err)
		}
		// rule.ID passed CheckRule (id-grammar) above; re-assert it explicitly so the
		// store path join below can never be driven outside the store by rule content.
		if !threatrules.ValidID(rule.ID) {
			return nil, fmt.Errorf("%s: invalid rule id %q", f.Path, rule.ID)
		}
		existing, installedAlready := held.rules[rule.ID]
		if (installedAlready || staged[rule.ID]) && !force {
			return nil, fmt.Errorf("rule %q already installed (use --force to overwrite)", rule.ID)
		}
		staged[rule.ID] = true
		dest := rule.ID + threatrules.RuleFileSuffix
		if installedAlready {
			dest = existing
		}
		todo = append(todo, pending{id: rule.ID, file: dest, data: f.Data})
	}

	stagedFrameworks := map[string]bool{}
	for _, f := range files {
		if f.Kind != threatrules.FrameworkFile {
			continue
		}
		fw, err := threatrules.DecodeFramework(f.Data)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f.Path, err)
		}
		if stagedFrameworks[fw.Framework] {
			return nil, fmt.Errorf("duplicate framework %q in %s", fw.Framework, f.Path)
		}
		stagedFrameworks[fw.Framework] = true
		storeName := fw.Framework + threatrules.FrameworkFileSuffix
		dest := storeName
		if old, ok := held.frameworks[storeName]; ok {
			dest = old.path
			if bytes.Equal(old.data, f.Data) {
				continue // already installed as it is
			}
			if !force {
				return nil, fmt.Errorf("framework %q is already installed and differs (use --force to overwrite)", storeName)
			}
		}
		todo = append(todo, pending{id: fw.Framework, file: dest, data: f.Data, framework: true})
	}

	// New definitions change what the rules already in the store mean. Each one this install
	// does not replace must still be a valid rule under them.
	if changesDefinitions {
		if err := checkStoreRules(lib, store, held, staged); err != nil {
			return nil, fmt.Errorf("these definitions would break %w (install the rules they belong to with them, or remove the rule)", err)
		}
	}
	return write(store, todo)
}

// checkRule runs a rule's fixtures, and fails it when one does not give its verdict.
func checkRule(rule *threatrules.Rule) ([]threatrules.FixtureResult, error) {
	results, err := threatrules.CheckRule(rule)
	if err != nil {
		return nil, err
	}
	for _, res := range results {
		if !res.OK() {
			return nil, fmt.Errorf("fixture %s", res.String())
		}
	}
	return results, nil
}

// checkStoreRules requires every rule the store holds, but the ones in except, to validate with
// lib's definitions. A rule that needs a newer spec than this engine supports is set aside on
// every load, and is not asked; nor is one that does not load under the store's own definitions
// either, which every load of the store sets aside (threatrules.LoadStoreDir): these definitions
// do not break it, and refusing them for it would keep a broken store from being mended.
func checkStoreRules(lib *threatrules.Library, store string, held storeIndex, except map[string]bool) error {
	own := make([]threatrules.DefinitionFile, 0, len(held.definitions))
	for _, d := range held.definitions {
		own = append(own, d.file)
	}
	before, _, beforeErr := threatrules.NewLibrary(own)
	for id, file := range held.rules {
		if except[id] {
			continue
		}
		path := filepath.Join(store, filepath.FromSlash(file))
		_, err := lib.LoadRule(path)
		if _, tooNew := threatrules.AsUnsupportedSpec(err); err == nil || tooNew {
			continue
		}
		if beforeErr != nil {
			continue
		}
		if _, err := before.LoadRule(path); err != nil {
			continue
		}
		return fmt.Errorf("the installed rule %q: %w", id, err)
	}
	return nil
}

// write moves each pending file into the store, through a temporary directory inside it, then
// writes the plan of the store's rules (see replan), and puts back every file it replaced when one
// cannot be moved or the plan cannot be.
func write(store string, todo []pending) ([]Installed, error) {
	before := planBefore(store)
	tmpDir, err := os.MkdirTemp(store, ".install-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)

	for i, p := range todo {
		if err := os.WriteFile(filepath.Join(tmpDir, fmt.Sprint(i)), p.data, 0o644); err != nil {
			return nil, err
		}
	}

	installed := make([]Installed, 0, len(todo))
	for i, p := range todo {
		dest := filepath.Join(store, filepath.FromSlash(p.file))
		backupPath := filepath.Join(tmpDir, fmt.Sprint(i)+".backup")
		moved, err := moveExistingAside(dest, backupPath)
		if err != nil {
			rollbackInstall(installed, tmpDir)
			return nil, err
		}
		if err := os.Rename(filepath.Join(tmpDir, fmt.Sprint(i)), dest); err != nil {
			if moved {
				_ = os.Rename(backupPath, dest)
			}
			rollbackInstall(installed, tmpDir)
			return nil, err
		}
		installed = append(installed, Installed{ID: p.id, Path: dest, Definitions: p.definitions, Framework: p.framework})
	}
	if err := replan(store, before); err != nil {
		rollbackInstall(installed, tmpDir)
		return nil, fmt.Errorf("%w; nothing was installed", err)
	}
	return installed, nil
}

// moveExistingAside moves the file at dest, if there is one, to backupPath, and reports whether
// it did.
func moveExistingAside(dest, backupPath string) (bool, error) {
	info, err := os.Lstat(dest)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	if info.IsDir() {
		return false, fmt.Errorf("%s exists and is a directory", dest)
	}
	if err := os.Rename(dest, backupPath); err != nil {
		return false, err
	}
	return true, nil
}

// rollbackInstall removes the files installed so far, the i-th of which was the i-th pending
// file, and puts back each one it replaced.
func rollbackInstall(installed []Installed, tmpDir string) {
	for i := len(installed) - 1; i >= 0; i-- {
		backupPath := filepath.Join(tmpDir, fmt.Sprint(i)+".backup")
		_ = os.Remove(installed[i].Path)
		if _, err := os.Stat(backupPath); err == nil {
			_ = os.Rename(backupPath, installed[i].Path)
		}
	}
}

// Remove deletes from storeDir a rule, by id, or a definitions file, by the name the store keeps
// it under (credential-stores.catalog.yaml, as ListDefinitions gives it). Returns the removed path.
// A rule id is validated against the rule-id grammar, and a definitions file is looked up among
// the store's own, so that neither can resolve outside the store.
//
// Definitions are not removed while a rule the store holds calls one of their predicates,
// directly or through another predicate, or while the definitions left behind would fail their
// checks (a predicate whose body calls one of them): the error names each. Remove the rules
// first, or install the pack again.
func Remove(storeDir, id string) (string, error) {
	held, err := readStore(storeDir)
	if err != nil {
		return "", err
	}
	if kind, ok := threatrules.PackFileKind(id); ok && kind.Definitions() {
		return removeDefinitions(storeDir, held, id)
	}
	if kind, ok := threatrules.PackFileKind(id); ok && kind == threatrules.FrameworkFile {
		fw, ok := held.frameworks[id]
		if !ok {
			return "", fmt.Errorf("framework %q is not installed in the store", id)
		}
		target := filepath.Join(storeDir, filepath.FromSlash(fw.path))
		if err := os.Remove(target); err != nil {
			return "", err
		}
		return target, nil
	}
	if !threatrules.ValidID(id) {
		return "", fmt.Errorf("invalid rule id %q", id)
	}
	file, ok := held.rules[id]
	if !ok {
		return "", fmt.Errorf("rule %q is not installed in the store", id)
	}
	target := filepath.Join(storeDir, filepath.FromSlash(file))
	if err := removeWithPlan(storeDir, target); err != nil {
		return "", err
	}
	return target, nil
}

// removeDefinitions is Remove for the definitions the store keeps under name.
func removeDefinitions(store string, held storeIndex, name string) (string, error) {
	gone, ok := held.definitions[name]
	if !ok {
		return "", fmt.Errorf("definitions %q are not installed in the store", name)
	}
	var all, rest []threatrules.DefinitionFile
	for other, d := range held.definitions {
		all = append(all, d.file)
		if other != name {
			rest = append(rest, d.file)
		}
	}
	// The predicates the file provides: as it declares them, so that those of a file set aside
	// for a newer spec count too, and as the library loads them. A name another file declares
	// as well (two files at odds, which the store does not load) is not the file's alone.
	provided := map[string]bool{}
	for _, p := range gone.file.Declares() {
		provided[p] = true
	}
	for _, d := range rest {
		for _, p := range d.Declares() {
			delete(provided, p)
		}
	}
	lib, _, err := threatrules.NewLibrary(all)
	if err != nil {
		// The store's definitions do not load as they stand. Where they load without this
		// file, removing it is what mends them: what is left is checked below.
		if _, _, restErr := threatrules.NewLibrary(rest); restErr != nil {
			return "", fmt.Errorf("definitions: %w", err)
		}
		lib = nil
	}
	for _, p := range lib.Predicates() {
		if p.Source == gone.file.Name {
			provided[p.Name] = true
		}
	}
	var callers []string
	for _, id := range slices.Sorted(maps.Keys(held.rules)) {
		data, err := os.ReadFile(filepath.Join(store, filepath.FromSlash(held.rules[id])))
		if err != nil {
			return "", err
		}
		// A rule calls a predicate where it names one in a call, decoded or not: one set aside
		// for a newer spec, or that calls a predicate set aside, still calls what it calls.
		// Where it decodes, what it calls through other predicates counts too (Calls).
		var used []string
		if rule, err := lib.DecodeRule(data); err == nil {
			used = slices.DeleteFunc(rule.Calls(), func(p string) bool { return !provided[p] })
		}
		for p := range provided {
			if !slices.Contains(used, p) && callsByName(data, p) {
				used = append(used, p)
			}
		}
		if len(used) > 0 {
			slices.Sort(used)
			callers = append(callers, fmt.Sprintf("the rule %q calls %s", id, strings.Join(used, ", ")))
		}
	}
	if len(callers) > 0 {
		return "", fmt.Errorf("%s (%s) is still in use: %s; remove those rules first", name, gone.head, strings.Join(callers, "; "))
	}
	left, _, err := threatrules.NewLibrary(rest)
	if err != nil {
		return "", fmt.Errorf("%s is still in use: the definitions left would not load: %w", name, err)
	}
	for _, res := range left.Check() {
		if !res.OK() {
			return "", fmt.Errorf("%s is still in use: the definitions left would fail %s", name, res.String())
		}
	}
	target := filepath.Join(store, filepath.FromSlash(gone.file.Name))
	if err := removeWithPlan(store, target); err != nil {
		return "", err
	}
	return target, nil
}

// callsByName reports whether the rule file data names the predicate name in a call: name( with
// no identifier byte or dot before it.
func callsByName(data []byte, name string) bool {
	for i := 0; ; {
		k := bytes.Index(data[i:], []byte(name))
		if k < 0 {
			return false
		}
		k += i
		i = k + len(name)
		if k > 0 && (isIdentByte(data[k-1]) || data[k-1] == '.') {
			continue
		}
		j := i
		for j < len(data) && (data[j] == ' ' || data[j] == '\t') {
			j++
		}
		if j < len(data) && data[j] == '(' {
			return true
		}
	}
}

func isIdentByte(c byte) bool {
	return c == '_' || '0' <= c && c <= '9' || 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z'
}

// Definitions describes a definitions file the store holds.
type Definitions struct {
	// File is the name the store keeps it under, which Remove takes; Path is where it is.
	File, Path string
	// Head is what it declares: its kind, its name and the spec it needs.
	Head threatrules.Head
	// Predicates are the names of the predicates it provides, sorted; none for a file this
	// engine sets aside for a newer spec (Head.Unsupported).
	Predicates []string
}

// ListDefinitions returns the definitions files storeDir holds, by File. An absent store holds
// none.
func ListDefinitions(storeDir string) ([]Definitions, error) {
	held, err := readStore(storeDir)
	if err != nil {
		return nil, err
	}
	files := make([]threatrules.DefinitionFile, 0, len(held.definitions))
	for _, d := range held.definitions {
		files = append(files, d.file)
	}
	lib, _, err := threatrules.NewLibrary(files)
	if err != nil {
		return nil, fmt.Errorf("definitions: %w", err)
	}
	provided := map[string][]string{}
	for _, p := range lib.Predicates() {
		provided[p.Source] = append(provided[p.Source], p.Name)
	}
	list := make([]Definitions, 0, len(held.definitions))
	for _, name := range slices.Sorted(maps.Keys(held.definitions)) {
		d := held.definitions[name]
		list = append(list, Definitions{
			File: name, Path: filepath.Join(storeDir, filepath.FromSlash(d.file.Name)),
			Head: d.head, Predicates: provided[d.file.Name],
		})
	}
	return list, nil
}

// packFilesAt returns the pack files at src, which may be a single file of any kind or a
// directory, each named by its path (src joined with its path within the directory).
func packFilesAt(src string) ([]threatrules.PackFile, error) {
	info, err := os.Stat(src)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		kind, ok := threatrules.PackFileKind(filepath.Base(src))
		if !ok {
			return nil, fmt.Errorf("%s is not a rule, definitions or framework file (*%s, *%s, *%s, *%s)",
				src, threatrules.RuleFileSuffix, threatrules.CatalogFileSuffix, threatrules.PredicatesFileSuffix, threatrules.FrameworkFileSuffix)
		}
		data, err := os.ReadFile(src)
		if err != nil {
			return nil, err
		}
		return []threatrules.PackFile{{Path: src, Kind: kind, Data: data}}, nil
	}
	files, err := threatrules.ReadPackFS(os.DirFS(src))
	if err != nil {
		return nil, err
	}
	for i := range files {
		files[i].Path = filepath.Join(src, filepath.FromSlash(files[i].Path))
	}
	return files, nil
}

// storeIndex is what a store holds, read as a load reads it: its rules by id, each with its path
// in the store, and its definitions by the name a store keeps them under
// (threatrules.Head.StoreName).
type storeIndex struct {
	rules       map[string]string
	definitions map[string]storedDefinitions
	frameworks  map[string]storedFramework
}

type storedFramework struct {
	path string
	data []byte
}

// storedDefinitions is a definitions file of the store, named by its path in the store, and what
// it declares: read once, and carried to the library built from it.
type storedDefinitions struct {
	file threatrules.DefinitionFile
	head threatrules.Head
}

// readStore indexes the store. An absent store holds nothing. A rule is indexed under the id the
// store holds it under, at the file that is the store's copy of it (threatrules.StoreRuleID): the
// one a load of the store runs.
func readStore(store string) (storeIndex, error) {
	held := storeIndex{rules: map[string]string{}, definitions: map[string]storedDefinitions{}, frameworks: map[string]storedFramework{}}
	files, err := threatrules.ReadPackFS(os.DirFS(store))
	if errors.Is(err, fs.ErrNotExist) {
		return held, nil
	}
	if err != nil {
		return held, err
	}
	for _, f := range files {
		if f.Kind == threatrules.RuleFile {
			if id := threatrules.StoreRuleID(f); held.rules[id] == "" {
				held.rules[id] = f.Path
			}
			continue
		}
		if f.Kind == threatrules.FrameworkFile {
			name := path.Base(f.Path)
			if head, err := threatrules.ReadHead(f.Path, f.Data); err == nil && threatrules.ValidID(head.Name) {
				name = head.Name + threatrules.FrameworkFileSuffix
			}
			if _, exists := held.frameworks[name]; !exists {
				held.frameworks[name] = storedFramework{path: f.Path, data: f.Data}
			}
			continue
		}
		file, head, err := threatrules.ReadDefinitionFile(f.Path, f.Data)
		if err != nil {
			file = threatrules.DefinitionFile{Name: f.Path, Data: f.Data}
		}
		name, err := head.StoreName()
		if err != nil {
			name = path.Base(f.Path)
		}
		held.definitions[name] = storedDefinitions{file: file, head: head}
	}
	return held, nil
}
