package textscan

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
)

// The text fields a writer cuts and a content rule reads, by their CEL path after "e.": the only
// fields an excerpt extends.
const (
	FieldPromptText      = "prompt.text"
	FieldToolResultText  = "gen_ai.tool.call.result_text"
	FieldToolDescription = "gen_ai.tool.description"
	FieldCommandOutput   = "command.output"
)

// Fields lists the fields an excerpt may extend, in the order a writer reads them.
var Fields = []string{FieldPromptText, FieldToolResultText, FieldToolDescription, FieldCommandOutput}

// IsField reports whether name is one of Fields.
func IsField(name string) bool {
	switch name {
	case FieldPromptText, FieldToolResultText, FieldToolDescription, FieldCommandOutput:
		return true
	}
	return false
}

// PlanVersion is the version of the plan format this package reads and writes.
const PlanVersion = 1

// PlanFileName is the excerpt plan's file in a rules store, holding the plan of every field in
// Fields: the one this Beacon's writers read. It is hidden, so a pack load, which reads only pack
// files and skips hidden entries, never takes it for part of the corpus.
//
// A store also keeps CompatPlanFileName, the file a Beacon from before command.output was a field
// reads, with the plan of CompatFields alone (Plan.Only). Such a reader refuses a whole plan that
// names a field it does not know, and with it the excerpts of every rule, so a hook, collector or
// gateway a release behind, pointed at that file, still searches for the store's rules on the
// fields it knows. A field added later gets a file of its own the same way.
const PlanFileName = ".excerpt-plan-2.json"

// CompatPlanFileName is the file a store keeps the plan of CompatFields in, for the readers from
// before command.output was a field, which read their plan from it.
const CompatPlanFileName = ".excerpt-plan.json"

// CompatFields are the fields a plan could hold before command.output was one: all a reader from
// then accepts.
var CompatFields = []string{FieldPromptText, FieldToolResultText, FieldToolDescription}

// PlanPath is the excerpt plan of the rules store at storeDir.
func PlanPath(storeDir string) string { return filepath.Join(storeDir, PlanFileName) }

// CompatPlanPath is the plan of CompatFields of the rules store at storeDir, for a reader from
// before command.output was a field.
func CompatPlanPath(storeDir string) string { return filepath.Join(storeDir, CompatPlanFileName) }

// CompatPlanFor is the compat plan (CompatPlanPath) of the store whose plan is at planPath, when
// planPath is a store's PlanPath, and "" otherwise. A reader of PlanPath reads it when PlanPath
// does not exist: a store last written by a Beacon from before command.output was a field holds
// only that file until install, repair or `beacon rules` writes the whole plan, and its rules on
// the other fields still need their excerpts meanwhile.
func CompatPlanFor(planPath string) string {
	if filepath.Base(planPath) != PlanFileName {
		return ""
	}
	return CompatPlanPath(filepath.Dir(planPath))
}

// A Plan is what a writer needs to keep the excerpts the active rules would match on: for each
// field a content rule reads, the patterns the rules ask of it and each rule's condition on that
// field as an and/or of those patterns. The threat-rules engine generates it from the checked
// rules (threatrules.ExcerptPlan) whenever a rules store changes, so a writer that cannot link
// the engine still reads what it means.
type Plan struct {
	Version int `json:"version"`
	// Digest is "sha256:" and the hex SHA-256 of the plan's other fields as Seal encodes them;
	// events cut under the plan carry its first 12 hex digits (Short).
	Digest     string                `json:"digest"`
	EngineSpec string                `json:"engine_spec"`
	Fields     map[string]*PlanField `json:"fields"`
}

// PlanField is what the rules ask of one field.
type PlanField struct {
	Patterns []string   `json:"patterns"`
	Rules    []PlanRule `json:"rules"`
}

// PlanRule is one rule's condition on a field.
type PlanRule struct {
	ID   string `json:"id"`
	When Cond   `json:"when"`
}

// Cond is a monotone condition over a field's patterns: exactly one of P (the pattern with that
// index matches the field), And or Or is set.
type Cond struct {
	P   *int   `json:"p,omitempty"`
	And []Cond `json:"and,omitempty"`
	Or  []Cond `json:"or,omitempty"`
}

// Pattern is the condition that pattern i matches.
func Pattern(i int) Cond { return Cond{P: &i} }

// Seal sets the plan's version and digest from its contents.
func (p *Plan) Seal() {
	p.Version = PlanVersion
	p.Digest = p.digest()
}

func (p *Plan) digest() string {
	data, _ := json.Marshal(struct {
		Version    int                   `json:"version"`
		EngineSpec string                `json:"engine_spec"`
		Fields     map[string]*PlanField `json:"fields"`
	}{p.Version, p.EngineSpec, p.Fields})
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// Short is the plan's digest as an event records it: the first 12 hex digits.
func (p *Plan) Short() string { return ShortDigest(p.Digest) }

// ShortDigest is the first 12 hex digits of a plan digest, the form an event records.
func ShortDigest(digest string) string {
	digest = strings.TrimPrefix(digest, "sha256:")
	if len(digest) > 12 {
		digest = digest[:12]
	}
	return digest
}

// Only is the plan of the named fields alone, sealed. A plan with no other field has the same
// digest, so a store whose rules read no other field gives every reader one plan.
func (p *Plan) Only(fields []string) *Plan {
	only := &Plan{EngineSpec: p.EngineSpec, Fields: map[string]*PlanField{}}
	for name, field := range p.Fields {
		if slices.Contains(fields, name) {
			only.Fields[name] = field
		}
	}
	only.Seal()
	return only
}

// Encode is the plan as its file holds it.
func (p *Plan) Encode() ([]byte, error) {
	data, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

// ParsePlan reads a plan and checks it: its version, its digest, and that every field is one
// excerpts extend, every pattern compiles and every condition names a pattern of its field.
func ParsePlan(data []byte) (*Plan, error) {
	p, err := parsePlan(data)
	if err != nil {
		return nil, fmt.Errorf("excerpt plan: %w", err)
	}
	return p, nil
}

// parsePlan is ParsePlan, its errors without the prefix that says they are a plan's.
func parsePlan(data []byte) (*Plan, error) {
	var p Plan
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, err
	}
	if p.Version != PlanVersion {
		return nil, fmt.Errorf("version %d, this Beacon reads %d", p.Version, PlanVersion)
	}
	if p.Digest != p.digest() {
		return nil, errors.New("the digest does not match the plan")
	}
	for name, field := range p.Fields {
		if !IsField(name) {
			return nil, fmt.Errorf("%q is not a field excerpts extend", name)
		}
		if field == nil {
			return nil, fmt.Errorf("%s: empty", name)
		}
		for _, pattern := range field.Patterns {
			if _, err := regexp.Compile(pattern); err != nil {
				return nil, fmt.Errorf("%s: %w", name, err)
			}
		}
		for _, rule := range field.Rules {
			if err := rule.When.check(len(field.Patterns)); err != nil {
				return nil, fmt.Errorf("%s: rule %s: %w", name, rule.ID, err)
			}
		}
	}
	return &p, nil
}

func (c Cond) check(patterns int) error {
	set := 0
	if c.P != nil {
		set++
		if *c.P < 0 || *c.P >= patterns {
			return fmt.Errorf("pattern %d out of range", *c.P)
		}
	}
	for _, list := range [][]Cond{c.And, c.Or} {
		if len(list) == 0 {
			continue
		}
		set++
		for _, sub := range list {
			if err := sub.check(patterns); err != nil {
				return err
			}
		}
	}
	if set != 1 {
		return errors.New("a condition sets exactly one of p, and, or")
	}
	return nil
}

// maxPlanBytes bounds a plan file. The corpus's is a few kilobytes.
const maxPlanBytes = 4 << 20

// ReadPlanFile reads the plan at path, after checking that the file may be trusted: a regular
// file, not a link, owned by root or by this process's account, and writable by nobody else.
// A plan is read by every writer of the runtime log, root's included, and decides what of the
// texts they cut they keep, so a plan someone else could have written is refused. Every error
// names the file; a missing one matches fs.ErrNotExist.
func ReadPlanFile(path string) (*Plan, error) {
	return ReadPlanFileAs(path, os.Geteuid())
}

// ReadPlanFileAs is ReadPlanFile as the account with user id uid would read it, for a check run
// on behalf of the writers that read a plan (the collector runs as root on a system endpoint).
// It reads the file with this process's own access. A platform without POSIX owners ignores uid.
func ReadPlanFileAs(path string, uid int) (*Plan, error) {
	f, err := openPlan(path)
	if err != nil {
		return nil, fmt.Errorf("excerpt plan: %w", err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("excerpt plan: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("excerpt plan %s: not a regular file", path)
	}
	if err := trustedPlanFile(info, uid); err != nil {
		return nil, fmt.Errorf("excerpt plan %s: %w", path, err)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxPlanBytes+1))
	if err != nil {
		return nil, fmt.Errorf("excerpt plan: %w", err)
	}
	if len(data) > maxPlanBytes {
		return nil, fmt.Errorf("excerpt plan %s: larger than %d bytes", path, maxPlanBytes)
	}
	plan, err := parsePlan(data)
	if err != nil {
		return nil, fmt.Errorf("excerpt plan %s: %w", path, err)
	}
	return plan, nil
}

// WritePlanFile writes plan to path through a temporary file in the same directory. The file is
// readable by everyone (0644): it holds only the patterns of open rules, and in a system store
// the hooks that read it run as each person at the keyboard.
func WritePlanFile(path string, plan *Plan) error {
	tmp, err := stagePlanFile(path, plan)
	if err != nil {
		return err
	}
	defer os.Remove(tmp)
	return os.Rename(tmp, path)
}

// WriteStorePlan writes plan as the rules store's at storeDir: to PlanPath, and the plan of
// CompatFields to CompatPlanPath, as WritePlanFile does. Both are written in full before either
// replaces the file there. The error names the file.
func WriteStorePlan(storeDir string, plan *Plan) error {
	files := []struct {
		path string
		plan *Plan
	}{{PlanPath(storeDir), plan}, {CompatPlanPath(storeDir), plan.Only(CompatFields)}}
	staged := make([]string, 0, len(files))
	defer func() {
		for _, tmp := range staged {
			os.Remove(tmp)
		}
	}()
	for _, f := range files {
		tmp, err := stagePlanFile(f.path, f.plan)
		if err != nil {
			return fmt.Errorf("write the excerpt plan %s: %w", f.path, err)
		}
		staged = append(staged, tmp)
	}
	for i, f := range files {
		if err := os.Rename(staged[i], f.path); err != nil {
			return fmt.Errorf("write the excerpt plan %s: %w", f.path, err)
		}
	}
	return nil
}

// stagePlanFile writes plan to a temporary file beside path, readable by everyone, and returns
// its name, for the caller to rename to path.
func stagePlanFile(path string, plan *Plan) (string, error) {
	data, err := plan.Encode()
	if err != nil {
		return "", err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), PlanFileName+".tmp-*")
	if err != nil {
		return "", err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return "", err
	}
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return "", err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmp.Name())
		return "", err
	}
	return tmp.Name(), nil
}

//go:embed baseline-plan.json
var baselinePlanJSON []byte

// BaselinePlanJSON is the excerpt plan of the rules embedded with this Beacon, as its file holds
// it. rulestore's TestEmbeddedExcerptPlanInSync holds it to what the engine generates from them.
func BaselinePlanJSON() []byte { return baselinePlanJSON }

// BaselinePlan is the excerpt plan of the rules embedded with this Beacon: what a writer uses
// when no store has written one, or the one it finds cannot be trusted or read.
var BaselinePlan = sync.OnceValue(func() *Plan {
	plan, err := ParsePlan(baselinePlanJSON)
	if err != nil {
		panic("textscan: the embedded baseline plan: " + err.Error())
	}
	return plan
})
