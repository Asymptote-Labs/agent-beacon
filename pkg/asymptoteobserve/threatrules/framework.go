package threatrules

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// Framework maps the controls of an external security or compliance framework
// (OWASP LLM, MITRE ATLAS, EU AI Act, NIST AI RMF, ISO 42001, ...) to threat
// rules by rule id. Keeping framework mappings in separate *.framework.yaml
// files lets rules stay focused on detection logic and lets frameworks record
// both per-rule rationales and controls that endpoint telemetry does not cover.
type Framework struct {
	Framework   string             `yaml:"framework"`
	Title       string             `yaml:"title,omitempty"`
	Edition     string             `yaml:"edition,omitempty"`
	Description string             `yaml:"description,omitempty"`
	Controls    []FrameworkControl `yaml:"controls"`
}

// FrameworkControl is one control or technique in a framework, carrying either
// the rules that address it (with a rationale for each) or a plain statement
// of why endpoint telemetry does not cover it.
type FrameworkControl struct {
	ID         string             `yaml:"id"`
	Title      string             `yaml:"title"`
	Rules      []FrameworkRuleRef `yaml:"rules,omitempty"`
	NotCovered string             `yaml:"not_covered,omitempty"`
}

// FrameworkRuleRef links a framework control to a threat rule by id and states
// why that rule addresses the control.
type FrameworkRuleRef struct {
	ID        string `yaml:"id"`
	Rationale string `yaml:"rationale"`
}

// DecodeFramework parses and structurally validates a *.framework.yaml document.
// It does not check whether referenced rule IDs exist in a pack: at runtime a
// baseline-only install holds a subset of rules and ignores unknown IDs, while
// CheckFrameworks enforces rule-ID existence during lint and conformance checks.
func DecodeFramework(data []byte) (*Framework, error) {
	var fw Framework
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&fw); err != nil {
		return nil, fmt.Errorf("parse framework yaml: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return nil, errors.New("framework yaml must contain a single document")
		}
		return nil, fmt.Errorf("parse trailing yaml: %w", err)
	}
	if err := validateFramework(&fw); err != nil {
		return nil, err
	}
	return &fw, nil
}

// LoadFramework reads and validates a *.framework.yaml file from disk.
func LoadFramework(path string) (*Framework, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	fw, err := DecodeFramework(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return fw, nil
}

func validateFramework(fw *Framework) error {
	if !ValidID(fw.Framework) {
		return fmt.Errorf("framework %q: must match ^[a-z0-9][a-z0-9-]*$", fw.Framework)
	}
	if len(fw.Controls) == 0 {
		return fmt.Errorf("framework %q: controls must be non-empty", fw.Framework)
	}
	seenControls := make(map[string]bool, len(fw.Controls))
	for i, c := range fw.Controls {
		cid := strings.TrimSpace(c.ID)
		if cid == "" {
			return fmt.Errorf("framework %q: controls[%d].id is required", fw.Framework, i)
		}
		if seenControls[cid] {
			return fmt.Errorf("framework %q: duplicate control id %q", fw.Framework, cid)
		}
		seenControls[cid] = true
		if strings.TrimSpace(c.Title) == "" {
			return fmt.Errorf("framework %q control %q: title is required", fw.Framework, cid)
		}
		hasRules := len(c.Rules) > 0
		hasNotCovered := strings.TrimSpace(c.NotCovered) != ""
		if hasRules == hasNotCovered {
			return fmt.Errorf("framework %q control %q: set exactly one of rules or not_covered", fw.Framework, cid)
		}
		seenRules := make(map[string]bool, len(c.Rules))
		for j, ref := range c.Rules {
			if !ValidID(ref.ID) {
				return fmt.Errorf("framework %q control %q rules[%d]: invalid rule id %q", fw.Framework, cid, j, ref.ID)
			}
			if seenRules[ref.ID] {
				return fmt.Errorf("framework %q control %q: duplicate rule id %q", fw.Framework, cid, ref.ID)
			}
			seenRules[ref.ID] = true
			if strings.TrimSpace(ref.Rationale) == "" {
				return fmt.Errorf("framework %q control %q rule %q: rationale is required", fw.Framework, cid, ref.ID)
			}
		}
	}
	return nil
}

// CheckFrameworks validates framework mappings against a pack's rules (for lint
// and conformance tests):
//
//   - errs reports every rule id named by a framework control that is not in rules.
//   - warnings reports every rule in rules that no framework maps (only when at
//     least one framework file is present).
func CheckFrameworks(rules []*Rule, frameworks []*Framework) (errs []error, warnings []string) {
	if len(frameworks) == 0 {
		return nil, nil
	}
	known := make(map[string]bool, len(rules))
	for _, r := range rules {
		known[r.ID] = true
	}
	mapped := make(map[string]bool, len(rules))
	for _, fw := range frameworks {
		for _, c := range fw.Controls {
			for _, ref := range c.Rules {
				if !known[ref.ID] {
					errs = append(errs, fmt.Errorf("framework %q control %q references unknown rule id %q", fw.Framework, c.ID, ref.ID))
					continue
				}
				mapped[ref.ID] = true
			}
		}
	}
	var unmapped []string
	for _, r := range rules {
		if !mapped[r.ID] {
			unmapped = append(unmapped, r.ID)
		}
	}
	sort.Strings(unmapped)
	for _, id := range unmapped {
		warnings = append(warnings, fmt.Sprintf("rule %q is not mapped by any framework file", id))
	}
	return errs, warnings
}

// FrameworkTaxonomy builds a map of ruleID -> map[frameworkID]controlIDs from
// frameworks. Multiple controls for the same rule within one framework are
// joined with ", " in control declaration order. Unknown rule IDs are ignored
// at lookup time.
func FrameworkTaxonomy(frameworks []*Framework) map[string]map[string]string {
	if len(frameworks) == 0 {
		return nil
	}
	// ruleID -> frameworkID -> ordered control IDs
	perRule := make(map[string]map[string][]string)
	for _, fw := range frameworks {
		for _, c := range fw.Controls {
			for _, ref := range c.Rules {
				byFW := perRule[ref.ID]
				if byFW == nil {
					byFW = make(map[string][]string)
					perRule[ref.ID] = byFW
				}
				byFW[fw.Framework] = append(byFW[fw.Framework], c.ID)
			}
		}
	}
	out := make(map[string]map[string]string, len(perRule))
	for ruleID, byFW := range perRule {
		tax := make(map[string]string, len(byFW))
		for fwID, cids := range byFW {
			tax[fwID] = strings.Join(cids, ", ")
		}
		out[ruleID] = tax
	}
	return out
}

// MergeTaxonomy returns a fresh taxonomy map combining a rule's own taxonomy
// (such as beacon_category) with framework control mappings for ruleID.
// Returns nil when the merged map is empty.
func MergeTaxonomy(ruleTaxonomy map[string]string, frameworks []*Framework, ruleID string) map[string]string {
	fwTax := FrameworkTaxonomy(frameworks)[ruleID]
	if len(ruleTaxonomy) == 0 && len(fwTax) == 0 {
		return nil
	}
	out := make(map[string]string, len(ruleTaxonomy)+len(fwTax))
	for k, v := range ruleTaxonomy {
		out[k] = v
	}
	for k, v := range fwTax {
		out[k] = v
	}
	return out
}
