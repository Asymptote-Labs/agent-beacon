package threatrules

import (
	"strings"
	"testing"
	"testing/fstest"
)

func TestDecodeFrameworkValid(t *testing.T) {
	data := []byte(`
framework: owasp-llm
title: OWASP Top 10 for LLM Applications
edition: "2025"
controls:
  - id: LLM02
    title: Sensitive Information Disclosure
    rules:
      - id: secret-read-then-egress
        rationale: Detects credential read followed by outbound network egress
  - id: LLM09
    title: Misinformation
    not_covered: Not observable from endpoint telemetry
`)
	fw, err := DecodeFramework(data)
	if err != nil {
		t.Fatalf("DecodeFramework: %v", err)
	}
	if fw.Framework != "owasp-llm" || fw.Edition != "2025" || len(fw.Controls) != 2 {
		t.Fatalf("unexpected decoded framework: %+v", fw)
	}
}

func TestDecodeFrameworkValidationErrors(t *testing.T) {
	cases := []struct {
		name string
		yaml string
		want string
	}{
		{
			name: "invalid_framework_id",
			yaml: "framework: OWASP_LLM\ncontrols:\n  - id: LLM01\n    title: T\n    not_covered: reason\n",
			want: "must match",
		},
		{
			name: "empty_controls",
			yaml: "framework: owasp-llm\ncontrols: []\n",
			want: "controls must be non-empty",
		},
		{
			name: "duplicate_control_id",
			yaml: "framework: owasp-llm\ncontrols:\n  - id: LLM01\n    title: A\n    not_covered: x\n  - id: LLM01\n    title: B\n    not_covered: y\n",
			want: "duplicate control id",
		},
		{
			name: "both_rules_and_not_covered",
			yaml: "framework: owasp-llm\ncontrols:\n  - id: LLM01\n    title: A\n    not_covered: x\n    rules:\n      - id: r1\n        rationale: why\n",
			want: "set exactly one of rules or not_covered",
		},
		{
			name: "neither_rules_nor_not_covered",
			yaml: "framework: owasp-llm\ncontrols:\n  - id: LLM01\n    title: A\n",
			want: "set exactly one of rules or not_covered",
		},
		{
			name: "missing_rationale",
			yaml: "framework: owasp-llm\ncontrols:\n  - id: LLM01\n    title: A\n    rules:\n      - id: r1\n        rationale: \"\"\n",
			want: "rationale is required",
		},
		{
			name: "duplicate_rule_in_control",
			yaml: "framework: owasp-llm\ncontrols:\n  - id: LLM01\n    title: A\n    rules:\n      - id: r1\n        rationale: one\n      - id: r1\n        rationale: two\n",
			want: "duplicate rule id",
		},
		{
			name: "unknown_field",
			yaml: "framework: owasp-llm\nextra: nope\ncontrols:\n  - id: LLM01\n    title: A\n    not_covered: x\n",
			want: "field extra not found",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := DecodeFramework([]byte(tc.yaml))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("DecodeFramework err = %v, want substring %q", err, tc.want)
			}
		})
	}
}

func TestCheckFrameworksAndRuntimeIgnoresUnknownIDs(t *testing.T) {
	ruleYAML := `
id: alpha-rule
version: 1
title: Alpha
severity: high
status: experimental
posture: detect
taxonomy:
  beacon_category: test-cat
match: 'e.event.action == "command.executed"'
emit:
  reason: alpha
tests:
  - name: hit
    verdict: match
    events:
      - event: { action: command.executed }
`
	unmappedYAML := strings.ReplaceAll(ruleYAML, "alpha-rule", "beta-rule")
	fwYAML := `
framework: sample-fw
edition: "2025"
controls:
  - id: C01
    title: First control
    rules:
      - id: alpha-rule
        rationale: Covers alpha
      - id: ghost-rule
        rationale: Not in a baseline-only pack
  - id: C02
    title: Second control
    rules:
      - id: alpha-rule
        rationale: Also covers alpha
  - id: C03
    title: Uncovered control
    not_covered: Not observable
`
	fsys := fstest.MapFS{
		"test-cat/alpha-rule.rule.yaml":     {Data: []byte(ruleYAML)},
		"test-cat/beta-rule.rule.yaml":      {Data: []byte(unmappedYAML)},
		"frameworks/sample.framework.yaml":  {Data: []byte(fwYAML)},
	}

	// Runtime LoadPackFS succeeds even though ghost-rule is not in the pack.
	pack, err := LoadPackFS(fsys)
	if err != nil {
		t.Fatalf("LoadPackFS should ignore unknown rule ids at runtime, got: %v", err)
	}
	if len(pack.Frameworks) != 1 {
		t.Fatalf("len(pack.Frameworks) = %d, want 1", len(pack.Frameworks))
	}

	// Lint CheckFrameworks fails on unknown ghost-rule and warns on unmapped beta-rule.
	errs, warnings := CheckFrameworks(pack.Rules, pack.Frameworks)
	if len(errs) != 1 || !strings.Contains(errs[0].Error(), `unknown rule id "ghost-rule"`) {
		t.Fatalf("CheckFrameworks errs = %v, want unknown ghost-rule", errs)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], `rule "beta-rule"`) {
		t.Fatalf("CheckFrameworks warnings = %v, want unmapped beta-rule", warnings)
	}

	// MergeTaxonomy keeps beacon_category and adds ordered control IDs for alpha-rule.
	merged := MergeTaxonomy(pack.Rules[0].Taxonomy, pack.Frameworks, "alpha-rule")
	if merged["beacon_category"] != "test-cat" {
		t.Errorf("beacon_category = %q, want test-cat", merged["beacon_category"])
	}
	if merged["sample-fw"] != "C01, C02" {
		t.Errorf("sample-fw = %q, want %q", merged["sample-fw"], "C01, C02")
	}
	// Rule's original taxonomy map must not be mutated.
	if _, leaked := pack.Rules[0].Taxonomy["sample-fw"]; leaked {
		t.Error("MergeTaxonomy mutated the rule's own Taxonomy map")
	}
}
