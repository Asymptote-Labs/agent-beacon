package asymptoteobserve

import (
	"strings"
	"testing"
)

// The CLI and Beacon Cloud MCP both render promoted memory with
// RenderLearningSkill, and a skill a team committed from one must not churn when
// re-rendered by the other, so the exact output is pinned here.
func TestRenderLearningSkillGolden(t *testing.T) {
	evidence := []LearningEvidenceV1{{TraceID: "trace-1", Summary: "Retry fixed a transient package smoke failure"}, {TraceID: "trace-2"}}
	candidate := LearningCandidateV1{ID: "candidate-1", Evidence: evidence}
	memory := LearningMemoryV1{
		ID:            "memory-1",
		CandidateID:   candidate.ID,
		Kind:          LearningMemoryKindDebuggingPattern,
		Title:         `Retry "package smoke" once. Then debug`,
		Body:          "\nInspect the error and rerun once before changing code.\n\n",
		Applicability: "when package smoke fails\nwith a transient network error",
		Tags:          []string{"beacon", "debugging_pattern"},
		Evidence:      evidence,
	}
	want := `---
name: beacon-retry-package-smoke-once-then-debug
description: "Retry \"package smoke\" once. Use when package smoke fails with a transient network error."
metadata:
  beacon_memory_id: "memory-1"
  beacon_candidate_id: "candidate-1"
  beacon_memory_kind: "debugging_pattern"
  beacon_tags: "beacon, debugging_pattern"
---

# Retry "package smoke" once. Then debug

Use this skill when package smoke fails
with a transient network error.

## Guidance

Inspect the error and rerun once before changing code.

## Beacon Evidence

- Trace ` + "`trace-1`" + `: Retry fixed a transient package smoke failure
- Trace ` + "`trace-2`" + `
`
	if got := RenderLearningSkill(candidate, memory); got != want {
		t.Fatalf("rendered skill changed:\n%s\nwant:\n%s", got, want)
	}
	if got := LearningSkillPath(LearningSkillSlug(memory)); got != ".agents/skills/beacon-retry-package-smoke-once-then-debug/SKILL.md" {
		t.Fatalf("path = %s", got)
	}
}

// The description leads with the title's first sentence. A period inside a word, as in a file
// name, a version or a path, does not end that sentence, nor does a lone period standing as a
// command's argument, nor a period on a later line of a title whose first line has none.
func TestLearningSkillDescriptionFirstSentence(t *testing.T) {
	for title, want := range map[string]string{
		"Pin Node 20.x in package.json engines":      "Pin Node 20.x in package.json engines.",
		"Run go test ./... before pushing":           "Run go test ./... before pushing.",
		"Retry package smoke once. Then debug":       "Retry package smoke once.",
		"Regenerate go.sum. Then rerun the build":    "Regenerate go.sum.",
		"Fix the build\nwhen go.mod changes":         "Fix the build.",
		"Bump the version to 1.2.3.":                 "Bump the version to 1.2.3.",
		"Avoid git add . when secrets are untracked": "Avoid git add . when secrets are untracked.",
		"Run gofmt -l . first. Then commit":          "Run gofmt -l . first.",
	} {
		if got := learningSkillDescription(LearningMemoryV1{Title: title}); got != want {
			t.Errorf("description(%q) = %q, want %q", title, got, want)
		}
	}
}

func TestLearningSkillSlugBounds(t *testing.T) {
	for title, want := range map[string]string{
		"":                        "beacon-memory-7",
		"!!!":                     "beacon-memory",
		"Beacon: hooks first":     "beacon-hooks-first",
		"Ünïcode títle":           "beacon-ünïcode-títle",
		strings.Repeat("ab ", 40): "beacon-" + strings.TrimSuffix(strings.Repeat("ab-", 16), "-"),
	} {
		got := LearningSkillSlug(LearningMemoryV1{ID: "memory-7", Title: title})
		if got != want {
			t.Errorf("slug(%q) = %q, want %q", title, got, want)
		}
		if len(got) > 64 {
			t.Errorf("slug(%q) is %d bytes, over the Agent Skills limit", title, len(got))
		}
	}
	long := LearningMemoryV1{Title: "t", Applicability: strings.Repeat("x", 2000)}
	if got := learningSkillDescription(long); len([]rune(got)) != maxLearningSkillDescription {
		t.Fatalf("description is %d runes, want the %d cap", len([]rune(got)), maxLearningSkillDescription)
	}
}

// The applicability is written into "Use this skill <applicability>" and the description's
// "Use <applicability>" clause. Beacon's own default applicability, which every memory approved
// without one carries, starts with a capital "When", as can a reviewer's; that capital must not
// land mid-sentence. A first word that is not a clause opener keeps its case.
func TestRenderLearningSkillLowercasesACapitalizedApplicabilityOpener(t *testing.T) {
	for applicability, want := range map[string]string{
		"When a future agent works on a similar task in this project.": "when a future agent works on a similar task in this project.",
		"Before pushing to main":            "before pushing to main.",
		"when package smoke fails":          "when package smoke fails.",
		"CI fails only on the Linux runner": "CI fails only on the Linux runner.",
	} {
		memory := LearningMemoryV1{ID: "memory-1", Title: "Retry the smoke run", Applicability: applicability, Body: "Rerun once."}
		rendered := RenderLearningSkill(LearningCandidateV1{ID: "candidate-1"}, memory)
		if !strings.Contains(rendered, "\nUse this skill "+want+"\n") {
			t.Errorf("applicability %q: body line should read %q:\n%s", applicability, "Use this skill "+want, rendered)
		}
		if got, wantDescription := learningSkillDescription(memory), "Retry the smoke run. Use "+want; got != wantDescription {
			t.Errorf("applicability %q: description = %q, want %q", applicability, got, wantDescription)
		}
	}
}
