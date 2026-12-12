package learning

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

func TestRenderSkillIncludesProvenance(t *testing.T) {
	candidate, memory := testApprovedSkillMemory()
	content := RenderSkill(candidate, memory)
	for _, want := range []string{
		`name: beacon-debugging-pattern-retry-package-smoke`,
		`beacon_memory_id: "memory-1"`,
		`beacon_candidate_id: "candidate-1"`,
		"# Debugging pattern: Retry package smoke",
		"Trace `trace-1`",
	} {
		if !strings.Contains(content, want) {
			t.Fatalf("rendered skill missing %q:\n%s", want, content)
		}
	}
}

// A generated skill must pass the Agent Skills spec so it can be published: the
// name fits in 64 characters, and provenance sits under metadata rather than as
// top-level keys the spec does not define.
func TestRenderSkillFollowsAgentSkillsSpec(t *testing.T) {
	candidate, memory := testApprovedSkillMemory()
	memory.Title = strings.Repeat("Always rebuild the embedded hooks binary before running tests ", 3)
	memory.Applicability = "when cli/beacon tests fail\nagainst the placeholder"
	content := RenderSkill(candidate, memory)
	frontmatter := strings.SplitN(strings.TrimPrefix(content, "---\n"), "\n---\n", 2)[0]
	var name, description string
	for _, line := range strings.Split(frontmatter, "\n") {
		if !strings.HasPrefix(line, " ") && strings.Contains(line, ":") {
			key := strings.SplitN(line, ":", 2)[0]
			switch key {
			case "name":
				name = strings.TrimSpace(strings.TrimPrefix(line, "name:"))
			case "description":
				description = strings.TrimSpace(strings.TrimPrefix(line, "description:"))
			case "metadata":
			default:
				t.Fatalf("top-level frontmatter key %q is not in the Agent Skills spec:\n%s", key, frontmatter)
			}
		}
	}
	if len(name) == 0 || len(name) > 64 || strings.Contains(name, "--") || strings.HasSuffix(name, "-") {
		t.Fatalf("name %q does not meet the spec", name)
	}
	if name != SkillSlug(memory) {
		t.Fatalf("name %q != slug %q", name, SkillSlug(memory))
	}
	if !strings.Contains(description, "Use when cli/beacon tests fail against the placeholder.") {
		t.Fatalf("description should carry the applicability on one line: %s", description)
	}
	for _, want := range []string{`  beacon_memory_kind: "debugging_pattern"`, `  beacon_tags: "beacon, debugging_pattern"`} {
		if !strings.Contains(frontmatter, want) {
			t.Fatalf("frontmatter missing %q:\n%s", want, frontmatter)
		}
	}
}

func TestInstallSkillWritesAndRefusesOverwrite(t *testing.T) {
	project := t.TempDir()
	candidate, memory := testApprovedSkillMemory()
	result, err := InstallSkill(project, candidate, memory, false)
	if err != nil {
		t.Fatalf("InstallSkill returned error: %v", err)
	}
	if !result.Written || result.Path == "" {
		t.Fatalf("result = %#v", result)
	}
	data, err := os.ReadFile(result.Path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "Retry package smoke") {
		t.Fatalf("skill content = %s", string(data))
	}
	if _, err := InstallSkill(project, candidate, memory, false); err == nil {
		t.Fatal("InstallSkill should refuse overwrite without force")
	}
	if _, err := InstallSkill(project, candidate, memory, true); err != nil {
		t.Fatalf("InstallSkill force returned error: %v", err)
	}
	if got, want := result.Path, filepath.Join(project, ".agents", "skills", "beacon-debugging-pattern-retry-package-smoke", "SKILL.md"); got != want {
		t.Fatalf("path = %s, want %s", got, want)
	}
}

func TestCandidateMemoryForSkillRequiresApprovedCandidate(t *testing.T) {
	store := Open(filepath.Join(t.TempDir(), "memory.db"))
	candidate, memory := testApprovedSkillMemory()
	candidate.State = asymptoteobserve.LearningCandidateStateCandidate
	if err := store.PutCandidate(candidate); err != nil {
		t.Fatal(err)
	}
	if _, _, err := CandidateMemoryForSkill(store, candidate.ID); err == nil {
		t.Fatal("candidate memory lookup should require approval")
	}
	candidate.State = asymptoteobserve.LearningCandidateStateApproved
	candidate.MemoryID = memory.ID
	if err := store.PutCandidate(candidate); err != nil {
		t.Fatal(err)
	}
	if err := store.PutMemory(memory); err != nil {
		t.Fatal(err)
	}
	if _, _, err := CandidateMemoryForSkill(store, candidate.ID); err != nil {
		t.Fatalf("CandidateMemoryForSkill returned error: %v", err)
	}
}

func TestListInstalledSkillsReportsEachStatus(t *testing.T) {
	project := t.TempDir()
	store := Open(filepath.Join(t.TempDir(), "memory.db"))
	install := func(candidate asymptoteobserve.LearningCandidateV1, memory asymptoteobserve.LearningMemoryV1) string {
		t.Helper()
		result, err := InstallSkill(project, candidate, memory, false)
		if err != nil {
			t.Fatalf("InstallSkill: %v", err)
		}
		return result.Path
	}
	put := func(candidate asymptoteobserve.LearningCandidateV1, memory asymptoteobserve.LearningMemoryV1) {
		t.Helper()
		if err := store.PutCandidate(candidate); err != nil {
			t.Fatal(err)
		}
		if err := store.PutMemory(memory); err != nil {
			t.Fatal(err)
		}
	}
	variant := func(name string) (asymptoteobserve.LearningCandidateV1, asymptoteobserve.LearningMemoryV1) {
		candidate, memory := testApprovedSkillMemory()
		candidate.ID, candidate.MemoryID = "candidate-"+name, "memory-"+name
		memory.ID, memory.CandidateID, memory.Title = "memory-"+name, "candidate-"+name, "Lesson "+name
		return candidate, memory
	}

	// current: installed from the memory as it is now.
	currentCandidate, currentMemory := variant("current")
	put(currentCandidate, currentMemory)
	currentPath := install(currentCandidate, currentMemory)

	// stale: the memory changed after the install.
	staleCandidate, staleMemory := variant("stale")
	stalePath := install(staleCandidate, staleMemory)
	staleMemory.Body = "Rerun once, then check the network before changing code."
	put(staleCandidate, staleMemory)

	// superseded: a later memory replaced it, and was itself replaced, so the memory in effect
	// is the end of the chain.
	oldCandidate, oldMemory := variant("old")
	put(oldCandidate, oldMemory)
	supersededPath := install(oldCandidate, oldMemory)
	midCandidate, midMemory := variant("mid")
	put(midCandidate, midMemory)
	newCandidate, newMemory := variant("new")
	newCandidate.State = asymptoteobserve.LearningCandidateStateApproved
	put(newCandidate, newMemory)
	if _, err := SupersedeCandidate(store, oldCandidate.ID, midMemory.ID, "replaced"); err != nil {
		t.Fatalf("SupersedeCandidate: %v", err)
	}
	if _, err := SupersedeCandidate(store, midCandidate.ID, newMemory.ID, "replaced again"); err != nil {
		t.Fatalf("SupersedeCandidate: %v", err)
	}

	// missing: installed by a teammate whose store this machine does not have.
	missingCandidate, missingMemory := variant("missing")
	missingPath := install(missingCandidate, missingMemory)

	// Skills that are not Beacon's, and files that are not skills, are skipped.
	for name, content := range map[string]string{
		"hand-written": "---\nname: hand-written\ndescription: \"Not Beacon's.\"\n---\n\n# Hand written\n",
		"no-front":     "# No front matter\n",
		"bad-yaml":     "---\nmetadata: [unclosed\n---\n",
	} {
		dir := filepath.Join(project, ".agents", "skills", name)
		if err := os.MkdirAll(dir, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "SKILL.md"), []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(project, ".agents", "skills", "empty-dir"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(project, ".agents", "skills", "README.md"), []byte("notes\n"), 0644); err != nil {
		t.Fatal(err)
	}

	before := snapshotTree(t, project)
	skills, err := ListInstalledSkills(store, project)
	if err != nil {
		t.Fatalf("ListInstalledSkills: %v", err)
	}
	got := map[string]InstalledSkill{}
	for _, skill := range skills {
		got[skill.Path] = skill
	}
	if len(got) != 4 {
		t.Fatalf("skills = %#v, want 4", skills)
	}
	for _, want := range []InstalledSkill{
		{Path: currentPath, MemoryID: "memory-current", CandidateID: "candidate-current", Status: SkillStatusCurrent},
		{Path: stalePath, MemoryID: "memory-stale", CandidateID: "candidate-stale", Status: SkillStatusStale},
		{Path: supersededPath, MemoryID: "memory-old", CandidateID: "candidate-old", Status: SkillStatusSuperseded, SupersededBy: "memory-mid",
			ReplacementCandidateID: "candidate-new", ReplacementSlug: SkillSlug(newMemory)},
		{Path: missingPath, MemoryID: "memory-missing", CandidateID: "candidate-missing", Status: SkillStatusMissing},
	} {
		want.Slug = filepath.Base(filepath.Dir(want.Path))
		if got[want.Path] != want {
			t.Errorf("skill %s = %#v, want %#v", want.Path, got[want.Path], want)
		}
	}
	if after := snapshotTree(t, project); after != before {
		t.Fatalf("ListInstalledSkills changed the project:\nbefore:\n%s\nafter:\n%s", before, after)
	}
}

// A retired memory's skill is reported for removal, and a superseded skill whose replacement was
// retired names no replacement to install, since skills install refuses a retired memory.
func TestListInstalledSkillsReportsRetiredMemories(t *testing.T) {
	project := t.TempDir()
	store := Open(filepath.Join(t.TempDir(), "memory.db"))
	add := func(name string) (asymptoteobserve.LearningCandidateV1, asymptoteobserve.LearningMemoryV1, string) {
		t.Helper()
		candidate, memory := testApprovedSkillMemory()
		candidate.ID, candidate.MemoryID = "candidate-"+name, "memory-"+name
		memory.ID, memory.CandidateID, memory.Title = "memory-"+name, "candidate-"+name, "Lesson "+name
		if err := store.PutCandidate(candidate); err != nil {
			t.Fatal(err)
		}
		if err := store.PutMemory(memory); err != nil {
			t.Fatal(err)
		}
		result, err := InstallSkill(project, candidate, memory, false)
		if err != nil {
			t.Fatalf("InstallSkill: %v", err)
		}
		return candidate, memory, result.Path
	}

	_, retired, retiredPath := add("retired")
	if _, err := RetireMemory(store, retired.ID, "obsolete after the API changed"); err != nil {
		t.Fatalf("RetireMemory: %v", err)
	}

	oldCandidate, _, oldPath := add("old")
	_, replacement, _ := add("replacement")
	if _, err := SupersedeCandidate(store, oldCandidate.ID, replacement.ID, "replaced"); err != nil {
		t.Fatalf("SupersedeCandidate: %v", err)
	}
	if _, err := RetireMemory(store, replacement.ID, ""); err != nil {
		t.Fatalf("RetireMemory: %v", err)
	}

	skills, err := ListInstalledSkills(store, project)
	if err != nil {
		t.Fatalf("ListInstalledSkills: %v", err)
	}
	got := map[string]InstalledSkill{}
	for _, skill := range skills {
		got[skill.Path] = skill
	}
	if skill := got[retiredPath]; skill.Status != SkillStatusRetired || skill.RetiredReason != "obsolete after the API changed" {
		t.Errorf("retired skill = %#v", skill)
	}
	if skill := got[oldPath]; skill.Status != SkillStatusSuperseded || skill.ReplacementCandidateID != "" || skill.ReplacementSlug != "" {
		t.Errorf("skill superseded by a retired memory = %#v, want no replacement", skill)
	}
}

func TestSupersedeRefusesARetiredReplacement(t *testing.T) {
	store := Open(filepath.Join(t.TempDir(), "memory.db"))
	candidate, memory := testApprovedSkillMemory()
	replacementCandidate, replacement := testApprovedSkillMemory()
	replacementCandidate.ID, replacementCandidate.MemoryID = "candidate-replacement", "memory-replacement"
	replacement.ID, replacement.CandidateID = "memory-replacement", "candidate-replacement"
	for _, c := range []asymptoteobserve.LearningCandidateV1{candidate, replacementCandidate} {
		if err := store.PutCandidate(c); err != nil {
			t.Fatal(err)
		}
	}
	for _, m := range []asymptoteobserve.LearningMemoryV1{memory, replacement} {
		if err := store.PutMemory(m); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := RetireMemory(store, replacement.ID, "wrong"); err != nil {
		t.Fatal(err)
	}
	if _, err := SupersedeCandidate(store, candidate.ID, replacement.ID, "replaced"); err == nil || !strings.Contains(err.Error(), "was retired") {
		t.Fatalf("SupersedeCandidate with a retired replacement: %v", err)
	}
}

func TestListInstalledSkillsReadsCRLFAsCurrent(t *testing.T) {
	project := t.TempDir()
	store := Open(filepath.Join(t.TempDir(), "memory.db"))
	candidate, memory := testApprovedSkillMemory()
	if err := store.PutCandidate(candidate); err != nil {
		t.Fatal(err)
	}
	if err := store.PutMemory(memory); err != nil {
		t.Fatal(err)
	}
	result, err := InstallSkill(project, candidate, memory, false)
	if err != nil {
		t.Fatal(err)
	}
	// As a Windows checkout with core.autocrlf leaves it.
	data, err := os.ReadFile(result.Path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(result.Path, []byte(strings.ReplaceAll(string(data), "\n", "\r\n")), 0644); err != nil {
		t.Fatal(err)
	}
	skills, err := ListInstalledSkills(store, project)
	if err != nil {
		t.Fatal(err)
	}
	if len(skills) != 1 || skills[0].Status != SkillStatusCurrent {
		t.Fatalf("skills = %#v, want one current skill", skills)
	}
	// A change to the content is still stale.
	if err := os.WriteFile(result.Path, []byte(strings.ReplaceAll(string(data), "\n", "\r\n")+"edited\r\n"), 0644); err != nil {
		t.Fatal(err)
	}
	skills, err = ListInstalledSkills(store, project)
	if err != nil {
		t.Fatal(err)
	}
	if len(skills) != 1 || skills[0].Status != SkillStatusStale {
		t.Fatalf("skills = %#v, want one stale skill", skills)
	}
}

func TestListInstalledSkillsReportsASkillOutsideItsInstallDirectory(t *testing.T) {
	project := t.TempDir()
	store := Open(filepath.Join(t.TempDir(), "memory.db"))
	candidate, memory := testApprovedSkillMemory()
	if err := store.PutCandidate(candidate); err != nil {
		t.Fatal(err)
	}
	if err := store.PutMemory(memory); err != nil {
		t.Fatal(err)
	}
	result, err := InstallSkill(project, candidate, memory, false)
	if err != nil {
		t.Fatal(err)
	}
	// Renamed by hand; even with the file unchanged, install would write a second copy.
	renamed := filepath.Join(project, ".agents", "skills", "retry-smoke")
	if err := os.Rename(filepath.Dir(result.Path), renamed); err != nil {
		t.Fatal(err)
	}
	skills, err := ListInstalledSkills(store, project)
	if err != nil {
		t.Fatal(err)
	}
	if len(skills) != 1 || skills[0].Status != SkillStatusStale || skills[0].Slug != "retry-smoke" || skills[0].ExpectedSlug != result.Slug {
		t.Fatalf("skills = %#v, want one stale skill expecting %s", skills, result.Slug)
	}
}

func TestListInstalledSkillsWithoutSkillsOrStore(t *testing.T) {
	project := t.TempDir()
	storePath := filepath.Join(t.TempDir(), "memory.db")
	skills, err := ListInstalledSkills(Open(storePath), project)
	if err != nil {
		t.Fatalf("ListInstalledSkills: %v", err)
	}
	if skills == nil || len(skills) != 0 {
		t.Fatalf("skills = %#v, want an empty list", skills)
	}
	candidate, memory := testApprovedSkillMemory()
	if _, err := InstallSkill(project, candidate, memory, false); err != nil {
		t.Fatal(err)
	}
	skills, err = ListInstalledSkills(Open(storePath), project)
	if err != nil {
		t.Fatalf("ListInstalledSkills: %v", err)
	}
	if len(skills) != 1 || skills[0].Status != SkillStatusMissing {
		t.Fatalf("skills = %#v, want one missing skill", skills)
	}
	if _, err := os.Stat(storePath); !os.IsNotExist(err) {
		t.Fatalf("listing skills created the store: %v", err)
	}
}

// snapshotTree lists every path under root with its size and contents, to show a read-only
// command left the tree alone.
func snapshotTree(t *testing.T, root string) string {
	t.Helper()
	var b strings.Builder
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		b.WriteString(rel)
		if !d.IsDir() {
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			b.WriteString(" " + string(data))
		}
		b.WriteString("\n")
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func testApprovedSkillMemory() (asymptoteobserve.LearningCandidateV1, asymptoteobserve.LearningMemoryV1) {
	project := asymptoteobserve.LearningProjectV1{ID: "project-1", Path: "/repo"}
	evidence := []asymptoteobserve.LearningEvidenceV1{{TraceID: "trace-1", Summary: "Retry fixed a transient package smoke failure"}}
	candidate := asymptoteobserve.LearningCandidateV1{
		ID:       "candidate-1",
		MemoryID: "memory-1",
		State:    asymptoteobserve.LearningCandidateStateApproved,
		Kind:     asymptoteobserve.LearningMemoryKindDebuggingPattern,
		Title:    "Debugging pattern: Retry package smoke",
		Body:     "When package smoke fails with a transient network error, inspect the error and rerun once before changing code.",
		Project:  project,
		Evidence: evidence,
	}
	memory := asymptoteobserve.LearningMemoryV1{
		ID:            "memory-1",
		CandidateID:   candidate.ID,
		Kind:          candidate.Kind,
		Title:         candidate.Title,
		Body:          candidate.Body,
		Applicability: "when package smoke fails with a transient network error",
		Tags:          []string{"beacon", "debugging_pattern"},
		Project:       project,
		Evidence:      evidence,
	}
	return candidate, memory
}
