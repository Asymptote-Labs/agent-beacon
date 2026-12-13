package learning

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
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

func TestListInstalledSkillsReportsLinkedSkillOutsideProjectAtExpectedSlug(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink setup is not portable to Windows CI")
	}
	project := t.TempDir()
	outside := t.TempDir()
	store := Open(filepath.Join(t.TempDir(), "memory.db"))
	candidate, memory := testApprovedSkillMemory()
	putSyncSkill(t, store, candidate, memory)
	installed, err := InstallSkill(outside, candidate, memory, false)
	if err != nil {
		t.Fatal(err)
	}
	expectedDir := filepath.Join(project, ".agents", "skills", installed.Slug)
	if err := os.MkdirAll(expectedDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(expectedDir, "SKILL.md"), []byte("# Hand written\n"), 0644); err != nil {
		t.Fatal(err)
	}
	linkedDir := filepath.Join(project, ".agents", "skills", "renamed-skill")
	symlinkOrSkip(t, filepath.Dir(installed.Path), linkedDir)

	skills, err := ListInstalledSkills(store, project)
	if err != nil {
		t.Fatalf("ListInstalledSkills: %v", err)
	}
	if len(skills) != 1 || skills[0].Slug != "renamed-skill" || skills[0].ExpectedSlug != installed.Slug {
		t.Fatalf("skills = %#v, want linked renamed skill expecting %s", skills, installed.Slug)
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

func TestListAndSyncSkillsDoNotAbortForHandWrittenLinks(t *testing.T) {
	for _, linkFile := range []bool{false, true} {
		t.Run(fmt.Sprintf("link_file=%t", linkFile), func(t *testing.T) {
			project := t.TempDir()
			outside := t.TempDir()
			store := Open(filepath.Join(t.TempDir(), "memory.db"))
			candidate, memory := testApprovedSkillMemory()
			putSyncSkill(t, store, candidate, memory)
			installed, err := InstallSkill(project, candidate, memory, false)
			if err != nil {
				t.Fatal(err)
			}

			handDir := filepath.Join(outside, "hand-written")
			if err := os.MkdirAll(handDir, 0755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(handDir, "SKILL.md"), []byte("---\nname: hand-written\ndescription: mine\n---\n"), 0644); err != nil {
				t.Fatal(err)
			}
			linkedDir := filepath.Join(project, ".agents", "skills", "aaa-linked")
			if linkFile {
				if err := os.MkdirAll(linkedDir, 0755); err != nil {
					t.Fatal(err)
				}
				symlinkOrSkip(t, filepath.Join(handDir, "SKILL.md"), filepath.Join(linkedDir, "SKILL.md"))
			} else {
				symlinkOrSkip(t, handDir, linkedDir)
			}

			skills, err := ListInstalledSkills(store, project)
			if err != nil || len(skills) != 1 || skills[0].Path != installed.Path {
				t.Fatalf("ListInstalledSkills = %#v, %v", skills, err)
			}
			memory.Body = "changed"
			putSyncSkill(t, store, candidate, memory)
			result, err := SyncSkills(store, project, SkillSyncOptions{})
			if err != nil {
				t.Fatalf("SyncSkills = %#v, %v", result, err)
			}
			if action := syncActionsByPath(result)[installed.Path]; action.Action != SkillSyncActionRewrite {
				t.Fatalf("linked hand-written skill prevented sync: %#v", result)
			}
		})
	}
}

func TestSyncSkillsStaleCurrentMissingAndHandWritten(t *testing.T) {
	project := t.TempDir()
	store := Open(filepath.Join(t.TempDir(), "memory.db"))
	candidate, memory := testApprovedSkillMemory()
	if err := store.PutCandidate(candidate); err != nil {
		t.Fatal(err)
	}
	if err := store.PutMemory(memory); err != nil {
		t.Fatal(err)
	}
	current, err := InstallSkill(project, candidate, memory, false)
	if err != nil {
		t.Fatal(err)
	}

	missingCandidate, missingMemory := syncSkillVariant("missing")
	missing, err := InstallSkill(project, missingCandidate, missingMemory, false)
	if err != nil {
		t.Fatal(err)
	}
	handPath := filepath.Join(project, ".agents", "skills", "hand-written", "SKILL.md")
	if err := os.MkdirAll(filepath.Dir(handPath), 0755); err != nil {
		t.Fatal(err)
	}
	handContent := "---\nname: hand-written\ndescription: mine\n---\n# Mine\n"
	if err := os.WriteFile(handPath, []byte(handContent), 0644); err != nil {
		t.Fatal(err)
	}

	memory.Body = "The reviewed memory changed."
	if err := store.PutMemory(memory); err != nil {
		t.Fatal(err)
	}
	result, err := SyncSkills(store, project, SkillSyncOptions{})
	if err != nil {
		t.Fatalf("SyncSkills: %v", err)
	}
	actions := syncActionsByPath(result)
	if actions[current.Path].Action != SkillSyncActionRewrite {
		t.Fatalf("stale action = %#v", actions[current.Path])
	}
	if actions[missing.Path].Action != SkillSyncActionMissing {
		t.Fatalf("missing action = %#v", actions[missing.Path])
	}
	if data, err := os.ReadFile(current.Path); err != nil || string(data) != RenderSkill(candidate, memory) {
		t.Fatalf("stale skill not rewritten: %v\n%s", err, data)
	}
	if data, err := os.ReadFile(handPath); err != nil || string(data) != handContent {
		t.Fatalf("hand-written skill changed: %v %q", err, data)
	}
}

func TestSyncSkillsDryRunWritesNothing(t *testing.T) {
	project := t.TempDir()
	store := Open(filepath.Join(t.TempDir(), "memory.db"))
	candidate, memory := testApprovedSkillMemory()
	if err := store.PutCandidate(candidate); err != nil {
		t.Fatal(err)
	}
	if err := store.PutMemory(memory); err != nil {
		t.Fatal(err)
	}
	if _, err := InstallSkill(project, candidate, memory, false); err != nil {
		t.Fatal(err)
	}
	memory.Body = "changed"
	if err := store.PutMemory(memory); err != nil {
		t.Fatal(err)
	}
	before := snapshotTree(t, project)
	result, err := SyncSkills(store, project, SkillSyncOptions{DryRun: true, Keep: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Skills) != 1 || result.Skills[0].Action != SkillSyncActionRewrite || !result.DryRun || !result.Keep {
		t.Fatalf("result = %#v", result)
	}
	if after := snapshotTree(t, project); after != before {
		t.Fatalf("dry-run changed files:\nbefore:\n%s\nafter:\n%s", before, after)
	}
}

func TestSyncSkillsRefusesHiddenRenderedTextPerSkill(t *testing.T) {
	project := t.TempDir()
	store := Open(filepath.Join(t.TempDir(), "memory.db"))
	candidate, memory := testApprovedSkillMemory()
	putSyncSkill(t, store, candidate, memory)
	installed, err := InstallSkill(project, candidate, memory, false)
	if err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(installed.Path)
	if err != nil {
		t.Fatal(err)
	}
	memory.Body = "Retry once.\U000E0041"
	putSyncSkill(t, store, candidate, memory)

	result, err := SyncSkills(store, project, SkillSyncOptions{})
	if err == nil || !strings.Contains(err.Error(), "U+E0041") {
		t.Fatalf("SyncSkills err = %v, want hidden text refused", err)
	}
	action := syncActionsByPath(result)[installed.Path]
	if action.Action != SkillSyncActionRewrite || !strings.Contains(action.Error, "U+E0041") {
		t.Fatalf("action = %#v, want per-skill hidden-text error", action)
	}
	after, readErr := os.ReadFile(installed.Path)
	if readErr != nil || !bytes.Equal(after, before) {
		t.Fatalf("hidden text changed skill: %v", readErr)
	}
}

func TestSyncSkillsUsesLatestEditedMemory(t *testing.T) {
	project := t.TempDir()
	store := Open(filepath.Join(t.TempDir(), "memory.db"))
	candidate, memory := testApprovedSkillMemory()
	putSyncSkill(t, store, candidate, memory)
	installed, err := InstallSkill(project, candidate, memory, false)
	if err != nil {
		t.Fatal(err)
	}
	edited, err := EditMemory(store, memory.ID, "clearer", ApprovalEdits{Body: "Use the newly reviewed procedure."})
	if err != nil {
		t.Fatal(err)
	}
	result, err := SyncSkills(store, project, SkillSyncOptions{})
	if err != nil {
		t.Fatal(err)
	}
	action := syncActionsByPath(result)[installed.Path]
	if action.Action != SkillSyncActionRewrite {
		t.Fatalf("action = %#v", action)
	}
	data, err := os.ReadFile(installed.Path)
	if err != nil || !strings.Contains(string(data), edited.Body) {
		t.Fatalf("edited memory was not rendered: %v\n%s", err, data)
	}
	owner, _ := skillProvenance(data)
	if owner != edited.ID {
		t.Fatalf("owner = %q, want latest memory %q", owner, edited.ID)
	}
}

func TestSyncSkillsPlanTracksRenderedMemoryVersion(t *testing.T) {
	for _, moved := range []bool{false, true} {
		t.Run(fmt.Sprintf("moved=%t", moved), func(t *testing.T) {
			project := t.TempDir()
			store := Open(filepath.Join(t.TempDir(), "memory.db"))
			candidate, memory := testApprovedSkillMemory()
			putSyncSkill(t, store, candidate, memory)
			installed, err := InstallSkill(project, candidate, memory, false)
			if err != nil {
				t.Fatal(err)
			}
			if moved {
				movedPath := filepath.Join(project, ".agents", "skills", "renamed", "SKILL.md")
				if err := os.Rename(filepath.Dir(installed.Path), filepath.Dir(movedPath)); err != nil {
					t.Fatal(err)
				}
			}
			firstEdit, err := EditMemory(store, memory.ID, "first edit", ApprovalEdits{Body: "First reviewed edit."})
			if err != nil {
				t.Fatal(err)
			}
			firstPlan, err := SyncSkills(store, project, SkillSyncOptions{DryRun: true})
			if err != nil || len(firstPlan.Skills) != 1 {
				t.Fatalf("first plan = %#v, %v", firstPlan, err)
			}
			if got := firstPlan.Skills[0].ReplacementMemoryID; got != firstEdit.ID {
				t.Fatalf("first plan replacement memory = %q, want %q", got, firstEdit.ID)
			}
			secondEdit, err := EditMemory(store, firstEdit.ID, "second edit", ApprovalEdits{Body: "Second reviewed edit."})
			if err != nil {
				t.Fatal(err)
			}
			secondPlan, err := SyncSkills(store, project, SkillSyncOptions{DryRun: true})
			if err != nil {
				t.Fatal(err)
			}
			if reflect.DeepEqual(firstPlan, secondPlan) {
				t.Fatalf("plan did not change after memory edit: %#v", secondPlan)
			}
			if got := secondPlan.Skills[0].ReplacementMemoryID; got != secondEdit.ID {
				t.Fatalf("second plan replacement memory = %q, want %q", got, secondEdit.ID)
			}
		})
	}
}

func TestSyncSkillsRemovesRetiredBeaconSkill(t *testing.T) {
	project := t.TempDir()
	store := Open(filepath.Join(t.TempDir(), "memory.db"))
	candidate, memory := testApprovedSkillMemory()
	putSyncSkill(t, store, candidate, memory)
	installed, err := InstallSkill(project, candidate, memory, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := RetireMemory(store, memory.ID, "obsolete"); err != nil {
		t.Fatal(err)
	}
	dry, err := SyncSkills(store, project, SkillSyncOptions{DryRun: true})
	if err != nil {
		t.Fatal(err)
	}
	if action := syncActionsByPath(dry)[installed.Path]; action.Action != SkillSyncActionRemoveRetired || action.Removed {
		t.Fatalf("dry-run action = %#v", action)
	}
	if _, err := os.Stat(installed.Path); err != nil {
		t.Fatalf("dry-run removed retired skill: %v", err)
	}
	result, err := SyncSkills(store, project, SkillSyncOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if action := syncActionsByPath(result)[installed.Path]; action.Action != SkillSyncActionRemoveRetired || !action.Removed {
		t.Fatalf("action = %#v", action)
	}
	if _, err := os.Stat(installed.Path); !os.IsNotExist(err) {
		t.Fatalf("retired skill remains: %v", err)
	}
}

func TestSyncSkillsKeepPreservesRetiredBeaconSkill(t *testing.T) {
	project := t.TempDir()
	store := Open(filepath.Join(t.TempDir(), "memory.db"))
	candidate, memory := testApprovedSkillMemory()
	putSyncSkill(t, store, candidate, memory)
	installed, err := InstallSkill(project, candidate, memory, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := RetireMemory(store, memory.ID, "obsolete"); err != nil {
		t.Fatal(err)
	}
	before := snapshotTree(t, project)
	result, err := SyncSkills(store, project, SkillSyncOptions{Keep: true})
	if err != nil {
		t.Fatal(err)
	}
	if action := syncActionsByPath(result)[installed.Path]; action.Action != SkillSyncActionKeep {
		t.Fatalf("action = %#v", action)
	}
	if after := snapshotTree(t, project); after != before {
		t.Fatalf("--keep changed retired skill:\nbefore:\n%s\nafter:\n%s", before, after)
	}
}

func TestSyncSkillsSupersededReplacementAndKeep(t *testing.T) {
	for _, keep := range []bool{false, true} {
		t.Run(fmt.Sprintf("keep=%t", keep), func(t *testing.T) {
			project := t.TempDir()
			store := Open(filepath.Join(t.TempDir(), "memory.db"))
			oldCandidate, oldMemory := syncSkillVariant("old")
			replacementCandidate, replacementMemory := syncSkillVariant("replacement")
			putSyncSkill(t, store, oldCandidate, oldMemory)
			putSyncSkill(t, store, replacementCandidate, replacementMemory)
			oldInstall, err := InstallSkill(project, oldCandidate, oldMemory, false)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := SupersedeCandidate(store, oldCandidate.ID, replacementMemory.ID, "newer lesson"); err != nil {
				t.Fatal(err)
			}
			before := snapshotTree(t, project)
			result, err := SyncSkills(store, project, SkillSyncOptions{Keep: keep})
			if err != nil {
				t.Fatal(err)
			}
			action := syncActionsByPath(result)[oldInstall.Path]
			if keep {
				if action.Action != SkillSyncActionKeep || action.ReplacementMemoryID != replacementMemory.ID || action.ReplacementPath == "" || snapshotTree(t, project) != before {
					t.Fatalf("keep result = %#v", result)
				}
				return
			}
			if action.Action != SkillSyncActionReplace || !action.Removed {
				t.Fatalf("replace result = %#v", result)
			}
			if _, err := os.Stat(oldInstall.Path); !os.IsNotExist(err) {
				t.Fatalf("old skill remains: %v", err)
			}
			data, err := os.ReadFile(action.ReplacementPath)
			if err != nil || string(data) != RenderSkill(replacementCandidate, replacementMemory) {
				t.Fatalf("replacement = %v %s", err, data)
			}
		})
	}
}

func TestSyncSkillsKeepsNonEmptyOldDirectory(t *testing.T) {
	project := t.TempDir()
	store := Open(filepath.Join(t.TempDir(), "memory.db"))
	oldCandidate, oldMemory := syncSkillVariant("old")
	replacementCandidate, replacementMemory := syncSkillVariant("new")
	putSyncSkill(t, store, oldCandidate, oldMemory)
	putSyncSkill(t, store, replacementCandidate, replacementMemory)
	oldInstall, err := InstallSkill(project, oldCandidate, oldMemory, false)
	if err != nil {
		t.Fatal(err)
	}
	note := filepath.Join(filepath.Dir(oldInstall.Path), "notes.txt")
	if err := os.WriteFile(note, []byte("keep me\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := SupersedeCandidate(store, oldCandidate.ID, replacementMemory.ID, "new"); err != nil {
		t.Fatal(err)
	}
	result, err := SyncSkills(store, project, SkillSyncOptions{})
	if err != nil {
		t.Fatal(err)
	}
	action := syncActionsByPath(result)[oldInstall.Path]
	if !action.Removed || !action.DirectoryKept {
		t.Fatalf("action = %#v", action)
	}
	if data, err := os.ReadFile(note); err != nil || string(data) != "keep me\n" {
		t.Fatalf("other file changed: %v %q", err, data)
	}
}

func TestSyncSkillsReplacementMissingDoesNothing(t *testing.T) {
	project := t.TempDir()
	store := Open(filepath.Join(t.TempDir(), "memory.db"))
	candidate, memory := syncSkillVariant("old")
	putSyncSkill(t, store, candidate, memory)
	installed, err := InstallSkill(project, candidate, memory, false)
	if err != nil {
		t.Fatal(err)
	}
	memory.SupersededBy = "memory-not-here"
	if err := store.PutMemory(memory); err != nil {
		t.Fatal(err)
	}
	before := snapshotTree(t, project)
	result, err := SyncSkills(store, project, SkillSyncOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if action := syncActionsByPath(result)[installed.Path]; action.Action != SkillSyncActionReplacementMissing {
		t.Fatalf("action = %#v", action)
	}
	if snapshotTree(t, project) != before {
		t.Fatal("replacement-missing changed the project")
	}
}

func TestSyncSkillsReplacementLoopDoesNothing(t *testing.T) {
	project := t.TempDir()
	store := Open(filepath.Join(t.TempDir(), "memory.db"))
	firstCandidate, firstMemory := syncSkillVariant("first")
	secondCandidate, secondMemory := syncSkillVariant("second")
	putSyncSkill(t, store, firstCandidate, firstMemory)
	putSyncSkill(t, store, secondCandidate, secondMemory)
	installed, err := InstallSkill(project, firstCandidate, firstMemory, false)
	if err != nil {
		t.Fatal(err)
	}
	firstMemory.SupersededBy = secondMemory.ID
	secondMemory.SupersededBy = firstMemory.ID
	putSyncSkill(t, store, firstCandidate, firstMemory)
	putSyncSkill(t, store, secondCandidate, secondMemory)
	before := snapshotTree(t, project)
	result, err := SyncSkills(store, project, SkillSyncOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if action := syncActionsByPath(result)[installed.Path]; action.Action != SkillSyncActionReplacementMissing {
		t.Fatalf("action = %#v", action)
	}
	if snapshotTree(t, project) != before {
		t.Fatal("replacement loop changed the project")
	}
}

func TestSyncSkillsWithoutAgentsDirectory(t *testing.T) {
	project := t.TempDir()
	result, err := SyncSkills(Open(filepath.Join(t.TempDir(), "memory.db")), project, SkillSyncOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if result.Skills == nil || len(result.Skills) != 0 {
		t.Fatalf("result = %#v", result)
	}
	if _, err := os.Stat(filepath.Join(project, ".agents")); !os.IsNotExist(err) {
		t.Fatalf("sync created .agents: %v", err)
	}
}

func TestSyncSkillsDeduplicatesReplacementAndReusesCurrent(t *testing.T) {
	for _, preinstall := range []bool{false, true} {
		t.Run(fmt.Sprintf("preinstall=%t", preinstall), func(t *testing.T) {
			project := t.TempDir()
			store := Open(filepath.Join(t.TempDir(), "memory.db"))
			replacementCandidate, replacementMemory := syncSkillVariant("replacement")
			putSyncSkill(t, store, replacementCandidate, replacementMemory)
			if preinstall {
				if _, err := InstallSkill(project, replacementCandidate, replacementMemory, false); err != nil {
					t.Fatal(err)
				}
			}
			var oldPaths []string
			for _, name := range []string{"old-a", "old-b"} {
				candidate, memory := syncSkillVariant(name)
				putSyncSkill(t, store, candidate, memory)
				installed, err := InstallSkill(project, candidate, memory, false)
				if err != nil {
					t.Fatal(err)
				}
				oldPaths = append(oldPaths, installed.Path)
				if _, err := SupersedeCandidate(store, candidate.ID, replacementMemory.ID, "same replacement"); err != nil {
					t.Fatal(err)
				}
			}
			result, err := SyncSkills(store, project, SkillSyncOptions{})
			if err != nil {
				t.Fatal(err)
			}
			actions := syncActionsByPath(result)
			replaces := 0
			for _, path := range oldPaths {
				if actions[path].Action == SkillSyncActionReplace {
					replaces++
				}
				if !actions[path].Removed {
					t.Fatalf("old skill was not removed: %#v", actions[path])
				}
			}
			if preinstall && replaces != 0 || !preinstall && replaces != 1 {
				t.Fatalf("replacement installs = %d, result %#v", replaces, result)
			}
		})
	}
}

func TestSyncSkillsMovesExpectedSlugUnlessKept(t *testing.T) {
	for _, keep := range []bool{false, true} {
		t.Run(fmt.Sprintf("keep=%t", keep), func(t *testing.T) {
			project := t.TempDir()
			store := Open(filepath.Join(t.TempDir(), "memory.db"))
			candidate, memory := testApprovedSkillMemory()
			putSyncSkill(t, store, candidate, memory)
			installed, err := InstallSkill(project, candidate, memory, false)
			if err != nil {
				t.Fatal(err)
			}
			renamedPath := filepath.Join(project, ".agents", "skills", "renamed", "SKILL.md")
			if err := os.Rename(filepath.Dir(installed.Path), filepath.Dir(renamedPath)); err != nil {
				t.Fatal(err)
			}
			before := snapshotTree(t, project)
			result, err := SyncSkills(store, project, SkillSyncOptions{Keep: keep})
			if err != nil {
				t.Fatal(err)
			}
			action := syncActionsByPath(result)[renamedPath]
			if keep {
				if action.Action != SkillSyncActionKeep || action.ReplacementPath != installed.Path || snapshotTree(t, project) != before {
					t.Fatalf("keep action = %#v", action)
				}
				return
			}
			if action.Action != SkillSyncActionInstallExpected || action.ReplacementPath != installed.Path || !action.Removed {
				t.Fatalf("action = %#v", action)
			}
			if _, err := os.Stat(renamedPath); !os.IsNotExist(err) {
				t.Fatalf("old skill remains: %v", err)
			}
			if _, err := os.Stat(installed.Path); err != nil {
				t.Fatalf("expected skill missing: %v", err)
			}
			second, err := SyncSkills(store, project, SkillSyncOptions{})
			if err != nil || len(second.Skills) != 1 || second.Skills[0].Action != SkillSyncActionCurrent {
				t.Fatalf("second sync = %#v, %v", second, err)
			}
		})
	}
}

func TestSyncSkillsExpectedSlugCanReplaceSupersededOwner(t *testing.T) {
	for _, renamedSlug := range []string{"aaa-renamed", "zzz-renamed"} {
		t.Run(renamedSlug, func(t *testing.T) {
			project := t.TempDir()
			store := Open(filepath.Join(t.TempDir(), "memory.db"))
			oldCandidate, oldMemory := syncSkillVariant("old")
			candidate, memory := syncSkillVariant("current")
			oldCandidate.Title, oldMemory.Title = candidate.Title, memory.Title
			putSyncSkill(t, store, oldCandidate, oldMemory)
			putSyncSkill(t, store, candidate, memory)
			currentInstall, err := InstallSkill(project, candidate, memory, false)
			if err != nil {
				t.Fatal(err)
			}
			renamedPath := filepath.Join(project, ".agents", "skills", renamedSlug, "SKILL.md")
			if err := os.Rename(filepath.Dir(currentInstall.Path), filepath.Dir(renamedPath)); err != nil {
				t.Fatal(err)
			}
			oldInstall, err := InstallSkill(project, oldCandidate, oldMemory, false)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := SupersedeCandidate(store, oldCandidate.ID, memory.ID, "current lesson"); err != nil {
				t.Fatal(err)
			}
			result, err := SyncSkills(store, project, SkillSyncOptions{})
			if err != nil {
				t.Fatal(err)
			}
			action := syncActionsByPath(result)[renamedPath]
			if action.Action != SkillSyncActionInstallExpected || action.ReplacementPath != oldInstall.Path || !action.Removed {
				t.Fatalf("move action = %#v", action)
			}
			if data, err := os.ReadFile(oldInstall.Path); err != nil || string(data) != RenderSkill(candidate, memory) {
				t.Fatalf("expected skill = %v %s", err, data)
			}
			second, err := SyncSkills(store, project, SkillSyncOptions{})
			if err != nil || len(second.Skills) != 1 || second.Skills[0].Action != SkillSyncActionCurrent {
				t.Fatalf("second sync = %#v, %v", second, err)
			}
		})
	}
}

func TestSyncSkillsReplacementCanOverwriteAnotherSupersededOwner(t *testing.T) {
	for _, ownerFirst := range []bool{false, true} {
		t.Run(fmt.Sprintf("owner_first=%t", ownerFirst), func(t *testing.T) {
			project := t.TempDir()
			store := Open(filepath.Join(t.TempDir(), "memory.db"))
			ownerCandidate, ownerMemory := syncSkillVariant("owner")
			otherCandidate, otherMemory := syncSkillVariant("other")
			replacementCandidate, replacementMemory := syncSkillVariant("replacement")
			ownerTitle, otherTitle := "Lesson zzz owner", "Lesson aaa other"
			if ownerFirst {
				ownerTitle, otherTitle = "Lesson aaa owner", "Lesson zzz other"
			}
			ownerCandidate.Title, ownerMemory.Title = ownerTitle, ownerTitle
			otherCandidate.Title, otherMemory.Title = otherTitle, otherTitle
			replacementCandidate.Title, replacementMemory.Title = ownerTitle, ownerTitle
			for _, pair := range []struct {
				candidate asymptoteobserve.LearningCandidateV1
				memory    asymptoteobserve.LearningMemoryV1
			}{{ownerCandidate, ownerMemory}, {otherCandidate, otherMemory}, {replacementCandidate, replacementMemory}} {
				putSyncSkill(t, store, pair.candidate, pair.memory)
			}
			ownerInstall, err := InstallSkill(project, ownerCandidate, ownerMemory, false)
			if err != nil {
				t.Fatal(err)
			}
			otherInstall, err := InstallSkill(project, otherCandidate, otherMemory, false)
			if err != nil {
				t.Fatal(err)
			}
			for _, candidateID := range []string{ownerCandidate.ID, otherCandidate.ID} {
				if _, err := SupersedeCandidate(store, candidateID, replacementMemory.ID, "same replacement"); err != nil {
					t.Fatal(err)
				}
			}
			before := snapshotTree(t, project)
			dry, err := SyncSkills(store, project, SkillSyncOptions{DryRun: true})
			if err != nil || snapshotTree(t, project) != before {
				t.Fatalf("dry run = %#v, %v", dry, err)
			}
			real, err := SyncSkills(store, project, SkillSyncOptions{})
			if err != nil {
				t.Fatalf("real sync = %#v, %v", real, err)
			}
			if got, want := syncActionSignatures(real), syncActionSignatures(dry); got != want {
				t.Fatalf("real actions %q != dry-run actions %q", got, want)
			}
			if data, err := os.ReadFile(ownerInstall.Path); err != nil || string(data) != RenderSkill(replacementCandidate, replacementMemory) {
				t.Fatalf("replacement = %v %s", err, data)
			}
			if _, err := os.Stat(otherInstall.Path); !os.IsNotExist(err) {
				t.Fatalf("other old skill remains: %v", err)
			}
		})
	}
}

func TestSyncSkillsTracksPathsWrittenEarlierInTheRun(t *testing.T) {
	t.Run("install expected slug", func(t *testing.T) {
		project := t.TempDir()
		store := Open(filepath.Join(t.TempDir(), "memory.db"))
		candidate, memory := syncSkillVariant("latest")
		candidate.Title, memory.Title = "Lesson zzz latest", "Lesson zzz latest"
		putSyncSkill(t, store, candidate, memory)
		installed, err := InstallSkill(project, candidate, memory, false)
		if err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(installed.Path)
		if err != nil {
			t.Fatal(err)
		}
		renamedPath := filepath.Join(project, ".agents", "skills", "aaa-renamed", "SKILL.md")
		if err := os.MkdirAll(filepath.Dir(renamedPath), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(renamedPath, data, 0644); err != nil {
			t.Fatal(err)
		}
		edited, err := EditMemory(store, memory.ID, "clearer", ApprovalEdits{Body: "Use the latest procedure."})
		if err != nil {
			t.Fatal(err)
		}

		before := snapshotTree(t, project)
		dry, err := SyncSkills(store, project, SkillSyncOptions{DryRun: true})
		if err != nil || snapshotTree(t, project) != before {
			t.Fatalf("dry run = %#v, %v", dry, err)
		}
		real, err := SyncSkills(store, project, SkillSyncOptions{})
		if err != nil {
			t.Fatalf("real sync = %#v, %v", real, err)
		}
		if got, want := syncActionSignatures(real), syncActionSignatures(dry); got != want {
			t.Fatalf("real actions %q != dry-run actions %q", got, want)
		}
		if action := syncActionsByPath(real)[installed.Path]; action.Action != SkillSyncActionCurrent || action.MemoryID != edited.ID {
			t.Fatalf("later snapshot entry = %#v, want current owner %s", action, edited.ID)
		}
		if data, err := os.ReadFile(installed.Path); err != nil || string(data) != RenderSkill(candidate, edited) {
			t.Fatalf("installed skill = %v %s", err, data)
		}
	})

	t.Run("replace", func(t *testing.T) {
		project := t.TempDir()
		store := Open(filepath.Join(t.TempDir(), "memory.db"))
		replacementCandidate, replacementMemory := syncSkillVariant("replacement")
		replacementCandidate.Title, replacementMemory.Title = "Lesson zzz replacement", "Lesson zzz replacement"
		putSyncSkill(t, store, replacementCandidate, replacementMemory)
		replacementInstall, err := InstallSkill(project, replacementCandidate, replacementMemory, false)
		if err != nil {
			t.Fatal(err)
		}
		edited, err := EditMemory(store, replacementMemory.ID, "clearer", ApprovalEdits{Body: "Use the latest replacement."})
		if err != nil {
			t.Fatal(err)
		}
		oldCandidate, oldMemory := syncSkillVariant("old")
		oldCandidate.Title, oldMemory.Title = "Lesson aaa old", "Lesson aaa old"
		putSyncSkill(t, store, oldCandidate, oldMemory)
		if _, err := InstallSkill(project, oldCandidate, oldMemory, false); err != nil {
			t.Fatal(err)
		}
		if _, err := SupersedeCandidate(store, oldCandidate.ID, edited.ID, "newer lesson"); err != nil {
			t.Fatal(err)
		}

		before := snapshotTree(t, project)
		dry, err := SyncSkills(store, project, SkillSyncOptions{DryRun: true})
		if err != nil || snapshotTree(t, project) != before {
			t.Fatalf("dry run = %#v, %v", dry, err)
		}
		real, err := SyncSkills(store, project, SkillSyncOptions{})
		if err != nil {
			t.Fatalf("real sync = %#v, %v", real, err)
		}
		if got, want := syncActionSignatures(real), syncActionSignatures(dry); got != want {
			t.Fatalf("real actions %q != dry-run actions %q", got, want)
		}
		if action := syncActionsByPath(real)[replacementInstall.Path]; action.Action != SkillSyncActionCurrent || action.MemoryID != edited.ID {
			t.Fatalf("later snapshot entry = %#v, want current owner %s", action, edited.ID)
		}
	})
}

func TestSyncSkillsReportsReplacementAlreadyWrittenIntoOwnPathAsCurrent(t *testing.T) {
	project := t.TempDir()
	store := Open(filepath.Join(t.TempDir(), "memory.db"))
	replacementCandidate, replacementMemory := syncSkillVariant("replacement")
	ownerCandidate, ownerMemory := syncSkillVariant("owner")
	otherCandidate, otherMemory := syncSkillVariant("other")
	replacementCandidate.Title, replacementMemory.Title = "Lesson zzz owner", "Lesson zzz owner"
	ownerCandidate.Title, ownerMemory.Title = replacementMemory.Title, replacementMemory.Title
	otherCandidate.Title, otherMemory.Title = "Lesson aaa other", "Lesson aaa other"
	for _, pair := range []struct {
		candidate asymptoteobserve.LearningCandidateV1
		memory    asymptoteobserve.LearningMemoryV1
	}{{replacementCandidate, replacementMemory}, {ownerCandidate, ownerMemory}, {otherCandidate, otherMemory}} {
		putSyncSkill(t, store, pair.candidate, pair.memory)
	}
	ownerInstall, err := InstallSkill(project, ownerCandidate, ownerMemory, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := InstallSkill(project, otherCandidate, otherMemory, false); err != nil {
		t.Fatal(err)
	}
	for _, candidateID := range []string{ownerCandidate.ID, otherCandidate.ID} {
		if _, err := SupersedeCandidate(store, candidateID, replacementMemory.ID, "same replacement"); err != nil {
			t.Fatal(err)
		}
	}
	result, err := SyncSkills(store, project, SkillSyncOptions{DryRun: true})
	if err != nil {
		t.Fatal(err)
	}
	if action := syncActionsByPath(result)[ownerInstall.Path]; action.Action != SkillSyncActionCurrent || action.MemoryID != replacementMemory.ID {
		t.Fatalf("action = %#v, want current owner %s", action, replacementMemory.ID)
	}
}

func TestSyncSkillsRefusesHandWrittenExpectedSlug(t *testing.T) {
	project := t.TempDir()
	store := Open(filepath.Join(t.TempDir(), "memory.db"))
	candidate, memory := testApprovedSkillMemory()
	putSyncSkill(t, store, candidate, memory)
	installed, err := InstallSkill(project, candidate, memory, false)
	if err != nil {
		t.Fatal(err)
	}
	renamed := filepath.Join(project, ".agents", "skills", "renamed")
	if err := os.Rename(filepath.Dir(installed.Path), renamed); err != nil {
		t.Fatal(err)
	}
	handWritten := "---\nname: mine\ndescription: mine\n---\n# Mine\n"
	if err := os.MkdirAll(filepath.Dir(installed.Path), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(installed.Path, []byte(handWritten), 0644); err != nil {
		t.Fatal(err)
	}
	result, err := SyncSkills(store, project, SkillSyncOptions{})
	if err == nil {
		t.Fatal("SyncSkills should reject a hand-written target")
	}
	action := syncActionsByPath(result)[filepath.Join(renamed, "SKILL.md")]
	if action.Action != SkillSyncActionInstallExpected || !strings.Contains(action.Error, "provenance") {
		t.Fatalf("action = %#v", action)
	}
	if data, readErr := os.ReadFile(installed.Path); readErr != nil || string(data) != handWritten {
		t.Fatalf("hand-written target changed: %v %q", readErr, data)
	}
}

func TestSyncSkillsReplacementWithSameSlugKeepsNewFile(t *testing.T) {
	project := t.TempDir()
	store := Open(filepath.Join(t.TempDir(), "memory.db"))
	oldCandidate, oldMemory := syncSkillVariant("old")
	replacementCandidate, replacementMemory := syncSkillVariant("replacement")
	// Slugs come from kind and title, so distinct memories can intentionally share one.
	replacementCandidate.Title = oldCandidate.Title
	replacementMemory.Title = oldMemory.Title
	putSyncSkill(t, store, oldCandidate, oldMemory)
	putSyncSkill(t, store, replacementCandidate, replacementMemory)
	installed, err := InstallSkill(project, oldCandidate, oldMemory, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := SupersedeCandidate(store, oldCandidate.ID, replacementMemory.ID, "same slug"); err != nil {
		t.Fatal(err)
	}
	result, err := SyncSkills(store, project, SkillSyncOptions{})
	if err != nil {
		t.Fatal(err)
	}
	action := syncActionsByPath(result)[installed.Path]
	if action.Action != SkillSyncActionReplace || action.Removed {
		t.Fatalf("action = %#v", action)
	}
	data, err := os.ReadFile(installed.Path)
	if err != nil || string(data) != RenderSkill(replacementCandidate, replacementMemory) {
		t.Fatalf("replacement was removed or wrong: %v %s", err, data)
	}
}

func TestSyncSkillsCaseOnlyAliasKeepsWrittenSkill(t *testing.T) {
	probe := filepath.Join(t.TempDir(), "case-probe")
	if err := os.WriteFile(probe, []byte("probe"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(probe), "CASE-PROBE")); err != nil {
		t.Skip("temporary filesystem is case-sensitive; case-only paths cannot alias")
	}
	if err := os.Remove(probe); err != nil {
		t.Fatal(err)
	}

	for _, superseded := range []bool{false, true} {
		t.Run(fmt.Sprintf("superseded=%t", superseded), func(t *testing.T) {
			project := t.TempDir()
			store := Open(filepath.Join(t.TempDir(), "memory.db"))
			candidate, memory := syncSkillVariant(fmt.Sprintf("case-%t", superseded))
			putSyncSkill(t, store, candidate, memory)
			installed, err := InstallSkill(project, candidate, memory, false)
			if err != nil {
				t.Fatal(err)
			}
			oldDir := filepath.Dir(installed.Path)
			upperDir := filepath.Join(filepath.Dir(oldDir), strings.ToUpper(filepath.Base(oldDir)))
			if err := os.Rename(oldDir, upperDir); err != nil {
				t.Fatal(err)
			}
			oldPath := filepath.Join(upperDir, "SKILL.md")
			lowerInfo, err := os.Lstat(installed.Path)
			if err != nil {
				t.Fatal(err)
			}
			upperInfo, err := os.Lstat(oldPath)
			if err != nil || !os.SameFile(lowerInfo, upperInfo) {
				t.Fatalf("case-only paths do not alias: %v", err)
			}

			wantMemory := memory
			if superseded {
				replacementCandidate, replacementMemory := syncSkillVariant(fmt.Sprintf("replacement-%t", superseded))
				replacementCandidate.Title, replacementMemory.Title = candidate.Title, memory.Title
				putSyncSkill(t, store, replacementCandidate, replacementMemory)
				if _, err := SupersedeCandidate(store, candidate.ID, replacementMemory.ID, "same slug"); err != nil {
					t.Fatal(err)
				}
				wantMemory = replacementMemory
			} else {
				memory.Body = "changed after the directory acquired a case-only alias"
				putSyncSkill(t, store, candidate, memory)
				wantMemory = memory
			}
			before, err := ListInstalledSkills(store, project)
			if err != nil || len(before) != 1 {
				t.Fatalf("ListInstalledSkills before sync = %#v, %v", before, err)
			}
			if before[0].ExpectedSlug != "" {
				t.Fatalf("case-aliased skill expects a move before sync: %#v", before[0])
			}
			result, err := SyncSkills(store, project, SkillSyncOptions{})
			if err != nil {
				t.Fatalf("SyncSkills = %#v, %v", result, err)
			}
			action := syncActionsByPath(result)[oldPath]
			if action.Removed {
				t.Fatalf("aliased skill was removed: %#v", action)
			}
			data, err := os.ReadFile(installed.Path)
			if err != nil {
				t.Fatalf("written skill was deleted: %v", err)
			}
			owner, _ := skillProvenance(data)
			if owner != wantMemory.ID {
				t.Fatalf("skill owner = %q, want %q", owner, wantMemory.ID)
			}
			after, err := ListInstalledSkills(store, project)
			if err != nil || len(after) != 1 || after[0].Status != SkillStatusCurrent || after[0].ExpectedSlug != "" {
				t.Fatalf("ListInstalledSkills after sync = %#v, %v, want current", after, err)
			}
			if after[0].Slug != filepath.Base(upperDir) {
				t.Fatalf("listed slug = %q, want existing spelling %q", after[0].Slug, filepath.Base(upperDir))
			}
			second, err := SyncSkills(store, project, SkillSyncOptions{})
			if err != nil || len(second.Skills) != 1 || second.Skills[0].Action != SkillSyncActionCurrent {
				t.Fatalf("second sync = %#v, %v, want no changes", second, err)
			}
			if err := os.RemoveAll(upperDir); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestSyncSkillsRefusesLinkedSkillDirectoryAndLiteralGlobPath(t *testing.T) {
	root := t.TempDir()
	project := filepath.Join(root, "project[one]")
	store := Open(filepath.Join(t.TempDir(), "memory.db"))
	candidate, memory := testApprovedSkillMemory()
	putSyncSkill(t, store, candidate, memory)
	installed, err := InstallSkill(project, candidate, memory, false)
	if err != nil {
		t.Fatal(err)
	}
	realDir := filepath.Join(project, "real-skill")
	if err := os.Rename(filepath.Dir(installed.Path), realDir); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realDir, filepath.Dir(installed.Path)); err != nil {
		t.Fatal(err)
	}
	memory.Body = "changed through a symlink"
	if err := store.PutMemory(memory); err != nil {
		t.Fatal(err)
	}
	result, err := SyncSkills(store, project, SkillSyncOptions{})
	if err == nil || !strings.Contains(err.Error(), "link") {
		t.Fatalf("SyncSkills err = %v, result = %#v, want linked skill refused", err, result)
	}
	data, err := os.ReadFile(filepath.Join(realDir, "SKILL.md"))
	if err != nil || string(data) == RenderSkill(candidate, memory) {
		t.Fatalf("symlink target was rewritten: %v %s", err, data)
	}
}

func TestSyncSkillsDryRunMatchesRealRewriteLinkError(t *testing.T) {
	project := t.TempDir()
	store := Open(filepath.Join(t.TempDir(), "memory.db"))
	candidate, memory := testApprovedSkillMemory()
	putSyncSkill(t, store, candidate, memory)
	installed, err := InstallSkill(project, candidate, memory, false)
	if err != nil {
		t.Fatal(err)
	}
	realDir := filepath.Join(project, "real-skill")
	if err := os.Rename(filepath.Dir(installed.Path), realDir); err != nil {
		t.Fatal(err)
	}
	symlinkOrSkip(t, realDir, filepath.Dir(installed.Path))
	memory.Body = "changed through a symlink"
	putSyncSkill(t, store, candidate, memory)

	dry, dryErr := SyncSkills(store, project, SkillSyncOptions{DryRun: true})
	real, realErr := SyncSkills(store, project, SkillSyncOptions{})
	if !errors.Is(dryErr, errSkillPathLink) || !errors.Is(realErr, errSkillPathLink) {
		t.Fatalf("dry error = %v, real error = %v, want link errors", dryErr, realErr)
	}
	if len(dry.Skills) != 1 || len(real.Skills) != 1 || dry.Skills[0].Error != real.Skills[0].Error {
		t.Fatalf("dry = %#v, real = %#v", dry, real)
	}
}

func TestSyncSkillsDoesNotRemoveThroughSymlinkedDirectory(t *testing.T) {
	project := t.TempDir()
	store := Open(filepath.Join(t.TempDir(), "memory.db"))
	oldCandidate, oldMemory := syncSkillVariant("old")
	replacementCandidate, replacementMemory := syncSkillVariant("replacement")
	putSyncSkill(t, store, oldCandidate, oldMemory)
	putSyncSkill(t, store, replacementCandidate, replacementMemory)
	installed, err := InstallSkill(project, oldCandidate, oldMemory, false)
	if err != nil {
		t.Fatal(err)
	}
	realDir := filepath.Join(project, "outside-skills-tree")
	if err := os.Rename(filepath.Dir(installed.Path), realDir); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realDir, filepath.Dir(installed.Path)); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if _, err := SupersedeCandidate(store, oldCandidate.ID, replacementMemory.ID, "new lesson"); err != nil {
		t.Fatal(err)
	}
	result, err := SyncSkills(store, project, SkillSyncOptions{})
	if err == nil || !strings.Contains(err.Error(), "refusing to remove") || len(result.Skills) != 1 {
		t.Fatalf("SyncSkills err = %v, result = %#v, want linked skill refused", err, result)
	}
	action := result.Skills[0]
	if action.Action != SkillSyncActionReplace || !action.SymlinkKept || !strings.Contains(action.Error, "refusing to remove") {
		t.Fatalf("action = %#v, want typed linked-removal error", action)
	}
	data, err := os.ReadFile(filepath.Join(realDir, "SKILL.md"))
	if err != nil {
		t.Fatal(err)
	}
	owner, _ := skillProvenance(data)
	if owner != oldMemory.ID {
		t.Fatalf("symlink target changed: owner = %q, want %q", owner, oldMemory.ID)
	}
}

func TestSyncSkillsDoesNotFollowLinkedSkillsDirectory(t *testing.T) {
	for _, tc := range []struct {
		name      string
		supersede bool
	}{
		{name: "write stale"},
		{name: "remove superseded", supersede: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			project, outside := t.TempDir(), t.TempDir()
			store := Open(filepath.Join(t.TempDir(), "memory.db"))
			candidate, memory := syncSkillVariant("old")
			putSyncSkill(t, store, candidate, memory)
			installed, err := InstallSkill(outside, candidate, memory, false)
			if err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadFile(installed.Path)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(filepath.Join(project, ".agents"), 0755); err != nil {
				t.Fatal(err)
			}
			symlinkOrSkip(t, filepath.Join(outside, ".agents", "skills"), filepath.Join(project, ".agents", "skills"))
			if tc.supersede {
				replacementCandidate, replacementMemory := syncSkillVariant("replacement")
				putSyncSkill(t, store, replacementCandidate, replacementMemory)
				if _, err := SupersedeCandidate(store, candidate.ID, replacementMemory.ID, "newer lesson"); err != nil {
					t.Fatal(err)
				}
			} else {
				memory.Body = "changed"
				putSyncSkill(t, store, candidate, memory)
			}
			result, err := SyncSkills(store, project, SkillSyncOptions{})
			if err == nil || !strings.Contains(err.Error(), "link") || len(result.Skills) != 1 || result.Skills[0].Error == "" {
				t.Fatalf("SyncSkills err = %v, result = %#v, want linked skills directory refused", err, result)
			}
			after, readErr := os.ReadFile(installed.Path)
			if readErr != nil || !bytes.Equal(after, before) {
				t.Fatalf("outside skill changed: %v", readErr)
			}
		})
	}
}

func TestSyncSkillsCollectsErrorsAndContinues(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("read-only file permissions are not enforced")
	}
	project := t.TempDir()
	store := Open(filepath.Join(t.TempDir(), "memory.db"))
	badCandidate, badMemory := syncSkillVariant("a-bad")
	goodCandidate, goodMemory := syncSkillVariant("z-good")
	putSyncSkill(t, store, badCandidate, badMemory)
	putSyncSkill(t, store, goodCandidate, goodMemory)
	bad, err := InstallSkill(project, badCandidate, badMemory, false)
	if err != nil {
		t.Fatal(err)
	}
	good, err := InstallSkill(project, goodCandidate, goodMemory, false)
	if err != nil {
		t.Fatal(err)
	}
	badMemory.Body, goodMemory.Body = "changed bad", "changed good"
	putSyncSkill(t, store, badCandidate, badMemory)
	putSyncSkill(t, store, goodCandidate, goodMemory)
	if err := os.Chmod(bad.Path, 0444); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(bad.Path, 0644) })
	result, err := SyncSkills(store, project, SkillSyncOptions{})
	if err == nil {
		t.Fatal("SyncSkills should return collected errors")
	}
	actions := syncActionsByPath(result)
	if actions[good.Path].Action != SkillSyncActionRewrite {
		t.Fatalf("later good skill was not processed: %#v", result)
	}
}

func TestSyncSkillsReportsInstallWhenRemovingOldSkillFails(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("read-only directory permissions are not enforced")
	}
	for _, tc := range []struct {
		name       string
		supersede  bool
		wantAction string
	}{
		{name: "superseded", supersede: true, wantAction: SkillSyncActionReplace},
		{name: "moved", wantAction: SkillSyncActionInstallExpected},
	} {
		t.Run(tc.name, func(t *testing.T) {
			project := t.TempDir()
			store := Open(filepath.Join(t.TempDir(), "memory.db"))
			oldCandidate, oldMemory := syncSkillVariant("old")
			putSyncSkill(t, store, oldCandidate, oldMemory)
			oldInstall, err := InstallSkill(project, oldCandidate, oldMemory, false)
			if err != nil {
				t.Fatal(err)
			}

			var wantContent string
			if tc.supersede {
				replacementCandidate, replacementMemory := syncSkillVariant("replacement")
				putSyncSkill(t, store, replacementCandidate, replacementMemory)
				if _, err := SupersedeCandidate(store, oldCandidate.ID, replacementMemory.ID, "newer lesson"); err != nil {
					t.Fatal(err)
				}
				wantContent = RenderSkill(replacementCandidate, replacementMemory)
			} else {
				oldMemory.Title = "Moved lesson"
				oldCandidate.Title = oldMemory.Title
				putSyncSkill(t, store, oldCandidate, oldMemory)
				wantContent = RenderSkill(oldCandidate, oldMemory)
			}

			oldDir := filepath.Dir(oldInstall.Path)
			if err := os.Chmod(oldDir, 0555); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(oldDir, 0755) })

			result, err := SyncSkills(store, project, SkillSyncOptions{})
			if err == nil {
				t.Fatal("SyncSkills should report the removal failure")
			}
			action := syncActionsByPath(result)[oldInstall.Path]
			if action.Action != tc.wantAction || action.Error == "" || action.Removed {
				t.Fatalf("action = %#v, want action %q with removal error", action, tc.wantAction)
			}
			data, readErr := os.ReadFile(action.ReplacementPath)
			if readErr != nil || string(data) != wantContent {
				t.Fatalf("installed skill = %v %q", readErr, data)
			}
			if _, statErr := os.Stat(oldInstall.Path); statErr != nil {
				t.Fatalf("old skill should remain after failed removal: %v", statErr)
			}
		})
	}
}

func syncSkillVariant(name string) (asymptoteobserve.LearningCandidateV1, asymptoteobserve.LearningMemoryV1) {
	candidate, memory := testApprovedSkillMemory()
	candidate.ID, candidate.MemoryID = "candidate-"+name, "memory-"+name
	memory.ID, memory.CandidateID = "memory-"+name, "candidate-"+name
	memory.Title, candidate.Title = "Lesson "+name, "Lesson "+name
	return candidate, memory
}

func putSyncSkill(t *testing.T, store *Store, candidate asymptoteobserve.LearningCandidateV1, memory asymptoteobserve.LearningMemoryV1) {
	t.Helper()
	if err := store.PutCandidate(candidate); err != nil {
		t.Fatal(err)
	}
	if err := store.PutMemory(memory); err != nil {
		t.Fatal(err)
	}
}

func syncActionsByPath(result SkillSyncResult) map[string]SkillSyncAction {
	actions := make(map[string]SkillSyncAction, len(result.Skills))
	for _, action := range result.Skills {
		actions[action.Path] = action
	}
	return actions
}

func syncActionSignatures(result SkillSyncResult) string {
	var signatures []string
	for _, action := range result.Skills {
		signatures = append(signatures, action.Path+"\x00"+action.Action+"\x00"+action.ReplacementPath)
	}
	return strings.Join(signatures, "\n")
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
