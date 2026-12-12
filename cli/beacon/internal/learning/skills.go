package learning

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

type SkillInstallResult struct {
	Path    string `json:"path"`
	Slug    string `json:"slug"`
	Written bool   `json:"written"`
	Content string `json:"content,omitempty"`
}

func CandidateMemoryForSkill(store *Store, candidateID string) (asymptoteobserve.LearningCandidateV1, asymptoteobserve.LearningMemoryV1, error) {
	candidate, ok, err := store.GetCandidate(candidateID)
	if err != nil {
		return asymptoteobserve.LearningCandidateV1{}, asymptoteobserve.LearningMemoryV1{}, err
	}
	if !ok {
		return asymptoteobserve.LearningCandidateV1{}, asymptoteobserve.LearningMemoryV1{}, fmt.Errorf("candidate not found: %s", candidateID)
	}
	if candidate.State != asymptoteobserve.LearningCandidateStateApproved || candidate.MemoryID == "" {
		return asymptoteobserve.LearningCandidateV1{}, asymptoteobserve.LearningMemoryV1{}, fmt.Errorf("candidate %s is not approved", candidateID)
	}
	memory, ok, err := store.GetMemory(candidate.MemoryID)
	if err != nil {
		return asymptoteobserve.LearningCandidateV1{}, asymptoteobserve.LearningMemoryV1{}, err
	}
	// The candidate names the version it was approved as; a later edit is the same memory, so
	// the skill is rendered from its latest version.
	if ok {
		memory, ok, err = latestVersion(store, memory)
		if err != nil {
			return asymptoteobserve.LearningCandidateV1{}, asymptoteobserve.LearningMemoryV1{}, err
		}
	}
	if !ok || memory.SupersededBy != "" || memory.RetiredAt != "" {
		return asymptoteobserve.LearningCandidateV1{}, asymptoteobserve.LearningMemoryV1{}, fmt.Errorf("approved memory not found: %s", candidate.MemoryID)
	}
	// A version approved from another candidate (candidates approve --updates) is rendered with
	// that candidate, which is the provenance the skill records.
	if memory.CandidateID != "" && memory.CandidateID != candidate.ID {
		latest, found, err := store.GetCandidate(memory.CandidateID)
		if err != nil {
			return asymptoteobserve.LearningCandidateV1{}, asymptoteobserve.LearningMemoryV1{}, err
		}
		if !found {
			latest = asymptoteobserve.LearningCandidateV1{ID: memory.CandidateID, State: asymptoteobserve.LearningCandidateStateApproved, MemoryID: memory.ID, Project: memory.Project}
		}
		candidate = latest
	}
	return candidate, memory, nil
}

// RenderSkill renders an approved memory as a SKILL.md. The renderer lives in
// pkg/asymptoteobserve so Beacon Cloud MCP produces the same file. A body stored with Windows
// line endings is rendered with newlines.
func RenderSkill(candidate asymptoteobserve.LearningCandidateV1, memory asymptoteobserve.LearningMemoryV1) string {
	return normalizeLineEndings(asymptoteobserve.RenderLearningSkill(candidate, memory))
}

// SkillInstallOptions controls InstallSkillWithOptions.
type SkillInstallOptions struct {
	// Force overwrites an existing generated skill.
	Force bool
	// Confirm, when set, is called with the file about to be written and its content, after
	// every check has passed and before anything is written; an error stops the install.
	Confirm func(path, content string) error
}

func InstallSkill(projectPath string, candidate asymptoteobserve.LearningCandidateV1, memory asymptoteobserve.LearningMemoryV1, force bool) (SkillInstallResult, error) {
	return InstallSkillWithOptions(projectPath, candidate, memory, SkillInstallOptions{Force: force})
}

// InstallSkillWithOptions writes the memory's SKILL.md under projectPath. The project's own
// files decide where .agents/skills leads, and a repository is untrusted content: it can commit
// .agents or .agents/skills as a link to anywhere. So the write is confined to projectPath
// (os.Root refuses a link that leads out of it), and a link on the skill's own path (the
// .agents, skills and skill directories, or SKILL.md) is refused outright.
func InstallSkillWithOptions(projectPath string, candidate asymptoteobserve.LearningCandidateV1, memory asymptoteobserve.LearningMemoryV1, opts SkillInstallOptions) (SkillInstallResult, error) {
	if strings.TrimSpace(projectPath) == "" {
		projectPath = asymptoteobserve.FirstNonEmpty(memory.Project.Path, candidate.Project.Path)
	}
	if strings.TrimSpace(projectPath) == "" {
		return SkillInstallResult{}, fmt.Errorf("project path is required to install a skill")
	}
	content := RenderSkill(candidate, memory)
	if err := CheckSkillContent(content); err != nil {
		return SkillInstallResult{}, err
	}
	slug := SkillSlug(memory)
	rel := filepath.FromSlash(asymptoteobserve.LearningSkillPath(slug))
	path := filepath.Join(projectPath, rel)
	// A project directory that does not exist yet is created, as it always was, but only once
	// the install is confirmed.
	exists := false
	if info, err := os.Stat(projectPath); err == nil {
		if !info.IsDir() {
			return SkillInstallResult{}, fmt.Errorf("project path is not a directory: %s", projectPath)
		}
		root, err := os.OpenRoot(projectPath)
		if err != nil {
			return SkillInstallResult{}, err
		}
		exists, err = checkSkillPathHasNoLinks(root, projectPath, rel)
		root.Close()
		if err != nil {
			return SkillInstallResult{}, err
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return SkillInstallResult{}, err
	}
	if exists && !opts.Force {
		return SkillInstallResult{}, fmt.Errorf("skill already exists: %s (use --force to overwrite)", path)
	}
	if opts.Confirm != nil {
		if err := opts.Confirm(path, content); err != nil {
			return SkillInstallResult{}, err
		}
	}
	if err := os.MkdirAll(projectPath, 0755); err != nil {
		return SkillInstallResult{}, err
	}
	root, err := os.OpenRoot(projectPath)
	if err != nil {
		return SkillInstallResult{}, err
	}
	defer root.Close()
	if err := root.MkdirAll(filepath.Dir(rel), 0755); err != nil {
		return SkillInstallResult{}, err
	}
	// Checked again now that the directories exist, in case one appeared as a link meanwhile.
	if _, err := checkSkillPathHasNoLinks(root, projectPath, rel); err != nil {
		return SkillInstallResult{}, err
	}
	file, err := root.OpenFile(rel, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0644)
	if err != nil {
		return SkillInstallResult{}, err
	}
	if _, err := file.WriteString(content); err != nil {
		file.Close()
		return SkillInstallResult{}, err
	}
	if err := file.Close(); err != nil {
		return SkillInstallResult{}, err
	}
	return SkillInstallResult{Path: path, Slug: slug, Written: true}, nil
}

// checkSkillPathHasNoLinks refuses a symbolic link (or, for SKILL.md, anything but a regular
// file) at any component of rel under root, and reports whether SKILL.md exists.
func checkSkillPathHasNoLinks(root *os.Root, projectPath, rel string) (bool, error) {
	parts := strings.Split(rel, string(filepath.Separator))
	for i := range parts {
		sub := filepath.Join(parts[:i+1]...)
		info, err := root.Lstat(sub)
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		if info.Mode()&fs.ModeSymlink != 0 {
			return false, fmt.Errorf("refusing to install a skill through the link %s: Beacon writes skills only into the project's own .agents/skills directory", filepath.Join(projectPath, sub))
		}
		last := i == len(parts)-1
		if last && !info.Mode().IsRegular() {
			return false, fmt.Errorf("refusing to install a skill over %s, which is not a regular file", filepath.Join(projectPath, sub))
		}
		if !last && !info.IsDir() {
			return false, fmt.Errorf("refusing to install a skill under %s, which is not a directory", filepath.Join(projectPath, sub))
		}
	}
	return true, nil
}

// IsUserWideDir reports whether dir is the home directory or one of its ancestors (such as
// the filesystem root). A skill installed there is read by every project under it, not by
// one repository. A memory's project comes from where its trace's session ran, so a session
// started in the home directory yields one.
func IsUserWideDir(dir, home string) bool {
	if strings.TrimSpace(dir) == "" || strings.TrimSpace(home) == "" {
		return false
	}
	dir, home = comparablePath(dir), comparablePath(home)
	if dir == home {
		return true
	}
	rel, err := filepath.Rel(dir, home)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}

func comparablePath(path string) string {
	if abs, err := filepath.Abs(path); err == nil {
		path = abs
	}
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		path = resolved
	}
	return filepath.Clean(path)
}

func SkillSlug(memory asymptoteobserve.LearningMemoryV1) string {
	return asymptoteobserve.LearningSkillSlug(memory)
}

// Statuses ListInstalledSkills reports for a generated skill.
const (
	// SkillStatusCurrent: re-rendering the memory gives the installed file.
	SkillStatusCurrent = "current"
	// SkillStatusStale: the memory exists but the installed file differs from a fresh render,
	// or sits in a directory other than the one skills install writes it to.
	SkillStatusStale = "stale"
	// SkillStatusSuperseded: the memory was superseded by another approved memory.
	SkillStatusSuperseded = "superseded"
	// SkillStatusRetired: the memory was retired with no replacement, so the skill should be
	// removed.
	SkillStatusRetired = "retired"
	// SkillStatusMissing: the memory is not in this machine's store, such as a skill a
	// teammate installed.
	SkillStatusMissing = "missing"
)

// InstalledSkill is a Beacon-generated Agent Skill found in a project, and how it compares
// with the memory it came from.
type InstalledSkill struct {
	Path        string `json:"path"`
	Slug        string `json:"slug"`
	MemoryID    string `json:"memory_id"`
	CandidateID string `json:"candidate_id,omitempty"`
	Status      string `json:"status"`
	// SupersededBy is the ID of the approved memory that replaced a superseded one.
	SupersededBy string `json:"superseded_by,omitempty"`
	// LatestMemoryID is set for a skill installed from an earlier version of a memory that has
	// since been edited: the version in effect now. Such a skill is stale.
	LatestMemoryID string `json:"latest_memory_id,omitempty"`
	// RetiredReason is the reason a retired memory was taken out of use, when one was recorded.
	RetiredReason string `json:"retired_reason,omitempty"`
	// ExpectedSlug is set when the skill's directory is not the one skills install writes
	// the memory to, such as a renamed directory or a slug rule that changed. Such a skill
	// is stale: reinstalling writes a new directory and leaves this one in place.
	ExpectedSlug string `json:"expected_slug,omitempty"`
	// ReplacementCandidateID and ReplacementSlug name, for a superseded skill, the memory in
	// effect now: the end of its chain of replacements. skills install takes the candidate and
	// writes to .agents/skills/<ReplacementSlug>. Both are empty when that memory is not in the
	// store.
	ReplacementCandidateID string `json:"replacement_candidate_id,omitempty"`
	ReplacementSlug        string `json:"replacement_slug,omitempty"`
}

// ListInstalledSkills finds the Beacon-generated skills in projectPath's .agents/skills and
// reports each one's status against store. A skill is Beacon's when its front matter carries
// metadata.beacon_memory_id; other skills are skipped. It only reads: it never writes or
// deletes a file, and a missing store is read as empty.
func ListInstalledSkills(store *Store, projectPath string) ([]InstalledSkill, error) {
	if strings.TrimSpace(projectPath) == "" {
		return nil, fmt.Errorf("project path is required to list skills")
	}
	// The directory LearningSkillPath installs into. It is read rather than globbed, so a
	// project path holding glob characters such as [ still matches literally.
	skillsDir := filepath.Join(projectPath, ".agents", "skills")
	entries, err := os.ReadDir(skillsDir)
	if errors.Is(err, fs.ErrNotExist) {
		return []InstalledSkill{}, nil
	}
	if err != nil {
		return nil, err
	}
	out := []InstalledSkill{}
	for _, entry := range entries {
		if info, err := os.Stat(filepath.Join(skillsDir, entry.Name())); err != nil || !info.IsDir() {
			continue
		}
		skillPath := filepath.Join(skillsDir, entry.Name(), "SKILL.md")
		data, err := os.ReadFile(skillPath)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		memoryID, candidateID := skillProvenance(data)
		if memoryID == "" {
			continue
		}
		skill := InstalledSkill{
			Path:        skillPath,
			Slug:        entry.Name(),
			MemoryID:    memoryID,
			CandidateID: candidateID,
		}
		memory, ok, err := store.GetMemory(memoryID)
		if err != nil {
			return nil, err
		}
		// A skill installed from an earlier version of a memory compares with its latest
		// version: an edit makes the skill stale, not superseded, and a retired latest version
		// retires it.
		if ok && memory.SupersededBy != "" {
			latest, found, err := latestVersion(store, memory)
			if err != nil {
				return nil, err
			}
			if found && latest.ID != memory.ID {
				skill.LatestMemoryID = latest.ID
				memory = latest
				// The latest version may come from another candidate (approve --updates);
				// that is the one to reinstall from.
				candidateID = asymptoteobserve.FirstNonEmpty(memory.CandidateID, candidateID)
			}
		}
		switch {
		case !ok:
			skill.Status = SkillStatusMissing
		case memory.SupersededBy != "":
			skill.Status = SkillStatusSuperseded
			skill.SupersededBy = memory.SupersededBy
			replacement, found, err := memoryInEffect(store, memory)
			if err != nil {
				return nil, err
			}
			if found && replacement.CandidateID != "" {
				skill.ReplacementCandidateID = replacement.CandidateID
				skill.ReplacementSlug = SkillSlug(replacement)
			}
		case memory.RetiredAt != "":
			skill.Status = SkillStatusRetired
			skill.RetiredReason = memory.RetiredReason
		default:
			skill.CandidateID = asymptoteobserve.FirstNonEmpty(candidateID, memory.CandidateID)
			// The renderer reads only the candidate's ID, so a candidate missing from the
			// store still renders the same file.
			candidate, found, err := store.GetCandidate(skill.CandidateID)
			if err != nil {
				return nil, err
			}
			if !found {
				candidate = asymptoteobserve.LearningCandidateV1{ID: skill.CandidateID}
			}
			if slug := SkillSlug(memory); slug != entry.Name() {
				skill.ExpectedSlug = slug
			}
			// A checkout can turn the LF file the renderer writes into CRLF (Git for
			// Windows' core.autocrlf), which is not a change to the skill.
			normalized := bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))
			skill.Status = SkillStatusStale
			if skill.ExpectedSlug == "" && skill.LatestMemoryID == "" && bytes.Equal(normalized, []byte(RenderSkill(candidate, memory))) {
				skill.Status = SkillStatusCurrent
			}
		}
		out = append(out, skill)
	}
	return out, nil
}

// memoryInEffect follows memory's replacements to the one not itself superseded. found is false
// when a memory in the chain is not in the store, the chain loops, or it ends at a retired
// memory, which skills install refuses.
func memoryInEffect(store *Store, memory asymptoteobserve.LearningMemoryV1) (asymptoteobserve.LearningMemoryV1, bool, error) {
	seen := map[string]bool{memory.ID: true}
	for memory.SupersededBy != "" {
		next, ok, err := store.GetMemory(memory.SupersededBy)
		if err != nil || !ok || seen[next.ID] {
			return asymptoteobserve.LearningMemoryV1{}, false, err
		}
		seen[next.ID] = true
		memory = next
	}
	if memory.RetiredAt != "" {
		return asymptoteobserve.LearningMemoryV1{}, false, nil
	}
	return memory, true, nil
}

// latestVersion follows memory's edits to the latest version of its lineage. It stops at a
// replacement from another lineage, which is a supersession rather than an edit, so the result
// may still be superseded. found is false when a version in the chain is not in the store or the
// chain loops.
func latestVersion(store *Store, memory asymptoteobserve.LearningMemoryV1) (asymptoteobserve.LearningMemoryV1, bool, error) {
	return latestInLineage(store.GetMemory, memory)
}

// latestInLineage follows memory's SupersededBy links while they stay in its lineage and returns
// the last version reached: the latest version, unless a later one was superseded by a memory of
// another lineage, which is a different lesson. It reports false when a link names a memory that
// is missing or loops back.
func latestInLineage(get func(string) (asymptoteobserve.LearningMemoryV1, bool, error), memory asymptoteobserve.LearningMemoryV1) (asymptoteobserve.LearningMemoryV1, bool, error) {
	lineageID, _ := asymptoteobserve.LearningMemoryLineage(memory)
	seen := map[string]bool{memory.ID: true}
	for memory.SupersededBy != "" {
		next, ok, err := get(memory.SupersededBy)
		if err != nil || !ok || seen[next.ID] {
			return asymptoteobserve.LearningMemoryV1{}, false, err
		}
		if nextLineage, _ := asymptoteobserve.LearningMemoryLineage(next); nextLineage != lineageID {
			break
		}
		seen[next.ID] = true
		memory = next
	}
	return memory, true, nil
}

// skillProvenance reads metadata.beacon_memory_id and metadata.beacon_candidate_id from a
// SKILL.md front matter. Both are empty when the file has no front matter, or front matter
// that does not parse.
func skillProvenance(data []byte) (memoryID, candidateID string) {
	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	if !strings.HasPrefix(text, "---\n") {
		return "", ""
	}
	frontMatter, _, ok := strings.Cut(strings.TrimPrefix(text, "---\n"), "\n---")
	if !ok {
		return "", ""
	}
	var parsed struct {
		Metadata map[string]interface{} `yaml:"metadata"`
	}
	if err := yaml.Unmarshal([]byte(frontMatter), &parsed); err != nil {
		return "", ""
	}
	metadata := func(key string) string {
		value, _ := parsed.Metadata[key].(string)
		return strings.TrimSpace(value)
	}
	return metadata("beacon_memory_id"), metadata("beacon_candidate_id")
}
