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

type SkillSyncOptions struct {
	DryRun bool
	Keep   bool
}

// SkillSyncResult reports every Beacon-generated skill considered by SyncSkills.
// Errors are collected per skill so callers can report work completed before a later
// filesystem error.
type SkillSyncResult struct {
	ProjectPath string            `json:"project_path"`
	DryRun      bool              `json:"dry_run"`
	Keep        bool              `json:"keep"`
	Skills      []SkillSyncAction `json:"skills"`
}

type SkillSyncAction struct {
	Path                string `json:"path"`
	MemoryID            string `json:"memory_id"`
	Status              string `json:"status"`
	Action              string `json:"action"`
	ReplacementMemoryID string `json:"replacement_memory_id,omitempty"`
	ReplacementPath     string `json:"replacement_path,omitempty"`
	Removed             bool   `json:"removed,omitempty"`
	DirectoryKept       bool   `json:"directory_kept,omitempty"`
	SymlinkKept         bool   `json:"symlink_kept,omitempty"`
	Error               string `json:"error,omitempty"`
	// WriteValidated records that a rewrite/install half passed every safety check. In a
	// real sync the write also completed; in a dry run it is used only to decide whether
	// the plan contains work. It is internal command state, not part of the JSON contract.
	WriteValidated bool `json:"-"`
}

const (
	SkillSyncActionCurrent            = "current"
	SkillSyncActionMissing            = "missing"
	SkillSyncActionRewrite            = "rewrite"
	SkillSyncActionInstallExpected    = "install_expected_slug"
	SkillSyncActionReplace            = "replace"
	SkillSyncActionRemoveOld          = "remove_old"
	SkillSyncActionRemoveRetired      = "remove_retired"
	SkillSyncActionKeep               = "keep"
	SkillSyncActionReplacementMissing = "replacement_missing"
	SkillSyncActionError              = "error"
)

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

var errSkillPathLink = errors.New("skill path contains a symbolic link")

type skillPathLinkError struct {
	action string
	path   string
}

func (e skillPathLinkError) Error() string {
	if e.action == "remove" {
		return fmt.Sprintf("refusing to remove a skill through the link %s: Beacon removes skills only from the project's own .agents/skills directory", e.path)
	}
	return fmt.Sprintf("refusing to install a skill through the link %s: Beacon writes skills only into the project's own .agents/skills directory", e.path)
}

func (e skillPathLinkError) Is(target error) bool {
	return target == errSkillPathLink
}

// checkSkillPathHasNoLinks refuses a symbolic link (or, for SKILL.md, anything but a regular
// file) at any component of rel under root, and reports whether SKILL.md exists.
func checkSkillPathHasNoLinks(root *os.Root, projectPath, rel string) (bool, error) {
	return checkSkillPathHasNoLinksFor(root, projectPath, rel, "install")
}

func checkSkillPathHasNoLinksFor(root *os.Root, projectPath, rel, action string) (bool, error) {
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
			return false, skillPathLinkError{action: action, path: filepath.Join(projectPath, sub)}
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

// SyncSkills brings Beacon-generated skills in projectPath up to date with store. It
// never writes or removes a SKILL.md without rechecking Beacon provenance. Errors are
// collected on their action and returned after every installed skill has been considered.
func SyncSkills(store *Store, projectPath string, opts SkillSyncOptions) (SkillSyncResult, error) {
	result := SkillSyncResult{ProjectPath: projectPath, DryRun: opts.DryRun, Keep: opts.Keep, Skills: []SkillSyncAction{}}
	installed, err := ListInstalledSkills(store, projectPath)
	if err != nil {
		return result, err
	}

	current := make(map[string]bool)
	for _, skill := range installed {
		if skill.Status == SkillStatusCurrent {
			current[skill.MemoryID] = true
		}
	}
	installedReplacement := make(map[string]string)
	writtenPaths := make(map[string]string)
	var errs []error
	for _, skill := range installed {
		action := SkillSyncAction{Path: skill.Path, MemoryID: skill.MemoryID, Status: skill.Status}
		if owner, ok := writtenPaths[filepath.Clean(skill.Path)]; ok {
			action.MemoryID = owner
			action.Status = SkillStatusCurrent
			action.Action = SkillSyncActionCurrent
			result.Skills = append(result.Skills, action)
			continue
		}
		switch skill.Status {
		case SkillStatusCurrent:
			action.Action = SkillSyncActionCurrent
		case SkillStatusMissing:
			action.Action = SkillSyncActionMissing
		case SkillStatusRetired:
			if opts.Keep {
				action.Action = SkillSyncActionKeep
				break
			}
			action.Action = SkillSyncActionRemoveRetired
			removed, kept, symlinkKept, removeErr := removeOwnedSkill(projectPath, skill.Path, skill.MemoryID, opts.DryRun)
			action.Removed, action.DirectoryKept, action.SymlinkKept = removed, kept, symlinkKept
			if removeErr != nil {
				setSkillSyncError(&action, removeErr, &errs)
			}
		case SkillStatusStale:
			candidate, memory, lookupErr := memoryForInstalledSkill(store, skill)
			if lookupErr != nil {
				setSkillSyncError(&action, lookupErr, &errs)
				break
			}
			if skill.ExpectedSlug == "" {
				action.Action = SkillSyncActionRewrite
				action.ReplacementMemoryID = memory.ID
				content := RenderSkill(candidate, memory)
				if contentErr := CheckSkillContent(content); contentErr != nil {
					setSkillSyncError(&action, contentErr, &errs)
					break
				}
				if writeErr := writeOwnedSkill(projectPath, skill.Path, skill.MemoryID, content, opts.DryRun); writeErr != nil {
					setSkillSyncError(&action, writeErr, &errs)
					break
				}
				action.WriteValidated = true
				writtenPaths[filepath.Clean(skill.Path)] = memory.ID
				break
			}
			action.Action = SkillSyncActionInstallExpected
			action.ReplacementMemoryID = memory.ID
			action.ReplacementPath = filepath.Join(projectPath, filepath.FromSlash(asymptoteobserve.LearningSkillPath(skill.ExpectedSlug)))
			if opts.Keep {
				action.Action = SkillSyncActionKeep
				break
			}
			if writeErr := installOwnedSkill(store, projectPath, action.ReplacementPath, memory.ID, skill.MemoryID, RenderSkill(candidate, memory), opts.DryRun); writeErr != nil {
				setSkillSyncError(&action, writeErr, &errs)
				break
			}
			action.WriteValidated = true
			writtenPaths[filepath.Clean(action.ReplacementPath)] = memory.ID
			sameFile, sameFileErr := sameSkillFile(projectPath, action.ReplacementPath, skill.Path)
			if sameFileErr != nil {
				setSkillSyncError(&action, sameFileErr, &errs)
				break
			}
			// A case-only (or normalization-only) spelling change can name the same file on
			// case-insensitive filesystems. Keep the existing directory spelling: removing
			// the old spelling would remove the skill just written.
			if sameFile {
				break
			}
			removed, kept, symlinkKept, removeErr := removeOwnedSkill(projectPath, skill.Path, skill.MemoryID, opts.DryRun)
			action.Removed, action.DirectoryKept, action.SymlinkKept = removed, kept, symlinkKept
			if removeErr != nil {
				setSkillSyncError(&action, removeErr, &errs)
			}
		case SkillStatusSuperseded:
			if skill.ReplacementCandidateID == "" {
				action.Action = SkillSyncActionReplacementMissing
				break
			}
			candidate, memory, lookupErr := CandidateMemoryForSkill(store, skill.ReplacementCandidateID)
			if lookupErr != nil {
				setSkillSyncError(&action, lookupErr, &errs)
				break
			}
			action.ReplacementMemoryID = memory.ID
			action.ReplacementPath = filepath.Join(projectPath, filepath.FromSlash(asymptoteobserve.LearningSkillPath(SkillSlug(memory))))
			if opts.Keep {
				action.Action = SkillSyncActionKeep
				break
			}
			_, alreadyHandled := installedReplacement[memory.ID]
			alreadyCurrent := current[memory.ID]
			if alreadyCurrent || alreadyHandled {
				action.Action = SkillSyncActionRemoveOld
			} else {
				action.Action = SkillSyncActionReplace
				if writeErr := installOwnedSkill(store, projectPath, action.ReplacementPath, memory.ID, skill.MemoryID, RenderSkill(candidate, memory), opts.DryRun); writeErr != nil {
					setSkillSyncError(&action, writeErr, &errs)
					break
				}
				action.WriteValidated = true
				installedReplacement[memory.ID] = action.ReplacementPath
				writtenPaths[filepath.Clean(action.ReplacementPath)] = memory.ID
			}
			// When the replacement has the same slug, installing it replaced the old file;
			// removing the old path would remove the replacement too.
			sameFile, sameFileErr := sameSkillFile(projectPath, action.ReplacementPath, skill.Path)
			if sameFileErr != nil {
				setSkillSyncError(&action, sameFileErr, &errs)
				break
			}
			if filepath.Clean(action.ReplacementPath) == filepath.Clean(skill.Path) || sameFile {
				break
			}
			removed, kept, symlinkKept, removeErr := removeOwnedSkill(projectPath, skill.Path, skill.MemoryID, opts.DryRun)
			action.Removed, action.DirectoryKept, action.SymlinkKept = removed, kept, symlinkKept
			if removeErr != nil {
				setSkillSyncError(&action, removeErr, &errs)
			}
		default:
			setSkillSyncError(&action, fmt.Errorf("unknown skill status %q", skill.Status), &errs)
		}
		result.Skills = append(result.Skills, action)
	}
	return result, errors.Join(errs...)
}

func memoryForInstalledSkill(store *Store, skill InstalledSkill) (asymptoteobserve.LearningCandidateV1, asymptoteobserve.LearningMemoryV1, error) {
	memoryID := asymptoteobserve.FirstNonEmpty(skill.LatestMemoryID, skill.MemoryID)
	memory, ok, err := store.GetMemory(memoryID)
	if err != nil || !ok {
		return asymptoteobserve.LearningCandidateV1{}, asymptoteobserve.LearningMemoryV1{}, firstError(err, fmt.Errorf("memory not found: %s", memoryID))
	}
	candidate, ok, err := store.GetCandidate(asymptoteobserve.FirstNonEmpty(skill.CandidateID, memory.CandidateID))
	if err != nil {
		return asymptoteobserve.LearningCandidateV1{}, asymptoteobserve.LearningMemoryV1{}, err
	}
	if !ok {
		candidate = asymptoteobserve.LearningCandidateV1{ID: asymptoteobserve.FirstNonEmpty(skill.CandidateID, memory.CandidateID)}
	}
	return candidate, memory, nil
}

func firstError(err error, fallback error) error {
	if err != nil {
		return err
	}
	return fallback
}

func setSkillSyncError(action *SkillSyncAction, err error, errs *[]error) {
	if action.Action == "" {
		action.Action = SkillSyncActionError
	}
	action.Error = err.Error()
	*errs = append(*errs, fmt.Errorf("sync %s: %w", action.Path, err))
}

func writeOwnedSkill(projectPath, path, memoryID, content string, dryRun bool) error {
	if err := CheckSkillContent(content); err != nil {
		return err
	}
	root, rel, err := openSkillRoot(projectPath, path)
	if err != nil {
		return err
	}
	defer root.Close()
	if _, err := checkSkillPathHasNoLinks(root, projectPath, rel); err != nil {
		return err
	}
	data, err := root.ReadFile(rel)
	if err != nil {
		return err
	}
	owner, _ := skillProvenance(data)
	if owner == "" || owner != memoryID {
		return fmt.Errorf("refusing to overwrite skill without matching Beacon provenance: %s", path)
	}
	if dryRun {
		return nil
	}
	return root.WriteFile(rel, []byte(content), 0644)
}

func sameSkillFile(projectPath, firstPath, secondPath string) (bool, error) {
	firstRoot, firstRel, err := openSkillRoot(projectPath, firstPath)
	if err != nil {
		return false, err
	}
	defer firstRoot.Close()
	secondRoot, secondRel, err := openSkillRoot(projectPath, secondPath)
	if err != nil {
		return false, err
	}
	defer secondRoot.Close()
	for _, check := range []struct {
		root   *os.Root
		rel    string
		action string
	}{
		{root: firstRoot, rel: firstRel, action: "install"},
		{root: secondRoot, rel: secondRel, action: "remove"},
	} {
		exists, checkErr := checkSkillPathHasNoLinksFor(check.root, projectPath, check.rel, check.action)
		if errors.Is(checkErr, errSkillPathLink) {
			// Identity is irrelevant when the later write/removal must refuse a link.
			return false, nil
		}
		if checkErr != nil || !exists {
			return false, checkErr
		}
	}
	firstInfo, err := firstRoot.Lstat(firstRel)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	secondInfo, err := secondRoot.Lstat(secondRel)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return os.SameFile(firstInfo, secondInfo), nil
}

// sameSkillFileFollowingLinks compares paths as the read-only skill listing sees them. Listing
// intentionally follows links, unlike the write and removal paths guarded by sameSkillFile.
func sameSkillFileFollowingLinks(projectPath, firstPath, secondPath string) (bool, error) {
	firstRoot, firstRel, err := openSkillRoot(projectPath, firstPath)
	if err != nil {
		return false, err
	}
	defer firstRoot.Close()
	secondRoot, secondRel, err := openSkillRoot(projectPath, secondPath)
	if err != nil {
		return false, err
	}
	defer secondRoot.Close()
	firstInfo, err := firstRoot.Stat(firstRel)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	secondInfo, err := secondRoot.Stat(secondRel)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return os.SameFile(firstInfo, secondInfo), nil
}

func installOwnedSkill(store *Store, projectPath, path, memoryID, replacingMemoryID, content string, dryRun bool) error {
	if err := CheckSkillContent(content); err != nil {
		return err
	}
	root, rel, err := openSkillRoot(projectPath, path)
	if err != nil {
		return err
	}
	defer root.Close()
	exists, err := checkSkillPathHasNoLinks(root, projectPath, rel)
	if err != nil {
		return err
	}
	if data, err := root.ReadFile(rel); err == nil {
		owner, _ := skillProvenance(data)
		allowed := owner != "" && (owner == memoryID || owner == replacingMemoryID)
		if !allowed && owner != "" {
			ownerMemory, ok, lookupErr := store.GetMemory(owner)
			if lookupErr != nil {
				return lookupErr
			}
			if ok {
				inEffect, found, effectErr := memoryInEffect(store, ownerMemory)
				if effectErr != nil {
					return effectErr
				}
				allowed = found && inEffect.ID == memoryID
			}
		}
		if !allowed {
			return fmt.Errorf("refusing to overwrite skill without matching Beacon provenance: %s", path)
		}
	} else if exists || !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if dryRun {
		return nil
	}
	if err := root.MkdirAll(filepath.Dir(rel), 0755); err != nil {
		return err
	}
	if _, err := checkSkillPathHasNoLinks(root, projectPath, rel); err != nil {
		return err
	}
	return root.WriteFile(rel, []byte(content), 0644)
}

func removeOwnedSkill(projectPath, path, memoryID string, dryRun bool) (removed, directoryKept, symlinkKept bool, err error) {
	root, rel, err := openSkillRoot(projectPath, path)
	if err != nil {
		return false, false, false, err
	}
	defer root.Close()
	if _, err := checkSkillPathHasNoLinksFor(root, projectPath, rel, "remove"); err != nil {
		return false, false, errors.Is(err, errSkillPathLink), err
	}
	data, err := root.ReadFile(rel)
	if err != nil {
		return false, false, false, err
	}
	owner, _ := skillProvenance(data)
	if owner == "" || owner != memoryID {
		return false, false, false, fmt.Errorf("refusing to remove skill without matching Beacon provenance: %s", path)
	}
	if dryRun {
		return false, false, false, nil
	}
	if err := root.Remove(rel); err != nil {
		return false, false, false, err
	}
	dirRel := filepath.Dir(rel)
	dir, err := root.Open(dirRel)
	if err != nil {
		return true, false, false, err
	}
	entries, err := dir.ReadDir(-1)
	closeErr := dir.Close()
	if err != nil {
		return true, false, false, err
	}
	if closeErr != nil {
		return true, false, false, closeErr
	}
	if len(entries) != 0 {
		return true, true, false, nil
	}
	if err := root.Remove(dirRel); err != nil {
		return true, false, false, err
	}
	return true, false, false, nil
}

func openSkillRoot(projectPath, path string) (*os.Root, string, error) {
	if strings.TrimSpace(projectPath) == "" {
		return nil, "", errors.New("project path is required to sync skills")
	}
	rel, err := filepath.Rel(projectPath, path)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return nil, "", fmt.Errorf("skill path is outside project: %s", path)
	}
	root, err := os.OpenRoot(projectPath)
	if err != nil {
		return nil, "", err
	}
	return root, rel, nil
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
	// is stale: syncing writes the expected directory and removes this generated file.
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
	// project path holding glob characters such as [ still matches literally. Listing keeps
	// the read-only behavior from before sync: links may be read, while every write and remove
	// below is independently link-safe.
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
				expectedPath := filepath.Join(skillsDir, slug, "SKILL.md")
				sameFile, err := sameSkillFileFollowingLinks(projectPath, expectedPath, skillPath)
				// Alias detection is best-effort: listing follows links and must still report
				// the skill when os.Root cannot stat an escaping link or another path error.
				if err == nil && sameFile {
					skill.ExpectedSlug = ""
				}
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
