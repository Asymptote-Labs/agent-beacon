package repolint

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

const root = "../../../.."

func read(t *testing.T, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, rel))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// jobBlock returns the lines of one job under `jobs:` in a workflow file.
func jobBlock(t *testing.T, workflow, job string) string {
	t.Helper()
	lines := strings.Split(workflow, "\n")
	start := -1
	for i, l := range lines {
		if l == "  "+job+":" {
			start = i
			break
		}
	}
	if start < 0 {
		t.Fatalf("job %q not found", job)
	}
	end := len(lines)
	for i := start + 1; i < len(lines); i++ {
		l := lines[i]
		if len(l) > 2 && l[:2] == "  " && l[2] != ' ' && l[2] != '#' {
			end = i
			break
		}
	}
	return strings.Join(lines[start:end], "\n")
}

// withoutComments drops YAML comment lines and trailing comments so prose about a rule is not
// mistaken for a breach of it.
func withoutComments(s string) string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "#") {
			continue
		}
		if i := strings.Index(l, " #"); i >= 0 {
			l = l[:i]
		}
		out = append(out, l)
	}
	return strings.Join(out, "\n")
}

// TestSigningWorkflowsPinActionsBySHA: the jobs that hold signing secrets, or the id-token npm's
// trusted publisher accepts, run third-party actions only at a full commit SHA, with the version in
// a trailing comment. A tag can be moved under them.
func TestSigningWorkflowsPinActionsBySHA(t *testing.T) {
	uses := regexp.MustCompile(`(?m)^\s*-?\s*uses:\s*(\S+)(.*)$`)
	sha := regexp.MustCompile(`^[^@]+@[0-9a-f]{40}$`)
	for _, wf := range []string{"release.yml", "release-extension.yml", "npm-publish-sdk.yml"} {
		for _, m := range uses.FindAllStringSubmatch(read(t, ".github/workflows/"+wf), -1) {
			ref := strings.Trim(m[1], `"'`)
			if strings.HasPrefix(ref, "./") {
				continue
			}
			if !sha.MatchString(ref) {
				t.Errorf("%s: %s is not pinned to a full commit SHA", wf, ref)
			} else if !strings.Contains(m[2], "#") {
				t.Errorf("%s: %s has no trailing version comment", wf, ref)
			}
		}
	}
}

// TestNoWorkflowRunsOnPullRequestTarget: pull_request_target runs untrusted PR code with the base
// repository's secrets.
func TestNoWorkflowRunsOnPullRequestTarget(t *testing.T) {
	files, err := filepath.Glob(filepath.Join(root, ".github/workflows/*.y*ml"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no workflows: %v", err)
	}
	for _, f := range files {
		b, _ := os.ReadFile(f)
		if strings.Contains(withoutComments(string(b)), "pull_request_target") {
			t.Errorf("%s triggers on pull_request_target", filepath.Base(f))
		}
	}
}

// TestBrowserJobsUseTheRunnerImage: the browser jobs rely on the Chrome, Edge and system libraries
// the pinned runner image ships, so a distribution mirror outage cannot fail them.
func TestBrowserJobsUseTheRunnerImage(t *testing.T) {
	ci := read(t, ".github/workflows/ci.yml")
	for _, job := range []string{"browser-extension", "browser-extension-policy", "lens-e2e"} {
		block := withoutComments(jobBlock(t, ci, job))
		if !strings.Contains(block, "runs-on: ubuntu-26.04") {
			t.Errorf("%s: must run on ubuntu-26.04, the image whose browsers it relies on", job)
		}
		for _, bad := range []string{"apt-get", "apt install", "install-deps", "--with-deps"} {
			if strings.Contains(block, bad) {
				t.Errorf("%s: %q installs from a distribution mirror", job, bad)
			}
		}
	}
}

// TestWindowsJobTestsAMeasuredList: the Windows job tests a measured list of cli/beacon packages
// (#318), never ./..., which includes packages known not to pass there. The other modules' steps
// may test ./....
func TestWindowsJobTestsAMeasuredList(t *testing.T) {
	block := withoutComments(jobBlock(t, read(t, ".github/workflows/ci.yml"), "windows-test"))
	steps := strings.Split(block, "\n      - ")
	found := false
	for _, step := range steps {
		if !strings.Contains(step, "working-directory: cli/beacon\n") {
			continue
		}
		found = true
		if regexp.MustCompile(`go test[^\n]*\./\.\.\.`).MatchString(step) {
			t.Errorf("windows-test runs go test ./... in cli/beacon; test the measured package list instead (#318):\n%s", step)
		}
	}
	if !found {
		t.Error("windows-test has no cli/beacon step; update this test")
	}
}

// joinContinued joins shell lines continued with a trailing backslash.
func joinContinued(s string) string {
	return regexp.MustCompile(`\\\n\s*`).ReplaceAllString(s, " ")
}

// TestReleaseWorkflowShape pins the release steps whose omission is silent: the changelog base tag,
// serial GoReleaser (its pre-hook writes one shared embedded path), and extension releases that
// never take GitHub's "Latest" label from the CLI.
func TestReleaseWorkflowShape(t *testing.T) {
	rel := joinContinued(withoutComments(read(t, ".github/workflows/release.yml")))
	if !strings.Contains(rel, "GORELEASER_PREVIOUS_TAG") {
		t.Error("release.yml must set GORELEASER_PREVIOUS_TAG to the previous v* tag")
	}
	for _, l := range strings.Split(rel, "\n") {
		if strings.Contains(l, "goreleaser release") && !strings.Contains(l, "--parallelism 1") {
			t.Errorf("release.yml: %q must pass --parallelism 1", strings.TrimSpace(l))
		}
	}
	ext := joinContinued(withoutComments(read(t, ".github/workflows/release-extension.yml")))
	n := 0
	for _, l := range strings.Split(ext, "\n") {
		if strings.Contains(l, "gh release create") {
			n++
			if !strings.Contains(l, "--latest=false") {
				t.Errorf("release-extension.yml: %q must pass --latest=false", strings.TrimSpace(l))
			}
		}
	}
	if n == 0 {
		t.Error("release-extension.yml: no gh release create found; update this test")
	}
}

// TestRootPackageJSONIsOnlyASkillsManifest: the root package.json exists so Pi and Prime Agent can
// load the skills; dependencies or scripts there would make every harness install them.
func TestRootPackageJSONIsOnlyASkillsManifest(t *testing.T) {
	var pkg map[string]json.RawMessage
	if err := json.Unmarshal([]byte(read(t, "package.json")), &pkg); err != nil {
		t.Fatal(err)
	}
	allowed := map[string]bool{"name": true, "private": true, "description": true, "license": true, "keywords": true, "pi": true}
	for k := range pkg {
		if !allowed[k] {
			t.Errorf("root package.json has %q; keep it a skills manifest (no dependencies or scripts)", k)
		}
	}
	var pi map[string]json.RawMessage
	if err := json.Unmarshal(pkg["pi"], &pi); err != nil {
		t.Fatal(err)
	}
	if len(pi) != 1 || pi["skills"] == nil {
		t.Errorf("root package.json pi must hold only skills, got %s", pkg["pi"])
	}
}

// TestVectorIsPinnedToOneVersion: the Linux packages, the macOS package and the Windows MSI ship the
// same Vector, checked against committed checksums. Vector 0.57 and 0.58 stop expanding the ${VAR}
// references the packs rely on; bump all three only with validate-vector-packs.sh passing.
func TestVectorIsPinnedToOneVersion(t *testing.T) {
	pins := map[string]string{}
	find := func(file, pattern string) {
		m := regexp.MustCompile(pattern).FindStringSubmatch(read(t, file))
		if m == nil {
			t.Fatalf("%s: no Vector version found by %s", file, pattern)
		}
		pins[file] = m[1]
	}
	find("packaging/linux/fetch-vector.sh", `VECTOR_VERSION="\$\{VECTOR_VERSION:-([0-9.]+)\}"`)
	find("packaging/windows/fetch-vector.ps1", `\[string\]\$Version = '([0-9.]+)'`)
	find(".github/workflows/release.yml", `VECTOR_VERSION: "([0-9.]+)"`)
	var versions []string
	for f, v := range pins {
		versions = append(versions, f+"="+v)
	}
	sort.Strings(versions)
	first := pins["packaging/linux/fetch-vector.sh"]
	for _, v := range pins {
		if v != first {
			t.Fatalf("Vector pins disagree: %v", versions)
		}
	}
	if _, err := os.Stat(filepath.Join(root, "packaging/vector/vector-"+first+"-SHA256SUMS")); err != nil {
		t.Errorf("no committed checksums for Vector %s: %v", first, err)
	}
}

// TestPublicDocsLeaveOutTheReaderModules: the self-hosted reader modules are documented only on
// docs.asymptotelabs.ai; docs/ (docs.beacon.sh) documents the base modules.
func TestPublicDocsLeaveOutTheReaderModules(t *testing.T) {
	err := filepath.WalkDir(filepath.Join(root, "docs"), func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !(strings.HasSuffix(p, ".mdx") || strings.HasSuffix(p, ".md")) {
			return err
		}
		b, _ := os.ReadFile(p)
		for _, name := range []string{"aws-s3-asymptote-reader", "gcs-asymptote-reader", "asymptote-s3-reader"} {
			if strings.Contains(string(b), name) {
				t.Errorf("%s names %s; the reader modules are documented only on docs.asymptotelabs.ai", p, name)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// instructionFiles are the files agents load as instructions for working in this repository.
var instructionFiles = []string{"AGENTS.md", "CLAUDE.md", "CONTRIBUTING.md", "RELEASING.md"}

func trackedFiles(t *testing.T) map[string]bool {
	t.Helper()
	out, err := exec.Command("git", "-C", root, "ls-files").Output()
	if err != nil {
		t.Skipf("git ls-files: %v", err)
	}
	files := map[string]bool{}
	for _, f := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		files[f] = true
		for d := filepath.Dir(f); d != "."; d = filepath.Dir(d) {
			files[d] = true
		}
	}
	return files
}

// ignored reports whether git ignores rel: a build output the instructions name, such as a
// staging directory a release step creates.
func ignored(rel string) bool {
	return exec.Command("git", "-C", root, "check-ignore", "-q", "--no-index", rel).Run() == nil
}

// TestInstructionFilesNameRealThings: every repository path and Go test an instruction file names
// in backticks exists, so the few instructions that remain cannot rot into pointers at nothing.
func TestInstructionFilesNameRealThings(t *testing.T) {
	files := trackedFiles(t)
	tops := map[string]bool{}
	for f := range files {
		tops[strings.SplitN(f, "/", 2)[0]] = true
	}
	out, err := exec.Command("git", "-C", root, "grep", "-h", "-o", "-E", `^func (Test[A-Za-z0-9_]+)`, "--", "*_test.go").Output()
	if err != nil {
		t.Fatalf("git grep: %v", err)
	}
	tests := map[string]bool{}
	for _, l := range strings.Split(string(out), "\n") {
		if f := strings.Fields(l); len(f) == 2 {
			tests[f[1]] = true
		}
	}
	paths := append([]string{}, instructionFiles...)
	skills, _ := filepath.Glob(filepath.Join(root, ".claude/skills/*/SKILL.md"))
	for _, s := range skills {
		rel, _ := filepath.Rel(root, s)
		paths = append(paths, rel)
	}
	tick := regexp.MustCompile("`([^`\n]+)`")
	testName := regexp.MustCompile(`\bTest[A-Z][A-Za-z0-9_]+\b`)
	pathLike := regexp.MustCompile(`^[A-Za-z0-9_.\-]+(/[A-Za-z0-9_.\-]+)+/?$`)
	for _, file := range paths {
		b, err := os.ReadFile(filepath.Join(root, file))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range tick.FindAllStringSubmatch(string(b), -1) {
			tok := m[1]
			for _, tn := range testName.FindAllString(tok, -1) {
				if !tests[tn] {
					t.Errorf("%s names %s, which no test file defines", file, tn)
				}
			}
			for _, word := range strings.Fields(tok) {
				word = strings.TrimSuffix(strings.TrimSuffix(word, ","), ")")
				if !pathLike.MatchString(word) || !tops[strings.SplitN(word, "/", 2)[0]] {
					continue
				}
				rel := strings.TrimSuffix(word, "/")
				// Paths relative to a nested instruction file's own directory.
				nested := filepath.ToSlash(filepath.Join(filepath.Dir(file), rel))
				if regexp.MustCompile(`\.[A-Z]\w*$`).MatchString(rel) {
					continue // a Go identifier such as pkg/asymptoteobserve.ToolCallIDKeys
				}
				if !files[rel] && !files[nested] && !ignored(rel) && !ignored(rel+"/") {
					t.Errorf("%s names %s, which is not in the repository", file, word)
				}
			}
		}
	}
}

// rootInstructionBudget is what the root instructions may cost every agent turn. A blinded ablation
// (3 replicates x 3 conditions x 2 tasks; harness in tools/agent-text-eval) found that 192 KB and 8 KB
// of prose scored no better than this file's few lines. Grow it only with an eval that shows the new
// text earns its place, and prefer a test or lint that enforces the rule instead.
const rootInstructionBudget = 1024

// TestRootInstructionsStayMinimal: CLAUDE.md only imports AGENTS.md, and AGENTS.md stays within the
// budget. Rules belong in tests and lints; judgment that cannot be checked needs eval evidence.
func TestRootInstructionsStayMinimal(t *testing.T) {
	if got := strings.TrimSpace(read(t, "CLAUDE.md")); got != "@AGENTS.md" {
		t.Errorf("CLAUDE.md must be exactly @AGENTS.md (one source for every harness), got %d bytes", len(got))
	}
	if n := len(read(t, "AGENTS.md")); n > rootInstructionBudget {
		t.Errorf("AGENTS.md is %d bytes, over the %d-byte budget: turn the rule into a test or lint, or show with tools/agent-text-eval that the text earns its context", n, rootInstructionBudget)
	}
	for _, p := range []string{".claude/skills", ".cursor/rules", ".cursorrules"} {
		if _, err := os.Stat(filepath.Join(root, p)); err == nil {
			t.Errorf("%s exists; agent skills and rules need the same eval evidence as root instructions", p)
		}
	}
}
