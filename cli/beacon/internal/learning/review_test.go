package learning

import (
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

func TestConservativeMemoryPath(t *testing.T) {
	root := t.TempDir()
	tests := []struct {
		token string
		want  string
	}{
		{"scripts/deploy.sh", "scripts/deploy.sh"},
		{"scripts/", "scripts/"},
		{"`docs/runbook.md`", "docs/runbook.md"},
		{"(scripts/deploy.sh).", "scripts/deploy.sh"},
		{"README.md", "README.md"},
		{"server.js", "server.js"},
		{"Node.js", ""},
		{"Next.js", ""},
		{"Vue.js", ""},
		{"D3.js", ""},
		{"Button.tsx", "Button.tsx"},
		{"components/Button.js", "components/Button.js"},
		{"./cmd/beacon/main.go", "cmd/beacon/main.go"},
		{filepath.Join(root, "internal", "config.go"), "internal/config.go"},
		{"https://example.com/docs/runbook.md", ""},
		{"github.com/acme/tool", ""},
		{"/tmp/out.log", ""},
		{"/etc/nginx/nginx.conf", ""},
		{"~/src/tool.go", ""},
		{"../secret.txt", ""},
		{"./...", ""},
		{"--config=deploy/config.yaml", ""},
		{"docs/*.md", ""},
		{"C:\\repo\\main.go", ""},
		{"v1.2.3", ""},
		{"package-name", ""},
		{"read/write", ""},
		{"and/or", ""},
		{"client/server", ""},
		{"TCP/IP", ""},
	}
	for _, tc := range tests {
		t.Run(tc.token, func(t *testing.T) {
			got, _ := conservativeMemoryPath(tc.token, root)
			if got != tc.want {
				t.Fatalf("conservativeMemoryPath(%q) = %q, want %q", tc.token, got, tc.want)
			}
		})
	}
}

func TestReviewMemoriesTreatsBareKnownFilenameAsStem(t *testing.T) {
	withREADME := initReviewGitProject(t)
	writeReviewFile(t, withREADME, "README.md")
	runReviewGit(t, withREADME, "add", "README.md")
	withREADMEProject, err := ResolveProject(withREADME)
	if err != nil {
		t.Fatal(err)
	}

	withoutREADME := initReviewGitProject(t)
	withoutREADMEProject, err := ResolveProject(withoutREADME)
	if err != nil {
		t.Fatal(err)
	}

	memories := []asymptoteobserve.LearningMemoryV1{
		{Project: withREADMEProject, Body: "Update the README when adding commands."},
		{Project: withoutREADMEProject, Body: "Update the README when adding commands."},
	}
	got := ReviewMemories(memories, asymptoteobserve.LearningProjectV1{})
	if got[0].Review != nil {
		t.Fatalf("review with README.md = %#v, want nil", got[0].Review)
	}
	if got[1].Review == nil || !reflect.DeepEqual(got[1].Review.MissingPaths, []string{"README"}) {
		t.Fatalf("review without README = %#v, want missing README", got[1].Review)
	}
}

func TestReviewMemoriesTreatsBareKnownFilenameAsDelimitedStem(t *testing.T) {
	root := initReviewGitProject(t)
	writeReviewFile(t, root, "LICENSE-MIT")
	runReviewGit(t, root, "add", "LICENSE-MIT")
	project, err := ResolveProject(root)
	if err != nil {
		t.Fatal(err)
	}

	got := ReviewMemory(asymptoteobserve.LearningMemoryV1{Project: project, Body: "Keep the LICENSE headers."}, asymptoteobserve.LearningProjectV1{})
	if got.Review != nil {
		t.Fatalf("review with LICENSE-MIT = %#v, want nil", got.Review)
	}
}

func TestReviewMemoriesTreatsUntrackedRootKnownFilenameAsStem(t *testing.T) {
	root := initReviewGitProject(t)
	writeReviewFile(t, root, "README.md")
	project, err := ResolveProject(root)
	if err != nil {
		t.Fatal(err)
	}

	got := ReviewMemory(asymptoteobserve.LearningMemoryV1{Project: project, Body: "Update the README when adding commands."}, asymptoteobserve.LearningProjectV1{})
	if got.Review != nil {
		t.Fatalf("review with untracked README.md = %#v, want nil", got.Review)
	}
}

func TestReviewMemoriesMarksOnlyMissingGitPaths(t *testing.T) {
	root := initReviewGitProject(t)
	writeReviewFile(t, root, "docs/runbook.md")
	writeReviewFile(t, root, "cli/beacon/cmd/memory.go")
	writeReviewFile(t, root, "cli/beacon/scripts/deploy.sh")
	writeReviewFile(t, root, "README.md")
	writeReviewFile(t, root, ".env")
	if err := os.WriteFile(filepath.Join(root, ".gitignore"), []byte(".env\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	writeReviewFile(t, root, "new/unstaged.go")
	writeReviewFile(t, root, "removed/obsolete.go")
	runReviewGit(t, root, "add", ".gitignore", "docs/runbook.md", "cli/beacon/cmd/memory.go", "cli/beacon/scripts/deploy.sh", "README.md", "removed/obsolete.go")
	if err := os.Remove(filepath.Join(root, "removed", "obsolete.go")); err != nil {
		t.Fatal(err)
	}
	runReviewGit(t, root, "add", "-u")
	runReviewGit(t, root, "update-index", "--add", "--cacheinfo", "160000,1111111111111111111111111111111111111111,third_party/proto")
	project, err := ResolveProject(root)
	if err != nil {
		t.Fatal(err)
	}
	memories := []asymptoteobserve.LearningMemoryV1{
		{ID: "missing", Project: project, Body: "Check docs/runbook.md, then `removed/obsolete.go`."},
		{ID: "current", Project: project, Body: "Follow `docs/runbook.md`."},
		{ID: "subdirectory-relative", Project: project, Body: "Update `cmd/memory.go`, then run `scripts/deploy.sh`."},
		{ID: "bare-filename", Project: project, Body: "Inspect `memory.go` before editing."},
		{ID: "directory-suffix", Project: project, Body: "Run checks from `scripts/`."},
		{ID: "ignored-worktree", Project: project, Body: "Load `.env`."},
		{ID: "untracked-worktree", Project: project, Body: "Inspect `new/unstaged.go`."},
		{ID: "case-insensitive", Project: project, Body: "Read `readme.md`."},
		{ID: "gitlink-exact", Project: project, Body: "Inspect `third_party/proto/api/service.proto`."},
		{ID: "gitlink-suffix", Project: project, Body: "Inspect `proto/api/service.proto`."},
		{ID: "absolute-is-exact", Project: project, Body: "Inspect `" + filepath.Join(root, "cmd", "memory.go") + "`."},
		{ID: "prose-slashes", Project: project, Body: "Use read/write locks for client/server input/output over TCP/IP, and/or retry."},
		{ID: "no-paths", Project: project, Body: "Retry once after a transient failure."},
		{ID: "unknown-root", Project: asymptoteobserve.LearningProjectV1{ID: "unknown", Path: filepath.Join(root, "gone")}, Body: "Run removed/obsolete.go."},
		// Evidence summaries are trace titles, not reviewed text: a file the session deleted, or a
		// path cut at 80 bytes, must not flag the lesson.
		{ID: "evidence-only", Project: project, Body: "Follow `docs/runbook.md`.", Evidence: []asymptoteobserve.LearningEvidenceV1{{Summary: "Delete removed/obsolete.go and update package.js"}}},
	}
	got := ReviewMemories(memories, asymptoteobserve.LearningProjectV1{})
	if got[0].Review == nil || got[0].Review.Status != MemoryReviewNeedsReview || !reflect.DeepEqual(got[0].Review.MissingPaths, []string{"removed/obsolete.go"}) {
		t.Fatalf("missing review = %#v", got[0].Review)
	}
	if got[10].Review == nil || !reflect.DeepEqual(got[10].Review.MissingPaths, []string{"cmd/memory.go"}) {
		t.Fatalf("absolute review = %#v, want exact root-relative miss", got[10].Review)
	}
	for _, index := range []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 11, 12, 13, 14} {
		if got[index].Review != nil {
			t.Fatalf("memory %s review = %#v, want nil", got[index].ID, got[index].Review)
		}
	}
}

// The dashboard reviews on every poll. A root whose index has not changed is not listed again, and
// one whose index changed is.
func TestReviewMemoriesReusesAListingUntilTheIndexChanges(t *testing.T) {
	root := initReviewGitProject(t)
	writeReviewFile(t, root, "docs/runbook.md")
	writeReviewFile(t, root, "docs/old.md")
	runReviewGit(t, root, "add", ".")
	project, err := ResolveProject(root)
	if err != nil {
		t.Fatal(err)
	}
	memories := []asymptoteobserve.LearningMemoryV1{{ID: "m", Project: project, Body: "Read `docs/runbook.md` and `docs/old.md`."}}
	if got := ReviewMemories(memories, asymptoteobserve.LearningProjectV1{}); got[0].Review != nil {
		t.Fatalf("review = %#v, want nil", got[0].Review)
	}

	runReviewGit(t, root, "rm", "-f", "--quiet", "docs/old.md")
	want := []string{"docs/old.md"}
	if got := ReviewMemories(memories, asymptoteobserve.LearningProjectV1{}); got[0].Review == nil || !reflect.DeepEqual(got[0].Review.MissingPaths, want) {
		t.Fatalf("after the index changed, review = %#v, want %v missing", got[0].Review, want)
	}
	// With no git to run, the unchanged index's listing still answers.
	t.Setenv("PATH", "")
	if got := ReviewMemories(memories, asymptoteobserve.LearningProjectV1{}); got[0].Review == nil || !reflect.DeepEqual(got[0].Review.MissingPaths, want) {
		t.Fatalf("from the cache, review = %#v, want %v missing", got[0].Review, want)
	}
}

func TestReviewMemoriesPrefersMatchingOperatorCheckout(t *testing.T) {
	recordedRoot := initReviewGitProject(t)
	operatorRoot := initReviewGitProject(t)
	writeReviewFile(t, recordedRoot, "recorded.md")
	runReviewGit(t, recordedRoot, "add", ".")
	writeReviewFile(t, operatorRoot, "operator.md")
	runReviewGit(t, operatorRoot, "add", ".")

	recorded := asymptoteobserve.LearningProjectV1{ID: "same-project", Path: recordedRoot}
	operator := asymptoteobserve.LearningProjectV1{ID: "same-project", Path: operatorRoot}
	got := ReviewMemory(asymptoteobserve.LearningMemoryV1{Project: recorded, Body: "Read `operator.md`."}, operator)
	if got.Review != nil {
		t.Fatalf("review = %#v, want operator checkout to be checked first", got.Review)
	}
}

func TestReviewMemoriesFallsBackWhenOperatorCheckoutCannotBeInspected(t *testing.T) {
	recordedRoot := initReviewGitProject(t)
	writeReviewFile(t, recordedRoot, "recorded.md")
	runReviewGit(t, recordedRoot, "add", ".")

	operatorRoot := t.TempDir()
	if err := os.Mkdir(filepath.Join(operatorRoot, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	recorded := asymptoteobserve.LearningProjectV1{ID: "same-project", Path: recordedRoot}
	operator := asymptoteobserve.LearningProjectV1{ID: "same-project", Path: operatorRoot}
	got := ReviewMemory(asymptoteobserve.LearningMemoryV1{Project: recorded, Body: "Read `recorded.md`."}, operator)
	if got.Review != nil {
		t.Fatalf("review = %#v, want valid recorded checkout after operator Git inspection fails", got.Review)
	}
}

func TestReviewMemoriesRejectsIntermediateWorktreeSymlink(t *testing.T) {
	root := initReviewGitProject(t)
	outside := t.TempDir()
	writeReviewFile(t, outside, "file.go")
	if err := os.Symlink(outside, filepath.Join(root, "link")); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("symlink creation is unavailable on Windows: %v", err)
		}
		t.Fatal(err)
	}
	project, err := ResolveProject(root)
	if err != nil {
		t.Fatal(err)
	}
	got := ReviewMemory(asymptoteobserve.LearningMemoryV1{Project: project, Body: "Read `link/file.go`."}, asymptoteobserve.LearningProjectV1{})
	if got.Review == nil || !reflect.DeepEqual(got.Review.MissingPaths, []string{"link/file.go"}) {
		t.Fatalf("review = %#v, want outside path through intermediate symlink to be missing", got.Review)
	}
}

func initReviewGitProject(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	runReviewGit(t, root, "init", "--quiet")
	return root
}

func writeReviewFile(t *testing.T, root, path string) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(path))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte("fixture\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func runReviewGit(t *testing.T, root string, args ...string) {
	t.Helper()
	cmdArgs := append([]string{"-C", root}, args...)
	if output, err := exec.Command("git", cmdArgs...).CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, output)
	}
}
