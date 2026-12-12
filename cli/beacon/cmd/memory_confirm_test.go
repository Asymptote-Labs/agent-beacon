package cmd

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

func setMemoryTerminal(t *testing.T, tty bool, input string) {
	t.Helper()
	prevTTY, prevStdin := memoryIsTTY, memoryStdin
	memoryIsTTY = func() bool { return tty }
	memoryStdin = strings.NewReader(input)
	for _, key := range []string{"CI", "CONTINUOUS_INTEGRATION", "GITHUB_ACTIONS", "GITLAB_CI", "BUILDKITE", "JENKINS_URL", "TEAMCITY_VERSION"} {
		t.Setenv(key, "")
	}
	t.Cleanup(func() { memoryIsTTY, memoryStdin = prevTTY, prevStdin })
}

func pendingCommandCandidate(t *testing.T) asymptoteobserve.LearningCandidateV1 {
	t.Helper()
	logPath, project := writeMemoryCommandFixture(t)
	resetMemoryOpts(t)
	memoryOpts.logPath = logPath
	memoryOpts.projectPath = project
	candidate := testCommandCandidate(t)
	if err := memoryStore().PutCandidate(candidate); err != nil {
		t.Fatal(err)
	}
	return candidate
}

// SECURITY.md: only a person approves memory. An agent with a shell and no terminal must not
// approve one without --yes, which states that a person approved it.
func TestMemoryApproveNeedsAPerson(t *testing.T) {
	candidate := pendingCommandCandidate(t)
	memoryOpts.body = "Rerun package smoke once on a launchctl timeout."

	setMemoryTerminal(t, false, "y\n")
	if err := runMemoryCandidatesApprove(&cobra.Command{}, []string{candidate.ID}); err == nil || !strings.Contains(err.Error(), "--yes") {
		t.Fatalf("approve without a terminal err = %v, want --yes named", err)
	}
	setMemoryTerminal(t, true, "n\n")
	if err := runMemoryCandidatesApprove(&cobra.Command{}, []string{candidate.ID}); err == nil {
		t.Fatal("a declined approval must not approve")
	}
	if got, _, _ := memoryStore().GetCandidate(candidate.ID); got.State != asymptoteobserve.LearningCandidateStateCandidate {
		t.Fatalf("candidate state = %s, want still candidate", got.State)
	}

	setMemoryTerminal(t, true, "y\n")
	var prompt bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetErr(&prompt)
	cmd.SetOut(&bytes.Buffer{})
	if err := runMemoryCandidatesApprove(cmd, []string{candidate.ID}); err != nil {
		t.Fatalf("a confirmed approval failed: %v", err)
	}
	if !strings.Contains(prompt.String(), "Rerun package smoke once on a launchctl timeout.") {
		t.Fatalf("the prompt must show the memory being approved:\n%s", prompt.String())
	}
	if got, _, _ := memoryStore().GetCandidate(candidate.ID); got.State != asymptoteobserve.LearningCandidateStateApproved {
		t.Fatalf("candidate state = %s, want approved", got.State)
	}
}

func TestMemoryApproveInCIOrFromStdinNeedsYes(t *testing.T) {
	candidate := pendingCommandCandidate(t)
	setMemoryTerminal(t, true, "y\n")
	t.Setenv("CI", "true")
	memoryOpts.body = "Lesson."
	if err := runMemoryCandidatesApprove(&cobra.Command{}, []string{candidate.ID}); err == nil {
		t.Fatal("approve in CI without --yes must be refused")
	}
	t.Setenv("CI", "")
	memoryOpts.body = ""
	memoryOpts.bodyFile = "-"
	cmd := &cobra.Command{}
	cmd.SetIn(strings.NewReader("Lesson."))
	if err := runMemoryCandidatesApprove(cmd, []string{candidate.ID}); err == nil || !strings.Contains(err.Error(), "standard input") {
		t.Fatalf("--body-file - without --yes err = %v", err)
	}
	memoryOpts.yes = true
	cmd = &cobra.Command{}
	cmd.SetIn(strings.NewReader("Lesson."))
	cmd.SetOut(&bytes.Buffer{})
	if err := runMemoryCandidatesApprove(cmd, []string{candidate.ID}); err != nil {
		t.Fatalf("--yes approval failed: %v", err)
	}
}

func installableCommandMemory(t *testing.T, projectPath string) asymptoteobserve.LearningCandidateV1 {
	t.Helper()
	logPath, _ := writeMemoryCommandFixture(t)
	resetMemoryOpts(t)
	memoryOpts.logPath = logPath
	candidate, memory := testApprovedCommandMemory()
	candidate.Project.Path, memory.Project.Path = projectPath, projectPath
	if err := memoryStore().PutCandidate(candidate); err != nil {
		t.Fatal(err)
	}
	if err := memoryStore().PutMemory(memory); err != nil {
		t.Fatal(err)
	}
	return candidate
}

func TestMemorySkillsInstallNeedsAPerson(t *testing.T) {
	project := t.TempDir()
	candidate := installableCommandMemory(t, project)
	setMemoryTerminal(t, false, "y\n")
	if err := runMemorySkillsInstall(&cobra.Command{}, []string{candidate.ID}); err == nil || !strings.Contains(err.Error(), "--yes") {
		t.Fatalf("install without a terminal err = %v", err)
	}
	setMemoryTerminal(t, true, "n\n")
	if err := runMemorySkillsInstall(&cobra.Command{}, []string{candidate.ID}); err == nil {
		t.Fatal("a declined install must not install")
	}
	if _, err := os.Stat(filepath.Join(project, ".agents")); !os.IsNotExist(err) {
		t.Fatalf("nothing should be written, stat err = %v", err)
	}
	setMemoryTerminal(t, true, "y\n")
	cmd := &cobra.Command{}
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetErr(&bytes.Buffer{})
	if err := runMemorySkillsInstall(cmd, []string{candidate.ID}); err != nil {
		t.Fatalf("a confirmed install failed: %v", err)
	}
}

// A session started in the home directory scopes its memory there; its skill would then be
// read by every project under the home directory. The destination must be named by a person.
func TestMemorySkillsInstallRefusesTheHomeDirectoryUnlessNamed(t *testing.T) {
	home := t.TempDir()
	prev := memoryHomeDir
	memoryHomeDir = func() (string, error) { return home, nil }
	t.Cleanup(func() { memoryHomeDir = prev })
	candidate := installableCommandMemory(t, home)
	memoryOpts.yes = true
	cmd := &cobra.Command{}
	cmd.SetOut(&bytes.Buffer{})
	if err := runMemorySkillsInstall(cmd, []string{candidate.ID}); err == nil || !strings.Contains(err.Error(), "--project") {
		t.Fatalf("install into the home directory err = %v, want --project named", err)
	}
	if _, err := os.Stat(filepath.Join(home, ".agents")); !os.IsNotExist(err) {
		t.Fatalf("nothing should be written, stat err = %v", err)
	}
	memoryOpts.projectPath = home
	if err := runMemorySkillsInstall(cmd, []string{candidate.ID}); err != nil {
		t.Fatalf("an explicit --project should install: %v", err)
	}
	if _, err := os.Stat(filepath.Join(home, ".agents", "skills")); err != nil {
		t.Fatal(err)
	}
}

// An edit or an approval as an update changes approved text every later agent reads, so it
// needs a person as an approval does.
func TestMemoryEditAndUpdateNeedAPerson(t *testing.T) {
	candidate := pendingCommandCandidate(t)
	memoryOpts.body = "Rerun package smoke once on a launchctl timeout."
	memoryOpts.yes = true
	cmd := &cobra.Command{}
	cmd.SetOut(&bytes.Buffer{})
	_, memory, err := learningApprove(t, cmd, candidate.ID)
	if err != nil {
		t.Fatal(err)
	}
	memoryOpts.yes = false
	memoryOpts.body = ""
	memoryOpts.title = "Rerun smoke once"

	setMemoryTerminal(t, false, "y\n")
	if err := runMemoryEdit(cmd, []string{memory.ID}); err == nil || !strings.Contains(err.Error(), "--yes") {
		t.Fatalf("edit without a terminal err = %v, want --yes named", err)
	}
	setMemoryTerminal(t, true, "n\n")
	if err := runMemoryEdit(cmd, []string{memory.ID}); err == nil {
		t.Fatal("a declined edit must not edit")
	}
	setMemoryTerminal(t, true, "y\n")
	var prompt bytes.Buffer
	cmd.SetErr(&prompt)
	if err := runMemoryEdit(cmd, []string{memory.ID}); err != nil {
		t.Fatalf("a confirmed edit failed: %v", err)
	}
	if !strings.Contains(prompt.String(), "Replaces:      "+memory.ID) || !strings.Contains(prompt.String(), "Rerun smoke once") {
		t.Fatalf("the edit prompt must show the new version:\n%s", prompt.String())
	}

	update := testCommandCandidate(t)
	update.ID = "candidate-update"
	if err := memoryStore().PutCandidate(update); err != nil {
		t.Fatal(err)
	}
	latest := memory.ID
	if got, _, _ := memoryStore().GetMemory(memory.ID); got.SupersededBy != "" {
		latest = got.SupersededBy
	}
	memoryOpts.title = ""
	memoryOpts.body = "Rerun once, then report."
	memoryOpts.updates = latest
	setMemoryTerminal(t, false, "y\n")
	if err := runMemoryCandidatesApprove(cmd, []string{update.ID}); err == nil || !strings.Contains(err.Error(), "--yes") {
		t.Fatalf("approve --updates without a terminal err = %v, want --yes named", err)
	}
	setMemoryTerminal(t, true, "y\n")
	if err := runMemoryCandidatesApprove(cmd, []string{update.ID}); err != nil {
		t.Fatalf("a confirmed update failed: %v", err)
	}
}

func learningApprove(t *testing.T, cmd *cobra.Command, id string) (asymptoteobserve.LearningCandidateV1, asymptoteobserve.LearningMemoryV1, error) {
	t.Helper()
	if err := runMemoryCandidatesApprove(cmd, []string{id}); err != nil {
		return asymptoteobserve.LearningCandidateV1{}, asymptoteobserve.LearningMemoryV1{}, err
	}
	candidate, _, err := memoryStore().GetCandidate(id)
	if err != nil {
		return candidate, asymptoteobserve.LearningMemoryV1{}, err
	}
	memory, _, err := memoryStore().GetMemory(candidate.MemoryID)
	return candidate, memory, err
}

type failingReader struct{ t *testing.T }

func (r failingReader) Read([]byte) (int, error) {
	r.t.Fatal("standard input was read before --body-file - was refused")
	return 0, nil
}

// A person typing the lesson on a terminal must not lose it to the refusal that follows.
func TestMemoryBodyFromStdinIsRefusedBeforeReading(t *testing.T) {
	candidate := pendingCommandCandidate(t)
	memoryOpts.bodyFile = "-"
	cmd := &cobra.Command{}
	cmd.SetIn(failingReader{t})
	if err := runMemoryCandidatesApprove(cmd, []string{candidate.ID}); err == nil || !strings.Contains(err.Error(), "standard input") {
		t.Fatalf("approve err = %v", err)
	}
	if err := runMemoryEdit(cmd, []string{"memory-any"}); err == nil || !strings.Contains(err.Error(), "standard input") {
		t.Fatalf("edit err = %v", err)
	}
}

// Evidence summaries are stored with the memory and written into its skill, so the person
// approving it reads them too.
func TestMemoryApprovePromptShowsEvidence(t *testing.T) {
	candidate := pendingCommandCandidate(t)
	if len(candidate.Evidence) == 0 || candidate.Evidence[0].Summary == "" {
		t.Fatal("fixture candidate has no evidence summary")
	}
	memoryOpts.body = "Lesson."
	setMemoryTerminal(t, true, "y\n")
	var prompt bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetErr(&prompt)
	cmd.SetOut(&bytes.Buffer{})
	if err := runMemoryCandidatesApprove(cmd, []string{candidate.ID}); err != nil {
		t.Fatal(err)
	}
	item := candidate.Evidence[0]
	if !strings.Contains(prompt.String(), item.TraceID+"  "+item.Summary) {
		t.Fatalf("the prompt must show the evidence:\n%s", prompt.String())
	}
}

// The promote skill passes --yes after the preview, so the preview must name where install
// writes, and the install prompt shows what it writes.
func TestMemorySkillsPreviewAndInstallShowDestinationAndContent(t *testing.T) {
	project := t.TempDir()
	candidate := installableCommandMemory(t, project)
	var stdout, stderr bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	if err := runMemorySkillsPreview(cmd, []string{candidate.ID}); err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(project, ".agents", "skills")
	if !strings.Contains(stderr.String(), "Install writes "+want) {
		t.Fatalf("preview must name the destination under %s:\n%s", want, stderr.String())
	}

	setMemoryTerminal(t, true, "y\n")
	stderr.Reset()
	if err := runMemorySkillsInstall(cmd, []string{candidate.ID}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stderr.String(), "## Guidance") {
		t.Fatalf("the install prompt must show the skill:\n%s", stderr.String())
	}

	home := t.TempDir()
	prev := memoryHomeDir
	memoryHomeDir = func() (string, error) { return home, nil }
	t.Cleanup(func() { memoryHomeDir = prev })
	candidate = installableCommandMemory(t, home)
	stderr.Reset()
	if err := runMemorySkillsPreview(cmd, []string{candidate.ID}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stderr.String(), "No install destination") || !strings.Contains(stderr.String(), "--project") {
		t.Fatalf("preview of a home-directory memory must say --project is needed:\n%s", stderr.String())
	}
}
