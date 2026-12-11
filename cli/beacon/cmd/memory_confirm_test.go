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
