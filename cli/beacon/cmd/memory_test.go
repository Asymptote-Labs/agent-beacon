package cmd

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/learning"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sqliteuri"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

func TestMemoryEvaluationsRunDryRunPreviewsCost(t *testing.T) {
	logPath, project := writeMemoryCommandFixture(t)
	resetMemoryOpts(t)
	memoryOpts.userMode = true
	memoryOpts.logPath = logPath
	memoryOpts.projectPath = project
	memoryOpts.traceID = "session:cursor:s1"
	memoryOpts.dryRun = true
	memoryOpts.jsonOutput = true
	memoryOpts.costPerTrace = 0.01

	var out bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&out)
	if err := runMemoryEvaluationsRun(cmd, nil); err != nil {
		t.Fatalf("runMemoryEvaluationsRun returned error: %v", err)
	}
	var result evaluationRunResult
	if err := json.Unmarshal(out.Bytes(), &result); err != nil {
		t.Fatalf("decode result: %v\n%s", err, out.String())
	}
	if !result.DryRun || result.TraceCount != 1 || result.EstimatedCostUSD != 0.01 {
		t.Fatalf("result = %#v", result)
	}
	if _, err := os.Stat(learning.PathForRuntimeLog(logPath)); !os.IsNotExist(err) {
		t.Fatalf("dry-run should not create memory store, stat err=%v", err)
	}
}

func TestMemoryEvaluationsRunPersistsMockedJevResult(t *testing.T) {
	logPath, project := writeMemoryCommandFixture(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-key" {
			t.Fatalf("missing auth header: %s", r.Header.Get("Authorization"))
		}
		_, _ = w.Write([]byte(`{"questions":[{"id":"task_success","probability":0.9},{"id":"reusable_correction","probability":0.8},{"id":"evidence_supported","probability":0.7}]}`))
	}))
	defer server.Close()

	resetMemoryOpts(t)
	memoryOpts.userMode = true
	memoryOpts.logPath = logPath
	memoryOpts.projectPath = project
	memoryOpts.traceID = "session:cursor:s1"
	memoryOpts.jsonOutput = true
	memoryOpts.jevEndpoint = server.URL
	memoryOpts.jevAPIKey = "test-key"
	memoryOpts.jevModel = "jev-test"
	memoryOpts.costPerTrace = learning.DefaultCostPerTrace

	var out bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&out)
	if err := runMemoryEvaluationsRun(cmd, nil); err != nil {
		t.Fatalf("runMemoryEvaluationsRun returned error: %v", err)
	}
	var result evaluationRunResult
	if err := json.Unmarshal(out.Bytes(), &result); err != nil {
		t.Fatalf("decode result: %v\n%s", err, out.String())
	}
	if len(result.Evaluations) != 1 || result.Evaluations[0].Score < 0.79 || result.Evaluations[0].Score > 0.81 {
		t.Fatalf("evaluations = %#v", result.Evaluations)
	}
	if len(result.Candidates) != 1 || result.Candidates[0].State != "candidate" {
		t.Fatalf("candidates = %#v", result.Candidates)
	}

	memoryOpts.query = "session:cursor:s1"
	list, err := memoryStore().ListEvaluations(learning.Query{ProjectID: result.Project.ID, Q: "cursor"})
	if err != nil {
		t.Fatalf("ListEvaluations: %v", err)
	}
	if len(list) != 1 || !strings.HasPrefix(list[0].ID, "eval_") {
		t.Fatalf("persisted evaluations = %#v", list)
	}
}

// Issue #649: a trace the judge scored as failed must not become a candidate even
// when the mean clears the score threshold. The stored and printed score is the
// unchanged mean; only the promotion decision applies the task_success gate.
func TestMemoryEvaluationsRunDoesNotPromoteFailedTask(t *testing.T) {
	for _, tc := range []struct {
		name           string
		answers        string
		wantScore      string
		wantTextScore  string
		wantCandidates int
		wantNote       string
	}{
		{
			name:          "failed task clears the mean",
			answers:       `{"answers":{"task_success":{"type":"noul","noul":0.27},"reusable_correction":{"type":"noul","noul":0.86},"evidence_supported":{"type":"noul","noul":0.69}}}`,
			wantScore:     "0.6067",
			wantTextScore: "0.61",
			wantNote:      "(task_success 0.27 is below 0.50)",
		},
		{
			name:           "successful task still promotes",
			answers:        `{"answers":{"task_success":{"type":"noul","noul":0.9},"reusable_correction":{"type":"noul","noul":0.8},"evidence_supported":{"type":"noul","noul":0.7}}}`,
			wantScore:      "0.8000",
			wantTextScore:  "0.80",
			wantCandidates: 1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, jsonOutput := range []bool{true, false} {
				logPath, project := writeMemoryCommandFixture(t)
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					_, _ = w.Write([]byte(tc.answers))
				}))
				resetMemoryOpts(t)
				memoryOpts.userMode = true
				memoryOpts.logPath = logPath
				memoryOpts.projectPath = project
				memoryOpts.traceID = "session:cursor:s1"
				memoryOpts.jsonOutput = jsonOutput
				memoryOpts.jevEndpoint = server.URL
				memoryOpts.jevAPIKey = "test-key"

				var out bytes.Buffer
				cmd := &cobra.Command{}
				cmd.SetOut(&out)
				err := runMemoryEvaluationsRun(cmd, nil)
				server.Close()
				if err != nil {
					t.Fatalf("runMemoryEvaluationsRun(json=%v) returned error: %v", jsonOutput, err)
				}
				if jsonOutput {
					var result evaluationRunResult
					if err := json.Unmarshal(out.Bytes(), &result); err != nil {
						t.Fatalf("decode result: %v\n%s", err, out.String())
					}
					if len(result.Evaluations) != 1 || fmt.Sprintf("%.4f", result.Evaluations[0].Score) != tc.wantScore {
						t.Fatalf("evaluations = %#v, want one with score %s", result.Evaluations, tc.wantScore)
					}
					if len(result.Candidates) != tc.wantCandidates {
						t.Fatalf("candidates = %#v, want %d", result.Candidates, tc.wantCandidates)
					}
				} else {
					text := out.String()
					if !strings.Contains(text, "\t"+tc.wantTextScore+"\t") {
						t.Fatalf("text output does not print the unchanged score %s:\n%s", tc.wantTextScore, text)
					}
					switch {
					case tc.wantNote != "" && !strings.Contains(text, "Not promoted: eval_"):
						t.Fatalf("text output does not say the evaluation was not promoted:\n%s", text)
					case tc.wantNote != "" && !strings.Contains(text, tc.wantNote):
						t.Fatalf("text output missing the gate reason %q:\n%s", tc.wantNote, text)
					case tc.wantNote == "" && strings.Contains(text, "Not promoted:"):
						t.Fatalf("promoted evaluation reported as not promoted:\n%s", text)
					}
				}
				stored, err := memoryStore().ListCandidates(learning.Query{ProjectPath: project})
				if err != nil {
					t.Fatalf("ListCandidates: %v", err)
				}
				if len(stored) != tc.wantCandidates {
					t.Fatalf("stored candidates = %#v, want %d", stored, tc.wantCandidates)
				}
			}
		})
	}
}

func TestMemoryApproveWithEditsThenListAndShow(t *testing.T) {
	logPath, project := writeMemoryCommandFixture(t)
	resetMemoryOpts(t)
	memoryOpts.userMode = true
	memoryOpts.logPath = logPath
	memoryOpts.projectPath = project
	candidate := testCommandCandidate(t)
	resolved, err := learning.ResolveProject(project)
	if err != nil {
		t.Fatal(err)
	}
	candidate.Project = resolved
	if err := memoryStore().PutCandidate(candidate); err != nil {
		t.Fatal(err)
	}
	bodyFile := filepath.Join(t.TempDir(), "lesson.md")
	if err := os.WriteFile(bodyFile, []byte("Rerun package smoke once when the failure is a launchctl timeout.\n"), 0644); err != nil {
		t.Fatal(err)
	}
	memoryOpts.title = "Package smoke launchctl timeouts are transient"
	memoryOpts.bodyFile = bodyFile
	memoryOpts.kind = asymptoteobserve.LearningMemoryKindGotcha
	memoryOpts.tags = []string{"packaging"}
	memoryOpts.jsonOutput = true
	var approveOut bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&approveOut)
	memoryOpts.yes = true
	if err := runMemoryCandidatesApprove(cmd, []string{candidate.ID}); err != nil {
		t.Fatalf("runMemoryCandidatesApprove returned error: %v", err)
	}
	var approved struct {
		Memory asymptoteobserve.LearningMemoryV1 `json:"memory"`
	}
	if err := json.Unmarshal(approveOut.Bytes(), &approved); err != nil {
		t.Fatal(err)
	}
	if approved.Memory.Body != "Rerun package smoke once when the failure is a launchctl timeout." || approved.Memory.Kind != asymptoteobserve.LearningMemoryKindGotcha {
		t.Fatalf("approved memory = %#v", approved.Memory)
	}

	memoryOpts.kind = ""
	memoryOpts.query = "launchctl"
	var listOut bytes.Buffer
	cmd.SetOut(&listOut)
	if err := runMemoryList(cmd, nil); err != nil {
		t.Fatalf("runMemoryList returned error: %v", err)
	}
	var listed []asymptoteobserve.LearningMemoryV1
	if err := json.Unmarshal(listOut.Bytes(), &listed); err != nil {
		t.Fatal(err)
	}
	if len(listed) != 1 || listed[0].ID != approved.Memory.ID {
		t.Fatalf("listed = %#v", listed)
	}

	memoryOpts.jsonOutput = false
	var showOut bytes.Buffer
	cmd.SetOut(&showOut)
	if err := runMemoryShow(cmd, []string{approved.Memory.ID}); err != nil {
		t.Fatalf("runMemoryShow returned error: %v", err)
	}
	if !strings.Contains(showOut.String(), "launchctl timeout") || !strings.Contains(showOut.String(), "Trace trace-command") {
		t.Fatalf("show output = %s", showOut.String())
	}
	if err := runMemoryShow(cmd, []string{"memory_missing"}); err == nil {
		t.Fatal("showing an unknown memory should fail")
	}
}

func TestMemoryListAndShowFlagMissingPaths(t *testing.T) {
	testenv.RequireCommands(t, "git")
	dir := t.TempDir()
	projectPath := filepath.Join(dir, "project")
	if err := os.MkdirAll(projectPath, 0o755); err != nil {
		t.Fatal(err)
	}
	git := func(args ...string) {
		t.Helper()
		cmdArgs := append([]string{"-C", projectPath}, args...)
		if output, err := exec.Command("git", cmdArgs...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, output)
		}
	}
	git("init", "--quiet")
	path := filepath.Join(projectPath, "scripts", "deploy.sh")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	git("add", ".")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	git("add", "-u")
	logPath := filepath.Join(dir, "endpoint", "logs", "runtime.jsonl")
	if err := os.MkdirAll(filepath.Dir(logPath), 0o755); err != nil {
		t.Fatal(err)
	}
	resetMemoryOpts(t)
	memoryOpts.userMode = true
	memoryOpts.logPath = logPath
	memoryOpts.projectPath = projectPath
	project, err := learning.ResolveProject(projectPath)
	if err != nil {
		t.Fatal(err)
	}
	memory := asymptoteobserve.LearningMemoryV1{
		ID: "memory-deploy", CandidateID: "candidate-deploy", Project: project,
		Kind: asymptoteobserve.LearningMemoryKindWorkflow, Title: "Deploy safely",
		Body: "Run `scripts/deploy.sh` after validation.",
	}
	if err := memoryStore().PutMemory(memory); err != nil {
		t.Fatal(err)
	}

	for _, run := range []struct {
		name string
		fn   func(*cobra.Command) error
	}{
		{"list", func(cmd *cobra.Command) error { return runMemoryList(cmd, nil) }},
		{"show", func(cmd *cobra.Command) error { return runMemoryShow(cmd, []string{memory.ID}) }},
	} {
		t.Run(run.name+" text", func(t *testing.T) {
			memoryOpts.jsonOutput = false
			var out bytes.Buffer
			cmd := &cobra.Command{}
			cmd.SetOut(&out)
			if err := run.fn(cmd); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(out.String(), "needs_review") || (run.name == "show" && !strings.Contains(out.String(), "scripts/deploy.sh")) {
				t.Fatalf("output = %q", out.String())
			}
			if run.name == "list" {
				fields := strings.Split(strings.TrimSpace(out.String()), "\t")
				want := []string{memory.ID, string(memory.Kind), memory.Title, learning.MemoryReviewNeedsReview}
				if !reflect.DeepEqual(fields, want) {
					t.Fatalf("list fields = %#v, want %#v", fields, want)
				}
			}
		})
		t.Run(run.name+" json", func(t *testing.T) {
			memoryOpts.jsonOutput = true
			var out bytes.Buffer
			cmd := &cobra.Command{}
			cmd.SetOut(&out)
			if err := run.fn(cmd); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(out.String(), `"review":{"status":"needs_review","missing_paths":["scripts/deploy.sh"]}`) {
				t.Fatalf("output = %q", out.String())
			}
		})
	}
}

// Showing a superseded memory fails and names its replacement, with or without --json, so a
// person or agent following an old link finds the current lesson (issue #1484).
func TestMemoryShowSupersededNamesTheReplacement(t *testing.T) {
	logPath, projectPath := writeMemoryCommandFixture(t)
	resetMemoryOpts(t)
	memoryOpts.userMode = true
	memoryOpts.logPath = logPath
	memoryOpts.projectPath = projectPath
	project, err := learning.ResolveProject(projectPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, memory := range []asymptoteobserve.LearningMemoryV1{
		{ID: "memory_old", CandidateID: "candidate_old", Project: project, Kind: asymptoteobserve.LearningMemoryKindGotcha, Title: "Old lesson", Body: "old", SupersededBy: "memory_new"},
		{ID: "memory_new", CandidateID: "candidate_new", Project: project, Kind: asymptoteobserve.LearningMemoryKindGotcha, Title: "New lesson", Body: "new"},
	} {
		if err := memoryStore().PutMemory(memory); err != nil {
			t.Fatal(err)
		}
	}
	for _, jsonOutput := range []bool{false, true} {
		memoryOpts.jsonOutput = jsonOutput
		var out bytes.Buffer
		cmd := &cobra.Command{}
		cmd.SetOut(&out)
		err := runMemoryShow(cmd, []string{"memory_old"})
		want := "memory memory_old was superseded by memory_new: run beacon memory show memory_new"
		if err == nil || err.Error() != want || out.Len() != 0 {
			t.Fatalf("json=%v: error %v, output %q; want error %q and no output", jsonOutput, err, out.String(), want)
		}
	}
	memoryOpts.jsonOutput = false
	var out bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&out)
	if err := runMemoryShow(cmd, []string{"memory_new"}); err != nil || !strings.Contains(out.String(), "New lesson") {
		t.Fatalf("show replacement: %v, %q", err, out.String())
	}
	if err := runMemoryShow(cmd, []string{"memory_missing"}); err == nil || err.Error() != "memory not found: memory_missing" {
		t.Fatalf("show unknown: %v", err)
	}
}

// Retiring a memory hides it from list and show, and show reports the reason, so a retired lesson is
// not read as current and an old link learns it was taken out of use (issue #1670).
func TestMemoryRetireHidesItAndShowReportsIt(t *testing.T) {
	logPath, projectPath := writeMemoryCommandFixture(t)
	resetMemoryOpts(t)
	memoryOpts.userMode = true
	memoryOpts.logPath = logPath
	memoryOpts.projectPath = projectPath
	project, err := learning.ResolveProject(projectPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := memoryStore().PutMemory(asymptoteobserve.LearningMemoryV1{
		ID: "memory_old", CandidateID: "candidate_old", Project: project,
		Kind: asymptoteobserve.LearningMemoryKindGotcha, Title: "Old lesson", Body: "old",
	}); err != nil {
		t.Fatal(err)
	}

	memoryOpts.reason = "obsolete after the API changed"
	var retireOut bytes.Buffer
	retireCmd := &cobra.Command{}
	retireCmd.SetOut(&retireOut)
	if err := runMemoryRetire(retireCmd, []string{"memory_old"}); err != nil {
		t.Fatalf("retire: %v", err)
	}
	if want := "Retired memory_old: obsolete after the API changed\n"; retireOut.String() != want {
		t.Fatalf("retire output = %q, want %q", retireOut.String(), want)
	}

	// show now fails and gives the reason, with and without --json, and prints nothing.
	for _, jsonOutput := range []bool{false, true} {
		memoryOpts.jsonOutput = jsonOutput
		var out bytes.Buffer
		cmd := &cobra.Command{}
		cmd.SetOut(&out)
		err := runMemoryShow(cmd, []string{"memory_old"})
		want := "memory memory_old was retired: obsolete after the API changed"
		if err == nil || err.Error() != want || out.Len() != 0 {
			t.Fatalf("json=%v: error %v, output %q; want error %q and no output", jsonOutput, err, out.String(), want)
		}
	}

	// list no longer shows it.
	memoryOpts.jsonOutput = false
	var listOut bytes.Buffer
	listCmd := &cobra.Command{}
	listCmd.SetOut(&listOut)
	if err := runMemoryList(listCmd, nil); err != nil {
		t.Fatalf("list: %v", err)
	}
	if strings.Contains(listOut.String(), "memory_old") {
		t.Fatalf("retired memory still listed: %q", listOut.String())
	}

	// Retiring an unknown memory is reported as not found.
	if err := runMemoryRetire(&cobra.Command{}, []string{"memory_missing"}); err == nil {
		t.Fatal("retiring an unknown memory should fail")
	}
}

func TestMemoryListFiltersByTag(t *testing.T) {
	logPath, project := writeMemoryCommandFixture(t)
	resetMemoryOpts(t)
	memoryOpts.userMode = true
	memoryOpts.logPath = logPath
	memoryOpts.projectPath = project
	resolved, err := learning.ResolveProject(project)
	if err != nil {
		t.Fatal(err)
	}
	for _, memory := range []asymptoteobserve.LearningMemoryV1{
		{ID: "memory-ci", CandidateID: "candidate-ci", Kind: asymptoteobserve.LearningMemoryKindWorkflow, Title: "Rerun flaky CI once", Tags: []string{"beacon", "ci"}},
		{ID: "memory-ci-macos", CandidateID: "candidate-ci-macos", Kind: asymptoteobserve.LearningMemoryKindGotcha, Title: "macOS CI needs a keychain", Tags: []string{"ci", "macos"}},
		{ID: "memory-packaging", CandidateID: "candidate-packaging", Kind: asymptoteobserve.LearningMemoryKindGotcha, Title: "Package smoke is slow", Tags: []string{"beacon", "packaging"}},
	} {
		memory.Project = resolved
		if err := memoryStore().PutMemory(memory); err != nil {
			t.Fatal(err)
		}
	}
	list := func(tags ...string) []string {
		t.Helper()
		memoryOpts.tags = tags
		var out bytes.Buffer
		cmd := &cobra.Command{}
		cmd.SetOut(&out)
		if err := runMemoryList(cmd, nil); err != nil {
			t.Fatalf("runMemoryList returned error: %v", err)
		}
		var ids []string
		for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
			if line != "" {
				ids = append(ids, strings.SplitN(line, "\t", 2)[0])
			}
		}
		sort.Strings(ids)
		return ids
	}
	if got := list("ci"); strings.Join(got, ",") != "memory-ci,memory-ci-macos" {
		t.Fatalf("--tag ci listed %v", got)
	}
	if got := list("ci", "macos"); strings.Join(got, ",") != "memory-ci-macos" {
		t.Fatalf("--tag ci --tag macos listed %v", got)
	}
	if got := list("windows"); len(got) != 0 {
		t.Fatalf("--tag windows listed %v", got)
	}
	if got := list(); len(got) != 3 {
		t.Fatalf("no --tag listed %v", got)
	}
}

func TestMemoryApproveRefusesBodyAndBodyFile(t *testing.T) {
	resetMemoryOpts(t)
	memoryOpts.body = "inline"
	memoryOpts.bodyFile = "-"
	if _, err := memoryApprovalEdits(&cobra.Command{}); err == nil {
		t.Fatal("--body with --body-file should be refused")
	}
}

func TestMemorySkillsPreviewAndInstallCommands(t *testing.T) {
	logPath, project := writeMemoryCommandFixture(t)
	resetMemoryOpts(t)
	memoryOpts.userMode = true
	memoryOpts.logPath = logPath
	memoryOpts.projectPath = project
	candidate, memory := testApprovedCommandMemory()
	store := memoryStore()
	if err := store.PutCandidate(candidate); err != nil {
		t.Fatal(err)
	}
	if err := store.PutMemory(memory); err != nil {
		t.Fatal(err)
	}

	var preview bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&preview)
	if err := runMemorySkillsPreview(cmd, []string{candidate.ID}); err != nil {
		t.Fatalf("runMemorySkillsPreview returned error: %v", err)
	}
	if !strings.Contains(preview.String(), "beacon_memory_id") || !strings.Contains(preview.String(), "Retry package smoke") {
		t.Fatalf("preview output = %s", preview.String())
	}

	var install bytes.Buffer
	cmd.SetOut(&install)
	memoryOpts.yes = true
	if err := runMemorySkillsInstall(cmd, []string{candidate.ID}); err != nil {
		t.Fatalf("runMemorySkillsInstall returned error: %v", err)
	}
	if !strings.Contains(install.String(), ".agents") {
		t.Fatalf("install output = %s", install.String())
	}
	skillPath := filepath.Join(project, ".agents", "skills", "beacon-debugging-pattern-retry-package-smoke", "SKILL.md")
	if _, err := os.Stat(skillPath); err != nil {
		t.Fatalf("installed skill missing: %v", err)
	}

	var list bytes.Buffer
	cmd.SetOut(&list)
	if err := runMemorySkillsList(cmd, nil); err != nil {
		t.Fatalf("runMemorySkillsList returned error: %v", err)
	}
	if want := "current\t" + memory.ID + "\t" + filepath.Join(".agents", "skills", "beacon-debugging-pattern-retry-package-smoke", "SKILL.md") + "\n"; list.String() != want {
		t.Fatalf("list output = %q, want %q", list.String(), want)
	}

	// Editing the memory after the install makes the skill stale, and the fix names sync.
	memory.Body = "Rerun once, then check the network before changing code."
	if err := store.PutMemory(memory); err != nil {
		t.Fatal(err)
	}
	list.Reset()
	if err := runMemorySkillsList(cmd, nil); err != nil {
		t.Fatalf("runMemorySkillsList returned error: %v", err)
	}
	// The fix names the project and the store the list read, so it rewrites the listed file.
	syncCommand := shellCommand("beacon", "memory", "skills", "sync", "--project", project, "--log-path", logPath)
	if !strings.HasPrefix(list.String(), "stale\t"+memory.ID) || !strings.Contains(list.String(), "  run: "+syncCommand+"\n") {
		t.Fatalf("stale list output = %q, want sync %q", list.String(), syncCommand)
	}

	memoryOpts.jsonOutput = true
	list.Reset()
	if err := runMemorySkillsList(cmd, nil); err != nil {
		t.Fatalf("runMemorySkillsList --json returned error: %v", err)
	}
	var listed []learning.InstalledSkill
	if err := json.Unmarshal(list.Bytes(), &listed); err != nil {
		t.Fatalf("list --json output %q: %v", list.String(), err)
	}
	if len(listed) != 1 || listed[0].Status != learning.SkillStatusStale || listed[0].Path != skillPath || listed[0].CandidateID != candidate.ID {
		t.Fatalf("listed = %#v", listed)
	}
}

func TestMemorySkillsListReadsAnExplicitProjectAsGiven(t *testing.T) {
	logPath, project := writeMemoryCommandFixture(t)
	resetMemoryOpts(t)
	memoryOpts.userMode = true
	memoryOpts.logPath = logPath
	// A subdirectory of the repository, as in a monorepo: install writes there, so list
	// must read there rather than at the repository root.
	subdir := filepath.Join(project, "packages", "api")
	memoryOpts.projectPath = subdir
	candidate, memory := testApprovedCommandMemory()
	store := memoryStore()
	if err := store.PutCandidate(candidate); err != nil {
		t.Fatal(err)
	}
	if err := store.PutMemory(memory); err != nil {
		t.Fatal(err)
	}
	cmd := &cobra.Command{}
	cmd.SetOut(io.Discard)
	memoryOpts.yes = true
	if err := runMemorySkillsInstall(cmd, []string{candidate.ID}); err != nil {
		t.Fatalf("runMemorySkillsInstall returned error: %v", err)
	}
	var list bytes.Buffer
	cmd.SetOut(&list)
	if err := runMemorySkillsList(cmd, nil); err != nil {
		t.Fatalf("runMemorySkillsList returned error: %v", err)
	}
	if want := "current\t" + memory.ID + "\t" + filepath.Join(".agents", "skills", "beacon-debugging-pattern-retry-package-smoke", "SKILL.md") + "\n"; list.String() != want {
		t.Fatalf("list output = %q, want %q", list.String(), want)
	}
}

// A superseded skill's hint uses sync, and following it leaves only the replacement, current.
func TestMemorySkillsListSupersededHintSyncsTheReplacement(t *testing.T) {
	logPath, project := writeMemoryCommandFixture(t)
	resetMemoryOpts(t)
	memoryOpts.userMode = true
	memoryOpts.logPath = logPath
	memoryOpts.projectPath = project
	candidate, memory := testApprovedCommandMemory()
	store := memoryStore()
	if err := store.PutCandidate(candidate); err != nil {
		t.Fatal(err)
	}
	if err := store.PutMemory(memory); err != nil {
		t.Fatal(err)
	}
	cmd := &cobra.Command{}
	cmd.SetOut(io.Discard)
	memoryOpts.yes = true
	if err := runMemorySkillsInstall(cmd, []string{candidate.ID}); err != nil {
		t.Fatalf("runMemorySkillsInstall returned error: %v", err)
	}
	replacementCandidate, replacementMemory := testApprovedCommandMemory()
	replacementCandidate.ID, replacementCandidate.MemoryID = "candidate-replacement", "memory-replacement"
	replacementMemory.ID, replacementMemory.CandidateID = "memory-replacement", "candidate-replacement"
	replacementMemory.Title = "Debugging pattern: Check the network before rerunning package smoke"
	if err := store.PutCandidate(replacementCandidate); err != nil {
		t.Fatal(err)
	}
	if err := store.PutMemory(replacementMemory); err != nil {
		t.Fatal(err)
	}
	if _, err := learning.SupersedeCandidate(store, candidate.ID, replacementMemory.ID, "replaced"); err != nil {
		t.Fatalf("SupersedeCandidate: %v", err)
	}

	var list bytes.Buffer
	cmd.SetOut(&list)
	if err := runMemorySkillsList(cmd, nil); err != nil {
		t.Fatalf("runMemorySkillsList returned error: %v", err)
	}
	syncCommand := shellCommand("beacon", "memory", "skills", "sync", "--project", project, "--log-path", logPath)
	if !strings.Contains(list.String(), "  superseded by "+replacementMemory.ID+"\n") || !strings.Contains(list.String(), "  run: "+syncCommand+"\n") {
		t.Fatalf("list output = %q, want sync hint %q", list.String(), syncCommand)
	}

	memoryOpts.yes = true
	if err := runMemorySkillsSync(cmd, nil); err != nil {
		t.Fatalf("syncing the replacement: %v", err)
	}
	list.Reset()
	if err := runMemorySkillsList(cmd, nil); err != nil {
		t.Fatalf("runMemorySkillsList returned error: %v", err)
	}
	if !strings.HasPrefix(list.String(), "current\t"+replacementMemory.ID+"\t") || strings.Count(list.String(), "\n") != 1 {
		t.Fatalf("list after following the hint = %q, want only the replacement, current", list.String())
	}
}

// retire selects the store and prints JSON like show and list, so a memory in the system store or
// a --log-path store can be retired too.
func TestMemoryRetireTakesTheStoreAndJSONFlags(t *testing.T) {
	for _, name := range []string{"user", "system", "log-path", "json", "project", "reason"} {
		if memoryRetireCmd.Flags().Lookup(name) == nil {
			t.Errorf("memory retire has no --%s flag", name)
		}
	}
}

func TestMemorySkillsListSaysToRemoveARetiredSkill(t *testing.T) {
	logPath, project := writeMemoryCommandFixture(t)
	resetMemoryOpts(t)
	memoryOpts.userMode = true
	memoryOpts.logPath = logPath
	memoryOpts.projectPath = project
	candidate, memory := testApprovedCommandMemory()
	store := memoryStore()
	if err := store.PutCandidate(candidate); err != nil {
		t.Fatal(err)
	}
	if err := store.PutMemory(memory); err != nil {
		t.Fatal(err)
	}
	cmd := &cobra.Command{}
	cmd.SetOut(io.Discard)
	memoryOpts.yes = true
	if err := runMemorySkillsInstall(cmd, []string{candidate.ID}); err != nil {
		t.Fatalf("runMemorySkillsInstall returned error: %v", err)
	}
	memoryOpts.reason = "obsolete"
	if err := runMemoryRetire(cmd, []string{memory.ID}); err != nil {
		t.Fatalf("runMemoryRetire returned error: %v", err)
	}

	var list bytes.Buffer
	cmd.SetOut(&list)
	if err := runMemorySkillsList(cmd, nil); err != nil {
		t.Fatalf("runMemorySkillsList returned error: %v", err)
	}
	dir := filepath.Join(".agents", "skills", "beacon-debugging-pattern-retry-package-smoke")
	if !strings.HasPrefix(list.String(), "retired\t"+memory.ID+"\t") || !strings.Contains(list.String(), "  retired: obsolete; remove "+dir+"\n") {
		t.Fatalf("list output = %q", list.String())
	}
}

func TestMemorySkillsSyncCommandNamesTheStore(t *testing.T) {
	resetMemoryOpts(t)
	memoryOpts.userMode = true
	if got, want := memorySkillsSyncCommand("/repo/my app"), "beacon memory skills sync --project '/repo/my app'"; got != want {
		t.Fatalf("user store: %q, want %q", got, want)
	}
	memoryOpts.systemMode = true
	if got, want := memorySkillsSyncCommand("/repo"), "beacon memory skills sync --project /repo --system"; got != want {
		t.Fatalf("--system: %q, want %q", got, want)
	}
}

func TestMemorySkillsListWithNoSkills(t *testing.T) {
	logPath, project := writeMemoryCommandFixture(t)
	resetMemoryOpts(t)
	memoryOpts.userMode = true
	memoryOpts.logPath = logPath
	memoryOpts.projectPath = project
	var out bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&out)
	if err := runMemorySkillsList(cmd, nil); err != nil {
		t.Fatalf("runMemorySkillsList returned error: %v", err)
	}
	if !strings.HasPrefix(out.String(), "No Beacon memory skills installed in ") {
		t.Fatalf("output = %q", out.String())
	}
	memoryOpts.jsonOutput = true
	out.Reset()
	if err := runMemorySkillsList(cmd, nil); err != nil {
		t.Fatalf("runMemorySkillsList --json returned error: %v", err)
	}
	if strings.TrimSpace(out.String()) != "[]" {
		t.Fatalf("--json output = %q, want []", out.String())
	}
}

func TestMemorySkillsSyncTextJSONAndFlags(t *testing.T) {
	logPath, project := writeMemoryCommandFixture(t)
	resetMemoryOpts(t)
	memoryOpts.userMode = true
	memoryOpts.logPath = logPath
	memoryOpts.projectPath = project
	candidate, memory := testApprovedCommandMemory()
	store := memoryStore()
	if err := store.PutCandidate(candidate); err != nil {
		t.Fatal(err)
	}
	if err := store.PutMemory(memory); err != nil {
		t.Fatal(err)
	}
	cmd := &cobra.Command{}
	cmd.SetOut(io.Discard)
	memoryOpts.yes = true
	if err := runMemorySkillsInstall(cmd, []string{candidate.ID}); err != nil {
		t.Fatal(err)
	}
	memory.Body = "Rerun once, then inspect the network."
	if err := store.PutMemory(memory); err != nil {
		t.Fatal(err)
	}

	if memorySkillsSyncCmd.Use != "sync" || memorySkillsSyncCmd.Flags().Lookup("dry-run") == nil || memorySkillsSyncCmd.Flags().Lookup("keep") == nil || memorySkillsSyncCmd.Flags().Lookup("json") == nil || memorySkillsSyncCmd.Flags().Lookup("yes") == nil {
		t.Fatalf("sync command or flags missing: %#v", memorySkillsSyncCmd)
	}
	memoryOpts.dryRun = true
	var out bytes.Buffer
	cmd.SetOut(&out)
	if err := runMemorySkillsSync(cmd, nil); err != nil {
		t.Fatalf("runMemorySkillsSync text: %v", err)
	}
	if !strings.Contains(out.String(), "would_rewrite\t"+memory.ID+"\t") {
		t.Fatalf("text output = %q", out.String())
	}

	memoryOpts.dryRun = false
	memoryOpts.jsonOutput = true
	out.Reset()
	if err := runMemorySkillsSync(cmd, nil); err != nil {
		t.Fatalf("runMemorySkillsSync --json: %v", err)
	}
	var result learning.SkillSyncResult
	if err := json.Unmarshal(out.Bytes(), &result); err != nil {
		t.Fatalf("json output %q: %v", out.String(), err)
	}
	if len(result.Skills) != 1 || result.Skills[0].Action != learning.SkillSyncActionRewrite || result.DryRun {
		t.Fatalf("result = %#v", result)
	}
}

func TestMemorySkillsProjectHelpNamesCurrentRepositoryResolution(t *testing.T) {
	for _, command := range []*cobra.Command{memorySkillsPreviewCmd, memorySkillsInstallCmd, memorySkillsListCmd, memorySkillsSyncCmd} {
		flag := command.Flags().Lookup("project")
		if flag == nil {
			t.Errorf("%s has no --project flag", command.CommandPath())
			continue
		}
		if !strings.Contains(flag.Usage, "current repository") || strings.Contains(flag.Usage, "trace's repository") {
			t.Errorf("%s --project help = %q", command.CommandPath(), flag.Usage)
		}
	}
}

func TestMemorySkillsSyncJSONReportsFilesystemErrors(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("read-only file permissions are not enforced")
	}
	logPath, project := writeMemoryCommandFixture(t)
	resetMemoryOpts(t)
	memoryOpts.userMode = true
	memoryOpts.logPath = logPath
	memoryOpts.projectPath = project
	memoryOpts.jsonOutput = true
	candidate, memory := testApprovedCommandMemory()
	store := memoryStore()
	if err := store.PutCandidate(candidate); err != nil {
		t.Fatal(err)
	}
	if err := store.PutMemory(memory); err != nil {
		t.Fatal(err)
	}
	cmd := &cobra.Command{}
	cmd.SetOut(io.Discard)
	memoryOpts.yes = true
	if err := runMemorySkillsInstall(cmd, []string{candidate.ID}); err != nil {
		t.Fatal(err)
	}
	skillPath := filepath.Join(project, ".agents", "skills", "beacon-debugging-pattern-retry-package-smoke", "SKILL.md")
	memory.Body = "changed"
	if err := store.PutMemory(memory); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(skillPath, 0444); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(skillPath, 0644) })
	var out bytes.Buffer
	cmd.SetOut(&out)
	if err := runMemorySkillsSync(cmd, nil); err == nil {
		t.Fatal("runMemorySkillsSync should return a filesystem error")
	}
	var result learning.SkillSyncResult
	if err := json.Unmarshal(out.Bytes(), &result); err != nil {
		t.Fatalf("json output %q: %v", out.String(), err)
	}
	if len(result.Skills) != 1 || result.Skills[0].Action != learning.SkillSyncActionRewrite || result.Skills[0].Error == "" {
		t.Fatalf("result = %#v", result)
	}
}

func TestMemorySkillsSyncKeepReportsReplacementInTextAndJSON(t *testing.T) {
	logPath, project := writeMemoryCommandFixture(t)
	resetMemoryOpts(t)
	memoryOpts.userMode = true
	memoryOpts.logPath = logPath
	memoryOpts.projectPath = project
	memoryOpts.keep = true
	oldCandidate, oldMemory := testApprovedCommandMemory()
	replacementCandidate, replacementMemory := testApprovedCommandMemory()
	replacementCandidate.ID = "candidate-replacement"
	replacementCandidate.MemoryID = "memory-replacement"
	replacementCandidate.Title = "Debugging pattern: Inspect package smoke"
	replacementMemory.ID = replacementCandidate.MemoryID
	replacementMemory.CandidateID = replacementCandidate.ID
	replacementMemory.Title = replacementCandidate.Title
	store := memoryStore()
	for _, candidate := range []asymptoteobserve.LearningCandidateV1{oldCandidate, replacementCandidate} {
		if err := store.PutCandidate(candidate); err != nil {
			t.Fatal(err)
		}
	}
	for _, memory := range []asymptoteobserve.LearningMemoryV1{oldMemory, replacementMemory} {
		if err := store.PutMemory(memory); err != nil {
			t.Fatal(err)
		}
	}
	installed, err := learning.InstallSkill(project, oldCandidate, oldMemory, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := learning.SupersedeCandidate(store, oldCandidate.ID, replacementMemory.ID, "newer lesson"); err != nil {
		t.Fatal(err)
	}
	wantReplacementPath := filepath.Join(project, ".agents", "skills", learning.SkillSlug(replacementMemory), "SKILL.md")
	before, err := os.ReadFile(installed.Path)
	if err != nil {
		t.Fatal(err)
	}

	cmd := &cobra.Command{}
	var out bytes.Buffer
	cmd.SetOut(&out)
	if err := runMemorySkillsSync(cmd, nil); err != nil {
		t.Fatalf("runMemorySkillsSync text: %v", err)
	}
	oldRel, _ := filepath.Rel(project, installed.Path)
	replacementRel, _ := filepath.Rel(project, wantReplacementPath)
	wantText := strings.Join([]string{"keep", oldMemory.ID, oldRel, replacementMemory.ID, replacementRel}, "\t")
	if strings.TrimSpace(out.String()) != wantText {
		t.Fatalf("text output = %q, want %q", out.String(), wantText)
	}

	memoryOpts.jsonOutput = true
	out.Reset()
	if err := runMemorySkillsSync(cmd, nil); err != nil {
		t.Fatalf("runMemorySkillsSync JSON: %v", err)
	}
	var result learning.SkillSyncResult
	if err := json.Unmarshal(out.Bytes(), &result); err != nil {
		t.Fatalf("json output %q: %v", out.String(), err)
	}
	if len(result.Skills) != 1 || result.Skills[0].Action != learning.SkillSyncActionKeep || result.Skills[0].ReplacementMemoryID != replacementMemory.ID || result.Skills[0].ReplacementPath != wantReplacementPath {
		t.Fatalf("result = %#v", result)
	}
	after, err := os.ReadFile(installed.Path)
	if err != nil || !bytes.Equal(after, before) {
		t.Fatalf("--keep changed old skill: %v", err)
	}
	if _, err := os.Stat(wantReplacementPath); !os.IsNotExist(err) {
		t.Fatalf("--keep wrote replacement: %v", err)
	}
}

func TestMemorySkillsSyncTextReportsInstallAndRemovalError(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("read-only directory permissions are not enforced")
	}
	logPath, project := writeMemoryCommandFixture(t)
	resetMemoryOpts(t)
	memoryOpts.userMode = true
	memoryOpts.logPath = logPath
	memoryOpts.projectPath = project
	memoryOpts.yes = true
	oldCandidate, oldMemory := testApprovedCommandMemory()
	replacementCandidate, replacementMemory := testApprovedCommandMemory()
	replacementCandidate.ID = "candidate-replacement"
	replacementCandidate.MemoryID = "memory-replacement"
	replacementCandidate.Title = "Debugging pattern: Inspect package smoke"
	replacementMemory.ID = replacementCandidate.MemoryID
	replacementMemory.CandidateID = replacementCandidate.ID
	replacementMemory.Title = replacementCandidate.Title
	store := memoryStore()
	for _, candidate := range []asymptoteobserve.LearningCandidateV1{oldCandidate, replacementCandidate} {
		if err := store.PutCandidate(candidate); err != nil {
			t.Fatal(err)
		}
	}
	for _, memory := range []asymptoteobserve.LearningMemoryV1{oldMemory, replacementMemory} {
		if err := store.PutMemory(memory); err != nil {
			t.Fatal(err)
		}
	}
	installed, err := learning.InstallSkill(project, oldCandidate, oldMemory, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := learning.SupersedeCandidate(store, oldCandidate.ID, replacementMemory.ID, "newer lesson"); err != nil {
		t.Fatal(err)
	}
	oldDir := filepath.Dir(installed.Path)
	if err := os.Chmod(oldDir, 0555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(oldDir, 0755) })

	cmd := &cobra.Command{}
	var out bytes.Buffer
	cmd.SetOut(&out)
	syncErr := runMemorySkillsSync(cmd, nil)
	if syncErr == nil {
		t.Fatal("runMemorySkillsSync should return the removal error")
	}
	replacementPath := filepath.Join(project, ".agents", "skills", learning.SkillSlug(replacementMemory), "SKILL.md")
	oldRel, _ := filepath.Rel(project, installed.Path)
	replacementRel, _ := filepath.Rel(project, replacementPath)
	wantPrefix := strings.Join([]string{"replace", oldMemory.ID, oldRel, replacementMemory.ID, replacementRel}, "\t") + "\t"
	printedError := strings.TrimSpace(strings.TrimPrefix(out.String(), wantPrefix))
	if !strings.HasPrefix(out.String(), wantPrefix) || printedError == "" || !strings.Contains(syncErr.Error(), printedError) {
		t.Fatalf("text output = %q, want action and removal error", out.String())
	}
	if _, err := os.Stat(replacementPath); err != nil {
		t.Fatalf("replacement was not installed: %v", err)
	}
	if _, err := os.Stat(installed.Path); err != nil {
		t.Fatalf("old skill should remain after failed removal: %v", err)
	}
}

func TestMemorySkillsSyncSinglePartialReplaceStillAppliesWrite(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink setup is not portable to Windows CI")
	}
	logPath, project := writeMemoryCommandFixture(t)
	resetMemoryOpts(t)
	memoryOpts.userMode = true
	memoryOpts.logPath = logPath
	memoryOpts.projectPath = project
	memoryOpts.yes = true
	oldCandidate, oldMemory := testApprovedCommandMemory()
	replacementCandidate, replacementMemory := testApprovedCommandMemory()
	replacementCandidate.ID = "candidate-replacement"
	replacementCandidate.MemoryID = "memory-replacement"
	replacementCandidate.Title = "Debugging pattern: Inspect package smoke"
	replacementMemory.ID = replacementCandidate.MemoryID
	replacementMemory.CandidateID = replacementCandidate.ID
	replacementMemory.Title = replacementCandidate.Title
	store := memoryStore()
	for _, candidate := range []asymptoteobserve.LearningCandidateV1{oldCandidate, replacementCandidate} {
		if err := store.PutCandidate(candidate); err != nil {
			t.Fatal(err)
		}
	}
	for _, memory := range []asymptoteobserve.LearningMemoryV1{oldMemory, replacementMemory} {
		if err := store.PutMemory(memory); err != nil {
			t.Fatal(err)
		}
	}
	installed, err := learning.InstallSkill(project, oldCandidate, oldMemory, false)
	if err != nil {
		t.Fatal(err)
	}
	realOldDir := filepath.Join(project, "real-old-skill")
	if err := os.Rename(filepath.Dir(installed.Path), realOldDir); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realOldDir, filepath.Dir(installed.Path)); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if _, err := learning.SupersedeCandidate(store, oldCandidate.ID, replacementMemory.ID, "newer lesson"); err != nil {
		t.Fatal(err)
	}

	cmd := &cobra.Command{}
	var out bytes.Buffer
	cmd.SetOut(&out)
	syncErr := runMemorySkillsSync(cmd, nil)
	if syncErr == nil {
		t.Fatal("runMemorySkillsSync should report the linked old directory")
	}
	replacementPath := filepath.Join(project, ".agents", "skills", learning.SkillSlug(replacementMemory), "SKILL.md")
	if _, err := os.Stat(replacementPath); err != nil {
		t.Fatalf("validated replacement write was not applied: %v\n%s", err, out.String())
	}
	if !strings.HasPrefix(out.String(), "replace\t"+oldMemory.ID+"\t") {
		t.Fatalf("output = %q, want applied replace action", out.String())
	}
}

func TestMemorySkillsSyncTextDoesNotReportEmptyWhenListingFails(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("on Windows, reading a file as the .agents/skills directory reports a missing directory, not a listing error")
	}
	logPath, project := writeMemoryCommandFixture(t)
	resetMemoryOpts(t)
	memoryOpts.userMode = true
	memoryOpts.logPath = logPath
	memoryOpts.projectPath = project
	if err := os.MkdirAll(filepath.Join(project, ".agents"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(project, ".agents", "skills"), []byte("not a directory\n"), 0644); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&out)
	if err := runMemorySkillsSync(cmd, nil); err == nil {
		t.Fatal("runMemorySkillsSync should return the listing error")
	}
	if out.Len() != 0 {
		t.Fatalf("output = %q, want no empty-state message", out.String())
	}
}

func writeMemoryCommandFixture(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	project := filepath.Join(dir, "project")
	if err := os.MkdirAll(filepath.Join(project, ".git"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(project, ".git", "HEAD"), []byte("ref: refs/heads/main\n"), 0644); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(dir, "endpoint", "logs", "runtime.jsonl")
	if err := os.MkdirAll(filepath.Dir(logPath), 0755); err != nil {
		t.Fatal(err)
	}
	event := schema.Event{
		Timestamp:     "2026-09-21T01:00:00Z",
		Vendor:        schema.Vendor,
		Product:       schema.Product,
		SchemaVersion: schema.SchemaVersion,
		Event:         schema.EventInfo{ID: "event-1", Kind: "agent_runtime", Action: "prompt.submitted", Category: "prompt"},
		Severity:      schema.SeverityInfo,
		Endpoint:      schema.EndpointInfo{OS: "darwin"},
		Harness:       schema.HarnessInfo{Name: "cursor"},
		Session:       &schema.SessionInfo{ID: "s1", WorkingDirectory: project},
		Prompt:        &schema.PromptInfo{Text: "Fix flaky package smoke"},
		Message:       "Fix flaky package smoke",
		Repository:    project,
	}
	// A later OTLP metric sample with no session: it forms a single-event trace that
	// sorts above the session and must not be selected for evaluation.
	metric := schema.Event{
		Timestamp:     "2026-09-21T02:00:00Z",
		Vendor:        schema.Vendor,
		Product:       schema.Product,
		SchemaVersion: schema.SchemaVersion,
		Event:         schema.EventInfo{ID: "metric-1", Kind: "agent_runtime", Action: "metric.observed", Category: "metric"},
		Severity:      schema.SeverityInfo,
		Endpoint:      schema.EndpointInfo{OS: "darwin"},
		Harness:       schema.HarnessInfo{Name: "cursor"},
		Message:       "cursor.active_time.total",
	}
	var lines []byte
	for _, item := range []schema.Event{event, metric} {
		line, err := json.Marshal(item)
		if err != nil {
			t.Fatal(err)
		}
		lines = append(append(lines, line...), '\n')
	}
	if err := os.WriteFile(logPath, lines, 0644); err != nil {
		t.Fatal(err)
	}
	return logPath, project
}

func TestMemoryEvaluationsRunSkipsSessionlessTraces(t *testing.T) {
	logPath, project := writeMemoryCommandFixture(t)
	resetMemoryOpts(t)
	memoryOpts.logPath = logPath
	memoryOpts.projectPath = project
	memoryOpts.dryRun = true
	memoryOpts.jsonOutput = true

	var out bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&out)
	if err := runMemoryEvaluationsRun(cmd, nil); err != nil {
		t.Fatalf("runMemoryEvaluationsRun returned error: %v", err)
	}
	var result evaluationRunResult
	if err := json.Unmarshal(out.Bytes(), &result); err != nil {
		t.Fatalf("decode result: %v\n%s", err, out.String())
	}
	if result.TraceCount != 1 || len(result.Previews) != 1 || result.Previews[0].TraceID != "session:cursor:s1" {
		t.Fatalf("expected only the session trace to be selected, got %#v", result)
	}
	if result.Project == nil || result.Project.Path != project || result.Previews[0].Project.ID != result.Project.ID {
		t.Fatalf("with --project the result and every preview should name it, got %#v", result)
	}
}

// Without --project each trace is scoped to its own repository, so the result must
// not claim a single project that the stored records may not belong to.
func TestMemoryEvaluationsRunReportsProjectOnlyWhenPinned(t *testing.T) {
	logPath, project := writeMemoryCommandFixture(t)
	resetMemoryOpts(t)
	memoryOpts.logPath = logPath
	memoryOpts.dryRun = true
	memoryOpts.jsonOutput = true

	var out bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&out)
	if err := runMemoryEvaluationsRun(cmd, nil); err != nil {
		t.Fatalf("runMemoryEvaluationsRun returned error: %v", err)
	}
	var result evaluationRunResult
	if err := json.Unmarshal(out.Bytes(), &result); err != nil {
		t.Fatalf("decode result: %v\n%s", err, out.String())
	}
	if result.Project != nil {
		t.Fatalf("result should not name a project without --project, got %#v", result.Project)
	}
	want, err := learning.ResolveProject(project)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Previews) != 1 || result.Previews[0].Project.ID != want.ID {
		t.Fatalf("preview should carry the trace's repository %s, got %#v", want.ID, result.Previews)
	}
}

func TestMemoryCandidatesCreateScopesToTraceRepository(t *testing.T) {
	logPath, project := writeMemoryCommandFixture(t)
	resetMemoryOpts(t)
	memoryOpts.logPath = logPath
	// No --project: the trace recorded its repository, so memory must land there and
	// not in the reviewer's working directory.
	memoryOpts.traceID = "session:cursor:s1"
	memoryOpts.kind = asymptoteobserve.LearningMemoryKindDebuggingPattern
	memoryOpts.title = "Retry package smoke once"
	memoryOpts.bodyFile = "-"
	memoryOpts.tags = []string{"smoke", "smoke", " "}
	memoryOpts.jsonOutput = true

	var out bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&out)
	cmd.SetIn(strings.NewReader("Rerun package smoke once after confirming the failure is transient.\n"))
	if err := runMemoryCandidatesCreate(cmd, nil); err != nil {
		t.Fatalf("runMemoryCandidatesCreate returned error: %v", err)
	}
	var candidate asymptoteobserve.LearningCandidateV1
	if err := json.Unmarshal(out.Bytes(), &candidate); err != nil {
		t.Fatalf("decode candidate: %v\n%s", err, out.String())
	}
	want, err := learning.ResolveProject(project)
	if err != nil {
		t.Fatal(err)
	}
	if candidate.Project.ID != want.ID {
		t.Fatalf("candidate project = %#v, want %#v", candidate.Project, want)
	}
	if candidate.State != asymptoteobserve.LearningCandidateStateCandidate || candidate.SourceEvaluationID != "" {
		t.Fatalf("candidate = %#v", candidate)
	}
	if candidate.Body != "Rerun package smoke once after confirming the failure is transient." {
		t.Fatalf("body = %q", candidate.Body)
	}
	if len(candidate.Evidence) != 1 || candidate.Evidence[0].TraceID != "session:cursor:s1" || len(candidate.Evidence[0].EventIDs) != 1 {
		t.Fatalf("evidence = %#v", candidate.Evidence)
	}
	if strings.Join(candidate.Tags, ",") != "smoke" {
		t.Fatalf("tags = %#v", candidate.Tags)
	}

	stored, err := memoryStore().ListCandidates(learning.Query{ProjectID: want.ID})
	if err != nil {
		t.Fatal(err)
	}
	if len(stored) != 1 || stored[0].ID != candidate.ID {
		t.Fatalf("stored candidates = %#v", stored)
	}

	// The authored candidate approves like any other, and the memory carries its text.
	memoryOpts.kind, memoryOpts.title, memoryOpts.bodyFile, memoryOpts.tags = "", "", "", nil
	memoryOpts.reason = "reviewed"
	var approved bytes.Buffer
	cmd.SetOut(&approved)
	memoryOpts.yes = true
	if err := runMemoryCandidatesApprove(cmd, []string{candidate.ID}); err != nil {
		t.Fatalf("runMemoryCandidatesApprove returned error: %v", err)
	}
	if !strings.Contains(approved.String(), `"approved"`) || !strings.Contains(approved.String(), "Rerun package smoke once") {
		t.Fatalf("approve output = %s", approved.String())
	}
}

func TestMemoryCandidatesCreateRejectsUnknownKind(t *testing.T) {
	logPath, project := writeMemoryCommandFixture(t)
	resetMemoryOpts(t)
	memoryOpts.logPath = logPath
	memoryOpts.projectPath = project
	memoryOpts.traceID = "session:cursor:s1"
	memoryOpts.kind = "anecdote"
	memoryOpts.title = "t"
	memoryOpts.body = "b"
	cmd := &cobra.Command{}
	cmd.SetOut(&bytes.Buffer{})
	err := runMemoryCandidatesCreate(cmd, nil)
	if err == nil || !strings.Contains(err.Error(), "unknown memory kind") {
		t.Fatalf("expected unknown kind error, got %v", err)
	}
	if _, statErr := os.Stat(learning.PathForRuntimeLog(logPath)); !os.IsNotExist(statErr) {
		t.Fatalf("a rejected candidate must not create the store, stat err=%v", statErr)
	}
}

func resetMemoryOpts(t *testing.T) {
	t.Helper()
	previous := memoryOpts
	memoryOpts = struct {
		userMode     bool
		systemMode   bool
		logPath      string
		jsonOutput   bool
		projectPath  string
		limit        int
		page         int
		query        string
		match        string
		harness      string
		traceID      string
		since        string
		until        string
		dryRun       bool
		rescore      bool
		evaluator    string
		jevEndpoint  string
		jevAPIKey    string
		jevModel     string
		costPerTrace float64
		subqEndpoint string
		subqAPIKey   string
		subqModel    string
		timeout      time.Duration
		state        string
		status       string
		kind         string
		reason       string
		replacement  string
		force        bool
		keep         bool
		title        string
		body         string
		bodyFile     string
		applies      string
		tags         []string
		yes          bool
		history      bool
		updates      string
	}{userMode: true, limit: 25, page: 1, match: learning.MatchAny, costPerTrace: learning.DefaultCostPerTrace}
	t.Cleanup(func() { memoryOpts = previous })
}

func testCommandCandidate(t *testing.T) asymptoteobserve.LearningCandidateV1 {
	t.Helper()
	candidate, ok := learning.CandidateFromEvaluation(asymptoteobserve.LearningEvaluationV1{
		SchemaVersion: asymptoteobserve.LearningSchemaVersion,
		ID:            "eval-command",
		Status:        asymptoteobserve.LearningEvaluationStatusCompleted,
		Score:         0.9,
		Project:       asymptoteobserve.LearningProjectV1{ID: "project-1"},
		Trace: asymptoteobserve.LearningTraceRefV1{
			ID:       "trace-command",
			Title:    "Fix flaky package smoke",
			Harness:  asymptoteobserve.TraceHarnessV1{Name: "cursor"},
			EventIDs: []string{"event-1"},
		},
		Questions: []asymptoteobserve.LearningEvaluationQuestionV1{
			{ID: "task_success", Probability: 0.9},
			{ID: "reusable_correction", Probability: 0.9},
			{ID: "evidence_supported", Probability: 0.9},
		},
	})
	if !ok {
		t.Fatal("candidate not created")
	}
	return candidate
}

func testApprovedCommandMemory() (asymptoteobserve.LearningCandidateV1, asymptoteobserve.LearningMemoryV1) {
	project := asymptoteobserve.LearningProjectV1{ID: "project-1"}
	evidence := []asymptoteobserve.LearningEvidenceV1{{TraceID: "trace-1", Summary: "Retry fixed a transient failure"}}
	candidate := asymptoteobserve.LearningCandidateV1{
		ID:       "candidate-approved",
		MemoryID: "memory-approved",
		State:    asymptoteobserve.LearningCandidateStateApproved,
		Kind:     asymptoteobserve.LearningMemoryKindDebuggingPattern,
		Title:    "Debugging pattern: Retry package smoke",
		Body:     "Rerun package smoke once after confirming the error is transient.",
		Project:  project,
		Evidence: evidence,
	}
	memory := asymptoteobserve.LearningMemoryV1{
		ID:            candidate.MemoryID,
		CandidateID:   candidate.ID,
		Kind:          candidate.Kind,
		Title:         candidate.Title,
		Body:          candidate.Body,
		Applicability: "when package smoke fails transiently",
		Tags:          []string{"beacon", "debugging_pattern"},
		Project:       project,
		Evidence:      evidence,
	}
	return candidate, memory
}

// Issue #620: evaluations stored by earlier releases carry reason "noul", the Jev
// question type, not a rationale. The text view must not present it as one.
func TestMemoryEvaluationsShowHidesPlaceholderReason(t *testing.T) {
	logPath, project := writeMemoryCommandFixture(t)
	resetMemoryOpts(t)
	memoryOpts.userMode = true
	memoryOpts.logPath = logPath
	memoryOpts.projectPath = project
	eval := asymptoteobserve.LearningEvaluationV1{
		SchemaVersion: asymptoteobserve.LearningSchemaVersion,
		ID:            "eval-placeholder",
		Status:        asymptoteobserve.LearningEvaluationStatusCompleted,
		Score:         0.7,
		Project:       asymptoteobserve.LearningProjectV1{ID: "project-1"},
		Trace:         asymptoteobserve.LearningTraceRefV1{ID: "trace-placeholder"},
		Questions: []asymptoteobserve.LearningEvaluationQuestionV1{
			{ID: "task_success", Probability: 0.43, Reason: "noul"},
			{ID: "reusable_correction", Probability: 0.78, Reason: "Retry isolates the flaky step."},
		},
	}
	if err := memoryStore().PutEvaluation(eval); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&out)
	if err := runMemoryEvaluationsShow(cmd, []string{eval.ID}); err != nil {
		t.Fatalf("runMemoryEvaluationsShow returned error: %v", err)
	}
	if strings.Contains(out.String(), "noul") {
		t.Fatalf("show printed the placeholder reason:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "Retry isolates the flaky step.") {
		t.Fatalf("show dropped a real reason:\n%s", out.String())
	}
}

func TestMemoryListFiltersCheckTheirValues(t *testing.T) {
	logPath, project := writeMemoryCommandFixture(t)
	resetMemoryOpts(t)
	memoryOpts.logPath = logPath
	memoryOpts.projectPath = project
	resolved, err := learning.ResolveProject(project)
	if err != nil {
		t.Fatal(err)
	}
	store := memoryStore()
	for _, status := range []string{asymptoteobserve.LearningEvaluationStatusCompleted, asymptoteobserve.LearningEvaluationStatusFailed} {
		if err := store.PutEvaluation(asymptoteobserve.LearningEvaluationV1{
			SchemaVersion: asymptoteobserve.LearningSchemaVersion,
			ID:            "eval-" + status,
			Status:        status,
			Project:       resolved,
			Trace:         asymptoteobserve.LearningTraceRefV1{ID: "trace-" + status},
		}); err != nil {
			t.Fatal(err)
		}
	}
	for _, state := range []string{asymptoteobserve.LearningCandidateStateCandidate, asymptoteobserve.LearningCandidateStateRejected} {
		candidate := testCommandCandidate(t)
		candidate.ID, candidate.State, candidate.Project = "candidate-"+state, state, resolved
		if err := store.PutCandidate(candidate); err != nil {
			t.Fatal(err)
		}
	}

	list := func(run func(*cobra.Command, []string) error) (string, error) {
		var out bytes.Buffer
		cmd := &cobra.Command{}
		cmd.SetOut(&out)
		err := run(cmd, nil)
		return out.String(), err
	}

	memoryOpts.status = asymptoteobserve.LearningEvaluationStatusFailed
	got, err := list(runMemoryEvaluationsList)
	if err != nil || !strings.Contains(got, "eval-failed") || strings.Contains(got, "eval-completed") {
		t.Fatalf("evaluations list --status failed = %q, %v; want only eval-failed", got, err)
	}
	memoryOpts.status = ""

	memoryOpts.state = asymptoteobserve.LearningCandidateStateRejected
	got, err = list(runMemoryCandidatesList)
	if err != nil || !strings.Contains(got, "candidate-rejected") || strings.Contains(got, "candidate-candidate") {
		t.Fatalf("candidates list --state rejected = %q, %v; want only candidate-rejected", got, err)
	}
	memoryOpts.state = ""

	for _, tc := range []struct {
		name  string
		set   func()
		run   func(*cobra.Command, []string) error
		error string
	}{
		{"candidate state", func() { memoryOpts.state = "pending" }, runMemoryCandidatesList, `state must be one of candidate, approved, rejected, superseded, not "pending"`},
		{"candidate kind", func() { memoryOpts.kind = "anecdote" }, runMemoryCandidatesList, `kind must be one of workflow, correction, debugging_pattern, gotcha, convention, not "anecdote"`},
		{"memory kind", func() { memoryOpts.kind = "anecdote" }, runMemoryList, `kind must be one of workflow, correction, debugging_pattern, gotcha, convention, not "anecdote"`},
		{"memory match", func() { memoryOpts.match = "sometimes" }, runMemoryList, `match must be one of any, all, not "sometimes"`},
		{"evaluation status", func() { memoryOpts.status = "dry_run" }, runMemoryEvaluationsList, `status must be one of completed, failed, not "dry_run"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			memoryOpts.state, memoryOpts.kind, memoryOpts.status = "", "", ""
			tc.set()
			if _, err := list(tc.run); err == nil || err.Error() != tc.error {
				t.Fatalf("error = %v, want %q", err, tc.error)
			}
		})
	}
}

func TestMemoryListTreatsZeroByteStoreAsEmpty(t *testing.T) {
	resetMemoryOpts(t)
	logPath := filepath.Join(t.TempDir(), "endpoint", "logs", "runtime.jsonl")
	if err := os.MkdirAll(filepath.Dir(logPath), 0o755); err != nil {
		t.Fatal(err)
	}
	path := learning.PathForRuntimeLog(logPath)
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	memoryOpts.logPath = logPath
	memoryOpts.jsonOutput = true
	memoryOpts.query = "dashboard"
	cmd := &cobra.Command{}
	var out bytes.Buffer
	cmd.SetOut(&out)
	if err := runMemoryList(cmd, nil); err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(out.String()) != "[]" {
		t.Fatalf("memory list = %q", out.String())
	}
	if info, err := os.Stat(path); err != nil || info.Size() != 0 {
		t.Fatalf("list changed zero-byte store: size=%d err=%v", info.Size(), err)
	}
}

// A failed evaluation is kept, so `evaluations list --status failed` finds the trace to retry. A
// retry that succeeds replaces it, and a later failure does not replace the completed result.
func TestMemoryEvaluationsRunKeepsAFailureUntilARetrySucceeds(t *testing.T) {
	t.Setenv("BEACON_EVALUATOR", "")
	logPath, project := writeMemoryCommandFixture(t)
	var evaluatorUp atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !evaluatorUp.Load() {
			http.Error(w, "overloaded", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte(`{"questions":[{"id":"task_success","probability":0.9},{"id":"reusable_correction","probability":0.8},{"id":"evidence_supported","probability":0.7}]}`))
	}))
	defer server.Close()

	resetMemoryOpts(t)
	memoryOpts.logPath = logPath
	memoryOpts.projectPath = project
	memoryOpts.jevEndpoint = server.URL
	memoryOpts.jevAPIKey = "test-key"
	memoryOpts.jevModel = "jev-test"
	run := func() error {
		memoryOpts.traceID = "session:cursor:s1"
		return runMemoryEvaluationsRun(&cobra.Command{}, nil)
	}
	listed := func(status string) string {
		t.Helper()
		memoryOpts.status = status
		var out bytes.Buffer
		cmd := &cobra.Command{}
		cmd.SetOut(&out)
		if err := runMemoryEvaluationsList(cmd, nil); err != nil {
			t.Fatalf("evaluations list --status %s: %v", status, err)
		}
		return out.String()
	}

	if err := run(); err == nil {
		t.Fatal("evaluations run succeeded against a failing evaluator")
	}
	if got := listed("failed"); !strings.Contains(got, "session:cursor:s1") {
		t.Fatalf("evaluations list --status failed = %q, want the failed trace", got)
	}

	evaluatorUp.Store(true)
	if err := run(); err != nil {
		t.Fatalf("retry: %v", err)
	}
	if got := listed("failed"); got != "" {
		t.Fatalf("evaluations list --status failed after a successful retry = %q, want none", got)
	}

	evaluatorUp.Store(false)
	memoryOpts.rescore = true
	if err := run(); err == nil {
		t.Fatal("evaluations run --rescore succeeded against a failing evaluator")
	}
	if got := listed("completed"); !strings.Contains(got, "session:cursor:s1") {
		t.Fatalf("evaluations list --status completed = %q; a later failure replaced the completed result", got)
	}
	if got := listed("failed"); got != "" {
		t.Fatalf("evaluations list --status failed = %q, want none", got)
	}
}

// A reply that skips a rubric question is a failure like any other: the batch stops there, the
// trace is stored as failed with the question named, nothing becomes a candidate, a retry answered
// in full replaces it, and a later reply that skips a question does not replace that.
func TestMemoryEvaluationsRunFailsAReplyThatSkipsAQuestion(t *testing.T) {
	t.Setenv("BEACON_EVALUATOR", "")
	logPath, project := writeMemoryCommandFixture(t)
	line, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	second := strings.NewReplacer(`"s1"`, `"s2"`, `"event-1"`, `"event-2"`, `"metric-1"`, `"metric-2"`).Replace(string(line))
	if err := os.WriteFile(logPath, append(line, second...), 0644); err != nil {
		t.Fatal(err)
	}
	// With reusable_correction counted as 0 this was (0.9 + 0.95) / 3 = 0.6167, a candidate.
	skips := `{"answers":{"task_success":{"type":"noul","noul":0.9},"evidence_supported":{"type":"noul","noul":0.95}}}`
	reply := skips
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		_, _ = w.Write([]byte(reply))
	}))
	defer server.Close()

	resetMemoryOpts(t)
	memoryOpts.logPath = logPath
	memoryOpts.projectPath = project
	memoryOpts.jevEndpoint = server.URL
	memoryOpts.jevAPIKey = "test-key"
	run := func() error {
		cmd := &cobra.Command{}
		cmd.SetOut(&bytes.Buffer{})
		return runMemoryEvaluationsRun(cmd, nil)
	}
	stored := func(status string) []asymptoteobserve.LearningEvaluationV1 {
		t.Helper()
		evals, err := memoryStore().ListEvaluations(learning.Query{ProjectPath: project, State: status})
		if err != nil {
			t.Fatal(err)
		}
		return evals
	}

	const want = "did not answer reusable_correction"
	if err := run(); err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("evaluations run error = %v, want %q", err, want)
	}
	if calls != 1 {
		t.Fatalf("evaluator calls = %d, want the batch to stop at the first of two traces", calls)
	}
	if failed := stored("failed"); len(failed) != 1 || !strings.Contains(failed[0].Error, want) {
		t.Fatalf("failed evaluations = %#v, want one naming the question", failed)
	}
	if candidates, err := memoryStore().ListCandidates(learning.Query{ProjectPath: project}); err != nil || len(candidates) != 0 {
		t.Fatalf("candidates = %#v, err %v, want none", candidates, err)
	}

	reply = `{"answers":{"task_success":{"type":"noul","noul":0.9},"reusable_correction":{"type":"noul","noul":0.8},"evidence_supported":{"type":"noul","noul":0.7}}}`
	if err := run(); err != nil {
		t.Fatalf("retry: %v", err)
	}
	if failed, completed := stored("failed"), stored("completed"); len(failed) != 0 || len(completed) != 2 {
		t.Fatalf("after the retry: %d failed, %d completed, want 0 and 2", len(failed), len(completed))
	}

	reply = skips
	memoryOpts.rescore = true
	if err := run(); err == nil {
		t.Fatal("evaluations run --rescore accepted a reply that skips a question")
	}
	if failed, completed := stored("failed"), stored("completed"); len(failed) != 0 || len(completed) != 2 {
		t.Fatalf("after a later bad reply: %d failed, %d completed, want 0 and 2", len(failed), len(completed))
	}
}

// The --jev-endpoint and --jev-model flags used to default to the hosted TypeSafe
// values, so BEACON_JEV_ENDPOINT and BEACON_JEV_MODEL were never consulted even
// though the docs and the --jev-api-key help text promise them. Leaving the flags
// unset must fall through to the environment, then to the built-in defaults.
func TestMemoryEvaluationsRunHonoursJevEnvironment(t *testing.T) {
	logPath, project := writeMemoryCommandFixture(t)
	var gotModel string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer env-key" {
			t.Errorf("Authorization = %q, want Bearer env-key", r.Header.Get("Authorization"))
		}
		var req struct {
			Model string `json:"model"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("decode request: %v", err)
		}
		gotModel = req.Model
		_, _ = w.Write([]byte(`{"model":"typesafe-ai/jev","answers":{"task_success":{"type":"noul","noul":0.9},"reusable_correction":{"type":"noul","noul":0.8},"evidence_supported":{"type":"noul","noul":0.7}}}`))
	}))
	defer server.Close()

	t.Setenv("BEACON_JEV_ENDPOINT", server.URL)
	t.Setenv("BEACON_JEV_MODEL", "typesafe-ai/jev")
	t.Setenv("TYPESAFE_API_KEY", "env-key")
	t.Setenv("BEACON_JEV_API_KEY", "")

	resetMemoryOpts(t)
	memoryOpts.userMode = true
	memoryOpts.logPath = logPath
	memoryOpts.projectPath = project
	memoryOpts.traceID = "session:cursor:s1"
	memoryOpts.jsonOutput = true

	var out bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&out)
	if err := runMemoryEvaluationsRun(cmd, nil); err != nil {
		t.Fatalf("runMemoryEvaluationsRun returned error: %v", err)
	}
	if gotModel != "typesafe-ai/jev" {
		t.Fatalf("request model = %q, want typesafe-ai/jev", gotModel)
	}
	var result evaluationRunResult
	if err := json.Unmarshal(out.Bytes(), &result); err != nil {
		t.Fatalf("decode result: %v\n%s", err, out.String())
	}
	if len(result.Evaluations) != 1 {
		t.Fatalf("evaluations = %#v", result.Evaluations)
	}
	if got := result.Evaluations[0].Evaluator; !strings.Contains(got, server.URL) {
		t.Fatalf("evaluator endpoint = %q, want it to reference %s", got, server.URL)
	}
}

func TestJevEvaluatorOptionsPrecedence(t *testing.T) {
	cases := []struct {
		name         string
		flagEndpoint string
		flagModel    string
		flagKey      string
		env          map[string]string
		wantEndpoint string
		wantModel    string
		wantKey      string
	}{
		{
			name:         "defaults when nothing is set",
			env:          map[string]string{"BEACON_JEV_ENDPOINT": "", "BEACON_JEV_MODEL": "", "TYPESAFE_API_KEY": "", "BEACON_JEV_API_KEY": ""},
			wantEndpoint: learning.DefaultJevEndpoint,
			wantModel:    learning.DefaultJevModel,
		},
		{
			name: "environment overrides defaults",
			env: map[string]string{
				"BEACON_JEV_ENDPOINT": "https://gateway.example/typesafe/v1/systemone",
				"BEACON_JEV_MODEL":    "typesafe-ai/jev",
				"TYPESAFE_API_KEY":    "",
				"BEACON_JEV_API_KEY":  "fallback-key",
			},
			wantEndpoint: "https://gateway.example/typesafe/v1/systemone",
			wantModel:    "typesafe-ai/jev",
			wantKey:      "fallback-key",
		},
		{
			name:         "flags override environment",
			flagEndpoint: "https://flag.example/v1/systemone",
			flagModel:    "jev-1.13.0",
			flagKey:      "flag-key",
			env: map[string]string{
				"BEACON_JEV_ENDPOINT": "https://gateway.example/typesafe/v1/systemone",
				"BEACON_JEV_MODEL":    "typesafe-ai/jev",
				"TYPESAFE_API_KEY":    "env-key",
				"BEACON_JEV_API_KEY":  "fallback-key",
			},
			wantEndpoint: "https://flag.example/v1/systemone",
			wantModel:    "jev-1.13.0",
			wantKey:      "flag-key",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			resetMemoryOpts(t)
			memoryOpts.jevEndpoint = tc.flagEndpoint
			memoryOpts.jevModel = tc.flagModel
			memoryOpts.jevAPIKey = tc.flagKey

			got := jevEvaluatorOptions()
			if got.Endpoint != tc.wantEndpoint || got.Model != tc.wantModel || got.APIKey != tc.wantKey {
				t.Fatalf("jevEvaluatorOptions() = endpoint %q model %q key %q, want %q %q %q",
					got.Endpoint, got.Model, got.APIKey, tc.wantEndpoint, tc.wantModel, tc.wantKey)
			}
		})
	}
}

// SubQ's Decisions API is the same System One contract as Jev, so selecting it
// must send the same request to the SubQ endpoint with SUBQ_API_KEY and record
// the evaluation under the subq provider.
func TestMemoryEvaluationsRunWithSubQ(t *testing.T) {
	logPath, project := writeMemoryCommandFixture(t)
	var gotModel string
	var gotTypes []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer subq-key" {
			t.Errorf("Authorization = %q, want Bearer subq-key", r.Header.Get("Authorization"))
		}
		var req struct {
			Model     string                           `json:"model"`
			Questions map[string]struct{ Type string } `json:"questions"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("decode request: %v", err)
		}
		gotModel = req.Model
		for _, q := range req.Questions {
			gotTypes = append(gotTypes, q.Type)
		}
		_, _ = w.Write([]byte(`{"model":"subq-snap-preview","answers":{"task_success":{"type":"noul","noul":0.9},"reusable_correction":{"type":"noul","noul":0.8},"evidence_supported":{"type":"noul","noul":0.7}},"usage":{"input_tokens":120,"output_tokens":0}}`))
	}))
	defer server.Close()

	t.Setenv("BEACON_EVALUATOR", "subq")
	t.Setenv("BEACON_SUBQ_ENDPOINT", server.URL)
	t.Setenv("BEACON_SUBQ_MODEL", "")
	t.Setenv("SUBQ_API_KEY", "subq-key")
	t.Setenv("TYPESAFE_API_KEY", "jev-key-must-not-be-sent")

	resetMemoryOpts(t)
	memoryOpts.userMode = true
	memoryOpts.logPath = logPath
	memoryOpts.projectPath = project
	memoryOpts.traceID = "session:cursor:s1"
	memoryOpts.jsonOutput = true

	var out bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&out)
	if err := runMemoryEvaluationsRun(cmd, nil); err != nil {
		t.Fatalf("runMemoryEvaluationsRun returned error: %v", err)
	}
	if gotModel != learning.DefaultSubQModel {
		t.Fatalf("request model = %q, want %s", gotModel, learning.DefaultSubQModel)
	}
	if len(gotTypes) != len(learning.RubricQuestions) {
		t.Fatalf("question types = %v", gotTypes)
	}
	for _, typ := range gotTypes {
		if typ != "noul" {
			t.Fatalf("question type = %q, want noul", typ)
		}
	}
	var result evaluationRunResult
	if err := json.Unmarshal(out.Bytes(), &result); err != nil {
		t.Fatalf("decode result: %v\n%s", err, out.String())
	}
	if len(result.Evaluations) != 1 {
		t.Fatalf("evaluations = %#v", result.Evaluations)
	}
	if got, want := result.Evaluations[0].Evaluator, "subq:"+server.URL; got != want {
		t.Fatalf("evaluator = %q, want %q", got, want)
	}
}

func TestEvaluatorOptionsSelectsProvider(t *testing.T) {
	for k, v := range map[string]string{
		"BEACON_EVALUATOR": "", "BEACON_SUBQ_ENDPOINT": "", "BEACON_SUBQ_MODEL": "", "SUBQ_API_KEY": "", "BEACON_SUBQ_API_KEY": "fallback-subq",
		"BEACON_JEV_ENDPOINT": "", "BEACON_JEV_MODEL": "", "TYPESAFE_API_KEY": "", "BEACON_JEV_API_KEY": "",
	} {
		t.Setenv(k, v)
	}
	resetMemoryOpts(t)
	got, err := evaluatorOptions()
	if err != nil || got.Provider != learning.ProviderJev || got.Endpoint != learning.DefaultJevEndpoint {
		t.Fatalf("default evaluatorOptions() = %+v, %v; want Jev defaults", got, err)
	}

	memoryOpts.evaluator = "SubQ"
	got, err = evaluatorOptions()
	if err != nil {
		t.Fatal(err)
	}
	if got.Provider != learning.ProviderSubQ || got.Endpoint != learning.DefaultSubQEndpoint || got.Model != learning.DefaultSubQModel || got.APIKey != "fallback-subq" {
		t.Fatalf("subq evaluatorOptions() = %+v", got)
	}

	memoryOpts.subqEndpoint = "https://flag.example/v1/systemone"
	memoryOpts.subqModel = "subq-pinned"
	memoryOpts.subqAPIKey = "flag-key"
	t.Setenv("SUBQ_API_KEY", "env-key")
	got, _ = evaluatorOptions()
	if got.Endpoint != "https://flag.example/v1/systemone" || got.Model != "subq-pinned" || got.APIKey != "flag-key" {
		t.Fatalf("subq flags did not win: %+v", got)
	}

	memoryOpts.evaluator = "openai"
	if _, err := evaluatorOptions(); err == nil {
		t.Fatal("unknown evaluator was accepted")
	}
}

// --cost-per-trace replaced --jev-cost-per-trace when SubQ was added. Both spellings must set the
// estimate `memory evaluations run --dry-run` previews, driven through the real command line.
func TestMemoryEvaluationsRunCostPerTraceFlagsSetTheEstimate(t *testing.T) {
	for _, name := range []string{"cost-per-trace", "jev-cost-per-trace"} {
		t.Run(name, func(t *testing.T) {
			logPath, project := writeMemoryCommandFixture(t)
			resetMemoryOpts(t)
			flags := memoryEvaluationsRunCmd.Flags()
			t.Cleanup(func() {
				flags.VisitAll(func(f *pflag.Flag) { f.Changed = false })
				rootCmd.SetOut(nil)
				rootCmd.SetErr(nil)
				rootCmd.SetArgs(nil)
			})
			var out, stderr bytes.Buffer
			rootCmd.SetOut(&out)
			rootCmd.SetErr(&stderr)
			rootCmd.SetArgs([]string{"memory", "evaluations", "run", "--dry-run", "--json",
				"--log-path", logPath, "--project", project, "--trace", "session:cursor:s1", "--" + name, "0.03"})
			if err := rootCmd.Execute(); err != nil {
				t.Fatalf("memory evaluations run --%s: %v\n%s", name, err, stderr.String())
			}
			// Cobra prints the deprecation notice with OutOrStderr: stderr in a real run, but out here
			// because the test sets it. The JSON document follows it.
			doc := out.Bytes()[max(bytes.IndexByte(out.Bytes(), '{'), 0):]
			var result evaluationRunResult
			if err := json.Unmarshal(doc, &result); err != nil {
				t.Fatalf("decode result: %v\n%s", err, out.String())
			}
			if result.TraceCount != 1 || result.EstimatedCostUSD != 0.03 {
				t.Fatalf("--%s=0.03: trace count %d, estimate %v; want 1 trace at 0.03", name, result.TraceCount, result.EstimatedCostUSD)
			}
		})
	}
}

func TestMemoryEvaluationsListJSONIsAnEmptyArrayNotNull(t *testing.T) {
	testMemoryListJSONIsAnEmptyArray(t, runMemoryEvaluationsList)
}

func TestMemoryCandidatesListJSONIsAnEmptyArrayNotNull(t *testing.T) {
	testMemoryListJSONIsAnEmptyArray(t, runMemoryCandidatesList)
}

// testMemoryListJSONIsAnEmptyArray runs a memory list command with --json against a store that
// does not exist yet, then against an existing store whose records the query does not match.
// Both must print [] so scripts piping the output to jq '.[]' keep working.
func testMemoryListJSONIsAnEmptyArray(t *testing.T, run func(*cobra.Command, []string) error) {
	t.Helper()
	logPath, project := writeMemoryCommandFixture(t)
	resetMemoryOpts(t)
	memoryOpts.userMode = true
	memoryOpts.logPath = logPath
	memoryOpts.projectPath = project
	memoryOpts.jsonOutput = true
	dbPath := learning.PathForRuntimeLog(memoryLogPath())
	list := func(when string) {
		t.Helper()
		var out bytes.Buffer
		cmd := &cobra.Command{}
		cmd.SetOut(&out)
		if err := run(cmd, nil); err != nil {
			t.Fatalf("%s: list --json returned error: %v", when, err)
		}
		if strings.TrimSpace(out.String()) != "[]" {
			t.Fatalf("%s: empty listing must encode as [], got %q", when, out.String())
		}
	}
	if _, err := os.Stat(dbPath); !os.IsNotExist(err) {
		t.Fatalf("memory.db should not exist yet: %v", err)
	}
	list("missing store")

	candidate := testCommandCandidate(t)
	resolved, err := learning.ResolveProject(project)
	if err != nil {
		t.Fatal(err)
	}
	candidate.Project = resolved
	if err := memoryStore().PutCandidate(candidate); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dbPath); err != nil {
		t.Fatalf("memory.db should exist now: %v", err)
	}
	memoryOpts.query = "no record mentions this"
	list("existing store, no match")
}

func TestMemoryEditThenShowHistory(t *testing.T) {
	logPath, projectPath := writeMemoryCommandFixture(t)
	resetMemoryOpts(t)
	memoryOpts.userMode = true
	memoryOpts.logPath = logPath
	memoryOpts.projectPath = projectPath
	project, err := learning.ResolveProject(projectPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := memoryStore().PutMemory(asymptoteobserve.LearningMemoryV1{
		ID: "memory_old", CandidateID: "candidate_old", Project: project,
		Kind: asymptoteobserve.LearningMemoryKindGotcha, Title: "Old lesson", Body: "old",
	}); err != nil {
		t.Fatal(err)
	}

	memoryOpts.title = "Sharper lesson"
	memoryOpts.reason = "clearer title"
	memoryOpts.yes = true
	var editOut bytes.Buffer
	editCmd := &cobra.Command{}
	editCmd.SetOut(&editOut)
	if err := runMemoryEdit(editCmd, []string{"memory_old"}); err != nil {
		t.Fatalf("edit: %v", err)
	}
	latestID := learning.MemoryVersionID("memory_old", 2)
	if want := "Edited memory_old as version 2: " + latestID + "\n"; editOut.String() != want {
		t.Fatalf("edit output = %q, want %q", editOut.String(), want)
	}

	// The old ID now names the latest version, and the latest shows as usual.
	memoryOpts.title, memoryOpts.reason = "", ""
	if err := runMemoryShow(&cobra.Command{}, []string{"memory_old"}); err == nil || !strings.Contains(err.Error(), latestID) {
		t.Fatalf("show of the old version: %v", err)
	}
	var showOut bytes.Buffer
	showCmd := &cobra.Command{}
	showCmd.SetOut(&showOut)
	if err := runMemoryShow(showCmd, []string{latestID}); err != nil || !strings.Contains(showOut.String(), "Sharper lesson") {
		t.Fatalf("show latest: %v %q", err, showOut.String())
	}

	// --history works from either version.
	memoryOpts.history = true
	for _, id := range []string{"memory_old", latestID} {
		var out bytes.Buffer
		cmd := &cobra.Command{}
		cmd.SetOut(&out)
		if err := runMemoryShow(cmd, []string{id}); err != nil {
			t.Fatalf("show --history %s: %v", id, err)
		}
		text := out.String()
		for _, want := range []string{"Lineage memory_old", "v1\tmemory_old", "superseded by " + latestID, "Old lesson", "v2\t" + latestID, "latest", "Sharper lesson", "Reason clearer title"} {
			if !strings.Contains(text, want) {
				t.Fatalf("show --history %s output lacks %q:\n%s", id, want, text)
			}
		}
	}
	memoryOpts.jsonOutput = true
	var jsonOut bytes.Buffer
	jsonCmd := &cobra.Command{}
	jsonCmd.SetOut(&jsonOut)
	if err := runMemoryShow(jsonCmd, []string{"memory_old"}); err != nil {
		t.Fatal(err)
	}
	var history memoryHistoryResult
	if err := json.Unmarshal(jsonOut.Bytes(), &history); err != nil {
		t.Fatal(err)
	}
	if history.LineageID != "memory_old" || history.LatestID != latestID || len(history.Versions) != 2 {
		t.Fatalf("history JSON = %#v", history)
	}
}

func TestMemoryEditTakesTheStoreAndEditFlags(t *testing.T) {
	for _, name := range []string{"user", "system", "log-path", "json", "project", "title", "body", "body-file", "applicability", "kind", "tag", "reason"} {
		if memoryEditCmd.Flags().Lookup(name) == nil {
			t.Errorf("memory edit has no --%s flag", name)
		}
	}
	if memoryShowCmd.Flags().Lookup("history") == nil {
		t.Error("memory show has no --history flag")
	}
}

// Listing and showing pending candidates is read-only, including stores from
// before retirement and versioning were added. An update hint must not force a migration.
func TestMemoryCandidateHintsReadLegacyStore(t *testing.T) {
	logPath, projectPath := writeMemoryCommandFixture(t)
	resetMemoryOpts(t)
	memoryOpts.userMode = true
	memoryOpts.logPath = logPath
	memoryOpts.projectPath = projectPath
	memoryOpts.jsonOutput = true
	project, err := learning.ResolveProject(projectPath)
	if err != nil {
		t.Fatal(err)
	}
	store := memoryStore()
	db, err := sql.Open("sqlite", sqliteuri.File(store.Path(), nil))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, stmt := range []string{
		`CREATE TABLE evaluations (id TEXT PRIMARY KEY, project_id TEXT NOT NULL, trace_id TEXT NOT NULL, status TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL, rubric_hash TEXT NOT NULL, evaluator TEXT NOT NULL, evaluation_json TEXT NOT NULL)`,
		`CREATE TABLE candidates (id TEXT PRIMARY KEY, project_id TEXT NOT NULL, state TEXT NOT NULL, kind TEXT NOT NULL, title TEXT NOT NULL, source_evaluation_id TEXT, memory_id TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL, candidate_json TEXT NOT NULL)`,
		`CREATE TABLE memories (id TEXT PRIMARY KEY, candidate_id TEXT NOT NULL, project_id TEXT NOT NULL, kind TEXT NOT NULL, title TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL, superseded_by TEXT, memory_json TEXT NOT NULL)`,
		`PRAGMA user_version = 1`,
	} {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	memory := asymptoteobserve.LearningMemoryV1{ID: "memory_old", CandidateID: "candidate_old", Project: project,
		Kind: asymptoteobserve.LearningMemoryKindGotcha, Title: "Rerun package smoke once", Body: "Rerun package smoke once after a transient network failure."}
	candidate := asymptoteobserve.LearningCandidateV1{ID: "candidate_new", State: asymptoteobserve.LearningCandidateStateCandidate,
		Project: project, Kind: memory.Kind, Title: memory.Title, Body: memory.Body}
	m, err := json.Marshal(memory)
	if err != nil {
		t.Fatal(err)
	}
	c, err := json.Marshal(candidate)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO memories (id, candidate_id, project_id, kind, title, created_at, updated_at, memory_json) VALUES (?,?,?,?,?,?,?,?)`, memory.ID, memory.CandidateID, project.ID, memory.Kind, memory.Title, "", "", string(m)); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO candidates (id, project_id, state, kind, title, created_at, updated_at, candidate_json) VALUES (?,?,?,?,?,?,?,?)`, candidate.ID, project.ID, candidate.State, candidate.Kind, candidate.Title, "", "", string(c)); err != nil {
		t.Fatal(err)
	}
	check := func(t *testing.T, got learning.FlaggedCandidate) {
		t.Helper()
		if got.ID != candidate.ID || len(got.LikelyUpdates) != 1 || got.LikelyUpdates[0].MemoryID != memory.ID || got.LikelyUpdates[0].Version != 1 {
			t.Fatalf("legacy candidate hints = %#v", got)
		}
	}
	t.Run("list", func(t *testing.T) {
		var out bytes.Buffer
		cmd := &cobra.Command{}
		cmd.SetOut(&out)
		if err := runMemoryCandidatesList(cmd, nil); err != nil {
			t.Fatal(err)
		}
		var got []learning.FlaggedCandidate
		if err := json.Unmarshal(out.Bytes(), &got); err != nil || len(got) != 1 {
			t.Fatalf("list: %v, %s", err, out.String())
		}
		check(t, got[0])
	})
	t.Run("show", func(t *testing.T) {
		var out bytes.Buffer
		cmd := &cobra.Command{}
		cmd.SetOut(&out)
		if err := runMemoryCandidatesShow(cmd, []string{candidate.ID}); err != nil {
			t.Fatal(err)
		}
		var got learning.FlaggedCandidate
		if err := json.Unmarshal(out.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		check(t, got)
	})
	var version, columns int
	if err := db.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil || version != 1 {
		t.Fatalf("schema version changed: %d, %v", version, err)
	}
	if err := db.QueryRow(`SELECT count(*) FROM pragma_table_info('memories') WHERE name = 'retired_at'`).Scan(&columns); err != nil || columns != 0 {
		t.Fatalf("legacy schema changed: %d, %v", columns, err)
	}
}

func TestMemoryCandidatesFlagLikelyUpdatesAndApproveAsUpdate(t *testing.T) {
	logPath, projectPath := writeMemoryCommandFixture(t)
	resetMemoryOpts(t)
	memoryOpts.userMode = true
	memoryOpts.logPath = logPath
	memoryOpts.projectPath = projectPath
	project, err := learning.ResolveProject(projectPath)
	if err != nil {
		t.Fatal(err)
	}
	store := memoryStore()
	if err := store.PutMemory(asymptoteobserve.LearningMemoryV1{
		ID: "memory_old", CandidateID: "candidate_old", Project: project,
		Kind: asymptoteobserve.LearningMemoryKindGotcha, Title: "Rebuild the hooks binary before running cmd tests",
		Body: "The cmd tests install hooks, so run make build-hooks-current first.",
	}); err != nil {
		t.Fatal(err)
	}
	candidate := asymptoteobserve.LearningCandidateV1{
		SchemaVersion: asymptoteobserve.LearningSchemaVersion,
		ID:            "candidate_new",
		State:         asymptoteobserve.LearningCandidateStateCandidate,
		Kind:          asymptoteobserve.LearningMemoryKindGotcha,
		Title:         "Rebuild the hooks binary before running the cmd tests",
		Body:          "Run make build-hooks-current before go test ./cmd, which installs hooks.",
		Project:       project,
		Evidence:      []asymptoteobserve.LearningEvidenceV1{{TraceID: "trace-new"}},
	}
	if err := store.PutCandidate(candidate); err != nil {
		t.Fatal(err)
	}

	var listOut bytes.Buffer
	listCmd := &cobra.Command{}
	listCmd.SetOut(&listOut)
	if err := runMemoryCandidatesList(listCmd, nil); err != nil {
		t.Fatal(err)
	}
	wantHint := "  likely update of memory_old (similar title): beacon memory candidates approve candidate_new --updates memory_old --log-path " + shellQuote(logPath)
	if !strings.Contains(listOut.String(), wantHint+"\n") {
		t.Fatalf("list output lacks %q:\n%s", wantHint, listOut.String())
	}
	memoryOpts.jsonOutput = true
	var showOut bytes.Buffer
	showCmd := &cobra.Command{}
	showCmd.SetOut(&showOut)
	if err := runMemoryCandidatesShow(showCmd, []string{"candidate_new"}); err != nil {
		t.Fatal(err)
	}
	var shown learning.FlaggedCandidate
	if err := json.Unmarshal(showOut.Bytes(), &shown); err != nil {
		t.Fatal(err)
	}
	if shown.ID != "candidate_new" || len(shown.LikelyUpdates) != 1 || shown.LikelyUpdates[0].MemoryID != "memory_old" {
		t.Fatalf("show JSON = %#v", shown)
	}

	memoryOpts.jsonOutput = false
	memoryOpts.updates = "memory_old"
	memoryOpts.yes = true
	var approveOut bytes.Buffer
	approveCmd := &cobra.Command{}
	approveCmd.SetOut(&approveOut)
	if err := runMemoryCandidatesApprove(approveCmd, []string{"candidate_new"}); err != nil {
		t.Fatalf("approve --updates: %v", err)
	}
	latestID := learning.MemoryVersionID("memory_old", 2)
	if want := "Approved candidate_new as version 2 of memory_old: " + latestID + "\n"; approveOut.String() != want {
		t.Fatalf("approve output = %q, want %q", approveOut.String(), want)
	}
	memories, err := store.ListMemories(learning.Query{ProjectID: project.ID})
	if err != nil {
		t.Fatal(err)
	}
	if len(memories) != 1 || memories[0].ID != latestID || memories[0].CandidateID != "candidate_new" {
		t.Fatalf("memories after approve --updates = %#v", memories)
	}
	if memoryCandidatesApproveCmd.Flags().Lookup("updates") == nil {
		t.Fatal("candidates approve has no --updates flag")
	}
}

func TestMemoryEvaluationsRunSkipsCompletedEvaluations(t *testing.T) {
	t.Setenv("BEACON_EVALUATOR", "")
	logPath, project := writeMemoryCommandFixture(t)
	first, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	second := strings.NewReplacer(`"s1"`, `"s2"`, `"event-1"`, `"event-2"`, `"metric-1"`, `"metric-2"`).Replace(string(first))
	if err := os.WriteFile(logPath, append(first, second...), 0o600); err != nil {
		t.Fatal(err)
	}

	var calls atomic.Int32
	var scoreResp atomic.Value
	scoreResp.Store(`{"answers":{"task_success":{"type":"noul","noul":0.9},"reusable_correction":{"type":"noul","noul":0.8},"evidence_supported":{"type":"noul","noul":0.7}}}`)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = w.Write([]byte(scoreResp.Load().(string)))
	}))
	defer server.Close()

	resetMemoryOpts(t)
	memoryOpts.userMode = true
	memoryOpts.logPath = logPath
	memoryOpts.projectPath = project
	memoryOpts.jevEndpoint = server.URL
	memoryOpts.jevAPIKey = "test-key"
	memoryOpts.costPerTrace = 0.01

	runJSON := func() evaluationRunResult {
		t.Helper()
		memoryOpts.jsonOutput = true
		var out bytes.Buffer
		cmd := &cobra.Command{}
		cmd.SetOut(&out)
		if err := runMemoryEvaluationsRun(cmd, nil); err != nil {
			t.Fatalf("runMemoryEvaluationsRun: %v", err)
		}
		var result evaluationRunResult
		if err := json.Unmarshal(out.Bytes(), &result); err != nil {
			t.Fatalf("decode result: %v\n%s", err, out.String())
		}
		return result
	}
	runText := func() string {
		t.Helper()
		memoryOpts.jsonOutput = false
		var out bytes.Buffer
		cmd := &cobra.Command{}
		cmd.SetOut(&out)
		if err := runMemoryEvaluationsRun(cmd, nil); err != nil {
			t.Fatalf("runMemoryEvaluationsRun: %v", err)
		}
		return out.String()
	}

	// Score s1 first.
	memoryOpts.traceID = "session:cursor:s1"
	firstResult := runJSON()
	if calls.Load() != 1 || len(firstResult.Evaluations) != 1 || firstResult.SkippedCount != 0 {
		t.Fatalf("first run: calls=%d result=%#v", calls.Load(), firstResult)
	}
	eval1 := firstResult.Evaluations[0]

	// Dry-run over both traces reports s1 as skipped and estimates cost only for s2.
	memoryOpts.traceID = ""
	memoryOpts.dryRun = true
	var rawDry bytes.Buffer
	rawDryCmd := &cobra.Command{}
	rawDryCmd.SetOut(&rawDry)
	memoryOpts.jsonOutput = true
	if err := runMemoryEvaluationsRun(rawDryCmd, nil); err != nil {
		t.Fatalf("runMemoryEvaluationsRun dry-run: %v", err)
	}
	if calls.Load() != 1 {
		t.Fatalf("dry-run called evaluator: calls=%d", calls.Load())
	}
	var dryMap map[string]any
	if err := json.Unmarshal(rawDry.Bytes(), &dryMap); err != nil {
		t.Fatalf("decode raw dry-run JSON: %v\n%s", err, rawDry.String())
	}
	for _, key := range []string{"dry_run", "trace_count", "skipped_count", "estimated_calls", "estimated_cost_usd", "previews", "skipped"} {
		if _, ok := dryMap[key]; !ok {
			t.Fatalf("dry-run JSON missing key %q: %s", key, rawDry.String())
		}
	}
	var dryJSON evaluationRunResult
	if err := json.Unmarshal(rawDry.Bytes(), &dryJSON); err != nil {
		t.Fatalf("decode dry-run result: %v\n%s", err, rawDry.String())
	}
	if dryJSON.TraceCount != 2 || dryJSON.SkippedCount != 1 || dryJSON.EstimatedCalls != 1 || dryJSON.EstimatedCostUSD != 0.01 {
		t.Fatalf("dry-run JSON summary = %#v, want trace_count=2 skipped_count=1 estimated_calls=1 estimated_cost_usd=0.01", dryJSON)
	}
	if len(dryJSON.Previews) != 1 || dryJSON.Previews[0].TraceID != "session:cursor:s2" {
		t.Fatalf("dry-run previews = %#v, want only session:cursor:s2", dryJSON.Previews)
	}
	if len(dryJSON.Skipped) != 1 || dryJSON.Skipped[0].TraceID != "session:cursor:s1" || dryJSON.Skipped[0].EvaluationID != eval1.ID || dryJSON.Skipped[0].Reason != "already evaluated" || dryJSON.Skipped[0].Project.ID != eval1.Project.ID {
		t.Fatalf("dry-run skipped = %#v, want session:cursor:s1 (%s)", dryJSON.Skipped, eval1.ID)
	}

	dryText := runText()
	for _, want := range []string{
		"Selected 2 trace(s) (1 skipped); estimated Jev calls: 1; estimated cost: $0.01000",
		"session:cursor:s2\t",
		"Skipped: session:cursor:s1\t",
		"already evaluated (" + eval1.ID + ")",
	} {
		if !strings.Contains(dryText, want) {
			t.Fatalf("dry-run text missing %q:\n%s", want, dryText)
		}
	}

	// Dry-run with --rescore estimates calls and cost for all selected traces.
	memoryOpts.rescore = true
	dryRescore := runJSON()
	if dryRescore.TraceCount != 2 || dryRescore.SkippedCount != 0 || len(dryRescore.Skipped) != 0 || dryRescore.EstimatedCalls != 2 || dryRescore.EstimatedCostUSD != 0.02 || len(dryRescore.Previews) != 2 {
		t.Fatalf("dry-run --rescore = %#v, want 2 previews and 0 skipped", dryRescore)
	}
	memoryOpts.rescore = false
	memoryOpts.dryRun = false

	// Real run over both traces skips s1 and only scores s2.
	secondResult := runJSON()
	if got := calls.Load(); got != 2 {
		t.Fatalf("evaluator called %d times, want 2 (already-completed trace s1 should be skipped)", got)
	}
	if secondResult.TraceCount != 2 || secondResult.SkippedCount != 1 || secondResult.EstimatedCalls != 1 || secondResult.EstimatedCostUSD != 0.01 {
		t.Fatalf("second run summary = %#v, want trace_count=2 skipped_count=1 estimated_calls=1 estimated_cost_usd=0.01", secondResult)
	}
	if len(secondResult.Evaluations) != 1 || secondResult.Evaluations[0].Trace.ID != "session:cursor:s2" {
		t.Fatalf("second run evaluations = %#v, want only session:cursor:s2", secondResult.Evaluations)
	}
	if len(secondResult.Skipped) != 1 || secondResult.Skipped[0].TraceID != "session:cursor:s1" || secondResult.Skipped[0].EvaluationID != eval1.ID {
		t.Fatalf("second run skipped = %#v, want session:cursor:s1 (%s)", secondResult.Skipped, eval1.ID)
	}

	// Third run over all traces (both now completed) makes 0 evaluator calls and reports skipped in text.
	allSkippedText := runText()
	if calls.Load() != 2 {
		t.Fatalf("all-skipped run called evaluator: calls=%d", calls.Load())
	}
	for _, want := range []string{
		"Evaluated 0 trace(s) (2 skipped)",
		"Skipped: session:cursor:s1\talready evaluated (" + eval1.ID + ")",
		"Skipped: session:cursor:s2\talready evaluated (",
	} {
		if !strings.Contains(allSkippedText, want) {
			t.Fatalf("all-skipped text missing %q:\n%s", want, allSkippedText)
		}
	}
	if strings.Contains(allSkippedText, "wrote results to") {
		t.Fatalf("all-skipped text should not claim results were written:\n%s", allSkippedText)
	}

	// Dry-run after both are completed estimates 0 calls and $0.
	memoryOpts.dryRun = true
	dryAfter := runJSON()
	if dryAfter.TraceCount != 2 || dryAfter.SkippedCount != 2 || dryAfter.EstimatedCalls != 0 || dryAfter.EstimatedCostUSD != 0 || len(dryAfter.Previews) != 0 || len(dryAfter.Skipped) != 2 {
		t.Fatalf("dry-run after completion = %#v, want 2 skipped and 0 previews", dryAfter)
	}
	memoryOpts.dryRun = false

	// --rescore forces re-evaluation via the real CLI flag and updates the stored evaluation.
	scoreResp.Store(`{"answers":{"task_success":{"type":"noul","noul":0.6},"reusable_correction":{"type":"noul","noul":0.6},"evidence_supported":{"type":"noul","noul":0.6}}}`)
	flags := memoryEvaluationsRunCmd.Flags()
	t.Cleanup(func() {
		flags.VisitAll(func(f *pflag.Flag) { f.Changed = false })
		rootCmd.SetOut(nil)
		rootCmd.SetErr(nil)
		rootCmd.SetArgs(nil)
	})
	var cliOut, cliErr bytes.Buffer
	rootCmd.SetOut(&cliOut)
	rootCmd.SetErr(&cliErr)
	rootCmd.SetArgs([]string{
		"memory", "evaluations", "run", "--rescore", "--json",
		"--log-path", logPath, "--project", project,
		"--trace", "session:cursor:s1",
		"--jev-endpoint", server.URL, "--jev-api-key", "test-key",
	})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("memory evaluations run --rescore: %v\n%s", err, cliErr.String())
	}
	if calls.Load() != 3 {
		t.Fatalf("evaluator calls after --rescore = %d, want 3", calls.Load())
	}
	var rescoreResult evaluationRunResult
	if err := json.Unmarshal(cliOut.Bytes(), &rescoreResult); err != nil {
		t.Fatalf("decode --rescore result: %v\n%s", err, cliOut.String())
	}
	if rescoreResult.SkippedCount != 0 || len(rescoreResult.Skipped) != 0 || len(rescoreResult.Evaluations) != 1 {
		t.Fatalf("--rescore result = %#v, want 1 evaluation and 0 skipped", rescoreResult)
	}
	updated, ok, err := memoryStore().GetEvaluation(eval1.ID)
	if err != nil || !ok {
		t.Fatalf("GetEvaluation(%s): ok=%v err=%v", eval1.ID, ok, err)
	}
	if updated.Score < 0.59 || updated.Score > 0.61 {
		t.Fatalf("rescored evaluation score = %v, want ~0.60", updated.Score)
	}

	t.Run("only the grown session is scored again", func(t *testing.T) {
		next := strings.SplitN(string(first), "\n", 2)[0]
		next = strings.NewReplacer("event-1", "event-3", "01:00:00", "01:10:00").Replace(next)
		if err := os.WriteFile(logPath, []byte(string(first)+second+next+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		memoryOpts.traceID = ""
		memoryOpts.rescore = false
		before := calls.Load()
		result := runJSON()
		if calls.Load() != before+1 || len(result.Evaluations) != 1 || len(result.Skipped) != 1 {
			t.Fatalf("got %d calls, %d evaluated, %d skipped", calls.Load()-before, len(result.Evaluations), len(result.Skipped))
		}
		trace := result.Evaluations[0].Trace
		if trace.ID != "session:cursor:s1" || len(trace.EventIDs) != 2 || trace.EventIDs[1] != "event-3" || result.Skipped[0].TraceID != "session:cursor:s2" {
			t.Fatalf("evaluated %#v, skipped %#v", trace, result.Skipped)
		}
	})
}

func TestMemoryEvaluationsRunDoesNotSkipFailedDifferentRubricOrDifferentProject(t *testing.T) {
	t.Setenv("BEACON_EVALUATOR", "")
	logPath, projectA := writeMemoryCommandFixture(t)
	projectB := t.TempDir()

	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = w.Write([]byte(`{"answers":{"task_success":{"type":"noul","noul":0.9},"reusable_correction":{"type":"noul","noul":0.8},"evidence_supported":{"type":"noul","noul":0.7}}}`))
	}))
	defer server.Close()

	resetMemoryOpts(t)
	memoryOpts.userMode = true
	memoryOpts.logPath = logPath
	memoryOpts.projectPath = projectA
	memoryOpts.traceID = "session:cursor:s1"
	memoryOpts.jsonOutput = true
	memoryOpts.jevEndpoint = server.URL
	memoryOpts.jevAPIKey = "test-key"

	resolvedA, err := learning.ResolveProject(projectA)
	if err != nil {
		t.Fatal(err)
	}
	store := memoryStore()

	// Seed a failed evaluation for the current project + rubric and a completed evaluation for an old rubric.
	if err := store.PutEvaluation(asymptoteobserve.LearningEvaluationV1{
		Status:     asymptoteobserve.LearningEvaluationStatusFailed,
		Project:    resolvedA,
		RubricHash: learning.RubricHash(),
		Evaluator:  "jev:test",
		Trace:      asymptoteobserve.LearningTraceRefV1{ID: "session:cursor:s1", EventIDs: []string{"event-1"}},
		Error:      "transient error",
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.PutEvaluation(asymptoteobserve.LearningEvaluationV1{
		Status:     asymptoteobserve.LearningEvaluationStatusCompleted,
		Project:    resolvedA,
		RubricHash: "sha256:old-rubric",
		Evaluator:  "jev:test",
		Trace:      asymptoteobserve.LearningTraceRefV1{ID: "session:cursor:s1", EventIDs: []string{"event-1"}},
		Score:      0.5,
	}); err != nil {
		t.Fatal(err)
	}

	run := func() evaluationRunResult {
		t.Helper()
		var out bytes.Buffer
		cmd := &cobra.Command{}
		cmd.SetOut(&out)
		if err := runMemoryEvaluationsRun(cmd, nil); err != nil {
			t.Fatalf("runMemoryEvaluationsRun: %v", err)
		}
		var result evaluationRunResult
		if err := json.Unmarshal(out.Bytes(), &result); err != nil {
			t.Fatalf("decode result: %v\n%s", err, out.String())
		}
		return result
	}

	// Neither the failed current-rubric record nor the completed old-rubric record skips evaluation.
	memoryOpts.dryRun = true
	dry := run()
	if dry.SkippedCount != 0 || dry.EstimatedCalls != 1 || len(dry.Previews) != 1 {
		t.Fatalf("dry-run with failed + old-rubric records = %#v, want 1 preview and 0 skipped", dry)
	}

	memoryOpts.dryRun = false
	resA := run()
	if calls.Load() != 1 || resA.SkippedCount != 0 || len(resA.Evaluations) != 1 {
		t.Fatalf("run for projectA = %#v (calls=%d), want 1 evaluation and 0 skipped", resA, calls.Load())
	}

	// Same trace scoped to a different project must not be skipped.
	memoryOpts.projectPath = projectB
	resB := run()
	if calls.Load() != 2 || resB.SkippedCount != 0 || len(resB.Evaluations) != 1 {
		t.Fatalf("run for projectB = %#v (calls=%d), want 1 evaluation and 0 skipped", resB, calls.Load())
	}
}

func TestMemoryEvaluationsRunSkipsTraceCompletedMidBatch(t *testing.T) {
	t.Setenv("BEACON_EVALUATOR", "")
	logPath, project := writeMemoryCommandFixture(t)
	first, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	second := strings.NewReplacer(`"s1"`, `"s2"`, `"event-1"`, `"event-2"`, `"metric-1"`, `"metric-2"`).Replace(string(first))
	if err := os.WriteFile(logPath, append(first, second...), 0o600); err != nil {
		t.Fatal(err)
	}
	resolved, err := learning.ResolveProject(project)
	if err != nil {
		t.Fatal(err)
	}

	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		if n == 1 {
			// Simulate another concurrent run finishing the other trace while the first is in flight.
			var req struct {
				State struct {
					Trace struct {
						TraceID string `json:"trace_id"`
					} `json:"trace"`
				} `json:"state"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			other, eventID := "session:cursor:s2", "event-2"
			if req.State.Trace.TraceID == other {
				other, eventID = "session:cursor:s1", "event-1"
			}
			if err := learning.Open(learning.PathForRuntimeLog(logPath)).PutEvaluation(asymptoteobserve.LearningEvaluationV1{
				Status:     asymptoteobserve.LearningEvaluationStatusCompleted,
				Project:    resolved,
				RubricHash: learning.RubricHash(),
				Evaluator:  "jev:other",
				Trace:      asymptoteobserve.LearningTraceRefV1{ID: other, EventIDs: []string{eventID}},
				Score:      0.8,
			}); err != nil {
				t.Errorf("concurrent PutEvaluation: %v", err)
			}
		}
		_, _ = w.Write([]byte(`{"answers":{"task_success":{"type":"noul","noul":0.9},"reusable_correction":{"type":"noul","noul":0.8},"evidence_supported":{"type":"noul","noul":0.7}}}`))
	}))
	defer server.Close()

	resetMemoryOpts(t)
	memoryOpts.userMode = true
	memoryOpts.logPath = logPath
	memoryOpts.projectPath = project
	memoryOpts.jsonOutput = true
	memoryOpts.jevEndpoint = server.URL
	memoryOpts.jevAPIKey = "test-key"

	var out bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&out)
	if err := runMemoryEvaluationsRun(cmd, nil); err != nil {
		t.Fatalf("runMemoryEvaluationsRun: %v", err)
	}
	if calls.Load() != 1 {
		t.Fatalf("evaluator calls = %d, want 1 (trace completed mid-batch should be skipped)", calls.Load())
	}
	var result evaluationRunResult
	if err := json.Unmarshal(out.Bytes(), &result); err != nil {
		t.Fatalf("decode result: %v\n%s", err, out.String())
	}
	if result.TraceCount != 2 || result.SkippedCount != 1 || result.EstimatedCalls != 1 || len(result.Evaluations) != 1 || len(result.Skipped) != 1 {
		t.Fatalf("mid-batch result = %#v, want 1 evaluated and 1 skipped", result)
	}
}

func TestMemoryEvaluationsRunMixedProjectsWithoutProjectFlag(t *testing.T) {
	t.Setenv("BEACON_EVALUATOR", "")
	logPath, repoA := writeMemoryCommandFixture(t)
	repoB := t.TempDir()
	first, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	secondEvent := schema.Event{
		Timestamp:     "2026-09-21T01:05:00Z",
		Vendor:        schema.Vendor,
		Product:       schema.Product,
		SchemaVersion: schema.SchemaVersion,
		Event:         schema.EventInfo{ID: "event-2", Kind: "agent_runtime", Action: "agent.message", Category: "agent"},
		Severity:      schema.SeverityInfo,
		Endpoint:      schema.EndpointInfo{OS: "darwin"},
		Harness:       schema.HarnessInfo{Name: "cursor"},
		Session:       &schema.SessionInfo{ID: "s2", WorkingDirectory: repoB},
		Message:       "Run package smoke in repoB",
		Repository:    repoB,
	}
	secondLine, err := json.Marshal(secondEvent)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(logPath, append(first, append(secondLine, '\n')...), 0o600); err != nil {
		t.Fatal(err)
	}
	projA, err := learning.ResolveProject(repoA)
	if err != nil {
		t.Fatal(err)
	}
	projB, err := learning.ResolveProject(repoB)
	if err != nil {
		t.Fatal(err)
	}
	if err := learning.Open(learning.PathForRuntimeLog(logPath)).PutEvaluation(asymptoteobserve.LearningEvaluationV1{
		Status:     asymptoteobserve.LearningEvaluationStatusCompleted,
		Project:    projA,
		RubricHash: learning.RubricHash(),
		Evaluator:  "jev:test",
		Trace:      asymptoteobserve.LearningTraceRefV1{ID: "session:cursor:s1", EventIDs: []string{"event-1"}},
		Score:      0.8,
	}); err != nil {
		t.Fatal(err)
	}

	resetMemoryOpts(t)
	memoryOpts.userMode = true
	memoryOpts.logPath = logPath
	memoryOpts.dryRun = true
	memoryOpts.jsonOutput = true
	memoryOpts.costPerTrace = 0.01

	var out bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&out)
	if err := runMemoryEvaluationsRun(cmd, nil); err != nil {
		t.Fatalf("runMemoryEvaluationsRun: %v", err)
	}
	var result evaluationRunResult
	if err := json.Unmarshal(out.Bytes(), &result); err != nil {
		t.Fatalf("decode result: %v\n%s", err, out.String())
	}
	if result.Project != nil {
		t.Fatalf("top-level project should be omitted without --project, got %#v", result.Project)
	}
	if result.TraceCount != 2 || result.SkippedCount != 1 || result.EstimatedCalls != 1 || result.EstimatedCostUSD != 0.01 {
		t.Fatalf("mixed-project summary = %#v", result)
	}
	if len(result.Skipped) != 1 || result.Skipped[0].TraceID != "session:cursor:s1" || result.Skipped[0].Project.ID != projA.ID {
		t.Fatalf("skipped = %#v, want s1 in project %s", result.Skipped, projA.ID)
	}
	if len(result.Previews) != 1 || result.Previews[0].TraceID != "session:cursor:s2" || result.Previews[0].Project.ID != projB.ID {
		t.Fatalf("previews = %#v, want s2 in project %s", result.Previews, projB.ID)
	}
}

func TestMemorySupersedeRefusesAStaleReplacement(t *testing.T) {
	logPath, projectPath := writeMemoryCommandFixture(t)
	resetMemoryOpts(t)
	memoryOpts.userMode = true
	memoryOpts.logPath = logPath
	memoryOpts.projectPath = projectPath
	project, err := learning.ResolveProject(projectPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"old", "new"} {
		candidate, memory := testApprovedCommandMemory()
		candidate.ID, candidate.MemoryID, candidate.Project = "candidate_"+name, "memory_"+name, project
		memory.ID, memory.CandidateID, memory.Project = candidate.MemoryID, candidate.ID, project
		if err := memoryStore().PutCandidate(candidate); err != nil {
			t.Fatal(err)
		}
		if err := memoryStore().PutMemory(memory); err != nil {
			t.Fatal(err)
		}
	}
	var out bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&out)
	memoryOpts.replacement = "memory_new"
	if err := runMemoryCandidatesSupersede(cmd, []string{"candidate_old"}); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	memoryOpts.replacement = "memory_old"
	if err := runMemoryCandidatesSupersede(cmd, []string{"candidate_new"}); err == nil ||
		!strings.Contains(err.Error(), "memory_new") || out.Len() != 0 {
		t.Errorf("stale replacement: err=%v, output=%q; want error naming memory_new and no success output", err, out.String())
	}
	out.Reset()
	if err := runMemoryShow(cmd, []string{"memory_new"}); err != nil {
		t.Errorf("the active replacement is no longer readable: %v", err)
	}
}
