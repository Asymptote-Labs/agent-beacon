package cmd

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/detect"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/learning"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

const memoryFindingsRule = `
id: credential-file-read
version: 1
title: Credential file read
severity: high
status: stable
posture: detect
match: 'e.event.action == "file.read" && e.file.path.endsWith("credentials")'
emit:
  reason: A credential file was read
tests:
  - name: credential file
    verdict: match
    events:
      - event: { action: file.read }
        file: { path: "/home/dev/.aws/credentials" }
  - name: ordinary file
    verdict: no_match
    events:
      - event: { action: file.read }
        file: { path: "README.md" }
`

const memoryFindingsCorrelationRule = `
id: read-then-handoff
version: 1
title: Read then handoff
severity: high
status: stable
posture: detect
correlation:
  scope: session
  window: 60s
  steps:
    - id: read
      match: 'e.event.action == "file.read"'
    - id: handoff
      match: 'e.event.action == "mcp.tool_invoked"'
emit:
  reason: A read was followed by a handoff
tests:
  - name: read then handoff
    verdict: match
    events:
      - timestamp: "2026-12-10T09:59:59Z"
        event: { action: file.read }
        session: { id: one }
      - timestamp: "2026-12-10T10:00:00Z"
        event: { action: mcp.tool_invoked }
        session: { id: one }
  - name: read only
    verdict: no_match
    events:
      - event: { action: file.read }
        session: { id: one }
`

func TestMemoryCandidatesFromFindingsGroupsRuleAcrossSessions(t *testing.T) {
	logPath, project := memoryFindingsFixture(t, []string{
		memoryFindingEvent(projectToken, "2026-12-10T10:00:00Z", "one", "event-one", "file.read", `,"file":{"path":"/home/dev/.aws/credentials"}`),
		memoryFindingEvent(projectToken, "2026-12-10T10:01:00Z", "two", "event-two", "file.read", `,"file":{"path":"/home/dev/.aws/credentials"}`),
	})
	project = filepath.Clean(project)
	rewriteProjectToken(t, logPath, project)

	result := runMemoryFindingsJSON(t, logPath, project, "")
	if result.Scanned != 2 || result.Findings != 2 || result.Denials != 0 || len(result.Candidates) != 1 {
		t.Fatalf("result = %#v", result)
	}
	candidate := result.Candidates[0]
	if candidate.Kind != "gotcha" || candidate.Title != "Scan rule credential-file-read fired in 2 sessions" || !strings.Contains(candidate.Body, "fired 2 times across 2 sessions") || len(candidate.Evidence) != 2 {
		t.Fatalf("candidate = %#v", candidate)
	}
	if candidate.Evidence[0].TraceID != "session:codex_cli:one" || candidate.Evidence[1].TraceID != "session:codex_cli:two" {
		t.Fatalf("evidence = %#v", candidate.Evidence)
	}

	// A later event changes the generated snapshot but not its stable ID. InsertCandidate
	// returns the original record, so reruns never duplicate or reset reviewed candidates.
	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, writeErr := fmt.Fprintln(f, strings.ReplaceAll(memoryFindingEvent(projectToken, "2026-12-10T10:02:00Z", "three", "event-three", "file.read", `,"file":{"path":"/home/dev/.aws/credentials"}`), projectToken, project))
	closeErr := f.Close()
	if writeErr != nil || closeErr != nil {
		t.Fatalf("append fixture: write=%v close=%v", writeErr, closeErr)
	}
	repeated := runMemoryFindingsJSON(t, logPath, project, "")
	if len(repeated.Candidates) != 1 || repeated.Candidates[0].ID != candidate.ID || len(repeated.Candidates[0].Evidence) != 2 {
		t.Fatalf("rerun changed or duplicated the first snapshot: %#v", repeated)
	}
	stored, err := learning.Open(learning.PathForRuntimeLog(logPath)).ListCandidates(learning.Query{ProjectPath: project})
	if err != nil || len(stored) != 1 {
		t.Fatalf("stored candidates = %#v, err=%v", stored, err)
	}
}

func TestMemoryCandidatesFromFindingsSinceDenialsAndRedaction(t *testing.T) {
	secret := "sk-abcdefghijklmnopqrstuvwxyz012345"
	logPath, project := memoryFindingsFixture(t, []string{
		"malformed line",
		memoryFindingEvent(projectToken, "", "missing-time", "missing-time", "approval.denied", `,"tool":{"name":"Bash","path":"deploy"}`),
		memoryFindingEvent(projectToken, "2026-12-10T09:59:59Z", "old", "old", "approval.denied", `,"tool":{"name":"Bash","path":"deploy"}`),
		memoryFindingEvent(projectToken, "2026-12-10T10:00:00Z", "one", "deny-one", "approval.denied", `,"tool":{"name":"Bash","path":"deploy api_key=`+secret+`"}`),
		memoryFindingEvent(projectToken, "2026-12-10T10:01:00Z", "two", "deny-two", "tool.invoked", `,"tool":{"name":"Bash","path":"deploy api_key=`+secret+`"},"policy":{"decision":"deny","enforcement":"enforce"}`),
	})
	rewriteProjectToken(t, logPath, project)
	result := runMemoryFindingsJSON(t, logPath, project, "2026-12-10T10:00:00Z")
	if result.Scanned != 2 || result.Findings != 0 || result.Denials != 2 || len(result.Candidates) != 1 {
		t.Fatalf("result = %#v", result)
	}
	if strings.Contains(result.Candidates[0].Body, secret) || !strings.Contains(result.Candidates[0].Body, "denied 2 attempts") {
		t.Fatalf("denial body leaked or lost its count: %q", result.Candidates[0].Body)
	}
}

func TestMemoryCandidatesFromFindingsKeepsMissingEventIDs(t *testing.T) {
	logPath, project := memoryFindingsFixture(t, []string{
		memoryFindingEvent(projectToken, "2026-12-10T10:00:00Z", "one", "", "file.read", `,"file":{"path":"/home/dev/.aws/credentials"}`),
	})
	rewriteProjectToken(t, logPath, project)
	result := runMemoryFindingsJSON(t, logPath, project, "")
	if result.Findings != 1 || len(result.Candidates) != 1 || len(result.Candidates[0].Evidence) != 1 {
		t.Fatalf("result = %#v", result)
	}
	if got := result.Candidates[0].Evidence[0].EventIDs; len(got) != 1 || got[0] != "line-1" {
		t.Fatalf("fallback event ids = %#v", got)
	}
}

func TestMemoryCandidatesFromFindingsContinuesWithoutRules(t *testing.T) {
	logPath, project := memoryFindingsFixture(t, []string{
		memoryFindingEvent(projectToken, "2026-12-10T10:00:00Z", "one", "deny", "approval.denied", `,"tool":{"name":"Read","path":"README.md"}`),
	})
	rewriteProjectToken(t, logPath, project)
	previousScan := memoryFindingsScan
	memoryFindingsScan = func(bool, string, func() ([]asymptoteobserve.Event, error)) (detect.ScanReport, error) {
		return detect.ScanReport{}, &detect.NoRulesError{}
	}
	t.Cleanup(func() { memoryFindingsScan = previousScan })
	result, stderr := runMemoryFindingsJSONWithStderr(t, logPath, project, "")
	if result.Denials != 1 || len(result.Candidates) != 1 || !strings.Contains(stderr, "no active threat rules; continuing with denied actions only") {
		t.Fatalf("result = %#v stderr = %q", result, stderr)
	}
}

func TestMemoryCandidatesFromFindingsNormalizesAndDeduplicatesCommandDenials(t *testing.T) {
	call := `,"tool":{"name":"Bash"},"command":{"command":"sudo /usr/bin/git status --short"},"gen_ai":{"tool":{"call":{"id":"call-1"}}}`
	logPath, project := memoryFindingsFixture(t, []string{
		memoryFindingEvent(projectToken, "2026-12-10T10:00:00Z", "one", "approval", "approval.rejected", call+`,"approval":{"decision":"rejected"}`),
		memoryFindingEvent(projectToken, "2026-12-10T10:00:01Z", "one", "policy", "tool.invoked", call+`,"policy":{"decision":"deny","enforcement":"enforce"}`),
	})
	rewriteProjectToken(t, logPath, project)
	result := runMemoryFindingsJSON(t, logPath, project, "")
	if result.Denials != 1 || len(result.Candidates) != 1 {
		t.Fatalf("result = %#v", result)
	}
	candidate := result.Candidates[0]
	for _, text := range []string{candidate.Title, candidate.Body, candidate.Applicability} {
		if strings.Contains(text, "status --short") {
			t.Fatalf("candidate copied full command: %q", text)
		}
	}
	if !strings.Contains(candidate.Body, "targeting git") {
		t.Fatalf("normalized target missing from %q", candidate.Body)
	}
}

func TestMemoryCandidatesFromFindingsSeparatesReusedCallIDDenials(t *testing.T) {
	denial := func(timestamp, eventID, action, path, policy string) string {
		event := memoryFindingEvent(projectToken, timestamp, "one", eventID, action,
			`,"tool":{"name":"Read","path":`+fmt.Sprintf("%q", path)+`},"gen_ai":{"tool":{"call":{"id":"call-1"}}}`+policy)
		return strings.Replace(event, `"harness":{"name":"codex"}`, `"harness":{"name":"devin-cli"}`, 1)
	}
	logPath, project := memoryFindingsFixture(t, []string{
		denial("2026-12-10T10:00:00Z", "deny-one", "approval.denied", "README.md", ""),
		denial("2026-12-10T10:00:01Z", "policy-one", "tool.invoked", "README.md", `,"policy":{"decision":"deny","enforcement":"enforce"}`),
		denial("2026-12-10T10:01:00Z", "deny-two", "approval.denied", "CONTRIBUTING.md", ""),
	})
	rewriteProjectToken(t, logPath, project)

	result := runMemoryFindingsJSON(t, logPath, project, "")
	if result.Denials != 2 || len(result.Candidates) != 2 {
		t.Fatalf("result = %#v", result)
	}
	titles := []string{result.Candidates[0].Title, result.Candidates[1].Title}
	if !strings.Contains(strings.Join(titles, "\n"), "README.md") || !strings.Contains(strings.Join(titles, "\n"), "CONTRIBUTING.md") {
		t.Fatalf("candidate titles = %#v", titles)
	}
	for _, candidate := range result.Candidates {
		if strings.Contains(candidate.Title, "README.md") && (len(candidate.Evidence) != 1 || len(candidate.Evidence[0].EventIDs) != 2) {
			t.Fatalf("approval and tool-call phases did not merge: %#v", candidate)
		}
	}
}

func TestMemoryCandidatesFromFindingsSincePreservesCorrelationContext(t *testing.T) {
	logPath, project := memoryFindingsFixture(t, []string{
		memoryFindingEvent(projectToken, "2026-12-10T09:59:59Z", "one", "read", "file.read", `,"file":{"path":"README.md"}`),
		memoryFindingEvent(projectToken, "2026-12-10T10:00:00Z", "one", "handoff", "mcp.tool_invoked", `,"mcp":{"server":"notes","tool":"save"}`),
	})
	rewriteProjectToken(t, logPath, project)
	if err := os.WriteFile(filepath.Join(detect.StoreDir(true), "read-then-handoff.rule.yaml"), []byte(memoryFindingsCorrelationRule), 0o600); err != nil {
		t.Fatal(err)
	}
	result := runMemoryFindingsJSON(t, logPath, project, "2026-12-10T10:00:00Z")
	if result.Scanned != 1 || result.Findings != 1 || len(result.Candidates) != 1 || len(result.Candidates[0].Evidence) != 1 || len(result.Candidates[0].Evidence[0].EventIDs) != 2 {
		t.Fatalf("result = %#v", result)
	}
}

func TestMemoryCandidatesFromFindingsEmptyTextAndInvalidSince(t *testing.T) {
	logPath, project := memoryFindingsFixture(t, nil)
	result := runMemoryFindingsJSON(t, logPath, project, "")
	if result.Scanned != 0 || len(result.Candidates) != 0 {
		t.Fatalf("empty result = %#v", result)
	}

	resetMemoryOpts(t)
	memoryOpts.logPath = logPath
	memoryOpts.projectPath = project
	memoryFindingsSince = "not-a-time"
	t.Cleanup(func() { memoryFindingsSince = "" })
	cmd := &cobra.Command{}
	cmd.SetOut(&bytes.Buffer{})
	if err := runMemoryCandidatesFromFindings(cmd, nil); err == nil || !strings.Contains(err.Error(), "since must be RFC3339") {
		t.Fatalf("invalid since error = %v", err)
	}

	memoryFindingsSince = ""
	memoryOpts.jsonOutput = false
	var out bytes.Buffer
	cmd.SetOut(&out)
	if err := runMemoryCandidatesFromFindings(cmd, nil); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "0 candidate group(s)") {
		t.Fatalf("text output = %q", out.String())
	}
}

func TestMemoryFindingHelpersCoverProjectAndTimeGuards(t *testing.T) {
	resetMemoryOpts(t)
	phases := []asymptoteobserve.PhaseView{
		{Event: asymptoteobserve.Event{Timestamp: "bad"}},
		{Event: asymptoteobserve.Event{Timestamp: "2026-12-10T09:59:59Z"}},
		{Event: asymptoteobserve.Event{Timestamp: "2026-12-10T10:00:00Z"}},
		{Event: asymptoteobserve.Event{Timestamp: "2026-12-10T10:00:01Z"}},
	}
	since, err := asymptoteobserve.ParseTimestamp("2026-12-10T10:00:00Z")
	if err != nil {
		t.Fatal(err)
	}
	if got := memoryPhasesSince(phases, since); len(got) != 2 || got[0].Event.Timestamp != "2026-12-10T10:00:00Z" {
		t.Fatalf("inclusive since result = %#v", got)
	}

	repositoryProject := filepath.Join(t.TempDir(), "repository")
	sessionProject := filepath.Join(t.TempDir(), "session")
	cwdProject := filepath.Join(t.TempDir(), "cwd")
	for _, path := range []string{repositoryProject, sessionProject, cwdProject} {
		if err := os.MkdirAll(path, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Chdir(cwdProject)
	groups := map[string]*memoryFindingProjectGroup{}
	projects := map[string]asymptoteobserve.LearningProjectV1{}
	for _, event := range []asymptoteobserve.Event{
		{Repository: repositoryProject},
		{Session: &asymptoteobserve.SessionInfo{WorkingDirectory: sessionProject}},
		{},
	} {
		if _, err := memoryFindingGroup(groups, projects, event); err != nil {
			t.Fatal(err)
		}
	}
	if len(groups) != 3 || len(projects) != 3 {
		t.Fatalf("project groups = %#v, want three", groups)
	}
	memoryOpts.projectPath = repositoryProject
	pinned := map[string]*memoryFindingProjectGroup{}
	pinnedProjects := map[string]asymptoteobserve.LearningProjectV1{}
	if _, err := memoryFindingGroup(pinned, pinnedProjects, asymptoteobserve.Event{Repository: sessionProject}); err != nil || len(pinned) != 1 {
		t.Fatalf("pinned project groups = %#v, err=%v", pinned, err)
	}
	if _, err := memoryFindingGroup(pinned, pinnedProjects, asymptoteobserve.Event{Repository: repositoryProject}); err != nil || len(pinnedProjects) != 1 {
		t.Fatalf("pinned project cache = %#v, err=%v", pinnedProjects, err)
	}
	if err := memoryCandidatesFromFindingsCmd.Args(memoryCandidatesFromFindingsCmd, []string{"extra"}); err == nil {
		t.Fatal("from-findings accepted a positional argument")
	}
	var warning bytes.Buffer
	warnDroppedMemoryFindings(&warning, 1)
	if got := warning.String(); !strings.Contains(got, "1 scan finding had no usable evidence") {
		t.Fatalf("dropped finding warning = %q", got)
	}
}

const projectToken = "PROJECT_PATH_TOKEN"

func memoryFindingsFixture(t *testing.T, lines []string) (string, string) {
	t.Helper()
	testenv.SetHome(t, t.TempDir())
	project := filepath.Join(t.TempDir(), "project")
	if err := os.MkdirAll(project, 0o755); err != nil {
		t.Fatal(err)
	}
	store := detect.StoreDir(true)
	if err := os.MkdirAll(store, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(store, "credential-file-read.rule.yaml"), []byte(memoryFindingsRule), 0o600); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	data := ""
	if len(lines) > 0 {
		data = strings.Join(lines, "\n") + "\n"
	}
	if err := os.WriteFile(logPath, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	return logPath, project
}

func rewriteProjectToken(t *testing.T, logPath, project string) {
	t.Helper()
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(logPath, []byte(strings.ReplaceAll(string(data), projectToken, filepath.ToSlash(project))), 0o600); err != nil {
		t.Fatal(err)
	}
}

func memoryFindingEvent(project, timestamp, session, eventID, action, fields string) string {
	return fmt.Sprintf(`{"timestamp":%q,"event":{"id":%q,"action":%q},"harness":{"name":"codex"},"session":{"id":%q,"working_directory":%q},"repository":%q%s}`,
		timestamp, eventID, action, session, project, project, fields)
}

func runMemoryFindingsJSON(t *testing.T, logPath, project, since string) memoryFindingsResult {
	result, _ := runMemoryFindingsJSONWithStderr(t, logPath, project, since)
	return result
}

func runMemoryFindingsJSONWithStderr(t *testing.T, logPath, project, since string) (memoryFindingsResult, string) {
	t.Helper()
	resetMemoryOpts(t)
	memoryOpts.userMode = true
	memoryOpts.logPath = logPath
	memoryOpts.projectPath = project
	memoryOpts.jsonOutput = true
	previousSince := memoryFindingsSince
	memoryFindingsSince = since
	t.Cleanup(func() { memoryFindingsSince = previousSince })
	var out bytes.Buffer
	var stderr bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&out)
	cmd.SetErr(&stderr)
	if err := runMemoryCandidatesFromFindings(cmd, nil); err != nil {
		t.Fatalf("runMemoryCandidatesFromFindings: %v", err)
	}
	var result memoryFindingsResult
	if err := json.Unmarshal(out.Bytes(), &result); err != nil {
		t.Fatalf("decode result: %v\n%s", err, out.String())
	}
	return result, stderr.String()
}
