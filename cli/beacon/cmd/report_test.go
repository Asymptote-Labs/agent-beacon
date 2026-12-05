package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/agentreport"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/intel"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/intelapi"
)

const reportTestRule = `
id: report-test-root-delete
version: 1
title: Recursive delete of a root path
severity: high
status: stable
posture: detect
taxonomy:
  beacon_category: risky-command
match: 'e.event.action == "command.executed" && e.command.command.contains("rm -rf /")'
emit:
  reason: A recursive delete of a root path ran
tests:
  - name: pos
    verdict: match
    events:
      - event: { action: command.executed }
        command: { command: "rm -rf /" }
  - name: neg
    verdict: no_match
    events:
      - event: { action: command.executed }
        command: { command: "ls" }
`

func reportLine(at time.Time, harness, session, rest string) string {
	return fmt.Sprintf(`{"timestamp":%q,"vendor":"beacon","product":"endpoint-agent","schema_version":"1.0","severity":"info","endpoint":{"hostname":"h"},"harness":{"name":%q},"session":{"id":%q},%s}`,
		at.UTC().Format(time.RFC3339), harness, session, rest)
}

// reportFixture writes a runtime log with one window's worth of activity and an event older than
// the window, under a fresh home whose rule store is empty, and resets reportOpts.
func reportFixture(t *testing.T, rulesDir string) string {
	t.Helper()
	testenv.SetHome(t, t.TempDir())
	now := time.Now()
	recent, old := now.Add(-48*time.Hour), now.Add(-45*24*time.Hour)
	lines := []string{
		reportLine(recent, "claude_code", "s1", `"event":{"kind":"agent_runtime","action":"session.started","category":"session"}`),
		reportLine(recent, "claude_code", "s1", `"event":{"kind":"agent_runtime","action":"file.read","category":"file"},"file":{"path":"/home/alice/.aws/credentials","operation":"read"}`),
		reportLine(recent, "claude_code", "s1", `"event":{"kind":"agent_runtime","action":"command.executed","category":"command"},"command":{"command":"rm -rf / --no-preserve-root"}`),
		reportLine(recent, "claude_code", "s1", `"event":{"kind":"agent_runtime","action":"mcp.tool_invoked","category":"mcp"},"mcp":{"server":"github","tool":"search_issues"}`),
		reportLine(recent, "codex", "s2", `"event":{"kind":"agent_runtime","action":"token.usage","category":"metric"},"model":"claude-sonnet-4-5","gen_ai":{"usage":{"input_tokens":1000,"output_tokens":200}}`),
		reportLine(old, "cursor", "s0", `"event":{"kind":"agent_runtime","action":"session.started","category":"session"}`),
	}
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	if err := os.WriteFile(logPath, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	reportOpts.userMode, reportOpts.systemMode = true, false
	reportOpts.logPath, reportOpts.rulesDir, reportOpts.pricingFile = logPath, rulesDir, ""
	reportOpts.days, reportOpts.jsonOutput, reportOpts.intel, reportOpts.top = reportDefaultDays, true, false, 5
	return logPath
}

func runReportJSON(t *testing.T) agentreport.Report {
	t.Helper()
	cmd, buf := newCmd()
	cmd.SetErr(&strings.Builder{})
	if err := runReport(cmd, nil); err != nil {
		t.Fatalf("report: %v\n%s", err, buf.String())
	}
	var r agentreport.Report
	if err := json.Unmarshal(buf.Bytes(), &r); err != nil {
		t.Fatalf("report --json: %v\n%s", err, buf.String())
	}
	return r
}

func TestReportSummarizesTheWindowWithTheActiveRules(t *testing.T) {
	rulesDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(rulesDir, "root.rule.yaml"), []byte(reportTestRule), 0o644); err != nil {
		t.Fatal(err)
	}
	reportFixture(t, rulesDir)
	r := runReportJSON(t)

	if r.Sessions != 2 {
		t.Errorf("Sessions = %d, want 2: the cursor session is older than the window", r.Sessions)
	}
	if len(r.MCPServers) != 1 || r.MCPServers[0].Server != "github" {
		t.Errorf("MCPServers = %+v", r.MCPServers)
	}
	if len(r.RiskyCommands) != 1 || r.RiskyCommands[0].RuleID != "report-test-root-delete" {
		t.Errorf("RiskyCommands = %+v, want the rule's risky-command category used", r.RiskyCommands)
	}
	if len(r.TopFindings) != 1 || r.TopFindings[0].Session != "s1" {
		t.Errorf("TopFindings = %+v", r.TopFindings)
	}
	if r.Spend == nil || len(r.Models) != 1 || r.Models[0].Model != "claude-sonnet-4-5" {
		t.Errorf("Spend = %+v, Models = %+v, want the window's usage", r.Spend, r.Models)
	}
	// --rules runs that directory alone, which ships no catalog.
	if r.CredentialReads.Checked {
		t.Errorf("CredentialReads = %+v, want unchecked with a rule directory that has no catalog", r.CredentialReads)
	}
	if r.IntelChecked {
		t.Error("IntelChecked without --intel")
	}
}

// With no --rules, the baseline runs, and its credential catalog is what a credential read is.
func TestReportUsesTheBaselineCatalogForCredentialReads(t *testing.T) {
	reportFixture(t, "")
	r := runReportJSON(t)
	if !r.CredentialReads.Checked || r.CredentialReads.Reads != 1 || len(r.CredentialReads.Stores) != 1 || r.CredentialReads.Stores[0].ID != "aws-shared-credentials" {
		t.Fatalf("CredentialReads = %+v, want the AWS credentials read", r.CredentialReads)
	}
}

func TestReportTextNamesNoPath(t *testing.T) {
	reportFixture(t, "")
	reportOpts.jsonOutput = false
	cmd, buf := newCmd()
	cmd.SetErr(&strings.Builder{})
	if err := runReport(cmd, nil); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if !strings.Contains(out, "What your AI agents did in the last 30 days") || !strings.Contains(out, "AWS shared credentials file") {
		t.Errorf("report:\n%s", out)
	}
	if strings.Contains(out, "alice") || strings.Contains(out, "no-preserve-root") {
		t.Errorf("report quotes a path or a command line:\n%s", out)
	}
}

func TestReportRefusesANonPositiveWindow(t *testing.T) {
	reportFixture(t, "")
	reportOpts.days = 0
	cmd, _ := newCmd()
	if err := runReport(cmd, nil); err == nil || !strings.Contains(err.Error(), "--days") {
		t.Fatalf("err = %v, want a --days error", err)
	}
}

func TestReportIntelHonorsTheOffSwitch(t *testing.T) {
	reportFixture(t, "")
	t.Setenv(intel.EnvDisabled, "0")
	reportOpts.intel = true
	cmd, _ := newCmd()
	err := runReport(cmd, nil)
	if err == nil || !strings.Contains(err.Error(), "Beacon Intel") {
		t.Fatalf("err = %v, want Beacon Intel refused", err)
	}
}

func TestIntelVerdictsByNameKeysByConfiguredName(t *testing.T) {
	items := []intel.Installed{
		{Kind: "mcp", Q: "@modelcontextprotocol/server-github", Basis: intel.BasisNPM, Sources: []intel.InstalledSource{{Runtime: "claude_code", Name: "GitHub"}, {Runtime: "cursor", Name: "gh"}}},
		{Kind: "mcp", Q: "other-pkg", Basis: intel.BasisNPM, Sources: []intel.InstalledSource{{Runtime: "codex", Name: "gh"}}},
		{Kind: "skill", Q: "skill:acme/skills#pdf", Basis: intel.BasisSkillSource, Sources: []intel.InstalledSource{{Name: "pdf"}}},
		{Kind: "mcp", Q: "byname", Basis: intel.BasisServerName, Sources: []intel.InstalledSource{{Name: "internal"}}},
	}
	outcomes := []intelapi.CheckOutcome{
		{Status: "matched", Risk: "low", Guidance: "fine\x1b[31m"},
		{Status: "matched", Risk: "high"},
		{Status: "not_found"},
		{Status: "matched", Risk: "medium"},
	}
	got := intelVerdictsByName(items, outcomes)
	if v := got[agentreport.IntelKey("mcp", "github")]; v.Verdict != "low" || strings.ContainsRune(v.Summary, '\x1b') {
		t.Errorf("github = %+v, want low with the guidance made safe to print", v)
	}
	if v := got[agentreport.IntelKey("mcp", "gh")]; v.Verdict != "high" {
		t.Errorf("gh = %+v, want the riskier of its two lookups", v)
	}
	if v := got[agentreport.IntelKey("skill", "pdf")]; v.Verdict != "not_found" {
		t.Errorf("pdf = %+v, want not_found, never clean", v)
	}
	if v := got[agentreport.IntelKey("mcp", "internal")]; !v.NameOnly {
		t.Errorf("internal = %+v, want a name-only match marked", v)
	}
}
