package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/mcpaudit"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
)

func TestMCPAuditCommand(t *testing.T) {
	home, project := t.TempDir(), t.TempDir()
	testenv.SetHome(t, home)
	t.Chdir(project)
	configPath := filepath.Join(project, ".cursor", "mcp.json")
	if err := os.Mkdir(filepath.Dir(configPath), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath, []byte(`{"mcpServers":{"github":{"command":"test","args":["config-value-not-for-output"]},"linear":{"command":"test"}}}`), 0600); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(project, "runtime.jsonl")
	log := `{"timestamp":"` + time.Now().UTC().Format(time.RFC3339) + `","event":{"action":"mcp.tool_invoked"},"harness":{"name":"cursor"},"mcp":{"server":"github","tool":"get_issue"},"gen_ai":{"tool":{"call":{"arguments":"payload-not-for-output"}}}}` + "\n"
	if err := os.WriteFile(logPath, []byte(log), 0600); err != nil {
		t.Fatal(err)
	}
	run := func(options ...string) string {
		t.Helper()
		var out bytes.Buffer
		cmd := newMCPAuditCmd()
		cmd.SetOut(&out)
		cmd.SetArgs(append([]string{"--log-path", logPath}, options...))
		if err := cmd.Execute(); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(out.String(), "not-for-output") {
			t.Fatalf("private value in output: %s", &out)
		}
		return out.String()
	}
	var report mcpaudit.Report
	if err := json.Unmarshal([]byte(run("--json")), &report); err != nil {
		t.Fatal(err)
	}
	if len(report.Servers) != 2 || report.Servers[0].Status != mcpaudit.Used || report.Servers[0].Calls != 1 || report.Servers[1].Status != mcpaudit.NoCalls {
		t.Fatalf("report: %+v", report)
	}
	if table := run("--unused"); !strings.Contains(table, "linear") || !strings.Contains(table, "/mcpServers/linear") || strings.Contains(table, "github") {
		t.Fatalf("unused table: %s", table)
	}
	catalog := filepath.Join(project, "tools.json")
	if err := os.WriteFile(catalog, []byte(`{"version":1,"servers":[{"agent":"cursor","server":"github","tools":["get_issue","search_issues"]}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if table := run("--unused", "--tool-catalog", catalog); !strings.Contains(table, "search_issues") || strings.Contains(table, "get_issue") || !strings.Contains(table, "/mcpServers/linear") {
		t.Fatalf("unused tool under a used server or unused server missing: %s", table)
	}
	if err := os.WriteFile(logPath, []byte(log+"{private broken record\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(run("--unused", "--json")), &report); err != nil || report.Coverage.SkippedLogRecords != 1 || len(report.Servers) != 0 {
		t.Fatalf("incomplete log report: %+v, %v", report, err)
	}
	if err := os.WriteFile(logPath, []byte(log), 0600); err != nil {
		t.Fatal(err)
	}
	userConfig := filepath.Join(home, ".cursor", "mcp.json")
	if err := os.Mkdir(filepath.Dir(userConfig), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(userConfig, []byte("{broken config"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(run("--unused", "--json")), &report); err != nil || report.Coverage.IncompleteConfigs == 0 || len(report.Servers) != 0 {
		t.Fatalf("incomplete inventory report: %+v, %v", report, err)
	}
	cmd := newMCPAuditCmd()
	cmd.SetArgs([]string{"--log-path", logPath})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := cmd.ExecuteContext(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel: %v", err)
	}
	cmd = newMCPAuditCmd()
	cmd.SetArgs([]string{"--log-path", filepath.Join(project, "missing.jsonl")})
	if err := cmd.Execute(); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing log: %v", err)
	}
	cmd = newMCPAuditCmd()
	cmd.SetArgs([]string{"--log-path", logPath, "--tool-catalog", configPath})
	if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "--tool-catalog") {
		t.Fatalf("invalid catalog: %v", err)
	}
}
