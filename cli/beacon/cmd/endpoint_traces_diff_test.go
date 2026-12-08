package cmd

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/dashboard"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/pricing"
)

func TestEndpointTracesDiffCommandPlainAndJSON(t *testing.T) {
	logPath, _, _ := traceHistoryFixture(t, false, "")
	events := []map[string]interface{}{
		{
			"timestamp": "2026-10-12T10:00:00Z",
			"event":     map[string]interface{}{"id": "a1", "action": "prompt.submitted", "category": "prompt"},
			"harness":   map[string]interface{}{"name": "codex_cli"},
			"session":   map[string]interface{}{"id": "sa"},
			"prompt":    map[string]interface{}{"text": "Refactor\nauth"},
		},
		{
			"timestamp": "2026-10-12T10:00:10Z",
			"event":     map[string]interface{}{"id": "a2", "action": "token.usage", "category": "metric"},
			"harness":   map[string]interface{}{"name": "codex_cli"},
			"session":   map[string]interface{}{"id": "sa"},
			"model":     "gpt-5",
			"gen_ai":    map[string]interface{}{"usage": map[string]interface{}{"input_tokens": 1000, "output_tokens": 200}},
		},
		{
			"timestamp": "2026-10-12T10:00:20Z",
			"event":     map[string]interface{}{"id": "a3", "action": "file.modified", "category": "file"},
			"harness":   map[string]interface{}{"name": "codex_cli"},
			"session":   map[string]interface{}{"id": "sa"},
			"file":      map[string]interface{}{"path": "auth/a.go", "operation": "modify"},
		},
		{
			"timestamp": "2026-10-12T11:00:00Z",
			"event":     map[string]interface{}{"id": "b1", "action": "prompt.submitted", "category": "prompt"},
			"harness":   map[string]interface{}{"name": "claude_code"},
			"session":   map[string]interface{}{"id": "sb"},
			"prompt":    map[string]interface{}{"text": "Refactor auth"},
		},
		{
			"timestamp": "2026-10-12T11:00:10Z",
			"event":     map[string]interface{}{"id": "b2", "action": "token.usage", "category": "metric"},
			"harness":   map[string]interface{}{"name": "claude_code"},
			"session":   map[string]interface{}{"id": "sb"},
			"model":     "claude-sonnet-4-5",
			"gen_ai":    map[string]interface{}{"usage": map[string]interface{}{"input_tokens": 600, "output_tokens": 300, "cost_usd": 0.02}},
		},
		{
			"timestamp": "2026-10-12T11:00:20Z",
			"event":     map[string]interface{}{"id": "b3", "action": "command.executed", "category": "command"},
			"harness":   map[string]interface{}{"name": "claude_code"},
			"session":   map[string]interface{}{"id": "sb"},
			"command":   map[string]interface{}{"command": "go test ./auth", "exit_code": 0},
		},
		{
			"timestamp": "2026-10-12T11:00:30Z",
			"event":     map[string]interface{}{"id": "b4", "action": "file.modified", "category": "file"},
			"harness":   map[string]interface{}{"name": "claude_code"},
			"session":   map[string]interface{}{"id": "sb"},
			"file":      map[string]interface{}{"path": "auth/b.go", "operation": "modify"},
		},
	}
	var raw strings.Builder
	for _, ev := range events {
		b, err := json.Marshal(ev)
		if err != nil {
			t.Fatal(err)
		}
		raw.Write(b)
		raw.WriteByte('\n')
	}
	if err := os.WriteFile(logPath, []byte(raw.String()), 0o600); err != nil {
		t.Fatal(err)
	}

	// Verify command is wired on endpoint traces and rejects wrong argument count.
	sub, _, err := rootCmd.Find([]string{"endpoint", "traces", "diff"})
	if err != nil || sub != endpointTracesDiffCmd {
		t.Fatalf("rootCmd.Find(endpoint traces diff) = %v, err %v", sub, err)
	}
	if err := endpointTracesDiffCmd.Args(endpointTracesDiffCmd, []string{"only-one"}); err == nil {
		t.Fatal("expected ExactArgs(2) error for 1 arg")
	}

	var buf bytes.Buffer
	endpointTracesDiffCmd.SetOut(&buf)
	t.Cleanup(func() { endpointTracesDiffCmd.SetOut(nil) })

	// Plain-text output goes to cmd.OutOrStdout() and contains side-by-side metrics.
	endpointOpts.jsonOutput = false
	if err := endpointTracesDiffCmd.RunE(endpointTracesDiffCmd, []string{"session:codex_cli:sa", "session:claude_code:sb"}); err != nil {
		t.Fatalf("plain diff RunE failed: %v", err)
	}
	plain := buf.String()
	for _, want := range []string{
		"TRACE", "session:codex_cli:sa", "session:claude_code:sb",
		"TOKENS & COST", "Input tokens", "1000", "600", "-400",
		"TOOLS & ERRORS", "Tool calls",
		"COMMANDS", "go test ./auth",
		"FILES MODIFIED", "- [only A] auth/a.go", "+ [only B] auth/b.go",
	} {
		if !strings.Contains(plain, want) {
			t.Fatalf("plain output missing %q:\n%s", want, plain)
		}
	}
	if strings.Contains(strings.ToLower(plain), "duration") {
		t.Fatalf("plain output must not compare duration:\n%s", plain)
	}

	// JSON output goes to cmd.OutOrStdout() and unmarshals cleanly.
	buf.Reset()
	endpointOpts.jsonOutput = true
	if err := endpointTracesDiffCmd.RunE(endpointTracesDiffCmd, []string{"session:codex_cli:sa", "session:claude_code:sb"}); err != nil {
		t.Fatalf("json diff RunE failed: %v", err)
	}
	var parsed dashboard.TraceDiffResultV1
	if err := json.Unmarshal(buf.Bytes(), &parsed); err != nil {
		t.Fatalf("unmarshal json diff: %v\nbody: %s", err, buf.String())
	}
	if parsed.Tokens.Delta.TotalTokens != -300 || parsed.Commands.TotalB != 1 {
		t.Fatalf("unexpected json diff result: %+v", parsed)
	}

	// Missing trace ID returns a clear error.
	if err := endpointTracesDiffCmd.RunE(endpointTracesDiffCmd, []string{"session:codex_cli:sa", "session:cursor:missing"}); err == nil || !strings.Contains(err.Error(), "trace not found: session:cursor:missing") {
		t.Fatalf("missing trace err = %v", err)
	}
}

func TestEndpointTracesDiffTruncatesLongCommandsInPlainOnly(t *testing.T) {
	logPath, _, _ := traceHistoryFixture(t, false, "")
	longCmd := "echo " + strings.Repeat("x", 200)
	events := []map[string]interface{}{
		{
			"timestamp": "2026-10-12T10:00:00Z",
			"event":     map[string]interface{}{"id": "a1", "action": "command.executed", "category": "command"},
			"harness":   map[string]interface{}{"name": "codex_desktop"},
			"session":   map[string]interface{}{"id": "la"},
			"command":   map[string]interface{}{"command": longCmd},
		},
		{
			"timestamp": "2026-10-12T11:00:00Z",
			"event":     map[string]interface{}{"id": "b1", "action": "command.executed", "category": "command"},
			"harness":   map[string]interface{}{"name": "codex_desktop"},
			"session":   map[string]interface{}{"id": "lb"},
			"command":   map[string]interface{}{"command": "go test ./..."},
		},
	}
	var raw strings.Builder
	for _, ev := range events {
		b, err := json.Marshal(ev)
		if err != nil {
			t.Fatal(err)
		}
		raw.Write(b)
		raw.WriteByte('\n')
	}
	if err := os.WriteFile(logPath, []byte(raw.String()), 0o600); err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	endpointTracesDiffCmd.SetOut(&buf)
	t.Cleanup(func() { endpointTracesDiffCmd.SetOut(nil) })

	endpointOpts.jsonOutput = false
	if err := endpointTracesDiffCmd.RunE(endpointTracesDiffCmd, []string{"session:codex_desktop:la", "session:codex_desktop:lb"}); err != nil {
		t.Fatalf("plain diff failed: %v", err)
	}
	plain := buf.String()
	if strings.Contains(plain, longCmd) || !strings.Contains(plain, "…") {
		t.Fatalf("expected truncated command in plain output, got:\n%s", plain)
	}

	buf.Reset()
	endpointOpts.jsonOutput = true
	if err := endpointTracesDiffCmd.RunE(endpointTracesDiffCmd, []string{"session:codex_desktop:la", "session:codex_desktop:lb"}); err != nil {
		t.Fatalf("json diff failed: %v", err)
	}
	if !strings.Contains(buf.String(), longCmd) {
		t.Fatalf("expected full command in json output, got:\n%s", buf.String())
	}
}

func TestEndpointTracesDiffFailsOnInvalidPricingOverrides(t *testing.T) {
	logPath, _, _ := traceHistoryFixture(t, false, "")
	events := []map[string]interface{}{
		{
			"timestamp": "2026-10-12T10:00:00Z",
			"event":     map[string]interface{}{"id": "a1", "action": "token.usage", "category": "metric"},
			"harness":   map[string]interface{}{"name": "codex_cli"},
			"session":   map[string]interface{}{"id": "pa"},
			"model":     "gpt-5",
			"gen_ai":    map[string]interface{}{"usage": map[string]interface{}{"input_tokens": 100, "output_tokens": 50}},
		},
		{
			"timestamp": "2026-10-12T11:00:00Z",
			"event":     map[string]interface{}{"id": "b1", "action": "token.usage", "category": "metric"},
			"harness":   map[string]interface{}{"name": "codex_cli"},
			"session":   map[string]interface{}{"id": "pb"},
			"model":     "gpt-5",
			"gen_ai":    map[string]interface{}{"usage": map[string]interface{}{"input_tokens": 100, "output_tokens": 50}},
		},
	}
	var raw strings.Builder
	for _, ev := range events {
		b, err := json.Marshal(ev)
		if err != nil {
			t.Fatal(err)
		}
		raw.Write(b)
		raw.WriteByte('\n')
	}
	if err := os.WriteFile(logPath, []byte(raw.String()), 0o600); err != nil {
		t.Fatal(err)
	}

	overridesPath := pricing.DefaultOverridesPath(true)
	if err := os.MkdirAll(filepath.Dir(overridesPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(overridesPath, []byte(`{"schema":"beacon.pricing.overrides/v1","models":{"gpt-5":{"input_usd_per_mtok":-1,"output_usd_per_mtok":8}}}`), 0o600); err != nil {
		t.Fatal(err)
	}

	err := endpointTracesDiffCmd.RunE(endpointTracesDiffCmd, []string{"session:codex_cli:pa", "session:codex_cli:pb"})
	if err == nil {
		t.Fatal("expected CLI traces diff to fail on invalid pricing overrides file")
	}
}

func TestEndpointTracesDiffPrintsApproximateNote(t *testing.T) {
	var buf bytes.Buffer
	printPlainTraceDiff(&buf, dashboard.TraceDiffResultV1{
		A: dashboard.TraceDiffSideV1{Trace: dashboard.TraceDiffResultV1{}.A.Trace},
		Tokens: dashboard.TraceDiffTokensCompareV1{
			A:     dashboard.TraceDiffTokensV1{Source: "history_approximate", Approximate: true},
			B:     dashboard.TraceDiffTokensV1{Source: "events"},
			Delta: dashboard.TraceDiffTokensDeltaV1{Approximate: true},
		},
	})
	plain := buf.String()
	for _, want := range []string{"history_approximate", "approximate"} {
		if !strings.Contains(plain, want) {
			t.Fatalf("plain output missing %q:\n%s", want, plain)
		}
	}
}
