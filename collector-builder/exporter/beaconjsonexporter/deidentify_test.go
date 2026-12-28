package beaconjsonexporter

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.opentelemetry.io/collector/exporter"
	"go.opentelemetry.io/collector/pdata/plog"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

func TestExporterDeidentifiesRetainedContent(t *testing.T) {
	asymptoteobserve.ResetDeidentifierCache()
	t.Cleanup(asymptoteobserve.ResetDeidentifierCache)

	cfgPath := filepath.Join(t.TempDir(), "config.json")
	cfgBody := `{"user_mode":true,"deidentify":{"enabled":true,"custom_terms":[{"label":"PROJECT","term":"Project Aurora"}]}}`
	if err := os.WriteFile(cfgPath, []byte(cfgBody), 0o600); err != nil {
		t.Fatal(err)
	}

	exp, logPath := newTestExporter(t, func(cfg *Config) {
		cfg.DeidentifyConfig = cfgPath
	})

	logs := plog.NewLogs()
	rl := logs.ResourceLogs().AppendEmpty()
	rl.Resource().Attributes().PutStr("service.name", "claude-code")
	sl := rl.ScopeLogs().AppendEmpty()
	rec := sl.LogRecords().AppendEmpty()
	rec.Body().SetStr("claude_code.user_prompt")
	rec.Attributes().PutStr("event.name", "user_prompt")
	rec.Attributes().PutStr("session.id", "collector-sess")
	rec.Attributes().PutStr("prompt", "Dear Jane Doe, send Project Aurora report to alice@acme.example for $2,500.")

	if err := exp.consumeLogs(context.Background(), logs); err != nil {
		t.Fatalf("consumeLogs: %v", err)
	}

	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSpace(string(raw))
	for _, leaked := range []string{"Jane Doe", "Project Aurora", "alice@acme.example", "$2,500"} {
		if strings.Contains(line, leaked) {
			t.Errorf("exported line leaked %q: %s", leaked, line)
		}
	}

	var decoded asymptoteobserve.Event
	if err := json.Unmarshal([]byte(line), &decoded); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if decoded.Content == nil || decoded.Content.Retention != asymptoteobserve.ContentRetentionDeidentified {
		t.Fatalf("Content = %+v, want retention=deidentified", decoded.Content)
	}
}

func TestNewExporterRejectsInvalidDeidentifyConfig(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "bad-config.json")
	if err := os.WriteFile(cfgPath, []byte(`{"deidentify":{"enabled":true,"custom_patterns":[{"label":"BAD","pattern":"[invalid"}]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := createDefaultConfig()
	cfg.Path = filepath.Join(t.TempDir(), "runtime.jsonl")
	cfg.DeidentifyConfig = cfgPath
	if _, err := newExporter(cfg, exporter.Settings{}); err == nil {
		t.Fatal("expected error for invalid deidentify_config, got nil")
	}
}
