package cmd

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/activesession"
)

func TestSessionStartRecordsTheActiveSession(t *testing.T) {
	setupHookConfigDirs(t)
	platformFlag = "claude"
	t.Cleanup(func() { platformFlag = "claude" })
	dir := t.TempDir()
	t.Setenv("BEACON_ENDPOINT_MODE", "1")
	t.Setenv("BEACON_ENDPOINT_LOG", filepath.Join(dir, "runtime.jsonl"))
	record := filepath.Join(dir, "endpoint", activesession.FileName)
	t.Setenv(activesession.PathEnv, record)

	runHookWithInput(t, runSessionStart, map[string]interface{}{
		"hook_event_name": "SessionStart",
		"session_id":      "11111111-2222-3333-4444-555555555555",
		"cwd":             "/work/project",
	})
	got, ok := activesession.Lookup(record, "claude_code", "/work/project", 0, time.Now())
	if !ok || got.SessionID != "11111111-2222-3333-4444-555555555555" {
		t.Fatalf("active session = %+v, %v", got, ok)
	}
}

func TestSessionStartExportsTheSessionToClaudeEnvFile(t *testing.T) {
	setupHookConfigDirs(t)
	platformFlag = "claude"
	t.Cleanup(func() { platformFlag = "claude" })
	dir := t.TempDir()
	t.Setenv("BEACON_ENDPOINT_MODE", "1")
	t.Setenv("BEACON_ENDPOINT_LOG", filepath.Join(dir, "runtime.jsonl"))
	envFile := filepath.Join(dir, "claude-env.sh")
	if err := os.WriteFile(envFile, []byte("export NODE_ENV=production\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CLAUDE_ENV_FILE", envFile)

	runHookWithInput(t, runSessionStart, map[string]interface{}{
		"hook_event_name": "SessionStart",
		"session_id":      "abc-123",
		"cwd":             "/work/project",
	})
	data, _ := os.ReadFile(envFile)
	want := "export NODE_ENV=production\nexport BEACON_SESSION_ID=abc-123\nexport BEACON_HARNESS=claude_code\n"
	if string(data) != want {
		t.Fatalf("env file = %q, want %q", data, want)
	}

	// A session id that is not a plain identifier is never written into shell code.
	runHookWithInput(t, runSessionStart, map[string]interface{}{
		"hook_event_name": "SessionStart",
		"session_id":      "x; rm -rf ~",
		"cwd":             "/work/project",
	})
	if after, _ := os.ReadFile(envFile); string(after) != want {
		t.Fatalf("unsafe id written: %q", after)
	}
}

func TestSessionStartLeavesClaudeEnvFileAloneOnOtherRuntimes(t *testing.T) {
	setupHookConfigDirs(t)
	platformFlag = "qwen"
	t.Cleanup(func() { platformFlag = "claude" })
	dir := t.TempDir()
	t.Setenv("BEACON_ENDPOINT_MODE", "1")
	t.Setenv("BEACON_ENDPOINT_LOG", filepath.Join(dir, "runtime.jsonl"))
	envFile := filepath.Join(dir, "claude-env.sh")
	t.Setenv("CLAUDE_ENV_FILE", envFile)

	runHookWithInput(t, runSessionStart, map[string]interface{}{
		"hook_event_name": "SessionStart",
		"session_id":      "q-1",
		"cwd":             "/work/project",
	})
	if _, err := os.Stat(envFile); !os.IsNotExist(err) {
		t.Fatalf("env file written on qwen: %v", err)
	}
}

// A Claude Code session resumed from a transcript outside the projects directory writes its own
// transcript beside that file, where `beacon endpoint claude sync` does not walk. Its hooks record
// the path for the sync; a session in the store records nothing.
func TestClaudeHooksRecordTranscriptsOutsideTheProjectsDirectory(t *testing.T) {
	setupHookConfigDirs(t)
	platformFlag = "claude"
	t.Cleanup(func() { platformFlag = "claude" })
	dir := t.TempDir()
	t.Setenv("BEACON_ENDPOINT_MODE", "1")
	t.Setenv("BEACON_ENDPOINT_LOG", filepath.Join(dir, "runtime.jsonl"))
	config := filepath.Join(dir, "claude-config")
	t.Setenv("CLAUDE_CONFIG_DIR", config)
	record := filepath.Join(dir, "endpoint", activesession.FileName)
	t.Setenv(activesession.PathEnv, record)

	inStore := filepath.Join(config, "projects", "-work-project", "11111111-2222-3333-4444-555555555555.jsonl")
	runHookWithInput(t, runSessionStart, map[string]interface{}{
		"hook_event_name": "SessionStart",
		"session_id":      "11111111-2222-3333-4444-555555555555",
		"transcript_path": inStore,
		"cwd":             "/work/project",
	})
	if _, err := os.Stat(record); err == nil {
		data, _ := os.ReadFile(record)
		if got := activesession.Transcripts(data, "claude_code", time.Now()); len(got) != 0 {
			t.Fatalf("a session in the store recorded %+v", got)
		}
	}

	resumed := filepath.Join(dir, "shared", "66666666-7777-8888-9999-000000000000.jsonl")
	subagent := filepath.Join(dir, "shared", "66666666-7777-8888-9999-000000000000", "subagents", "agent-a1.jsonl")
	runHookWithInput(t, runSessionStart, map[string]interface{}{
		"hook_event_name":       "SessionStart",
		"session_id":            "66666666-7777-8888-9999-000000000000",
		"transcript_path":       resumed,
		"agent_transcript_path": subagent,
		"cwd":                   "/work/project",
	})
	data, err := os.ReadFile(record)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, tr := range activesession.Transcripts(data, "claude_code", time.Now()) {
		got[tr.Path] = true
	}
	if len(got) != 2 || !got[resumed] || !got[subagent] {
		t.Fatalf("recorded transcripts = %v, want %s and %s", got, resumed, subagent)
	}
}
