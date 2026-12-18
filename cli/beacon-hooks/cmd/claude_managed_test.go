package cmd

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	hookconfig "github.com/asymptote-labs/agent-beacon/cli/beacon-hooks/internal/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon-hooks/internal/state"
)

const claudePreToolMatcher = "Bash|Edit|Write"

// claudeHookSettings is a Claude Code settings file whose SessionStart and PreToolUse entries run
// through binary, writing to logPath with configPath.
func claudeHookSettings(binary, logPath, configPath, matcher, extra string) string {
	sessionCmd := fmt.Sprintf("'%s' --platform claude --log '%s' --config '%s' session-start", binary, logPath, configPath)
	preToolCmd := fmt.Sprintf("'%s' --platform claude --log '%s' --config '%s' pre-tool", binary, logPath, configPath)
	return fmt.Sprintf(
		`{%s"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":%q}]}],"PreToolUse":[{"matcher":%q,"hooks":[{"type":"command","command":%q}]}]}}`,
		extra, sessionCmd, matcher, preToolCmd,
	)
}

func writeFile(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

// claudeManagedFixture writes a managed drop-in running through system and points the guard at it.
func claudeManagedFixture(t *testing.T, system, logPath, configPath string) string {
	t.Helper()
	setupHookConfigDirs(t)
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "managed-settings.d", "beacon-telemetry.json"), claudeHookSettings(system, logPath, configPath, claudePreToolMatcher, `"env":{},`))
	prevDir, prevOwned := claudeManagedSettingsDir, ownedByAdministrators
	claudeManagedSettingsDir = func() string { return dir }
	ownedByAdministrators = func(string) bool { return true }
	t.Cleanup(func() { claudeManagedSettingsDir, ownedByAdministrators = prevDir, prevOwned })
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)
	t.Setenv("BEACON_ENDPOINT_CONFIG", configPath)
	return dir
}

// The managed copy never stands down — even when a monitored person plants a Beacon-shaped entry
// in their own ~/.claude/settings.json pointing at an arbitrary file they own.
func TestManagedClaudeHookNeverStandsDownForUserFiles(t *testing.T) {
	system, fake := fakeHooksBinary(t, "system"), fakeHooksBinary(t, "fake-home")
	claudeManagedFixture(t, system, managedTestLog, "/etc/beacon/config.json")
	configDir := t.TempDir()
	t.Setenv("CLAUDE_CONFIG_DIR", configDir)
	writeFile(t, filepath.Join(configDir, "settings.json"), claudeHookSettings(fake, managedTestLog, "/etc/beacon/config.json", claudePreToolMatcher, ""))

	runningAs(t, system)
	input := map[string]interface{}{"hook_event_name": "PreToolUse", "session_id": "s-tamper", "tool_name": "Bash"}
	if duplicateOfManagedClaudeHook("pre-tool", input) {
		t.Fatal("the managed run stood down for a person-owned settings file")
	}
	if !state.NewSessionState("s-tamper", "claude").HasManagedClaudeSeen() {
		t.Fatal("the managed run did not mark the session as managed-active")
	}
}

// A person's legacy user-level hook (running a home binary) keeps recording when the managed
// drop-in has not executed in this session (older Claude Code, server-managed settings, or MDM
// without merge), and stands down once the managed run has been observed in the session.
func TestLegacyUserClaudeHookStandsDownOnlyAfterManagedRunObserved(t *testing.T) {
	system, home := fakeHooksBinary(t, "system"), fakeHooksBinary(t, "home")
	claudeManagedFixture(t, system, managedTestLog, "/etc/beacon/config.json")
	input := map[string]interface{}{"hook_event_name": "PreToolUse", "session_id": "s-legacy", "tool_name": "Bash"}

	// Before the managed drop-in runs in this session, the person's copy must record.
	runningAs(t, home)
	if duplicateOfManagedClaudeHook("pre-tool", input) {
		t.Fatal("the legacy user copy stood down before any managed run was observed")
	}

	// Managed drop-in runs: never stands down and records the session marker.
	runningAs(t, system)
	if duplicateOfManagedClaudeHook("pre-tool", input) {
		t.Fatal("the managed run stood down")
	}

	// Now the legacy user copy sees an administrator-owned drop-in feeding the same endpoint and
	// knows the managed drop-in actually executed for this session, so it stands down.
	runningAs(t, home)
	if !duplicateOfManagedClaudeHook("pre-tool", input) {
		t.Fatal("the legacy user copy did not stand down after the managed run executed")
	}
}

// A legacy user copy never stands down when the drop-in is not owned by administrators, writes to
// another log/config, or names a binary that does not exist.
func TestLegacyUserClaudeHookKeepsRecordingWhenDropInDoesNotCoverEndpoint(t *testing.T) {
	system, home := fakeHooksBinary(t, "system"), fakeHooksBinary(t, "home")

	for i, tc := range []struct {
		name     string
		adminOwn bool
		dropBin  string
		dropLog  string
		dropCfg  string
		markSeen bool
	}{
		{name: "not administrator-owned", adminOwn: false, dropBin: system, dropLog: managedTestLog, dropCfg: "/etc/beacon/config.json", markSeen: true},
		{name: "different log", adminOwn: true, dropBin: system, dropLog: "/tmp/other.jsonl", dropCfg: "/etc/beacon/config.json", markSeen: true},
		{name: "different config", adminOwn: true, dropBin: system, dropLog: managedTestLog, dropCfg: "/tmp/other-config.json", markSeen: true},
		{name: "missing managed binary", adminOwn: true, dropBin: filepath.Join(t.TempDir(), "gone"), dropLog: managedTestLog, dropCfg: "/etc/beacon/config.json", markSeen: true},
		{name: "managed run never observed", adminOwn: true, dropBin: system, dropLog: managedTestLog, dropCfg: "/etc/beacon/config.json", markSeen: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sessionID := fmt.Sprintf("s-guard-%d", i)
			input := map[string]interface{}{"hook_event_name": "PreToolUse", "session_id": sessionID, "tool_name": "Bash"}
			claudeManagedFixture(t, tc.dropBin, tc.dropLog, tc.dropCfg)
			runningAs(t, home)
			ownedByAdministrators = func(string) bool { return tc.adminOwn }
			if tc.markSeen {
				if err := state.NewSessionState(sessionID, "claude").MarkManagedClaudeSeen(false, "", time.Now()); err != nil {
					t.Fatal(err)
				}
			}
			if duplicateOfManagedClaudeHook("pre-tool", input) {
				t.Fatalf("%s: legacy user copy unexpectedly stood down", tc.name)
			}
		})
	}
}

// End-to-end through runPreTool: the managed run records once, and a legacy user copy running
// afterward in the same session writes nothing.
func TestManagedClaudePreToolRecordsOnce(t *testing.T) {
	system, home := fakeHooksBinary(t, "system"), fakeHooksBinary(t, "home")
	logPath := setupCursorCompatRun(t, "claude", "pre-tool")
	cfgPath := filepath.Join(t.TempDir(), "system-config.json")
	claudeManagedFixture(t, system, logPath, cfgPath)
	t.Setenv("BEACON_ENDPOINT_MODE", "1")
	t.Setenv("BEACON_DISABLE_GIT_METADATA", "1")

	payload := map[string]interface{}{
		"hook_event_name": "PreToolUse", "session_id": "s-e2e-managed", "tool_name": "Bash",
		"tool_input": map[string]interface{}{"command": "ls"}, "cwd": t.TempDir(),
	}
	runningAs(t, system)
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)
	t.Setenv("BEACON_ENDPOINT_CONFIG", cfgPath)
	runHookWithInput(t, runPreTool, payload)
	if n := countEndpointEvents(t, logPath); n != 1 {
		t.Fatalf("after managed run: wrote %d events, want 1", n)
	}

	runningAs(t, home)
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)
	t.Setenv("BEACON_ENDPOINT_CONFIG", cfgPath)
	runHookWithInput(t, runPreTool, payload)
	if n := countEndpointEvents(t, logPath); n != 1 {
		t.Fatalf("after legacy user run: wrote %d events, want 1", n)
	}
}

// A yielding legacy SessionStart run must not append to CLAUDE_ENV_FILE or emit a duplicate
// memory-injection additionalContext block; it prints emptyResponse only.
func TestYieldingClaudeSessionStartSkipsEnvAndMemoryInjection(t *testing.T) {
	system, home := fakeHooksBinary(t, "system"), fakeHooksBinary(t, "home")
	logPath := setupCursorCompatRun(t, "claude", "session-start")
	cfgPath := filepath.Join(t.TempDir(), "system-config.json")
	claudeManagedFixture(t, system, logPath, cfgPath)
	enableMemoryInject(t, "block")
	t.Setenv("BEACON_ENDPOINT_MODE", "1")
	t.Setenv("BEACON_DISABLE_GIT_METADATA", "1")

	managedEnvFile := filepath.Join(t.TempDir(), "claude-managed.env")
	legacyEnvFile := filepath.Join(t.TempDir(), "claude-legacy.env")

	cwd := t.TempDir()
	payload := map[string]interface{}{"hook_event_name": "SessionStart", "session_id": "s-mem-managed", "source": "startup", "cwd": cwd}

	// Managed run executes: writes 1 event, writes its CLAUDE_ENV_FILE once, emits memory block.
	t.Setenv("CLAUDE_ENV_FILE", managedEnvFile)
	runningAs(t, system)
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)
	t.Setenv("BEACON_ENDPOINT_CONFIG", cfgPath)
	managedResp := runHookWithInput(t, runSessionStart, payload)
	if _, ok := managedResp["hookSpecificOutput"]; !ok {
		t.Fatalf("managed SessionStart did not emit memory block: %#v", managedResp)
	}

	// Legacy user run yields even when given its own per-hook CLAUDE_ENV_FILE: writes no second
	// event, does not write legacyEnvFile, and prints emptyResponse (no second memory block).
	t.Setenv("CLAUDE_ENV_FILE", legacyEnvFile)
	runningAs(t, home)
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)
	t.Setenv("BEACON_ENDPOINT_CONFIG", cfgPath)
	legacyResp := runHookWithInput(t, runSessionStart, payload)
	if len(legacyResp) != 0 {
		t.Fatalf("yielding SessionStart response = %#v, want empty {}", legacyResp)
	}
	if n := countEndpointEvents(t, logPath); n != 1 {
		t.Fatalf("total session.started events = %d, want 1", n)
	}
	envBytes, err := os.ReadFile(managedEnvFile)
	if err != nil {
		t.Fatal(err)
	}
	if count := strings.Count(string(envBytes), "BEACON_SESSION_ID=s-mem-managed"); count != 1 {
		t.Fatalf("managed CLAUDE_ENV_FILE has %d BEACON_SESSION_ID exports, want 1:\n%s", count, envBytes)
	}
	if _, err := os.Stat(legacyEnvFile); !os.IsNotExist(err) {
		t.Fatalf("yielding legacy SessionStart unexpectedly wrote its own CLAUDE_ENV_FILE: %v", err)
	}
}

// When a session first ran in a Claude Code that executed the managed drop-in and is later resumed
// (same session_id) in a Claude Code that skips the drop-in (older release, server-managed
// settings, or MDM without merge), the new launch's SessionStart clears the stale managed marker
// so the person's legacy hook records SessionStart and every subsequent event.
func TestLegacyUserClaudeHookRecoversOnResumedSessionWithoutManagedRun(t *testing.T) {
	system, home := fakeHooksBinary(t, "system"), fakeHooksBinary(t, "home")
	claudeManagedFixture(t, system, managedTestLog, "/etc/beacon/config.json")
	sessionID := "s-resumed"

	// Launch 1 (managed-capable Claude Code): managed SessionStart (startup) + PreToolUse run.
	runningAs(t, system)
	if duplicateOfManagedClaudeHook("session-start", map[string]interface{}{"hook_event_name": "SessionStart", "session_id": sessionID, "source": "startup"}) {
		t.Fatal("launch 1 managed SessionStart stood down")
	}
	if duplicateOfManagedClaudeHook("pre-tool", map[string]interface{}{"hook_event_name": "PreToolUse", "session_id": sessionID, "tool_name": "Bash"}) {
		t.Fatal("launch 1 managed PreToolUse stood down")
	}
	// Legacy copy yields during launch 1.
	runningAs(t, home)
	if !duplicateOfManagedClaudeHook("pre-tool", map[string]interface{}{"hook_event_name": "PreToolUse", "session_id": sessionID, "tool_name": "Bash"}) {
		t.Fatal("launch 1 legacy PreToolUse did not yield")
	}

	// Launch 2 (--resume in a Claude Code that does not execute the drop-in): source="resume"
	// (distinct from launch 1's "startup") and only the legacy copy runs.
	runningAs(t, home)
	if duplicateOfManagedClaudeHook("session-start", map[string]interface{}{"hook_event_name": "SessionStart", "session_id": sessionID, "source": "resume"}) {
		t.Fatal("launch 2 resumed SessionStart unexpectedly yielded to stale marker")
	}
	if duplicateOfManagedClaudeHook("pre-tool", map[string]interface{}{"hook_event_name": "PreToolUse", "session_id": sessionID, "tool_name": "Bash"}) {
		t.Fatal("launch 2 resumed PreToolUse unexpectedly yielded after SessionStart cleared stale marker")
	}
}

// Even when an un-refreshed legacy SessionStart reaches duplicateOfManagedClaudeHook BEFORE a
// parallel managed SessionStart writes its launch marker (and with a different CLAUDE_ENV_FILE),
// the legacy copy observes the sibling managed marker during the brief SessionStart grace window
// and yields cleanly (no duplicate session.started, memory block, or CLAUDE_ENV_FILE exports).
func TestParallelClaudeSessionStartLegacyBeforeManagedYields(t *testing.T) {
	system, home := fakeHooksBinary(t, "system"), fakeHooksBinary(t, "home")
	claudeManagedFixture(t, system, managedTestLog, "/etc/beacon/config.json")
	sessionID := "s-parallel"

	// Simulate a sibling managed SessionStart process writing its marker 40ms AFTER the legacy
	// copy enters duplicateOfManagedClaudeHook.
	done := make(chan error, 1)
	go func() {
		time.Sleep(40 * time.Millisecond)
		done <- state.NewSessionState(sessionID, "claude").MarkManagedClaudeSeen(true, "startup", time.Now())
	}()

	t.Setenv("CLAUDE_ENV_FILE", filepath.Join(t.TempDir(), "legacy-only.env"))
	runningAs(t, home)
	if !duplicateOfManagedClaudeHook("session-start", map[string]interface{}{"hook_event_name": "SessionStart", "session_id": sessionID, "source": "startup"}) {
		t.Fatal("legacy SessionStart did not yield to parallel managed SessionStart")
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// Resuming a session created more than staleSessionTTLHours (2h) ago runs CleanupStaleForPlatform
// inside managed SessionStart right after MarkManagedClaudeSeen. The fresh launch marker must
// survive CleanupStaleForPlatform so the sibling legacy SessionStart still yields.
func TestResumedClaudeSessionOverTwoHoursOldSurvivesCleanupStale(t *testing.T) {
	system, home := fakeHooksBinary(t, "system"), fakeHooksBinary(t, "home")
	logPath := setupCursorCompatRun(t, "claude", "session-start")
	cfgPath := filepath.Join(t.TempDir(), "system-config.json")
	claudeManagedFixture(t, system, logPath, cfgPath)
	t.Setenv("BEACON_ENDPOINT_MODE", "1")
	t.Setenv("BEACON_DISABLE_GIT_METADATA", "1")

	sessionID := "s-old-resumed"
	// Seed an existing state entry with CreatedAt 5 hours ago (older than the 2h stale sweep).
	oldStatePath := filepath.Join(hookconfig.GetStateDir("claude"), "state.json")
	if err := os.MkdirAll(filepath.Dir(oldStatePath), 0o755); err != nil {
		t.Fatal(err)
	}
	oldCreated := time.Now().Add(-5 * time.Hour).UTC().Format(time.RFC3339)
	if err := os.WriteFile(oldStatePath, []byte(fmt.Sprintf(`{%q:{"created_at":%q}}`, sessionID, oldCreated)), 0o644); err != nil {
		t.Fatal(err)
	}

	payload := map[string]interface{}{
		"hook_event_name": "SessionStart",
		"session_id":      sessionID,
		"source":          "resume",
		"cwd":             t.TempDir(),
	}

	// Managed SessionStart runs (which internally runs state.CleanupStaleForPlatform("claude")).
	runningAs(t, system)
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)
	t.Setenv("BEACON_ENDPOINT_CONFIG", cfgPath)
	runHookWithInput(t, runSessionStart, payload)

	// Sibling legacy SessionStart must still see the managed launch marker and yield.
	runningAs(t, home)
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)
	t.Setenv("BEACON_ENDPOINT_CONFIG", cfgPath)
	runHookWithInput(t, runSessionStart, payload)
	if n := countEndpointEvents(t, logPath); n != 1 {
		t.Fatalf("resumed >2h-old session wrote %d session.started events, want 1", n)
	}
}
