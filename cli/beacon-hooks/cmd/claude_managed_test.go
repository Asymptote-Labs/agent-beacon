package cmd

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const claudePreToolMatcher = "Bash|Edit|Write"

// claudeHookSettings is a Claude Code settings file whose PreToolUse entry runs pre-tool through
// binary, writing to the managed test log, plus extra top-level keys.
func claudeHookSettings(binary, matcher, extra string) string {
	command := fmt.Sprintf("'%s' --platform claude --log '%s' --config '/etc/beacon/config.json' pre-tool", binary, managedTestLog)
	return fmt.Sprintf(`{%s"hooks":{"PreToolUse":[{"matcher":%q,"hooks":[{"type":"command","command":%q}]}]}}`, extra, matcher, command)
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

// claudeManagedFixture writes a managed drop-in running pre-tool through system and points the
// guard at it; it returns the managed settings directory and the person's settings path.
func claudeManagedFixture(t *testing.T, system string) (dir, userSettings string) {
	t.Helper()
	dir = t.TempDir()
	writeFile(t, filepath.Join(dir, "managed-settings.d", "beacon-telemetry.json"), claudeHookSettings(system, claudePreToolMatcher, `"env":{},`))
	prevDir, prevPrefs, prevOwned := claudeManagedSettingsDir, claudeManagedPrefsPath, ownedByAdministrators
	claudeManagedSettingsDir = func() string { return dir }
	claudeManagedPrefsPath = func() string { return "" }
	ownedByAdministrators = func(string) bool { return true }
	t.Cleanup(func() { claudeManagedSettingsDir, claudeManagedPrefsPath, ownedByAdministrators = prevDir, prevPrefs, prevOwned })

	config := t.TempDir()
	t.Setenv("CLAUDE_CONFIG_DIR", config)
	t.Setenv("CLAUDE_PROJECT_DIR", t.TempDir())
	return dir, filepath.Join(config, "settings.json")
}

var preToolInput = map[string]interface{}{"hook_event_name": "PreToolUse", "tool_name": "Bash"}

// The managed copy writes nothing when the person's own copy, which Claude Code always runs, records
// the same calls through another binary; the person's copy never stands down for it, since Claude
// Code may not run the managed drop-in at all.
func TestManagedClaudeHookStandsDownForThePersonsCopy(t *testing.T) {
	system, home := fakeHooksBinary(t, "system"), fakeHooksBinary(t, "home")
	_, userSettings := claudeManagedFixture(t, system)
	writeFile(t, userSettings, claudeHookSettings(home, claudePreToolMatcher, ""))

	runningAs(t, system)
	if !managedClaudeRunYields("pre-tool", preToolInput) {
		t.Fatal("the managed run recorded beside the person's own copy")
	}
	runningAs(t, home)
	if managedClaudeRunYields("pre-tool", preToolInput) {
		t.Fatal("the person's own copy stood down")
	}
}

// Whenever the person's copy might not run, or might not record the same calls, the managed copy
// records: a duplicate beats a lost event.
func TestManagedClaudeHookRecordsWhenThePersonsCopyMightNot(t *testing.T) {
	system, home := fakeHooksBinary(t, "system"), fakeHooksBinary(t, "home")
	for _, tc := range []struct {
		name    string
		user    string
		managed string // managed-settings.json
		project string // project .claude/settings.json
	}{
		{name: "no copy of its own", user: `{}`},
		{name: "another matcher", user: claudeHookSettings(home, "Bash", "")},
		{name: "a binary that is gone", user: claudeHookSettings(filepath.Join(t.TempDir(), "gone"), claudePreToolMatcher, "")},
		{name: "another log", user: fmt.Sprintf(`{"hooks":{"PreToolUse":[{"matcher":%q,"hooks":[{"command":"'%s' --platform claude --log '/tmp/other.jsonl' pre-tool"}]}]}}`, claudePreToolMatcher, home)},
		{name: "user hooks disabled", user: claudeHookSettings(home, claudePreToolMatcher, `"disableAllHooks":true,`)},
		{name: "project disables hooks", user: claudeHookSettings(home, claudePreToolMatcher, ""), project: `{"disableAllHooks":true}`},
		{name: "managed hooks only", user: claudeHookSettings(home, claudePreToolMatcher, ""), managed: `{"allowManagedHooksOnly":true}`},
		{name: "plugin-only hooks", user: claudeHookSettings(home, claudePreToolMatcher, ""), managed: `{"strictPluginOnlyCustomization":["hooks"]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, userSettings := claudeManagedFixture(t, system)
			writeFile(t, userSettings, tc.user)
			if tc.managed != "" {
				writeFile(t, filepath.Join(dir, "managed-settings.json"), tc.managed)
			}
			if tc.project != "" {
				writeFile(t, filepath.Join(os.Getenv("CLAUDE_PROJECT_DIR"), ".claude", "settings.json"), tc.project)
			}
			runningAs(t, system)
			if managedClaudeRunYields("pre-tool", preToolInput) {
				t.Fatal("the managed run stood down")
			}
		})
	}
}

// A file a person can write never makes the managed copy stand down for its own sake: the drop-in
// counts only when an administrator owns it.
func TestManagedClaudeHookIgnoresADropInNoAdministratorOwns(t *testing.T) {
	system, home := fakeHooksBinary(t, "system"), fakeHooksBinary(t, "home")
	_, userSettings := claudeManagedFixture(t, system)
	writeFile(t, userSettings, claudeHookSettings(home, claudePreToolMatcher, ""))
	ownedByAdministrators = func(string) bool { return false }
	runningAs(t, system)
	if managedClaudeRunYields("pre-tool", preToolInput) {
		t.Fatal("a drop-in no administrator owns was taken for the managed one")
	}
}

// Through the hook itself: the managed run records nothing beside the person's copy, and records the
// call when the person has none.
func TestManagedClaudePreToolRecordsOnce(t *testing.T) {
	system, home := fakeHooksBinary(t, "system"), fakeHooksBinary(t, "home")
	for _, personHasCopy := range []bool{true, false} {
		logPath := setupCursorCompatRun(t, "claude", "pre-tool")
		_, userSettings := claudeManagedFixture(t, system)
		user := `{}`
		if personHasCopy {
			user = claudeHookSettings(home, claudePreToolMatcher, "")
		}
		writeFile(t, userSettings, user)
		runningAs(t, system)
		// Both copies name this run's log.
		t.Setenv("BEACON_ENDPOINT_MODE", "1")
		t.Setenv("BEACON_DISABLE_GIT_METADATA", "1")
		t.Setenv("BEACON_ENDPOINT_LOG", logPath)
		writeFile(t, filepath.Join(claudeManagedSettingsDir(), "managed-settings.d", "beacon-telemetry.json"),
			strings.ReplaceAll(claudeHookSettings(system, claudePreToolMatcher, `"env":{},`), managedTestLog, logPath))
		writeFile(t, userSettings, strings.ReplaceAll(user, managedTestLog, logPath))
		runHookWithInput(t, runPreTool, map[string]interface{}{
			"hook_event_name": "PreToolUse", "session_id": "s1", "tool_name": "Bash",
			"tool_input": map[string]interface{}{"command": "ls"}, "cwd": t.TempDir(),
		})
		want := 1
		if personHasCopy {
			want = 0
		}
		if n := countEndpointEvents(t, logPath); n != want {
			t.Fatalf("person has a copy=%v: wrote %d events, want %d", personHasCopy, n, want)
		}
	}
}
