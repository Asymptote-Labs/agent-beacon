package hooks

import (
	"encoding/json"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/policyevent"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
)

func TestInstallClaudeSettingsMatchesPowerShellAndReplacesOldMatcher(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	t.Setenv("CLAUDE_CONFIG_DIR", "")

	path, err := claudeSettingsPath(LevelUser)
	if err != nil {
		t.Fatalf("claudeSettingsPath returned error: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	const oldMatcher = "Bash|Edit|Write|MultiEdit|Read|Glob|Grep|WebFetch|WebSearch|Agent|mcp__.*"
	existing := `{"hooks":{"PreToolUse":[{"matcher":"Read","hooks":[{"type":"command","command":"echo keep"}]},{"matcher":"` + oldMatcher + `","hooks":[{"type":"command","command":"BEACON_ENDPOINT_MODE=1 /old/beacon-hooks --platform claude pre-tool"}]}]}}`
	if err := os.WriteFile(path, []byte(existing), 0600); err != nil {
		t.Fatal(err)
	}

	if err := installClaudeSettings(path, "/tmp/beacon-hooks", "/tmp/runtime.jsonl", "/tmp/config.json"); err != nil {
		t.Fatalf("installClaudeSettings returned error: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var settings struct {
		Hooks map[string][]struct {
			Matcher string `json:"matcher"`
			Hooks   []struct {
				Command string `json:"command"`
			} `json:"hooks"`
		} `json:"hooks"`
	}
	if err := json.Unmarshal(data, &settings); err != nil {
		t.Fatalf("decode settings: %v", err)
	}
	groups := settings.Hooks["PreToolUse"]
	if len(groups) != 2 {
		t.Fatalf("PreToolUse groups = %d, want user's group and Beacon's group: %s", len(groups), data)
	}
	if groups[0].Matcher != "Read" || len(groups[0].Hooks) != 1 || groups[0].Hooks[0].Command != "echo keep" {
		t.Fatalf("user's PreToolUse group changed: %+v", groups[0])
	}
	if groups[1].Matcher != ClaudePreToolUseMatcher {
		t.Fatalf("Beacon matcher = %q, want %q", groups[1].Matcher, ClaudePreToolUseMatcher)
	}
	// The anchors model Claude Code matching against the whole tool name.
	matcher, err := regexp.Compile("^(?:" + groups[1].Matcher + ")$")
	if err != nil {
		t.Fatalf("compile Claude matcher: %v", err)
	}
	for _, tool := range []string{"PowerShell", "Bash", "Edit", "mcp__x__y"} {
		if !matcher.MatchString(tool) {
			t.Errorf("matcher does not match %q", tool)
		}
	}
	if matcher.MatchString("NotebookEdit") {
		t.Error("matcher unexpectedly matches NotebookEdit")
	}
}

func TestInstallClaudeSettingsReplacesOnlyClaudeBeaconHooks(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	existing := `{"hooks":{"PostToolUse":[{"hooks":[{"type":"command","command":"BEACON_ENDPOINT_MODE=1 old-beacon-hooks --platform claude post-tool"}]},{"hooks":[{"type":"command","command":"/tmp/asym-hooks --platform claude post-tool"}]},{"hooks":[{"type":"command","command":"BEACON_ENDPOINT_MODE=1 beacon-hooks --platform factory post-tool"}]},{"hooks":[{"type":"command","command":"BEACON_ENDPOINT_MODE=1 beacon-hooks post-tool"}]},{"hooks":[{"type":"command","command":"echo keep"}]}]}}`
	if err := os.WriteFile(path, []byte(existing), 0600); err != nil {
		t.Fatal(err)
	}

	if err := installClaudeSettings(path, "/tmp/new-beacon-hooks", "/tmp/runtime.jsonl", "/tmp/config.json"); err != nil {
		t.Fatalf("installClaudeSettings returned error: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read settings: %v", err)
	}
	text := string(data)
	if strings.Contains(text, "old-beacon-hooks") || strings.Contains(text, "asym-hooks") {
		t.Fatalf("old Claude endpoint hook was not replaced:\n%s", text)
	}
	if !strings.Contains(text, "--platform factory") || !strings.Contains(text, "beacon-hooks post-tool") || !strings.Contains(text, "echo keep") || !strings.Contains(text, "/tmp/new-beacon-hooks") {
		t.Fatalf("expected preserved hooks and new hook:\n%s", text)
	}
}

func TestRemoveClaudeEndpointHooksPreservesOtherHooks(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	existing := `{"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"echo keep"},{"type":"command","command":"BEACON_ENDPOINT_MODE=1 beacon-hooks --platform claude session-start"},{"type":"command","command":"BEACON_ENDPOINT_MODE=1 beacon-hooks --platform factory session-start"}]}]}}`
	if err := os.WriteFile(path, []byte(existing), 0600); err != nil {
		t.Fatal(err)
	}

	changed, err := removeClaudeEndpointHooks(path)
	if err != nil {
		t.Fatalf("removeClaudeEndpointHooks returned error: %v", err)
	}
	if !changed {
		t.Fatal("expected endpoint hook removal")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read settings: %v", err)
	}
	text := string(data)
	if strings.Contains(text, "--platform claude") {
		t.Fatalf("Claude endpoint hook was not removed:\n%s", text)
	}
	if !strings.Contains(text, "echo keep") || !strings.Contains(text, "--platform factory") {
		t.Fatalf("non-Claude hooks were not preserved:\n%s", text)
	}
}

func TestClaudeHookStatusDetectsInstalled(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	path := filepath.Join(home, ".claude", "settings.json")
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(`{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"BEACON_ENDPOINT_MODE=1 beacon-hooks --platform claude stop"}]}]}}`), 0600); err != nil {
		t.Fatal(err)
	}

	status := ClaudeHookStatus(ClaudeOptions{Level: LevelUser, UserMode: true})
	if !status.Installed {
		t.Fatalf("ClaudeHookStatus installed = false, status=%#v", status)
	}
	if status.SettingsPath != path {
		t.Fatalf("SettingsPath = %q, want %q", status.SettingsPath, path)
	}
}

func TestClaudeHookStatusDetectsOutdatedPreToolMatcher(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	path := filepath.Join(home, ".claude", "settings.json")
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	const oldMatcher = "Bash|Edit|Write|MultiEdit|Read|Glob|Grep|WebFetch|WebSearch|Agent|mcp__.*"
	settings := `{"hooks":{"PreToolUse":[{"matcher":"` + oldMatcher + `","hooks":[{"type":"command","command":"BEACON_ENDPOINT_MODE=1 beacon-hooks --platform claude pre-tool"}]}]}}`
	if err := os.WriteFile(path, []byte(settings), 0600); err != nil {
		t.Fatal(err)
	}

	status := ClaudeHookStatus(ClaudeOptions{Level: LevelUser, UserMode: true})
	if !status.Installed || !status.NeedsReinstall {
		t.Fatalf("ClaudeHookStatus = %#v, want installed and needs reinstall", status)
	}
	if want := "beacon endpoint hooks install --harness claude"; !strings.Contains(status.Message, want) {
		t.Fatalf("Message = %q, want it to name %q", status.Message, want)
	}

	t.Chdir(t.TempDir())
	projectPath, err := claudeSettingsPath(LevelProject)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(projectPath), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(projectPath, []byte(settings), 0600); err != nil {
		t.Fatal(err)
	}
	projectStatus := ClaudeHookStatus(ClaudeOptions{Level: LevelProject, UserMode: true})
	if want := "beacon endpoint hooks install --harness claude --level project"; !projectStatus.NeedsReinstall || !strings.Contains(projectStatus.Message, want) {
		t.Fatalf("project ClaudeHookStatus = %#v, want needs reinstall and %q", projectStatus, want)
	}
}

func TestClaudeHookStatusAcceptsCurrentPreToolMatcher(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	path := filepath.Join(home, ".claude", "settings.json")
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	settings := `{"hooks":{"PreToolUse":[{"matcher":"` + ClaudePreToolUseMatcher + `","hooks":[{"type":"command","command":"BEACON_ENDPOINT_MODE=1 beacon-hooks --platform claude pre-tool"}]},{"matcher":"edition-specific","hooks":[{"type":"command","command":"BEACON_ENDPOINT_MODE=1 beacon-hooks --platform claude extra-tool"}]}]}}`
	if err := os.WriteFile(path, []byte(settings), 0600); err != nil {
		t.Fatal(err)
	}

	status := ClaudeHookStatus(ClaudeOptions{Level: LevelUser, UserMode: true})
	if !status.Installed || status.NeedsReinstall {
		t.Fatalf("ClaudeHookStatus = %#v, want installed with current matcher", status)
	}
}

func TestClaudeHookStatusIgnoresUserPreToolMatcher(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	path := filepath.Join(home, ".claude", "settings.json")
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	settings := `{"hooks":{"PreToolUse":[{"matcher":"NotebookEdit","hooks":[{"type":"command","command":"echo user hook"}]}],"Stop":[{"hooks":[{"type":"command","command":"BEACON_ENDPOINT_MODE=1 beacon-hooks --platform claude stop"}]}]}}`
	if err := os.WriteFile(path, []byte(settings), 0600); err != nil {
		t.Fatal(err)
	}

	status := ClaudeHookStatus(ClaudeOptions{Level: LevelUser, UserMode: true})
	if !status.Installed || status.NeedsReinstall {
		t.Fatalf("ClaudeHookStatus = %#v, want user's matcher ignored", status)
	}
}

func TestClaudeSettingsPathUserLevelFollowsClaudeConfigDir(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)

	t.Setenv("CLAUDE_CONFIG_DIR", "")
	got, err := claudeSettingsPath(LevelUser)
	if err != nil {
		t.Fatalf("claudeSettingsPath returned error: %v", err)
	}
	if want := filepath.Join(home, ".claude", "settings.json"); got != want {
		t.Fatalf("default user settings path = %q, want %q", got, want)
	}

	config := filepath.Join(t.TempDir(), "claude-alt")
	t.Setenv("CLAUDE_CONFIG_DIR", config)
	got, err = claudeSettingsPath(LevelUser)
	if err != nil {
		t.Fatalf("claudeSettingsPath returned error: %v", err)
	}
	if want := filepath.Join(config, "settings.json"); got != want {
		t.Fatalf("user settings path with CLAUDE_CONFIG_DIR = %q, want %q", got, want)
	}

	cwd := t.TempDir()
	t.Chdir(cwd)
	got, err = claudeSettingsPath(LevelProject)
	if err != nil {
		t.Fatalf("claudeSettingsPath returned error: %v", err)
	}
	if want := filepath.Join(cwd, ".claude", "settings.json"); got != want {
		t.Fatalf("project settings path = %q, want %q (CLAUDE_CONFIG_DIR must not move it)", got, want)
	}
}

// Orca rebuilds the profile it names in CLAUDE_CONFIG_DIR from the user's own config directory,
// so Beacon's hooks go to the user's, ~/.claude when Orca replaced no CLAUDE_CONFIG_DIR.
func TestClaudeSettingsPathPassesOverOrcasProfile(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	profile := filepath.Join(t.TempDir(), "claude-profiles", "id", "home")
	t.Setenv("CLAUDE_CONFIG_DIR", profile)
	t.Setenv("ORCA_CLAUDE_INJECTED_CONFIG_DIR", profile)
	t.Setenv("ORCA_CLAUDE_USER_CONFIG_DIR", "")
	got, err := claudeSettingsPath(LevelUser)
	if err != nil {
		t.Fatalf("claudeSettingsPath returned error: %v", err)
	}
	if want := filepath.Join(home, ".claude", "settings.json"); got != want {
		t.Fatalf("user settings path under Orca = %q, want %q", got, want)
	}
}

// LiveVisible decides which recorded Claude Code calls the tool hooks saw from its own copy of
// the matcher.
func TestPolicyEventsCopyOfTheClaudeMatcherIsTheMatcher(t *testing.T) {
	if policyevent.ClaudeToolMatcher != ClaudePreToolUseMatcher {
		t.Fatalf("policyevent.ClaudeToolMatcher = %q, want %q", policyevent.ClaudeToolMatcher, ClaudePreToolUseMatcher)
	}
}
