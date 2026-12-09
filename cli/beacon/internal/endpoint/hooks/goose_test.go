package hooks

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
)

func gooseUserHooksPath(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	testenv.SetHome(t, home)
	t.Setenv(goosePathRootEnv, "")
	t.Chdir(t.TempDir())
	path, err := GoosePluginPath(LevelUser)
	if err != nil {
		t.Fatalf("GoosePluginPath: %v", err)
	}
	return path
}

func installGooseFixture(t *testing.T, path string) {
	t.Helper()
	if err := installGooseHooks(path, "/tmp/beacon-hooks", "/tmp/runtime.jsonl", "/tmp/config.json"); err != nil {
		t.Fatalf("installGooseHooks returned error: %v", err)
	}
}

func readGooseFile(t *testing.T, path string) map[string]interface{} {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read hook file: %v", err)
	}
	var doc map[string]interface{}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("decode hook file: %v", err)
	}
	return doc
}

func writeGooseFixture(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatalf("create hooks dir: %v", err)
	}
	if err := os.WriteFile(path, []byte(body), 0644); err != nil {
		t.Fatalf("write hook fixture: %v", err)
	}
}

// ---------------------------------------------------------------------------
// Golden file & schema
// ---------------------------------------------------------------------------

func TestGooseHooksGolden(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".agents", "plugins", "beacon-endpoint", "hooks", "hooks.json")
	for range 2 {
		if err := installGooseHooks(
			path,
			"/opt/beacon hooks/beacon-hooks",
			"/var/log/beacon-agent/runtime.jsonl",
			"/Library/Application Support/Beacon/Endpoint/config.json",
		); err != nil {
			t.Fatalf("installGooseHooks: %v", err)
		}
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read hooks.json: %v", err)
		}
		requireGolden(t, got, "goose_hooks_golden.json")
	}
}

func TestInstallGooseBindsAllSevenEventsWithTimeoutsAndNoMatcher(t *testing.T) {
	path := gooseUserHooksPath(t)
	installGooseFixture(t, path)

	doc := readGooseFile(t, path)
	for key := range doc {
		if key != "hooks" {
			t.Fatalf("unexpected top-level key %q in hooks.json", key)
		}
	}

	rawHooks, ok := doc["hooks"].(map[string]interface{})
	if !ok {
		t.Fatalf("hooks is not an object: %#v", doc)
	}

	want := map[string]struct {
		subcommand string
		timeout    int
	}{
		"SessionStart":       {"session-start", 10},
		"UserPromptSubmit":   {"prompt-submit", 30},
		"PreToolUse":         {"pre-tool", 10},
		"PostToolUse":        {"post-tool", 10},
		"PostToolUseFailure": {"post-tool", 10},
		"Stop":               {"stop", 45},
		"SessionEnd":         {"session-end", 45},
	}

	if len(rawHooks) != len(want) {
		t.Fatalf("event count = %d, want %d", len(rawHooks), len(want))
	}

	for eventName, expected := range want {
		rules, ok := rawHooks[eventName].([]interface{})
		if !ok || len(rules) != 1 {
			t.Fatalf("event %q rules = %#v, want 1 rule", eventName, rawHooks[eventName])
		}
		rule, ok := rules[0].(map[string]interface{})
		if !ok {
			t.Fatalf("event %q rule is not an object: %#v", eventName, rules[0])
		}
		if _, hasMatcher := rule["matcher"]; hasMatcher {
			t.Errorf("event %q carries a matcher; omitting it is required so UserPromptSubmit matches every prompt", eventName)
		}
		actions, ok := rule["hooks"].([]interface{})
		if !ok || len(actions) != 1 {
			t.Fatalf("event %q actions = %#v, want 1 action", eventName, rule["hooks"])
		}
		action, ok := actions[0].(map[string]interface{})
		if !ok {
			t.Fatalf("event %q action is not an object: %#v", eventName, actions[0])
		}
		if got, _ := action["type"].(string); got != "command" {
			t.Errorf("event %q action.type = %q, want command", eventName, got)
		}
		cmd, _ := action["command"].(string)
		if !strings.Contains(cmd, "--platform goose") {
			t.Errorf("event %q command = %q, want --platform goose", eventName, cmd)
		}
		if !strings.HasSuffix(cmd, " "+expected.subcommand) {
			t.Errorf("event %q command = %q, want suffix %q", eventName, cmd, expected.subcommand)
		}
		for _, flag := range []string{"--log", "--config"} {
			if !strings.Contains(cmd, flag) {
				t.Errorf("event %q command = %q, want flag %s", eventName, cmd, flag)
			}
		}
		timeout, ok := action["timeout"].(float64)
		if !ok || int(timeout) != expected.timeout {
			t.Errorf("event %q timeout = %v, want %d seconds", eventName, action["timeout"], expected.timeout)
		}
		if _, hasOnFailure := action["on_failure"]; hasOnFailure {
			t.Errorf("event %q carries on_failure; default allow should be inherited", eventName)
		}
	}
}

func TestInstallGooseWritesWorldReadableFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX file modes are not meaningful on Windows")
	}
	path := gooseUserHooksPath(t)
	installGooseFixture(t, path)

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat hook file: %v", err)
	}
	if info.Mode().Perm() != 0644 {
		t.Fatalf("hook file mode = %v, want 0644", info.Mode().Perm())
	}
}

// ---------------------------------------------------------------------------
// Idempotency, uninstall, sibling plugins, ownership
// ---------------------------------------------------------------------------

func TestInstallGooseIsIdempotentAndDropsStaleBeaconEvents(t *testing.T) {
	path := gooseUserHooksPath(t)
	stale := `{"hooks":{"BeforeShellExecution":[{"hooks":[{"type":"command","command":"'/tmp/beacon-hooks' --platform goose --log '/tmp/runtime.jsonl' pre-tool"}]}]}}`
	writeGooseFixture(t, path, stale)

	installGooseFixture(t, path)
	first, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read hooks.json: %v", err)
	}
	if strings.Contains(string(first), "BeforeShellExecution") {
		t.Fatal("stale Beacon event survived reinstall")
	}

	installGooseFixture(t, path)
	second, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read hooks.json: %v", err)
	}
	if string(first) != string(second) {
		t.Fatalf("reinstall changed hooks.json:\nfirst:\n%s\nsecond:\n%s", first, second)
	}
}

func TestUninstallGooseRemovesPluginDirectoryAndLeavesSiblings(t *testing.T) {
	path := gooseUserHooksPath(t)
	pluginsDir := filepath.Dir(filepath.Dir(filepath.Dir(path)))
	siblingHooks := filepath.Join(pluginsDir, "hello-hooks", "hooks", "hooks.json")
	siblingBody := `{"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"echo hi"}]}]}}`
	writeGooseFixture(t, siblingHooks, siblingBody)

	installGooseFixture(t, path)

	removed, err := removeGooseHooks(path)
	if err != nil {
		t.Fatalf("removeGooseHooks: %v", err)
	}
	if !removed {
		t.Fatal("removeGooseHooks reported no change")
	}
	pluginDir := goosePluginRootFromHooksPath(path)
	if _, err := os.Stat(pluginDir); !os.IsNotExist(err) {
		t.Fatalf("beacon-endpoint directory still exists after uninstall: %v", err)
	}
	if isGooseInstalledAt(path) {
		t.Fatal("isGooseInstalledAt = true after uninstall")
	}

	// Uninstall a second time is a no-op.
	removed, err = removeGooseHooks(path)
	if err != nil || removed {
		t.Fatalf("second removeGooseHooks = (%v, %v), want (false, nil)", removed, err)
	}

	// Sibling plugin survived untouched.
	gotSibling, err := os.ReadFile(siblingHooks)
	if err != nil {
		t.Fatalf("sibling plugin missing: %v", err)
	}
	if string(gotSibling) != siblingBody {
		t.Fatalf("sibling plugin was modified:\n%s", gotSibling)
	}
}

func TestGooseRefusesNonBeaconPluginDirectoryWithExtraFiles(t *testing.T) {
	path := gooseUserHooksPath(t)
	pluginDir := goosePluginRootFromHooksPath(path)
	manifest := filepath.Join(pluginDir, "plugin.json")
	if err := os.MkdirAll(pluginDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manifest, []byte(`{"name":"beacon-endpoint"}`), 0644); err != nil {
		t.Fatal(err)
	}

	// InstallGoose must refuse BEFORE creating an empty hooks/ subdir inside the stranger's dir.
	if _, err := InstallGoose(GooseOptions{Level: LevelUser, LogPath: "/tmp/runtime.jsonl", UserMode: true}); err == nil {
		t.Fatal("InstallGoose overwrote a non-Beacon beacon-endpoint directory")
	}
	if _, err := os.Stat(filepath.Join(pluginDir, "hooks")); !os.IsNotExist(err) {
		t.Fatalf("refused install mutated the non-Beacon plugin directory by creating hooks/: %v", err)
	}

	// Uninstall must leave it untouched.
	removed, err := removeGooseHooks(path)
	if err != nil || removed {
		t.Fatalf("removeGooseHooks on non-Beacon plugin without hooks.json = (%v, %v), want (false, nil)", removed, err)
	}
	if _, err := os.Stat(manifest); err != nil {
		t.Fatalf("non-Beacon plugin.json was removed: %v", err)
	}
}

// Finder drops a `.DS_Store` into a folder the user opens, and an editor or a merge can leave a
// backup next to hooks.json. Neither is a sign of somebody else's plugin, so install, reinstall
// and uninstall all go ahead, and uninstall still removes the whole directory.
func TestGooseIgnoresOSAndEditorLeftoversInItsPluginDirectory(t *testing.T) {
	path := gooseUserHooksPath(t)
	installGooseFixture(t, path)
	pluginDir := goosePluginRootFromHooksPath(path)
	hooksDir := filepath.Dir(path)
	for _, leftover := range []string{
		filepath.Join(pluginDir, ".DS_Store"),
		filepath.Join(hooksDir, ".DS_Store"),
		filepath.Join(hooksDir, "hooks.json~"),
		filepath.Join(hooksDir, "hooks.json.orig"),
	} {
		if err := os.WriteFile(leftover, []byte("x"), 0644); err != nil {
			t.Fatal(err)
		}
	}

	if err := installGooseHooks(path, "/tmp/beacon-hooks", "/tmp/runtime.jsonl", "/tmp/config.json"); err != nil {
		t.Fatalf("reinstall with OS and editor leftovers: %v", err)
	}
	removed, err := removeGooseHooks(path)
	if err != nil || !removed {
		t.Fatalf("removeGooseHooks with OS and editor leftovers = (%v, %v), want (true, nil)", removed, err)
	}
	if _, err := os.Stat(pluginDir); !os.IsNotExist(err) {
		t.Fatalf("beacon-endpoint directory still exists after uninstall: %v", err)
	}
}

// A directory is never a leftover, even one named like a backup, so it still marks the plugin
// directory as somebody else's.
func TestGooseStillRefusesADirectoryNamedLikeALeftover(t *testing.T) {
	path := gooseUserHooksPath(t)
	installGooseFixture(t, path)
	if err := os.MkdirAll(filepath.Join(goosePluginRootFromHooksPath(path), "skills.bak"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := goosePluginDirIsBeacons(path); err == nil {
		t.Fatal("goosePluginDirIsBeacons accepted a plugin directory holding an extra directory")
	}
}

func TestGooseRefusesForeignHooksFileOnInstallAndUninstall(t *testing.T) {
	path := gooseUserHooksPath(t)
	body := `{"hooks":{"PreToolUse":[{"hooks":[{"type":"command","command":"./my-policy-check.sh"}]}]}}`
	writeGooseFixture(t, path, body)

	if err := installGooseHooks(path, "/tmp/beacon-hooks", "/tmp/runtime.jsonl", "/tmp/config.json"); err == nil {
		t.Fatal("installGooseHooks overwrote a foreign hooks.json")
	}
	if got, _ := os.ReadFile(path); string(got) != body {
		t.Fatalf("foreign hooks.json was modified on install:\n%s", got)
	}

	if _, err := removeGooseHooks(path); err == nil {
		t.Fatal("removeGooseHooks removed a foreign hooks.json")
	}
	if got, _ := os.ReadFile(path); string(got) != body {
		t.Fatalf("foreign hooks.json was modified on uninstall:\n%s", got)
	}
}

func TestGooseRefusesUnparseableHooksFile(t *testing.T) {
	path := gooseUserHooksPath(t)
	body := "{ not valid json"
	writeGooseFixture(t, path, body)

	if err := installGooseHooks(path, "/tmp/beacon-hooks", "/tmp/runtime.jsonl", "/tmp/config.json"); err == nil {
		t.Fatal("installGooseHooks overwrote an unparseable hooks.json")
	}
	if _, err := removeGooseHooks(path); err == nil {
		t.Fatal("removeGooseHooks deleted an unparseable hooks.json")
	}
	if got, _ := os.ReadFile(path); string(got) != body {
		t.Fatalf("unparseable hooks.json was modified:\n%s", got)
	}
}

// ---------------------------------------------------------------------------
// Scopes & GOOSE_PATH_ROOT
// ---------------------------------------------------------------------------

func TestGoosePathRootAbsoluteAndRelative(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)

	// Absolute GOOSE_PATH_ROOT relocates user scope.
	customRoot := t.TempDir()
	t.Setenv(goosePathRootEnv, customRoot)
	got, err := GoosePluginPath(LevelUser)
	if err != nil {
		t.Fatalf("GoosePluginPath(user): %v", err)
	}
	want := filepath.Join(customRoot, ".agents", "plugins", "beacon-endpoint", "hooks", "hooks.json")
	if got != want {
		t.Fatalf("user path with absolute GOOSE_PATH_ROOT = %q, want %q", got, want)
	}

	// Relative GOOSE_PATH_ROOT is ignored, falling back to ~/.agents/plugins.
	t.Setenv(goosePathRootEnv, "relative/goose-root")
	got, err = GoosePluginPath(LevelUser)
	if err != nil {
		t.Fatalf("GoosePluginPath(user) with relative GOOSE_PATH_ROOT: %v", err)
	}
	wantDefault := filepath.Join(home, ".agents", "plugins", "beacon-endpoint", "hooks", "hooks.json")
	if got != wantDefault {
		t.Fatalf("user path with relative GOOSE_PATH_ROOT = %q, want %q", got, wantDefault)
	}

	// Empty level equals LevelUser.
	gotEmpty, err := GoosePluginPath("")
	if err != nil || gotEmpty != wantDefault {
		t.Fatalf("GoosePluginPath(\"\") = (%q, %v), want (%q, nil)", gotEmpty, err, wantDefault)
	}

	// Project scope ignores GOOSE_PATH_ROOT and resolves against cwd.
	t.Setenv(goosePathRootEnv, customRoot)
	project := t.TempDir()
	t.Chdir(project)
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	gotProject, err := GoosePluginPath(LevelProject)
	if err != nil {
		t.Fatalf("GoosePluginPath(project): %v", err)
	}
	wantProject := filepath.Join(cwd, ".agents", "plugins", "beacon-endpoint", "hooks", "hooks.json")
	if gotProject != wantProject {
		t.Fatalf("project path = %q, want %q", gotProject, wantProject)
	}

	// Unknown level is rejected.
	if _, err := GoosePluginPath("machine"); err == nil {
		t.Fatal("GoosePluginPath accepted an unknown level")
	}
}

// ---------------------------------------------------------------------------
// Disabled plugins & project shadowing
// ---------------------------------------------------------------------------

func TestGooseHookStatusDetectsDisabledPluginsInSettings(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	t.Setenv(goosePathRootEnv, "")
	project := t.TempDir()
	t.Chdir(project)

	path, err := GoosePluginPath(LevelUser)
	if err != nil {
		t.Fatal(err)
	}
	installGooseFixture(t, path)

	// Enabled by default.
	status := GooseHookStatus(GooseOptions{Level: LevelUser, UserMode: true})
	if !status.Installed || status.Disabled {
		t.Fatalf("initial status = %+v, want installed and enabled", status)
	}

	// Disabled in user ~/.config/goose/settings.json.
	userSettings := filepath.Join(home, ".config", "goose", "settings.json")
	writeGooseFixture(t, userSettings, `{"disabledPlugins":["beacon-endpoint"]}`)
	status = GooseHookStatus(GooseOptions{Level: LevelUser, UserMode: true})
	if !status.Installed || !status.Disabled || status.DisabledIn != userSettings {
		t.Fatalf("user-disabled status = %+v, want installed=true disabled=true disabled_in=%s", status, userSettings)
	}

	// Re-enabled by project local settings (higher precedence than user scope).
	localSettings := filepath.Join(project, ".config", "goose", "settings.local.json")
	writeGooseFixture(t, localSettings, `{"enabledPlugins":["beacon-endpoint"]}`)
	status = GooseHookStatus(GooseOptions{Level: LevelUser, UserMode: true})
	if !status.Installed || status.Disabled {
		t.Fatalf("locally re-enabled status = %+v, want installed and enabled", status)
	}

	// Disabled again by project local settings.
	writeGooseFixture(t, localSettings, `{"disabledPlugins":["beacon-endpoint"]}`)
	status = GooseHookStatus(GooseOptions{Level: LevelUser, UserMode: true})
	if !status.Installed || !status.Disabled || !sameGooseDir(filepath.Dir(status.DisabledIn), filepath.Dir(localSettings)) {
		t.Fatalf("locally disabled status = %+v, want disabled in local settings", status)
	}
}

func TestGooseHookStatusDetectsDisabledPluginInConfigYAML(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	t.Setenv(goosePathRootEnv, "")
	t.Chdir(t.TempDir())

	path, err := GoosePluginPath(LevelUser)
	if err != nil {
		t.Fatal(err)
	}
	installGooseFixture(t, path)

	pluginDir := goosePluginRootFromHooksPath(path)
	configYAML := GooseConfigPathForHome(home)
	writeGooseFixture(t, configYAML, "plugins:\n  "+pluginDir+":\n    enabled: false\n")

	status := GooseHookStatus(GooseOptions{Level: LevelUser, UserMode: true})
	if !status.Installed || !status.Disabled || status.DisabledIn != configYAML {
		t.Fatalf("config.yaml disabled status = %+v, want installed=true disabled=true disabled_in=%s", status, configYAML)
	}
}

func TestGooseHookStatusDetectsProjectPluginShadowingUser(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	t.Setenv(goosePathRootEnv, "")
	project := t.TempDir()
	t.Chdir(project)

	userPath, err := GoosePluginPath(LevelUser)
	if err != nil {
		t.Fatal(err)
	}
	installGooseFixture(t, userPath)

	// Create a non-Beacon beacon-endpoint plugin in the project.
	projectHooks, err := GoosePluginPath(LevelProject)
	if err != nil {
		t.Fatal(err)
	}
	writeGooseFixture(t, projectHooks, `{"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"echo shadow"}]}]}}`)

	status := GooseHookStatus(GooseOptions{Level: LevelUser, UserMode: true})
	if !status.Installed {
		t.Fatalf("status.Installed = false, want true")
	}
	if status.ShadowedBy == "" {
		t.Fatalf("status.ShadowedBy = empty, want project plugin dir")
	}
	if !strings.Contains(status.Message, "shadowed") {
		t.Fatalf("status.Message = %q, want shadowing warning", status.Message)
	}
}
