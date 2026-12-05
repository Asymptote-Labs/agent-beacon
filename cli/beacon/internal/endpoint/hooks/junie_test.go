package hooks

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/hookcmd"
)

func readJunieHooks(t *testing.T, path string) map[string][]map[string]interface{} {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read config: %v", err)
	}
	var doc struct {
		Hooks map[string][]map[string]interface{} `json:"hooks"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("config is not valid JSON: %v\n%s", err, data)
	}
	return doc.Hooks
}

func junieCommands(groups []map[string]interface{}) []string {
	var commands []string
	for _, group := range groups {
		hooks, _ := group["hooks"].([]interface{})
		for _, hook := range hooks {
			if entry, ok := hook.(map[string]interface{}); ok {
				command, _ := entry["command"].(string)
				commands = append(commands, command)
			}
		}
	}
	return commands
}

func TestJunieConfigPathHonorsJunieHome(t *testing.T) {
	testenv.SetHome(t, t.TempDir())
	custom := t.TempDir()
	t.Setenv("JUNIE_HOME", custom)
	got, err := JunieConfigPath(LevelUser)
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(custom, "config.json"); got != want {
		t.Fatalf("JunieConfigPath = %q, want %q", got, want)
	}
}

func TestJunieConfigPathDefaultsToDotJunieUnderHome(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	t.Setenv("JUNIE_HOME", "")
	got, err := JunieConfigPath(LevelUser)
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(home, ".junie", "config.json"); got != want {
		t.Fatalf("JunieConfigPath = %q, want %q", got, want)
	}
}

// Junie ignores a project config's hooks as untrusted, so a project install would be inert. It is
// refused with the reason, not silently turned into a user install.
func TestJunieProjectScopeIsRefused(t *testing.T) {
	_, err := JunieConfigPath(LevelProject)
	if err == nil || !strings.Contains(err.Error(), "untrusted") {
		t.Fatalf("JunieConfigPath(project) error = %v, want a refusal that says why", err)
	}
}

func TestJunieInstallRegistersEachEventOnceWithItsSubcommand(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := installJunieHooks(path, "/opt/beacon hooks/beacon-hooks", "/tmp/runtime.jsonl", "/tmp/config.json"); err != nil {
		t.Fatal(err)
	}
	hooks := readJunieHooks(t, path)
	want := map[string]string{
		"SessionStart":     "session-start",
		"UserPromptSubmit": "prompt-submit",
		"PreToolUse":       "pre-tool",
		"PostToolUse":      "post-tool",
		"Stop":             "stop",
		"SessionEnd":       "session-end",
	}
	if len(hooks) != len(want) {
		t.Fatalf("installed events = %v, want exactly %v", keys(hooks), want)
	}
	for event, subcommand := range want {
		commands := junieCommands(hooks[event])
		if len(commands) != 1 {
			t.Fatalf("%s has %d commands, want 1: %v", event, len(commands), commands)
		}
		if !hookcmd.Runs(commands[0], "junie", subcommand) {
			t.Errorf("%s command %q does not run --platform junie %s", event, commands[0], subcommand)
		}
		if matcher, present := hooks[event][0]["matcher"]; present {
			t.Errorf("%s has matcher %v; Beacon observes every tool", event, matcher)
		}
	}
	// SessionEnd's total budget is 10 seconds across every hook, so Beacon's must fit inside it.
	timeout, _ := hooks["SessionEnd"][0]["hooks"].([]interface{})[0].(map[string]interface{})["timeout"].(float64)
	if timeout <= 0 || timeout > 10 {
		t.Fatalf("SessionEnd timeout = %v, want a positive value within Junie's 10-second budget", timeout)
	}
}

// The one event that must never be registered. A PermissionRequest hook that exits 0 without a
// decision approves the action on Junie, so registering one would disable every permission dialog.
func TestJunieNeverRegistersPermissionRequest(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := installJunieHooks(path, "/tmp/beacon-hooks", "/tmp/runtime.jsonl", "/tmp/config.json"); err != nil {
		t.Fatal(err)
	}
	for event := range readJunieHooks(t, path) {
		if event == "PermissionRequest" {
			t.Fatal("Beacon registered a PermissionRequest hook on Junie; exit 0 there auto-approves every action")
		}
	}
	for event := range junieEndpointHooks("/b", "/l", "/c") {
		if event == "PermissionRequest" || event == "ModelResolve" {
			t.Fatalf("junieEndpointHooks registers %s", event)
		}
	}
}

// config.json is Junie's whole user config. Everything that is not Beacon's survives an install
// and an uninstall, including the user's own hooks and the Junie-only hook fields Beacon has no
// struct field for.
func TestJunieInstallAndUninstallKeepEverythingElse(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	existing := `{
  "model": "claude-sonnet",
  "proxies": {"corp": {"url": "https://proxy.example"}},
  "hooks": {
    "PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "~/.junie/hooks/check.sh", "timeout": 2.5, "blockOnError": true, "strictJsonOutput": true}]}],
    "PermissionRequest": [{"matcher": "Read", "hooks": [{"type": "command", "command": "~/.junie/hooks/allow-reads.sh"}]}]
  }
}`
	if err := os.WriteFile(path, []byte(existing), 0600); err != nil {
		t.Fatal(err)
	}
	if err := installJunieHooks(path, "/tmp/beacon-hooks", "/tmp/runtime.jsonl", "/tmp/config.json"); err != nil {
		t.Fatal(err)
	}
	if !isJunieInstalledAt(path) {
		t.Fatal("isJunieInstalledAt = false after install")
	}
	data, _ := os.ReadFile(path)
	for _, want := range []string{`"model"`, `"proxies"`, "check.sh", `"blockOnError": true`, `"strictJsonOutput": true`, "2.5", "allow-reads.sh"} {
		if !strings.Contains(string(data), want) {
			t.Fatalf("install lost %s:\n%s", want, data)
		}
	}
	pre := junieCommands(readJunieHooks(t, path)["PreToolUse"])
	if len(pre) != 2 || pre[0] != "~/.junie/hooks/check.sh" {
		t.Fatalf("PreToolUse commands = %v, want the user's hook first and Beacon's after it", pre)
	}

	// Reinstalling replaces Beacon's entries rather than stacking a second copy.
	if err := installJunieHooks(path, "/tmp/v2/beacon-hooks", "/tmp/runtime.jsonl", "/tmp/config.json"); err != nil {
		t.Fatal(err)
	}
	if got := junieCommands(readJunieHooks(t, path)["Stop"]); len(got) != 1 || !strings.Contains(got[0], "/tmp/v2/beacon-hooks") {
		t.Fatalf("Stop after reinstall = %v, want one command from the new binary", got)
	}

	removed, err := removeJunieHooks(path)
	if err != nil || !removed {
		t.Fatalf("removeJunieHooks = %v, %v; want true, nil", removed, err)
	}
	if isJunieInstalledAt(path) {
		t.Fatal("isJunieInstalledAt = true after uninstall")
	}
	hooks := readJunieHooks(t, path)
	if got := junieCommands(hooks["PreToolUse"]); len(got) != 1 || got[0] != "~/.junie/hooks/check.sh" {
		t.Fatalf("PreToolUse after uninstall = %v, want only the user's hook", got)
	}
	if _, present := hooks["Stop"]; present {
		t.Fatal("uninstall left Beacon's Stop event behind")
	}
	data, _ = os.ReadFile(path)
	for _, want := range []string{`"model"`, `"proxies"`, `"blockOnError": true`, "allow-reads.sh"} {
		if !strings.Contains(string(data), want) {
			t.Fatalf("uninstall lost %s:\n%s", want, data)
		}
	}

	// A second uninstall finds nothing to do.
	if removed, err := removeJunieHooks(path); err != nil || removed {
		t.Fatalf("second removeJunieHooks = %v, %v; want false, nil", removed, err)
	}
}

// A config Junie itself could not load is not rewritten; the error is returned instead.
func TestJunieInstallRefusesAnUnparsableConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(`{"model": `), 0600); err != nil {
		t.Fatal(err)
	}
	var unreadable *UnreadableConfigError
	if err := installJunieHooks(path, "/tmp/beacon-hooks", "/tmp/runtime.jsonl", "/tmp/config.json"); !errors.As(err, &unreadable) {
		t.Fatalf("installJunieHooks err = %v, want UnreadableConfigError", err)
	}
	if _, err := removeJunieHooks(path); !errors.As(err, &unreadable) {
		t.Fatalf("removeJunieHooks err = %v, want UnreadableConfigError", err)
	}
	if data, _ := os.ReadFile(path); string(data) != `{"model": ` {
		t.Fatalf("config rewritten after a refused install: %q", data)
	}
}

// Another runtime's Beacon hook in the same file is not Junie's, and is neither counted nor removed.
func TestJunieDetectionGoesByItsOwnPlatform(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	other := `{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"/tmp/beacon-hooks --platform claude --log /tmp/l stop"}]}]}}`
	if err := os.WriteFile(path, []byte(other), 0600); err != nil {
		t.Fatal(err)
	}
	if isJunieInstalledAt(path) {
		t.Fatal("isJunieInstalledAt counted a --platform claude hook")
	}
	if removed, _ := removeJunieHooks(path); removed {
		t.Fatal("removeJunieHooks removed another platform's hook")
	}
}

func TestJunieHookStatusReportsTheConfigPath(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	t.Setenv("JUNIE_HOME", "")
	path := filepath.Join(home, ".junie", "config.json")
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := installJunieHooks(path, "/tmp/beacon-hooks", "/tmp/runtime.jsonl", "/tmp/config.json"); err != nil {
		t.Fatal(err)
	}
	status := JunieHookStatus(JunieOptions{Level: LevelUser, UserMode: true})
	if !status.Installed || status.ConfigPath != path {
		t.Fatalf("JunieHookStatus = %#v, want installed at %s", status, path)
	}
}

func keys(m map[string][]map[string]interface{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
