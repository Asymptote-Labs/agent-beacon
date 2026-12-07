package hooks

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/hookcmd"
)

func readAuggieHooks(t *testing.T, path string) map[string][]map[string]interface{} {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read settings: %v", err)
	}
	var doc struct {
		Hooks map[string][]map[string]interface{} `json:"hooks"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("settings are not valid JSON: %v\n%s", err, data)
	}
	return doc.Hooks
}

// auggieEntries returns each hook entry of an event's groups.
func auggieEntries(groups []map[string]interface{}) []map[string]interface{} {
	var entries []map[string]interface{}
	for _, group := range groups {
		hooks, _ := group["hooks"].([]interface{})
		for _, hook := range hooks {
			if entry, ok := hook.(map[string]interface{}); ok {
				entries = append(entries, entry)
			}
		}
	}
	return entries
}

func auggieCommands(groups []map[string]interface{}) []string {
	var commands []string
	for _, entry := range auggieEntries(groups) {
		command, _ := entry["command"].(string)
		commands = append(commands, command)
	}
	return commands
}

func auggieEventNames(m map[string][]map[string]interface{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func TestAuggieSettingsPathFollowsAuggiesOwnOrder(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	agentDir, cacheDir := t.TempDir(), t.TempDir()

	for _, tc := range []struct {
		name, agent, cache, want string
	}{
		{"default", "", "", filepath.Join(home, ".augment", "settings.json")},
		{"cache dir", "", cacheDir, filepath.Join(cacheDir, "settings.json")},
		{"agent dir wins over the cache dir", agentDir, cacheDir, filepath.Join(agentDir, "settings.json")},
		{"a leading ~ is the home", "~/agent", "", filepath.Join(home, "agent", "settings.json")},
		// Windows writes the separator after the tilde as a backslash; it is the home there too,
		// rather than a literal `~` directory beside the working directory.
		{`a leading ~\ is the home`, `~\agent`, "", filepath.Join(home, "agent", "settings.json")},
		{`the cache dir's ~\ is the home`, "", `~\cache`, filepath.Join(home, "cache", "settings.json")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("AUGGIE_CODING_AGENT_DIR", tc.agent)
			t.Setenv("AUGMENT_CACHE_DIR", tc.cache)
			got, err := AuggieSettingsPath(LevelUser)
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Fatalf("AuggieSettingsPath = %q, want %q", got, tc.want)
			}
		})
	}
}

// Auggie merges a workspace's .augment/settings.json with no trust prompt, so project scope is a
// real install, in the directory Beacon runs from.
func TestAuggieProjectScopeIsTheWorkspaceSettings(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	got, err := AuggieSettingsPath(LevelProject)
	if err != nil {
		t.Fatal(err)
	}
	wd, _ := os.Getwd()
	if want := filepath.Join(wd, ".augment", "settings.json"); got != want {
		t.Fatalf("AuggieSettingsPath(project) = %q, want %q", got, want)
	}
}

func TestAuggieInstallRegistersEachEventOnceWithItsSubcommand(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	if err := installAuggieHooks(path, "/opt/beacon hooks/beacon-hooks", "/tmp/runtime.jsonl", "/tmp/config.json"); err != nil {
		t.Fatal(err)
	}
	hooks := readAuggieHooks(t, path)
	want := map[string]string{
		// Auggie's prompt event is PromptSubmit; a UserPromptSubmit key would never fire.
		"SessionStart": "session-start",
		"PromptSubmit": "prompt-submit",
		"PreToolUse":   "pre-tool",
		"PostToolUse":  "post-tool",
		"Stop":         "stop",
		"SessionEnd":   "session-end",
	}
	if len(hooks) != len(want) {
		t.Fatalf("installed events = %v, want exactly %v", auggieEventNames(hooks), want)
	}
	for event, subcommand := range want {
		entries := auggieEntries(hooks[event])
		if len(entries) != 1 {
			t.Fatalf("%s has %d entries, want 1", event, len(entries))
		}
		command, _ := entries[0]["command"].(string)
		if !hookcmd.Runs(command, "auggie", subcommand) {
			t.Errorf("%s command %q does not run --platform auggie %s", event, command, subcommand)
		}
		if matcher, present := hooks[event][0]["matcher"]; present {
			t.Errorf("%s has matcher %v; Beacon observes every tool", event, matcher)
		}
		// Only the tool events carry MCP metadata, and only they are given the opt-in.
		_, mcp := entries[0]["includeMCPMetadata"]
		if wantMCP := event == "PreToolUse" || event == "PostToolUse"; mcp != wantMCP {
			t.Errorf("%s includeMCPMetadata present = %t, want %t", event, mcp, wantMCP)
		}
		if _, present := entries[0]["includeConversationData"]; present {
			t.Errorf("%s asks for the whole conversation", event)
		}
	}
}

// In the nested {matcher, hooks: [...]} shape Auggie reads a timeout in milliseconds. A value in
// seconds (30) would kill every hook after 30 ms.
func TestAuggieTimeoutsAreMilliseconds(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	if err := installAuggieHooks(path, "/tmp/beacon-hooks", "/tmp/runtime.jsonl", "/tmp/config.json"); err != nil {
		t.Fatal(err)
	}
	for event, groups := range readAuggieHooks(t, path) {
		timeout, _ := auggieEntries(groups)[0]["timeout"].(float64)
		if timeout < 1000 || timeout > 60000 {
			t.Errorf("%s timeout = %v, want milliseconds between 1s and Auggie's 60s default", event, timeout)
		}
	}
}

// settings.json is Auggie's whole user config. Everything that is not Beacon's survives an install
// and an uninstall: other keys, the user's own hooks, their Auggie-only fields, and the flat
// Cursor-style event names Auggie also accepts.
func TestAuggieInstallAndUninstallKeepEverythingElse(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	existing := `{
  "model": "sonnet4.5",
  "toolPermissions": [{"toolName": "launch-process", "permission": {"type": "ask-user"}}],
  "hooks": {
    "PreToolUse": [{"matcher": "launch-process", "hooks": [{"type": "command", "command": "~/.augment/hooks/check.sh", "timeout": 2500, "includeUserContext": true}]}],
    "beforeShellExecution": [{"command": "~/.augment/hooks/shell.sh", "timeout": 3}]
  }
}`
	if err := os.WriteFile(path, []byte(existing), 0600); err != nil {
		t.Fatal(err)
	}
	if err := installAuggieHooks(path, "/tmp/beacon-hooks", "/tmp/runtime.jsonl", "/tmp/config.json"); err != nil {
		t.Fatal(err)
	}
	if !isAuggieInstalledAt(path) {
		t.Fatal("isAuggieInstalledAt = false after install")
	}
	data, _ := os.ReadFile(path)
	for _, want := range []string{`"model"`, `"toolPermissions"`, "check.sh", `"includeUserContext": true`, "2500", "beforeShellExecution", "shell.sh"} {
		if !strings.Contains(string(data), want) {
			t.Fatalf("install lost %s:\n%s", want, data)
		}
	}
	pre := auggieCommands(readAuggieHooks(t, path)["PreToolUse"])
	if len(pre) != 2 || pre[0] != "~/.augment/hooks/check.sh" {
		t.Fatalf("PreToolUse commands = %v, want the user's hook first and Beacon's after it", pre)
	}

	// Reinstalling replaces Beacon's entries rather than stacking a second copy.
	if err := installAuggieHooks(path, "/tmp/v2/beacon-hooks", "/tmp/runtime.jsonl", "/tmp/config.json"); err != nil {
		t.Fatal(err)
	}
	if got := auggieCommands(readAuggieHooks(t, path)["Stop"]); len(got) != 1 || !strings.Contains(got[0], "/tmp/v2/beacon-hooks") {
		t.Fatalf("Stop after reinstall = %v, want one command from the new binary", got)
	}

	removed, err := removeAuggieHooks(path)
	if err != nil || !removed {
		t.Fatalf("removeAuggieHooks = %v, %v; want true, nil", removed, err)
	}
	if isAuggieInstalledAt(path) {
		t.Fatal("isAuggieInstalledAt = true after uninstall")
	}
	hooks := readAuggieHooks(t, path)
	if got := auggieCommands(hooks["PreToolUse"]); len(got) != 1 || got[0] != "~/.augment/hooks/check.sh" {
		t.Fatalf("PreToolUse after uninstall = %v, want only the user's hook", got)
	}
	if _, present := hooks["Stop"]; present {
		t.Fatal("uninstall left Beacon's Stop event behind")
	}
	data, _ = os.ReadFile(path)
	for _, want := range []string{`"model"`, `"toolPermissions"`, `"includeUserContext": true`, "shell.sh"} {
		if !strings.Contains(string(data), want) {
			t.Fatalf("uninstall lost %s:\n%s", want, data)
		}
	}
	if removed, err := removeAuggieHooks(path); err != nil || removed {
		t.Fatalf("second removeAuggieHooks = %v, %v; want false, nil", removed, err)
	}
}

// Settings Auggie itself could not load are not rewritten; the error is returned instead.
func TestAuggieInstallRefusesUnparsableSettings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	if err := os.WriteFile(path, []byte(`{"model": `), 0600); err != nil {
		t.Fatal(err)
	}
	var unreadable *UnreadableConfigError
	if err := installAuggieHooks(path, "/tmp/beacon-hooks", "/tmp/runtime.jsonl", "/tmp/config.json"); !errors.As(err, &unreadable) {
		t.Fatalf("installAuggieHooks err = %v, want UnreadableConfigError", err)
	}
	if _, err := removeAuggieHooks(path); !errors.As(err, &unreadable) {
		t.Fatalf("removeAuggieHooks err = %v, want UnreadableConfigError", err)
	}
	if data, _ := os.ReadFile(path); string(data) != `{"model": ` {
		t.Fatalf("settings rewritten after a refused install: %q", data)
	}
}

// Another runtime's Beacon hook in the same file is not Auggie's, and is neither counted nor removed.
func TestAuggieDetectionGoesByItsOwnPlatform(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	other := `{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"/tmp/beacon-hooks --platform claude --log /tmp/l stop"}]}]}}`
	if err := os.WriteFile(path, []byte(other), 0600); err != nil {
		t.Fatal(err)
	}
	if isAuggieInstalledAt(path) {
		t.Fatal("isAuggieInstalledAt counted a --platform claude hook")
	}
	if removed, _ := removeAuggieHooks(path); removed {
		t.Fatal("removeAuggieHooks removed another platform's hook")
	}
}

func TestAuggieHookStatusReportsTheSettingsPath(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	t.Setenv("AUGGIE_CODING_AGENT_DIR", "")
	t.Setenv("AUGMENT_CACHE_DIR", "")
	path := filepath.Join(home, ".augment", "settings.json")
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := installAuggieHooks(path, "/tmp/beacon-hooks", "/tmp/runtime.jsonl", "/tmp/config.json"); err != nil {
		t.Fatal(err)
	}
	status := AuggieHookStatus(AuggieOptions{Level: LevelUser, UserMode: true})
	if !status.Installed || status.SettingsPath != path {
		t.Fatalf("AuggieHookStatus = %#v, want installed at %s", status, path)
	}
}

// The opt-in is a new field of the shared hook entry. Every other runtime leaves it unset, so their
// entries encode exactly as before.
func TestIncludeMCPMetadataIsOmittedUnlessSet(t *testing.T) {
	data, err := json.Marshal(settingsHookRef{Type: "command", Command: "x"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "includeMCPMetadata") {
		t.Fatalf("an entry without the opt-in encodes it: %s", data)
	}
}

// A user's own hook with an includeMCPMetadata that is not a JSON boolean is not Beacon's to judge.
// It must not stop install, status and uninstall from reading the file, and it is written back as
// the user wrote it.
func TestAuggieToleratesANonBooleanIncludeMCPMetadata(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	existing := `{"hooks":{"PostToolUse":[{"hooks":[{"type":"command","command":"~/mine.sh","includeMCPMetadata":"true"},{"type":"command","command":"~/other.sh","includeMCPMetadata":1}]}]}}`
	if err := os.WriteFile(path, []byte(existing), 0600); err != nil {
		t.Fatal(err)
	}
	if err := installAuggieHooks(path, "/tmp/beacon-hooks", "/tmp/runtime.jsonl", "/tmp/config.json"); err != nil {
		t.Fatalf("install refused a settings file with a non-boolean includeMCPMetadata: %v", err)
	}
	if !isAuggieInstalledAt(path) {
		t.Fatal("isAuggieInstalledAt = false after install")
	}
	data, _ := os.ReadFile(path)
	for _, want := range []string{`"includeMCPMetadata":"true"`, `"includeMCPMetadata":1`} {
		if !strings.Contains(strings.ReplaceAll(string(data), " ", ""), want) {
			t.Fatalf("install rewrote the user's %s:\n%s", want, data)
		}
	}
	if removed, err := removeAuggieHooks(path); err != nil || !removed {
		t.Fatalf("removeAuggieHooks = %v, %v; want true, nil", removed, err)
	}
	data, _ = os.ReadFile(path)
	if !strings.Contains(strings.ReplaceAll(string(data), " ", ""), `"includeMCPMetadata":"true"`) {
		t.Fatalf("uninstall rewrote the user's value:\n%s", data)
	}
}
