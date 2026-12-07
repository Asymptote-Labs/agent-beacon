package hooks

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/hookcmd"
)

func decodeCortexHooks(t *testing.T, path string) map[string][]settingsHookGroup {
	t.Helper()
	settings, err := readSettingsHooks(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return settings.hooks
}

// Every event the hooks binary relies on is registered, under the event it reads, with no matcher.
// The hooks binary trusts a Beacon entry only under hookcmd.CortexEvents' event for its subcommand
// and with an empty matcher; a group that disagreed would make Beacon's Claude Code hook record
// every event a second time, or none at all.
func TestInstallCortexRegistersEveryEventTheHooksBinaryReads(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hooks.json")
	if err := installCortexHooks(path, "/tmp/beacon hooks/beacon-hooks", "/tmp/runtime.jsonl", "/tmp/config.json"); err != nil {
		t.Fatalf("installCortexHooks: %v", err)
	}
	hooks := decodeCortexHooks(t, path)
	if len(hooks) != len(hookcmd.CortexEvents) {
		t.Fatalf("registered %d events, want exactly the %d in hookcmd.CortexEvents: %v", len(hooks), len(hookcmd.CortexEvents), hooks)
	}
	for subcommand, event := range hookcmd.CortexEvents {
		groups := hooks[event]
		if len(groups) != 1 || len(groups[0].Hooks) != 1 {
			t.Fatalf("%s: groups = %#v, want one group with one hook", event, groups)
		}
		group := groups[0]
		if group.Matcher != "" {
			t.Errorf("%s matcher = %q, want none (every tool)", event, group.Matcher)
		}
		hook := group.Hooks[0]
		if hook.Type != "command" {
			t.Errorf("%s type = %q, want command", event, hook.Type)
		}
		if !hookcmd.Runs(hook.Command, "cortex", subcommand) {
			t.Errorf("%s command %q does not run %q for --platform cortex", event, hook.Command, subcommand)
		}
		if !strings.Contains(hook.Command, "--log '/tmp/runtime.jsonl'") || !strings.Contains(hook.Command, "--config '/tmp/config.json'") {
			t.Errorf("%s command = %q, want the endpoint log and config flags", event, hook.Command)
		}
		// Windows runs the command through PowerShell, which needs the call operator in front of a
		// quoted path (see cortexCommandPrefix); the path is quoted the same way on every platform.
		wantPrefix := "'/tmp/beacon hooks/beacon-hooks' "
		if runtime.GOOS == "windows" {
			wantPrefix = "& " + wantPrefix
		}
		if !strings.HasPrefix(hook.Command, wantPrefix) {
			t.Errorf("%s command = %q, want the binary path quoted", event, hook.Command)
		}
	}
}

// PermissionRequest fires before the person is asked and carries no decision, and any hook for it
// turns off Cortex Code's automatic deny in a headless run. Registering one would make installing
// telemetry loosen what a non-interactive session may do.
func TestCortexNeverRegistersPermissionRequest(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hooks.json")
	if err := installCortexHooks(path, "/tmp/beacon-hooks", "/tmp/runtime.jsonl", "/tmp/config.json"); err != nil {
		t.Fatalf("installCortexHooks: %v", err)
	}
	hooks := decodeCortexHooks(t, path)
	for _, event := range []string{"PermissionRequest", "Notification", "Setup"} {
		if _, present := hooks[event]; present {
			t.Fatalf("%s registered: %#v", event, hooks[event])
		}
	}
}

// Cortex Code reads `timeout` as seconds, as Claude Code does, with sixty as its default.
func TestCortexTimeoutsAreSeconds(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hooks.json")
	if err := installCortexHooks(path, "/tmp/beacon-hooks", "/tmp/runtime.jsonl", "/tmp/config.json"); err != nil {
		t.Fatalf("installCortexHooks: %v", err)
	}
	hooks := decodeCortexHooks(t, path)
	for event, want := range map[string]float64{"UserPromptSubmit": 30, "PreToolUse": 10, "PostToolUse": 10, "Stop": 45, "SessionStart": 0} {
		if got := hooks[event][0].Hooks[0].Timeout; got != want {
			t.Errorf("%s timeout = %v, want %v seconds", event, got, want)
		}
	}
}

func TestCortexInstallKeepsWhatIsNotBeacons(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hooks.json")
	original := `{
  "disableAllHooks": false,
  "comment": "team hooks",
  "hooks": {
    "PreToolUse": [
      {"matcher": "Bash", "hooks": [{"type": "command", "command": "/usr/local/bin/guard.sh", "timeout": 2.5, "statusMessage": "checking"}]}
    ],
    "Notification": [
      {"hooks": [{"type": "command", "command": "notify-send cortex"}]}
    ]
  }
}`
	if err := os.WriteFile(path, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := installCortexHooks(path, "/tmp/beacon-hooks", "/tmp/runtime.jsonl", "/tmp/config.json"); err != nil {
			t.Fatalf("install %d: %v", i, err)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("written file does not parse: %v", err)
	}
	if doc["comment"] != "team hooks" || doc["disableAllHooks"] != false {
		t.Fatalf("top-level keys not kept: %s", data)
	}
	for _, want := range []string{`"/usr/local/bin/guard.sh"`, `"statusMessage": "checking"`, `"timeout": 2.5`, `"notify-send cortex"`} {
		if !strings.Contains(string(data), want) {
			t.Fatalf("user's hook lost %s:\n%s", want, data)
		}
	}
	hooks := decodeCortexHooks(t, path)
	if n := len(hooks["PreToolUse"]); n != 2 {
		t.Fatalf("PreToolUse groups = %d after two installs, want the user's and one of Beacon's", n)
	}

	removed, err := removeCortexHooks(path)
	if err != nil || !removed {
		t.Fatalf("removeCortexHooks = %t, %v", removed, err)
	}
	if isCortexInstalledAt(path) {
		t.Fatal("still installed after removal")
	}
	data, _ = os.ReadFile(path)
	for _, want := range []string{`"/usr/local/bin/guard.sh"`, `"notify-send cortex"`, `"comment": "team hooks"`} {
		if !strings.Contains(string(data), want) {
			t.Fatalf("removal took %s with it:\n%s", want, data)
		}
	}
	if strings.Contains(string(data), "beacon-hooks") {
		t.Fatalf("removal left a Beacon hook:\n%s", data)
	}
}

// Cortex Code skips a hooks file it cannot parse with only a warning in its own log. Replacing it
// would delete whatever the person meant to write; refusing leaves it for them to fix.
func TestCortexRefusesToOverwriteAFileThatDoesNotParse(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hooks.json")
	broken := []byte(`{"hooks": {"Stop": [ /* mine */ ]}`)
	if err := os.WriteFile(path, broken, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := installCortexHooks(path, "/tmp/beacon-hooks", "/tmp/runtime.jsonl", "/tmp/config.json"); err == nil {
		t.Fatal("installCortexHooks accepted a file that does not parse")
	}
	if _, err := removeCortexHooks(path); err == nil {
		t.Fatal("removeCortexHooks accepted a file that does not parse")
	}
	// Marked as unreadable, so an --all sweep skips Cortex Code instead of stopping at it.
	var unreadable *UnreadableConfigError
	if err := installCortexHooks(path, "/tmp/beacon-hooks", "/tmp/runtime.jsonl", "/tmp/config.json"); !errors.As(err, &unreadable) {
		t.Fatalf("installCortexHooks err = %v, want UnreadableConfigError", err)
	}
	if _, err := removeCortexHooks(path); !errors.As(err, &unreadable) {
		t.Fatalf("removeCortexHooks err = %v, want UnreadableConfigError", err)
	}
	if data, _ := os.ReadFile(path); string(data) != string(broken) {
		t.Fatalf("file changed to %q", data)
	}
}

func TestCortexHooksPathFollowsCortexHomeThenSnowflakeHome(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	t.Setenv(cortexHomeEnv, "")
	t.Setenv(cortexSnowflakeEnv, "")
	check := func(want string) {
		t.Helper()
		got, err := CortexHooksPath(LevelUser)
		if err != nil {
			t.Fatalf("CortexHooksPath: %v", err)
		}
		if got != want {
			t.Fatalf("CortexHooksPath = %q, want %q", got, want)
		}
	}
	check(filepath.Join(home, ".snowflake", "cortex", "hooks.json"))

	snowflake := t.TempDir()
	t.Setenv(cortexSnowflakeEnv, snowflake)
	check(filepath.Join(snowflake, "cortex", "hooks.json"))

	cortexHome := t.TempDir()
	t.Setenv(cortexHomeEnv, cortexHome)
	check(filepath.Join(cortexHome, "hooks.json"))
}

// Cortex Code's own project file, not Claude Code's .claude/settings.json beside it, and an
// install there says it runs only in a trusted folder.
func TestCortexProjectScopeWritesCortexsOwnProjectFile(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	got, err := CortexHooksPath(LevelProject)
	if err != nil {
		t.Fatalf("CortexHooksPath(project): %v", err)
	}
	wd, _ := os.Getwd()
	if want := filepath.Join(wd, ".cortex", "settings.json"); got != want {
		t.Fatalf("CortexHooksPath(project) = %q, want %q", got, want)
	}
	status := cortexProjectTrustMessage(CortexStatus{Message: "Cortex Code endpoint hooks installed"}, LevelProject)
	if !strings.Contains(status.Message, "trusted") {
		t.Fatalf("project install message = %q, want the trust caveat", status.Message)
	}
	if status := cortexProjectTrustMessage(CortexStatus{Message: "x"}, LevelUser); status.Message != "x" {
		t.Fatalf("user install message = %q, want it unchanged", status.Message)
	}
}

func TestInstallCortexEndToEnd(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	t.Setenv(cortexHomeEnv, "")
	t.Setenv(cortexSnowflakeEnv, "")
	opts := CortexOptions{Level: LevelUser, LogPath: filepath.Join(home, "runtime.jsonl"), UserMode: true}
	status, err := InstallCortex(opts)
	if err != nil {
		t.Fatalf("InstallCortex (needs the embedded hooks binary: make build-hooks-current): %v", err)
	}
	if want := filepath.Join(home, ".snowflake", "cortex", "hooks.json"); status.HooksPath != want {
		t.Fatalf("HooksPath = %q, want %q", status.HooksPath, want)
	}
	if !status.Installed || !IsCortexInstalled(opts) || !CortexHookStatus(opts).Installed {
		t.Fatalf("not reported installed: %#v", status)
	}
	removed, err := UninstallCortex(opts)
	if err != nil || removed.Installed {
		t.Fatalf("UninstallCortex = %#v, %v", removed, err)
	}
}

// Cortex Code runs a hook through `powershell.exe -NoProfile -Command` on Windows, which reads a
// quoted string in command position as a value to print. The call operator makes it a program.
func TestCortexWindowsCommandUsesPowerShellsCallOperator(t *testing.T) {
	prefix := powershellCommandPrefix("cortex", `C:\Users\o'brien\.beacon\endpoint\hooks\beacon-hooks.exe`, `C:\Users\o'brien\.beacon\endpoint\logs\runtime.jsonl`, `C:\Users\o'brien\.beacon\endpoint\config.json`)
	want := `& 'C:\Users\o''brien\.beacon\endpoint\hooks\beacon-hooks.exe' --platform cortex --log 'C:\Users\o''brien\.beacon\endpoint\logs\runtime.jsonl' --config 'C:\Users\o''brien\.beacon\endpoint\config.json'`
	if prefix != want {
		t.Fatalf("powershellCommandPrefix =\n  %s\nwant\n  %s", prefix, want)
	}
	// `powershell.exe -Command` turns any failing native exit code into 1, and Cortex Code blocks
	// only on 2, so the command has to pass the hook's own exit code on.
	command := powershellHookCommand(prefix, "pre-tool")
	if want := prefix + " pre-tool; exit $LASTEXITCODE"; command != want {
		t.Fatalf("powershellHookCommand =\n  %s\nwant\n  %s", command, want)
	}
	// Repair, status and uninstall, and the hooks binary's duplicate check, all find Beacon's hook
	// by its command, so the PowerShell form has to be recognised as Beacon's: the subcommand is
	// the last field before the `;`, and the path reads back with its apostrophe.
	if !hookcmd.Runs(command, "cortex", "pre-tool") {
		t.Fatalf("hookcmd does not recognise the PowerShell form: %s", command)
	}
	if got, want := hookcmd.Executable(command), `C:\Users\o'brien\.beacon\endpoint\hooks\beacon-hooks.exe`; got != want {
		t.Fatalf("hookcmd.Executable = %q, want %q", got, want)
	}
	if got := cortexCommandPrefix(`C:\b.exe`, `C:\r.jsonl`, `C:\c.json`); (runtime.GOOS == "windows") != strings.HasPrefix(got, "& ") {
		t.Fatalf("cortexCommandPrefix on %s = %q", runtime.GOOS, got)
	}
}
