package hooks

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/userfile"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/hookcmd"
)

const (
	crushTestBinary = "/opt/beacon hooks/beacon-hooks"
	crushTestLog    = "/var/log/beacon-agent/runtime.jsonl"
	crushTestConfig = "/Library/Application Support/Beacon/Endpoint/config.json"
)

// A crush.json as a person keeps it: provider API keys, MCP and LSP servers, three-space
// indentation, a key with an escaped character, their own hooks under a snake_case spelling and
// with a matcher, and an event key Crush may add later. Install must leave all of it alone and
// uninstall must give these exact bytes back.
const crushGoldenExisting = `{
   "$schema": "https://charm.land/crush.json",
   "providers": {
      "openai": {"api_key": "sk-proj-SECRET\u00e9", "base_url": "https://api.openai.com/v1"},
      "anthropic": {
         "api_key": "$ANTHROPIC_API_KEY"
      }
   },
   "mcp": {"fs": {"type": "stdio", "command": "mcp-fs", "args": ["--root", "/tmp"]}},
   "lsp": {"go": {"command": "gopls"}},
   "hooks": {
      "pre_tool_use": [
         {"name": "guard", "matcher": "^bash$", "command": "./guard.sh", "timeout": 5}
      ],
      "PostToolUse": [{"command": "notify-send done"}],
      "OnFutureEvent": [{"command": "echo future"}]
   },
   "options": {"debug": false}
}
`

func TestCrushHooksGolden(t *testing.T) {
	path := filepath.Join(t.TempDir(), "crush.json")
	if err := os.WriteFile(path, []byte(crushGoldenExisting), 0o600); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := installCrushHooks(path, crushTestBinary, crushTestLog, crushTestConfig); err != nil {
			t.Fatal(err)
		}
		installed, _ := os.ReadFile(path)
		requireGolden(t, installed, "crush_hooks_golden.json")
	}
	removed, err := removeCrushHooks(path)
	if err != nil || !removed {
		t.Fatalf("removeCrushHooks = %t, %v", removed, err)
	}
	after, _ := os.ReadFile(path)
	if string(after) != crushGoldenExisting {
		t.Fatalf("uninstall did not give the original bytes back:\n%s", after)
	}
	info, _ := os.Stat(path)
	if testenv.HasPOSIXFileModes() && info.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v, want the file's own 0600 kept", info.Mode().Perm())
	}
}

// Beacon's pre-tool entry goes into the spelling the user already has, not a second key.
func TestCrushAppendsIntoTheUsersSpellingOfAnEvent(t *testing.T) {
	out, err := spliceCrushHooks([]byte(crushGoldenExisting), crushWantedHooks(crushTestBinary, crushTestLog, crushTestConfig))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct{ Hooks map[string][]map[string]any }
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatal(err)
	}
	if _, ok := doc.Hooks["PreToolUse"]; ok {
		t.Fatal("a PreToolUse key was added beside the user's pre_tool_use")
	}
	if got := doc.Hooks["pre_tool_use"]; len(got) != 2 || got[0]["name"] != "guard" || got[1]["name"] != "beacon" {
		t.Fatalf("pre_tool_use = %v, want the user's hook then Beacon's", got)
	}
	if _, ok := doc.Hooks["PreCompact"]; ok {
		t.Fatal("PreCompact was registered")
	}
	for event, list := range doc.Hooks {
		for _, entry := range list {
			if _, ok := entry["matcher"]; ok && entry["name"] == "beacon" {
				t.Fatalf("Beacon's %s entry has a matcher", event)
			}
		}
	}
	if len(crushBeaconHooks(mustDecodeCrush(t, out))) != len(crushEvents) {
		t.Fatal("not every event got exactly one Beacon entry")
	}
}

func TestCrushCommandIsPOSIXQuotedOnEveryOS(t *testing.T) {
	hooks := crushWantedHooks(`C:\Users\o'brien\Beacon\beacon-hooks.exe`, `C:\logs\runtime.jsonl`, "")
	command := hooks[0].Entry.Command
	want := `'C:\Users\o'\''brien\Beacon\beacon-hooks.exe' --platform crush --log 'C:\logs\runtime.jsonl' crush-event`
	if command != want {
		t.Fatalf("command = %s\nwant      %s", command, want)
	}
	if !hookcmd.Runs(command, "crush", "crush-event") {
		t.Fatal("hookcmd does not recognize the command as this platform's hook")
	}
}

func TestCrushRefusesWhatItCannotReadAndLeavesItUntouched(t *testing.T) {
	cases := map[string]string{
		"comment":        "{\n  // mine\n  \"options\": {}\n}\n",
		"trailing comma": `{"options": {},}`,
		"root array":     `[{"hooks": {}}]`,
		"hooks null":     `{"hooks": null}`,
		"hooks array":    `{"hooks": []}`,
		"event object":   `{"hooks": {"PreToolUse": {"command": "x"}}}`,
		"duplicate hook": `{"hooks": {}, "hooks": {}}`,
	}
	for name, text := range cases {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "crush.json")
			if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
			err := installCrushHooks(path, crushTestBinary, crushTestLog, crushTestConfig)
			var unreadable *UnreadableConfigError
			if !errors.As(err, &unreadable) || unreadable.Path != path {
				t.Fatalf("install err = %v, want UnreadableConfigError naming %s", err, path)
			}
			if _, err := removeCrushHooks(path); !errors.As(err, &unreadable) {
				t.Fatalf("uninstall err = %v, want UnreadableConfigError", err)
			}
			got, _ := os.ReadFile(path)
			if string(got) != text {
				t.Fatalf("file changed:\n%s", got)
			}
			if matches, _ := filepath.Glob(path + ".beacon.*"); len(matches) != 0 {
				t.Fatalf("refused edit left backups %v", matches)
			}
			if state := crushInstallState([]byte(text), nil); state != crushUnreadable {
				t.Fatalf("state = %s, want unreadable", state)
			}
		})
	}
}

func TestCrushCreatesAMissingConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "crush.json")
	if err := installCrushHooks(path, crushTestBinary, crushTestLog, crushTestConfig); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	if !bytes.HasPrefix(data, []byte("{\n  \"hooks\": {\n    \"PreToolUse\": [\n")) || !bytes.HasSuffix(data, []byte("}\n")) {
		t.Fatalf("created file:\n%s", data)
	}
	if info, _ := os.Stat(path); testenv.HasPOSIXFileModes() && info.Mode().Perm() != 0o600 {
		t.Fatalf("created mode = %v, want 0600", info.Mode().Perm())
	}
	if matches, _ := filepath.Glob(path + ".beacon.*"); len(matches) != 0 {
		t.Fatalf("a missing file got a backup: %v", matches)
	}
	if _, err := removeCrushHooks(path); err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(path); string(data) != "{}\n" {
		t.Fatalf("after uninstall: %q", data)
	}
}

func TestCrushReinstallReplacesAStaleBinaryAndBacksUp(t *testing.T) {
	path := filepath.Join(t.TempDir(), "crush.json")
	if err := os.WriteFile(path, []byte(crushGoldenExisting), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := installCrushHooks(path, "/old/place/beacon-hooks", crushTestLog, crushTestConfig); err != nil {
		t.Fatal(err)
	}
	want := crushWantedHooks(crushTestBinary, crushTestLog, crushTestConfig)
	data, _ := os.ReadFile(path)
	if got := crushInstallState(data, want); got != crushStale {
		t.Fatalf("state with the old binary = %s, want stale", got)
	}
	if err := installCrushHooks(path, crushTestBinary, crushTestLog, crushTestConfig); err != nil {
		t.Fatal(err)
	}
	data, _ = os.ReadFile(path)
	if bytes.Contains(data, []byte("/old/place")) {
		t.Fatal("the stale entry survived the reinstall")
	}
	requireGolden(t, data, "crush_hooks_golden.json")
	if got := crushInstallState(data, want); got != crushInstalled {
		t.Fatalf("state = %s, want installed", got)
	}
	backups, _ := filepath.Glob(path + ".beacon.*.bak")
	if len(backups) != 2 {
		t.Fatalf("backups = %v, want one per changing write", backups)
	}
	foundOriginal := false
	for _, backup := range backups {
		data, _ := os.ReadFile(backup)
		foundOriginal = foundOriginal || string(data) == crushGoldenExisting
		if info, _ := os.Stat(backup); testenv.HasPOSIXFileModes() && info.Mode().Perm() != 0o600 {
			t.Fatalf("backup mode = %v, want 0600", info.Mode().Perm())
		}
	}
	if !foundOriginal {
		t.Fatal("no backup holds the original bytes")
	}
}

func TestClassifyCrushConfig(t *testing.T) {
	want := crushWantedHooks(crushTestBinary, crushTestLog, crushTestConfig)
	installed, err := spliceCrushHooks(nil, want)
	if err != nil {
		t.Fatal(err)
	}
	modified := bytes.Replace(installed, []byte(`"timeout": 2`), []byte(`"timeout": 20`), 1)
	dropped, err := spliceCrushHooks(installed, nil)
	if err != nil {
		t.Fatal(err)
	}
	install := func(binary, log, config string) []byte {
		data, err := spliceCrushHooks(nil, crushWantedHooks(binary, log, config))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	// One entry still runs an earlier install's log; the other eleven are current.
	mixed := bytes.Replace(installed, []byte(crushTestLog), []byte("/var/log/old-beacon/runtime.jsonl"), 1)
	if bytes.Equal(mixed, installed) {
		t.Fatal("test setup: the log path is not in the command")
	}
	permission := fmt.Errorf("open crush.json: %w", fs.ErrPermission)

	for name, tc := range map[string]struct {
		data    []byte
		readErr error
		want    crushState
	}{
		"file missing":                 {nil, fs.ErrNotExist, crushAbsent},
		"read refused":                 {nil, permission, crushReadFailed},
		"empty file":                   {nil, nil, crushAbsent},
		"no hooks":                     {[]byte(`{"options": {}}`), nil, crushAbsent},
		"installed":                    {installed, nil, crushInstalled},
		"timeout changed":              {modified, nil, crushModified},
		"removed":                      {dropped, nil, crushAbsent},
		"not strict JSON":              {[]byte(`{`), nil, crushUnreadable},
		"another binary":               {install("/old/beacon-hooks", crushTestLog, crushTestConfig), nil, crushStale},
		"another log":                  {install(crushTestBinary, "/var/log/other/runtime.jsonl", crushTestConfig), nil, crushStale},
		"another endpoint config":      {install(crushTestBinary, crushTestLog, "/etc/other/config.json"), nil, crushStale},
		"one entry from older install": {mixed, nil, crushStale},
	} {
		if got := classifyCrushConfig(tc.data, tc.readErr, want); got != tc.want {
			t.Errorf("%s: state = %s, want %s", name, got, tc.want)
		}
	}
}

// Every state has its own status message, and only states with Beacon entries count as installed.
func TestCrushStateMessagesAndInstalled(t *testing.T) {
	seen := map[string]crushState{}
	for _, state := range []crushState{crushAbsent, crushInstalled, crushStale, crushModified, crushUnreadable, crushReadFailed} {
		message := state.statusMessage()
		if strings.HasPrefix(message, "unknown") {
			t.Errorf("%s has no status message", state)
		}
		if other, dup := seen[message]; dup {
			t.Errorf("%s and %s share a message", state, other)
		}
		seen[message] = state
		wantInstalled := state == crushInstalled || state == crushStale || state == crushModified
		if state.hasBeaconHooks() != wantInstalled {
			t.Errorf("%s: hasBeaconHooks = %v", state, !wantInstalled)
		}
	}
}

// A crush.json that exists but cannot be read is reported as read_failed with the OS error, not as
// an empty state or as absent.
func TestCrushHookStatusReportsAReadFailure(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CRUSH_GLOBAL_CONFIG", dir)
	// A directory where the file should be: os.ReadFile fails on every OS, as root too.
	if err := os.Mkdir(filepath.Join(dir, crushConfigFileName), 0o700); err != nil {
		t.Fatal(err)
	}
	status := CrushHookStatus(CrushOptions{UserMode: true, LogPath: crushTestLog})
	if status.State != string(crushReadFailed) {
		t.Fatalf("state = %q, want %q (message %q)", status.State, crushReadFailed, status.Message)
	}
	if status.Installed {
		t.Fatal("an unreadable file reported as installed")
	}
	if !strings.HasPrefix(status.Message, crushReadFailed.statusMessage()+": ") {
		t.Fatalf("message = %q, want the read error after the state message", status.Message)
	}
}

// After install, the user edits their own parts of the file; uninstall keeps those edits.
func TestCrushUninstallKeepsTheUsersLaterEdits(t *testing.T) {
	path := filepath.Join(t.TempDir(), "crush.json")
	if err := os.WriteFile(path, []byte(crushGoldenExisting), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := installCrushHooks(path, crushTestBinary, crushTestLog, crushTestConfig); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	data = bytes.Replace(data, []byte(`"debug": false`), []byte(`"debug": true`), 1)
	data = bytes.Replace(data, []byte(`"OnFutureEvent": [{"command": "echo future"}]`), []byte(`"OnFutureEvent": [{"command": "echo future"}, {"command": "echo two"}]`), 1)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := removeCrushHooks(path); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(path)
	want := strings.Replace(strings.Replace(crushGoldenExisting, `"debug": false`, `"debug": true`, 1),
		`"OnFutureEvent": [{"command": "echo future"}]`, `"OnFutureEvent": [{"command": "echo future"}, {"command": "echo two"}]`, 1)
	if string(got) != want {
		t.Fatalf("after uninstall:\n%s\nwant:\n%s", got, want)
	}
}

func TestCrushKeepsNonUTF8BytesAndHandlesLargeFiles(t *testing.T) {
	var big bytes.Buffer
	big.WriteString("{\n  \"note\": \"caf\xe9 \xff\",\n  \"blob\": [")
	for i := 0; i < 200000; i++ {
		if i > 0 {
			big.WriteString(", ")
		}
		big.WriteString(`"xxxxxxxxxx"`)
	}
	big.WriteString("]\n}\n")
	original := big.Bytes()
	if len(original) < 2<<20 {
		t.Fatalf("fixture is only %d bytes", len(original))
	}
	out, err := spliceCrushHooks(original, crushWantedHooks(crushTestBinary, crushTestLog, crushTestConfig))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(out, original[:len(original)-3]) {
		t.Fatal("bytes before Beacon's insertion changed")
	}
	back, err := spliceCrushHooks(out, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(back, original) {
		t.Fatal("uninstall did not restore the original bytes")
	}
}

func TestCrushConcurrentInstallsLeaveOneBeaconSet(t *testing.T) {
	path := filepath.Join(t.TempDir(), "crush.json")
	if err := os.WriteFile(path, []byte(crushGoldenExisting), 0o600); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- installCrushHooks(path, crushTestBinary, crushTestLog, crushTestConfig)
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	data, _ := os.ReadFile(path)
	requireGolden(t, data, "crush_hooks_golden.json")
}

func TestCrushFailedRenameLeavesTheFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "crush.json")
	if err := os.WriteFile(path, []byte(crushGoldenExisting), 0o600); err != nil {
		t.Fatal(err)
	}
	crushRename = func(string, string) error { return errors.New("disk full") }
	t.Cleanup(func() { crushRename = os.Rename })
	if err := installCrushHooks(path, crushTestBinary, crushTestLog, crushTestConfig); err == nil {
		t.Fatal("install succeeded with a failing rename")
	}
	if data, _ := os.ReadFile(path); string(data) != crushGoldenExisting {
		t.Fatal("the file changed")
	}
	leftovers, _ := filepath.Glob(filepath.Join(filepath.Dir(path), ".crush.json.beacon-*"))
	if len(leftovers) != 0 {
		t.Fatalf("temporary files left behind: %v", leftovers)
	}
}

func TestCrushWritesThroughASymlink(t *testing.T) {
	testenv.RequirePOSIXFileModes(t)
	dir := t.TempDir()
	target := filepath.Join(dir, "dotfiles-crush.json")
	if err := os.WriteFile(target, []byte(crushGoldenExisting), 0o640); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "crush.json")
	if err := os.Symlink(target, link); err != nil {
		t.Skip(err)
	}
	if err := installCrushHooks(link, crushTestBinary, crushTestLog, crushTestConfig); err != nil {
		t.Fatal(err)
	}
	if info, _ := os.Lstat(link); info.Mode()&os.ModeSymlink == 0 {
		t.Fatal("the symlink was replaced by a file")
	}
	data, _ := os.ReadFile(target)
	requireGolden(t, data, "crush_hooks_golden.json")
	if info, _ := os.Stat(target); info.Mode().Perm() != 0o640 {
		t.Fatalf("mode = %v, want 0640 kept", info.Mode().Perm())
	}
}

func TestCrushConfigPathFollowsCrush(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	t.Setenv("CRUSH_GLOBAL_CONFIG", "")
	t.Setenv("XDG_CONFIG_HOME", "")
	if got, _ := crushConfigPath(LevelUser); got != filepath.Join(home, ".config", "crush", "crush.json") {
		t.Fatalf("default = %s", got)
	}
	xdg := filepath.Join(home, "xdg")
	t.Setenv("XDG_CONFIG_HOME", xdg)
	if got, _ := crushConfigPath(LevelUser); got != filepath.Join(xdg, "crush", "crush.json") {
		t.Fatalf("XDG_CONFIG_HOME = %s", got)
	}
	global := filepath.Join(home, "elsewhere")
	t.Setenv("CRUSH_GLOBAL_CONFIG", global)
	if got, _ := crushConfigPath(LevelUser); got != filepath.Join(global, "crush.json") {
		t.Fatalf("CRUSH_GLOBAL_CONFIG = %s", got)
	}
	if _, err := crushConfigPath(LevelProject); err == nil || !strings.Contains(err.Error(), "user scope") {
		t.Fatalf("project scope err = %v", err)
	}
}

func mustDecodeCrush(t *testing.T, data []byte) map[string]any {
	t.Helper()
	doc, err := decodeCrushConfig(data)
	if err != nil {
		t.Fatal(err)
	}
	return doc
}

// A privileged install never follows a crush.json link out of the person's home: every later step
// would act on the target, which root or SYSTEM could then rewrite.
func TestCrushRefusesALinkOutOfTheHomeWhenPrivileged(t *testing.T) {
	testenv.RequirePOSIXFileModes(t)
	home := t.TempDir()
	outside := filepath.Join(t.TempDir(), "system.json")
	if err := os.WriteFile(outside, []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(home, ".config", "crush")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "crush.json")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	previous := userfile.Anchor
	userfile.Anchor = func(string) (string, bool, error) { return home, true, nil }
	t.Cleanup(func() { userfile.Anchor = previous })

	err := editCrushConfig(link, func([]byte) ([]byte, error) { return []byte(`{"hooks":{}}`), nil })
	if !errors.Is(err, userfile.ErrOutsideHome) {
		t.Fatalf("edit = %v, want a refusal naming the home", err)
	}
	if data, _ := os.ReadFile(outside); string(data) != "{}\n" {
		t.Fatalf("the file outside the home was changed: %q", data)
	}
}
