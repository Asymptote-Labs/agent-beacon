package hooks

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/embedded"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/hookcmd"
)

// managedCodexFixture points the managed Codex hooks file and binary into a temp directory and
// returns their paths.
func managedCodexFixture(t *testing.T) (hooksPath, binaryPath string) {
	t.Helper()
	if !embedded.HasEmbeddedBinary() {
		t.Skip("no hooks binary embedded; run make build-hooks-current")
	}
	if err := embedded.ValidateArchitecture(); err != nil {
		t.Skipf("embedded hooks binary is not usable here: %v", err)
	}
	dir := t.TempDir()
	hooksPath = filepath.Join(dir, "etc", "codex", "hooks.json")
	binaryPath = filepath.Join(dir, "system", "hooks", "beacon-hooks")
	t.Cleanup(ReplaceCodexManagedForTests(hooksPath, binaryPath))
	return hooksPath, binaryPath
}

func codexCommandsByEvent(t *testing.T, path string) map[string][]string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var parsed struct {
		Hooks map[string][]settingsHookGroup `json:"hooks"`
	}
	if err := json.Unmarshal(data, &parsed); err != nil {
		t.Fatalf("decode %s: %v\n%s", path, err, data)
	}
	out := map[string][]string{}
	for event, groups := range parsed.Hooks {
		for _, group := range groups {
			for _, hook := range group.Hooks {
				out[event] = append(out[event], hook.Command)
			}
		}
	}
	return out
}

// What Beacon's managed entries name is read from the hooks file, apart from whether this account can
// see the binary: doctor checks every account can reach it, and the status counts only one it can stat.
func TestCodexManagedHookBinariesNamesWhatTheFileRunsWhetherOrNotItIsThere(t *testing.T) {
	hooksPath, binaryPath := managedCodexFixture(t)
	if path, binaries, err := CodexManagedHookBinaries(); err != nil || path != hooksPath || len(binaries) != 0 {
		t.Fatalf("no hooks file: %q %v %v, want none named", path, binaries, err)
	}
	if _, err := InstallCodexManaged(""); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(binaryPath); err != nil {
		t.Fatal(err)
	}
	if CodexManagedHookStatus().Installed {
		t.Fatal("status counts a binary that is not there")
	}
	if _, binaries, err := CodexManagedHookBinaries(); err != nil || len(binaries) != 1 || binaries[0] != binaryPath {
		t.Fatalf("binaries = %v, %v; want %s", binaries, err, binaryPath)
	}
	if os.Geteuid() == 0 || !testenv.HasPOSIXFileModes() {
		return
	}
	if err := os.Chmod(filepath.Dir(hooksPath), 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Dir(hooksPath), 0o755) })
	if _, binaries, err := CodexManagedHookBinaries(); !errors.Is(err, fs.ErrPermission) || binaries != nil {
		t.Fatalf("unreadable file: %v, %v; want a permission error, not none named", binaries, err)
	}
}

func TestInstallCodexManagedWritesTheSystemHooksFile(t *testing.T) {
	hooksPath, binaryPath := managedCodexFixture(t)
	if err := os.MkdirAll(filepath.Dir(hooksPath), 0o755); err != nil {
		t.Fatal(err)
	}
	// An administrator's own hook and setting stay.
	if err := os.WriteFile(hooksPath, []byte(`{"note":"admin","hooks":{"Stop":[{"hooks":[{"type":"command","command":"/usr/local/bin/audit-stop"}]}]}}`), 0o644); err != nil {
		t.Fatal(err)
	}

	for i := 0; i < 2; i++ {
		status, err := InstallCodexManaged("/var/log/beacon-agent/runtime.jsonl")
		if err != nil {
			t.Fatalf("install %d: %v", i+1, err)
		}
		if !status.Installed || !status.Managed || status.HooksPath != hooksPath || status.BinaryPath != binaryPath {
			t.Fatalf("status = %+v", status)
		}
	}

	commands := codexCommandsByEvent(t, hooksPath)
	for subcommand, event := range hookcmd.CodexEvents {
		var beacon []string
		for _, command := range commands[event] {
			if hookcmd.Runs(command, "codex", subcommand) {
				beacon = append(beacon, command)
			}
		}
		if len(beacon) != 1 {
			t.Fatalf("%s: Beacon commands = %q, want exactly one", event, beacon)
		}
		if got := hookcmd.Executable(beacon[0]); got != binaryPath {
			t.Fatalf("%s runs %q, want the system binary %q", event, got, binaryPath)
		}
		if !strings.Contains(beacon[0], "--log '/var/log/beacon-agent/runtime.jsonl'") {
			t.Fatalf("%s command does not name the system log: %s", event, beacon[0])
		}
	}
	if got := commands["Stop"]; len(got) != 2 || got[0] != "/usr/local/bin/audit-stop" {
		t.Fatalf("Stop commands = %q, want the administrator's hook kept ahead of Beacon's", got)
	}
	data, _ := os.ReadFile(hooksPath)
	if !strings.Contains(string(data), `"note": "admin"`) {
		t.Fatalf("administrator's setting was dropped:\n%s", data)
	}
	info, err := os.Stat(binaryPath)
	if err != nil {
		t.Fatalf("hooks binary: %v", err)
	}
	if testenv.HasPOSIXFileModes() && info.Mode().Perm()&0o555 != 0o555 {
		t.Fatalf("hooks binary mode = %v; want it executable by every account", info.Mode().Perm())
	}

	if status := CodexManagedHookStatus(); !status.Installed {
		t.Fatalf("status after install = %+v", status)
	}
}

func TestInstallCodexManagedCreatesAFileEveryAccountReads(t *testing.T) {
	testenv.RequirePOSIXFileModes(t)
	hooksPath, _ := managedCodexFixture(t)
	if _, err := InstallCodexManaged(""); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{filepath.Dir(hooksPath), hooksPath} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		want := os.FileMode(0o644)
		if info.IsDir() {
			want = 0o755
		}
		if info.Mode().Perm() != want {
			t.Fatalf("%s mode = %v, want %v: Codex reads it as each person", path, info.Mode().Perm(), want)
		}
	}
}

func TestInstallCodexManagedRefusesASymlink(t *testing.T) {
	hooksPath, _ := managedCodexFixture(t)
	target := filepath.Join(t.TempDir(), "elsewhere.json")
	if err := os.WriteFile(target, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(hooksPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, hooksPath); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if _, err := InstallCodexManaged(""); err == nil {
		t.Fatal("install wrote through a symlink")
	}
	if data, _ := os.ReadFile(target); string(data) != "{}" {
		t.Fatalf("symlink target changed: %s", data)
	}
}

// A person's own hooks.json must not keep Beacon's copy once the managed one runs: Codex runs both
// files and dedupes neither, and the copy there would ask them to review it for nothing.
func TestUserCodexInstallStepsAsideForManagedHooks(t *testing.T) {
	hooksPath, _ := managedCodexFixture(t)
	home := t.TempDir()
	testenv.SetHome(t, home)
	t.Setenv("CODEX_HOME", "")
	userPath := filepath.Join(home, ".codex", "hooks.json")
	if err := os.MkdirAll(filepath.Dir(userPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := installCodexHooks(userPath, filepath.Join(home, ".beacon", "endpoint", "hooks", "beacon-hooks"), "/var/log/beacon-agent/runtime.jsonl", ""); err != nil {
		t.Fatal(err)
	}
	// The person's own hook stays.
	settings, _ := readSettingsHooks(userPath)
	settings.hooks["Stop"] = append([]settingsHookGroup{{Hooks: []settingsHookRef{{Type: "command", Command: "say done"}}}}, settings.hooks["Stop"]...)
	data, _ := settings.marshal()
	if err := os.WriteFile(userPath, data, 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := InstallCodexManaged(""); err != nil {
		t.Fatal(err)
	}
	status, err := InstallCodex(CodexOptions{Level: LevelUser})
	if err != nil {
		t.Fatal(err)
	}
	if !status.Managed || status.HooksPath != hooksPath || !strings.Contains(status.Message, "removed Beacon's copy") {
		t.Fatalf("status = %+v", status)
	}
	if isCodexInstalledAt(userPath) {
		t.Fatalf("Beacon's hooks are still in %s", userPath)
	}
	if got := codexCommandsByEvent(t, userPath)["Stop"]; len(got) != 1 || got[0] != "say done" {
		t.Fatalf("person's Stop hooks = %q", got)
	}
	if status := CodexHookStatus(CodexOptions{Level: LevelUser}); !status.Installed || !status.Managed {
		t.Fatalf("user-level status = %+v, want the managed hooks reported", status)
	}
}

// Managed entries that name a binary no longer there (an uninstall that could not edit the file)
// record nothing, so a person's own install goes ahead.
func TestManagedEntriesWithoutTheirBinaryDoNotCount(t *testing.T) {
	hooksPath, binaryPath := managedCodexFixture(t)
	if _, err := InstallCodexManaged(""); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(binaryPath); err != nil {
		t.Fatal(err)
	}
	if _, ok := activeCodexManagedHooks(); ok {
		t.Fatalf("%s counted as active with its binary gone", hooksPath)
	}
}

func TestUninstallCodexManagedKeepsTheAdministratorsHooks(t *testing.T) {
	hooksPath, _ := managedCodexFixture(t)
	if err := os.MkdirAll(filepath.Dir(hooksPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(hooksPath, []byte(`{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"/usr/local/bin/audit-stop"}]}]}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := InstallCodexManaged(""); err != nil {
		t.Fatal(err)
	}
	status, err := UninstallCodexManaged()
	if err != nil {
		t.Fatal(err)
	}
	if status.Installed || status.Message != "Codex CLI managed hooks removed" {
		t.Fatalf("status = %+v", status)
	}
	commands := codexCommandsByEvent(t, hooksPath)
	var events []string
	for event := range commands {
		events = append(events, event)
	}
	sort.Strings(events)
	if len(events) != 1 || events[0] != "Stop" || len(commands["Stop"]) != 1 {
		t.Fatalf("hooks left = %q", commands)
	}
}

func TestUninstallCodexManagedRemovesAFileLeftEmpty(t *testing.T) {
	hooksPath, _ := managedCodexFixture(t)
	if _, err := InstallCodexManaged(""); err != nil {
		t.Fatal(err)
	}
	if _, err := UninstallCodexManaged(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(hooksPath); !os.IsNotExist(err) {
		t.Fatalf("%s left behind: %v", hooksPath, err)
	}
	// Nothing to remove is not an error.
	if _, err := UninstallCodexManaged(); err != nil {
		t.Fatal(err)
	}
}

// The managed and user-level installs write the same hooks, differing only in the binary they run.
func TestManagedAndUserCodexHooksAreTheSameHooks(t *testing.T) {
	user := codexHookGroups("/u/beacon-hooks", "/var/log/beacon-agent/runtime.jsonl", "/c/config.json")
	managed := codexHookGroups("/s/beacon-hooks", "/var/log/beacon-agent/runtime.jsonl", "/c/config.json")
	if len(user) != len(managed) || len(user) != len(hookcmd.CodexEvents) {
		t.Fatalf("events: user %d, managed %d, want %d", len(user), len(managed), len(hookcmd.CodexEvents))
	}
	for event, groups := range user {
		a := strings.Replace(groups[0].Hooks[0].Command, "/u/", "/s/", 1)
		if b := managed[event][0].Hooks[0].Command; a != b {
			t.Fatalf("%s: user %q, managed %q", event, a, b)
		}
	}
}

// A person's user-mode endpoint beside a system one keeps its own Codex hooks, which write to its
// own log; the managed copy writes only to the system log.
func TestUserModeCodexInstallKeepsItsHooksBesideManagedOnes(t *testing.T) {
	managedCodexFixture(t)
	home := t.TempDir()
	testenv.SetHome(t, home)
	t.Setenv("CODEX_HOME", "")
	if _, err := InstallCodexManaged(""); err != nil {
		t.Fatal(err)
	}
	userLog := filepath.Join(home, ".beacon", "endpoint", "logs", "runtime.jsonl")
	status, err := InstallCodex(CodexOptions{Level: LevelUser, LogPath: userLog, UserMode: true})
	if err != nil {
		t.Fatal(err)
	}
	userPath := filepath.Join(home, ".codex", "hooks.json")
	if status.Managed || status.HooksPath != userPath || !isCodexInstalledAt(userPath) {
		t.Fatalf("status = %+v; want the user-mode endpoint's own hooks", status)
	}
	if CodexUserHooksWriteTo(userPath, defaultLogPath(false)) {
		t.Fatal("a user-mode endpoint's hooks were taken for a copy of the managed ones")
	}
	if s := CodexHookStatus(CodexOptions{Level: LevelUser, LogPath: userLog, UserMode: true}); s.Managed {
		t.Fatalf("user-mode status = %+v; want its own hooks", s)
	}
	// Memory injection's question, whether Codex runs Beacon's SessionStart hook at all: it does.
	if !IsCodexInstalled(CodexOptions{Level: LevelUser}) {
		t.Fatal("IsCodexInstalled ignores the managed copy")
	}
}

func TestCodexUserHooksWriteTo(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "hooks.json")
	systemLog := defaultLogPath(false)
	if CodexUserHooksWriteTo(path, systemLog) {
		t.Fatal("a missing file has hooks")
	}
	if err := installCodexHooks(path, "/home/a/.beacon/endpoint/hooks/beacon-hooks", systemLog, ""); err != nil {
		t.Fatal(err)
	}
	if !CodexUserHooksWriteTo(path, systemLog) {
		t.Fatal("hooks writing to the managed log were not found")
	}
	if CodexUserHooksWriteTo(path, "/home/a/.beacon/endpoint/logs/runtime.jsonl") {
		t.Fatal("hooks writing to another log were taken for a copy of the managed ones")
	}
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(path, link); err == nil && CodexUserHooksWriteTo(link, systemLog) {
		t.Fatal("a symlink was read")
	}
}

// Codex runs a Windows hook through `powershell -Command`, where a quoted path is a string, not a
// program: the command must start with the call operator, and Beacon's readers must still see it
// as Beacon's hook, its binary and its log.
func TestCodexHooksOnWindowsRunThroughPowerShell(t *testing.T) {
	prev := codexHooksRunInPowerShell
	codexHooksRunInPowerShell = true
	t.Cleanup(func() { codexHooksRunInPowerShell = prev })

	binary := `C:\ProgramData\Beacon\Endpoint\hooks\beacon-hooks.exe`
	log := `C:\ProgramData\Beacon\Endpoint\logs\it's runtime.jsonl`
	groups := codexHookGroups(binary, log, `C:\ProgramData\Beacon\Endpoint\config.json`)
	for subcommand, event := range hookcmd.CodexEvents {
		command := groups[event][0].Hooks[0].Command
		if !strings.HasPrefix(command, "& '"+binary+"' --platform codex ") {
			t.Fatalf("%s command = %s", event, command)
		}
		if !hookcmd.Runs(command, "codex", subcommand) || hookcmd.Executable(command) != binary {
			t.Fatalf("%s command is not recognized as Beacon's: %s", event, command)
		}
		if got := hookcmd.FlagValue(command, "--log"); got != log {
			t.Fatalf("--log = %q, want %q (a single quote doubled inside the PowerShell string)", got, log)
		}
	}
}

// A system install with a log of its own choosing (--log-path) writes managed hooks to that log, and
// a person's copy writing there too is replaced like one under Beacon's system directory.
func TestManagedCodexHooksCoverASystemLogOutsideTheSystemDirectory(t *testing.T) {
	managedCodexFixture(t)
	home := t.TempDir()
	testenv.SetHome(t, home)
	t.Setenv("CODEX_HOME", "")
	customLog := filepath.Join(t.TempDir(), "data", "beacon", "runtime.jsonl")
	status, err := InstallCodexManaged(customLog)
	if err != nil {
		t.Fatal(err)
	}
	if status.LogPath != customLog {
		t.Fatalf("managed log = %q, want %q", status.LogPath, customLog)
	}
	got, err := InstallCodex(CodexOptions{Level: LevelUser, LogPath: customLog})
	if err != nil {
		t.Fatal(err)
	}
	if !got.Managed {
		t.Fatalf("status = %+v; a person's hooks writing to the managed log must step aside", got)
	}
	if isCodexInstalledAt(filepath.Join(home, ".codex", "hooks.json")) {
		t.Fatal("the person's copy was written beside the managed one")
	}
}

// A binary a running hook holds is moved aside rather than failing the install, and what an earlier
// replace moved aside is cleared away.
func TestReplaceHookBinaryClearsCopiesMovedAside(t *testing.T) {
	if !embedded.HasEmbeddedBinary() {
		t.Skip("no hooks binary embedded; run make build-hooks-current")
	}
	path := filepath.Join(t.TempDir(), "beacon-hooks")
	stale := path + ".old-1"
	for _, p := range []string{path, stale} {
		if err := os.WriteFile(p, []byte("old"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := replaceHookBinary(path); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(path); err != nil || info.Size() != int64(len(embedded.HooksBinary())) {
		t.Fatalf("binary = %v, %v; want the embedded one", info, err)
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatalf("%s was not cleared: %v", stale, err)
	}
}
