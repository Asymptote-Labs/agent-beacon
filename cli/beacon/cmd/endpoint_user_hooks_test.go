package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/harness"
	endpointhooks "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/hooks"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

func TestResolveUserConfigTargetsTakesAutoOffAndAll(t *testing.T) {
	if got, err := resolveUserConfigTargets([]string{"Auto"}); err != nil || !got.auto || got.off {
		t.Fatalf("auto = %+v, %v; want auto", got, err)
	}
	if got, err := resolveUserConfigTargets([]string{"off"}); err != nil || !got.off || got.auto {
		t.Fatalf("off = %+v, %v; want off", got, err)
	}
	got, err := resolveUserConfigTargets([]string{"all"})
	if err != nil || got.auto || got.off {
		t.Fatalf("all = %+v, %v; want a list", got, err)
	}
	for _, want := range []string{"claude", "codex", "gemini"} {
		if !slices.Contains(got.native, want) {
			t.Errorf("all native = %v, want %s", got.native, want)
		}
	}
	for _, want := range []string{"claude", "codex", "cursor"} {
		if !slices.Contains(got.hooks, want) {
			t.Errorf("all hooks = %v, want %s", got.hooks, want)
		}
	}
	if _, err := resolveUserConfigTargets([]string{"claude", "auto"}); err == nil {
		t.Fatal("auto inside a list was accepted")
	}
}

// With auto, root decides nothing about a person's runtimes: each person's own run detects and sets
// them up, and root never refreshes hooks itself. Without --harness, the endpoint's recorded
// user_hooks decides, and auto when it records none.
func TestRepairInstalledEndpointUserConfigAutoRunsAsEachPerson(t *testing.T) {
	oldOpts, oldRunAuto, oldRunHooks, oldLoad := endpointOpts, runAutoUserConfig, runHookRepairAsUser, loadConfigForUserRepair
	t.Cleanup(func() {
		endpointOpts, runAutoUserConfig, runHookRepairAsUser, loadConfigForUserRepair = oldOpts, oldRunAuto, oldRunHooks, oldLoad
	})
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	endpointOpts.userMode, endpointOpts.systemMode = true, true
	endpointOpts.logPath, endpointOpts.hookLevel = logPath, "user"
	endpointOpts.userConfigHarnesses = ""
	recorded := ""
	loadConfigForUserRepair = func(userMode bool, logPath string) endpointconfig.Config {
		cfg := endpointconfig.Default(userMode, logPath)
		cfg.UserHooks = recorded
		return cfg
	}
	runHookRepairAsUser = func(info consoleUserInfo, args ...string) error {
		t.Fatalf("root refreshed %s's hooks itself under auto: %v", info.Username, args)
		return nil
	}
	var ran []string
	runAutoUserConfig = func(info consoleUserInfo, gotLog string, opts nativeConfigOptions, _ userConfigRun) (autoUserConfigResult, error) {
		if gotLog != logPath {
			t.Errorf("apply-auto log = %q, want %q", gotLog, logPath)
		}
		ran = append(ran, info.Username)
		return autoUserConfigResult{NativeConfigTargets: []string{"codex"}, HookTargets: []string{"codex", "cursor"}}, nil
	}
	stubConsoleUsers(t, consoleUserInfo{Username: "alice", HomeDir: t.TempDir()}, consoleUserInfo{Username: "bob", HomeDir: t.TempDir()})

	result, err := repairInstalledEndpointUserConfig()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(ran, ",") != "alice,bob" {
		t.Fatalf("apply-auto ran for %v, want alice and bob", ran)
	}
	if got := strings.Join(result.Users[1].HookTargets, ","); got != "codex,cursor" {
		t.Fatalf("bob's hooks = %q, want what his own run set up", got)
	}

	recorded, ran = "off", nil
	result, err = repairInstalledEndpointUserConfig()
	if err != nil || result.SkippedReason != "user_hooks_off" || len(ran) != 0 {
		t.Fatalf("user_hooks off = %+v, %v, ran %v; want nobody set up", result, err, ran)
	}
	var report bytes.Buffer
	reportUserConfigRepair(&report, result)
	if !strings.Contains(report.String(), "user_hooks setting is off") {
		t.Fatalf("report = %q, want it to say the setting is off", report.String())
	}

	// --harness wins over the recorded setting.
	endpointOpts.userConfigHarnesses = "auto"
	if _, err := repairInstalledEndpointUserConfig(); err != nil || len(ran) != 2 {
		t.Fatalf("--harness auto over user_hooks off ran %v, %v; want both people", ran, err)
	}
}

// The child run detects in its own home and sets up only what it found, and a runtime it cannot set
// up is reported without stopping the others.
func TestApplyAutoUserConfigSetsUpWhatItDetects(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("APPDATA", filepath.Join(home, "AppData", "Roaming"))
	oldOpts, oldDiscover := endpointOpts, discoverUserHarnesses
	t.Cleanup(func() { endpointOpts, discoverUserHarnesses = oldOpts, oldDiscover })
	discoverUserHarnesses = func() []harness.Harness {
		return []harness.Harness{
			{Name: asymptoteobserve.HarnessClaudeCode, DisplayName: "Claude Code", Detected: true},
			{Name: asymptoteobserve.HarnessCodexCLI, DisplayName: "Codex CLI", Detected: true},
			{Name: asymptoteobserve.HarnessCopilotCLI, DisplayName: "GitHub Copilot CLI", Detected: true},
			{Name: asymptoteobserve.HarnessCursor, DisplayName: "Cursor", Detected: true},
			{Name: asymptoteobserve.HarnessVSCodeCopilot, DisplayName: "VS Code Copilot", Detected: true},
			{Name: asymptoteobserve.HarnessGeminiCLI, DisplayName: "Gemini CLI", Detected: false},
			{Name: asymptoteobserve.HarnessWarp, DisplayName: "Warp", Detected: true},
		}
	}
	// A Claude Code settings file whose hooks cannot be merged into.
	if err := os.MkdirAll(filepath.Join(home, ".claude"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".claude", "settings.json"), []byte(`{"hooks": "not-an-object"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")

	var notes bytes.Buffer
	result := applyAutoUserConfig(&notes, logPath, nativeConfigOptions{GRPCPort: 4317, HTTPPort: 54318}, userConfigRun{Selection: endpointconfig.UserHooksAuto})

	for _, want := range []string{"codex", "copilot", "cursor", "vscode"} {
		if !slices.Contains(result.HookTargets, want) {
			t.Errorf("hook targets = %v, want %s set up past Claude Code's unreadable settings", result.HookTargets, want)
		}
	}
	if slices.Contains(result.NativeConfigTargets, "gemini") {
		t.Errorf("native targets = %v, want no Gemini CLI, which was not detected", result.NativeConfigTargets)
	}
	for _, want := range []string{"codex", "vscode"} {
		if !slices.Contains(result.NativeConfigTargets, want) {
			t.Errorf("native targets = %v, want %s", result.NativeConfigTargets, want)
		}
	}
	vscodePath, err := harness.VSCodeUserSettingsPath()
	if err != nil {
		t.Fatalf("VSCodeUserSettingsPath: %v", err)
	}
	vscodeData, err := os.ReadFile(vscodePath)
	if err != nil || !strings.Contains(string(vscodeData), "http://127.0.0.1:54318") {
		t.Fatalf("VS Code settings = %s, %v; want OTLP HTTP endpoint configured", vscodeData, err)
	}
	data, err := os.ReadFile(filepath.Join(home, ".cursor", "hooks.json"))
	// The file is JSON, which writes each backslash of a Windows path twice.
	quoted, _ := json.Marshal(logPath)
	if err != nil || !strings.Contains(string(data), strings.Trim(string(quoted), `"`)) {
		t.Fatalf("Cursor hooks = %s, %v; want hooks writing to %s", data, err, logPath)
	}
	if !strings.Contains(notes.String(), "Skipped Warp") {
		t.Errorf("notes = %q, want Warp's skip reason", notes.String())
	}
}

// A named runtime that fails is still an error, but the runtimes named after it are set up.
func TestInstallEndpointHookTargetsGoesOnPastAFailure(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	if err := os.MkdirAll(filepath.Join(home, ".claude"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".claude", "settings.json"), []byte(`{"hooks": "not-an-object"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := endpointconfig.Default(true, filepath.Join(t.TempDir(), "runtime.jsonl"))
	err := installEndpointHookTargets(&bytes.Buffer{}, []string{"claude", "cursor"}, cfg, false)
	if err == nil {
		t.Fatal("a named runtime that could not be set up was not an error")
	}
	if _, statErr := os.Stat(filepath.Join(home, ".cursor", "hooks.json")); statErr != nil {
		t.Fatalf("Cursor, named after the failing Claude Code, was not set up: %v", statErr)
	}
}

func TestExtendPathWithUserBinsAddsThePersonsBinDirectories(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows keeps SYSTEM's PATH")
	}
	home := t.TempDir()
	testenv.SetHome(t, home)
	t.Setenv("PATH", "/usr/bin:/bin")
	restore := extendPathWithUserBins()
	path := os.Getenv("PATH")
	if !strings.HasPrefix(path, "/usr/bin:/bin") || !strings.Contains(path, filepath.Join(home, ".local", "bin")) {
		t.Fatalf("PATH = %q, want the inherited PATH first, then the person's bin directories", path)
	}
	restore()
	if got := os.Getenv("PATH"); got != "/usr/bin:/bin" {
		t.Fatalf("PATH after restore = %q", got)
	}
}

func TestUserHooksOption(t *testing.T) {
	old := endpointOpts
	t.Cleanup(func() { endpointOpts = old })
	endpointOpts.userMode, endpointOpts.systemMode = true, true
	for _, tc := range []struct {
		in, want string
		err      bool
	}{
		{in: "", want: ""},
		{in: "AUTO", want: "auto"},
		{in: "off", want: "off"},
		{in: "claude, cursor", want: "claude,cursor"},
		{in: "claude,not-a-runtime", err: true},
		{in: "cursor,off", err: true},
	} {
		endpointOpts.userHooks = tc.in
		got, err := userHooksOption()
		if (err != nil) != tc.err || got != tc.want {
			t.Errorf("--user-hooks %q = %q, %v; want %q, error %v", tc.in, got, err, tc.want, tc.err)
		}
	}
	// A user-mode install records what it was asked for: --user-hooks when given, else its own
	// --harness, which is what the scheduled refresh keeps set up for the person.
	endpointOpts.systemMode = false
	endpointOpts.harnesses = "claude,cursor"
	for _, tc := range []struct{ userHooks, want string }{
		{userHooks: "off", want: "off"},
		{userHooks: "", want: "claude,cursor"},
	} {
		endpointOpts.userHooks = tc.userHooks
		if got, err := userHooksOption(); err != nil || got != tc.want {
			t.Errorf("user mode --user-hooks %q --harness %q = %q, %v; want %q", tc.userHooks, endpointOpts.harnesses, got, err, tc.want)
		}
	}
}

// A privileged system install that detected its runtimes writes no per-user hooks into root's own
// home: those are each person's, set up by the per-user step. Run from a person's own home (an
// elevated Windows shell), it writes that person's. A named list and a user-mode install are
// unchanged.
func TestEndpointInstallHookTargetsLeavesRootsHomeAloneUnderAuto(t *testing.T) {
	oldOpts, oldPrivileged, oldPersons, oldConfig := endpointOpts, codexHooksPrivileged, privilegedRunInPersonsHome, installedEndpointConfig
	t.Cleanup(func() {
		endpointOpts, codexHooksPrivileged, privilegedRunInPersonsHome, installedEndpointConfig = oldOpts, oldPrivileged, oldPersons, oldConfig
	})
	testenv.SetHome(t, t.TempDir())
	endpointOpts.logPath = filepath.Join(t.TempDir(), "runtime.jsonl")
	endpointOpts.hookLevel = "user"
	codexHooksPrivileged = func() bool { return true }
	privilegedRunInPersonsHome = func() bool { return false }
	cfg := endpointconfig.Default(false, endpointOpts.logPath)
	installedEndpointConfig = func() endpointconfig.Config { return cfg }
	auto := endpointTargetSelection{Automatic: true, Hooks: []string{"claude", "codex", "cursor"}}

	endpointOpts.userMode, endpointOpts.systemMode = true, true
	for _, target := range endpointInstallHookTargets(auto) {
		if target != "codex" {
			t.Fatalf("system auto install writes %v in root's home, want at most the managed Codex hooks", endpointInstallHookTargets(auto))
		}
	}
	privilegedRunInPersonsHome = func() bool { return true }
	if got := endpointInstallHookTargets(auto); !slices.Equal(got, auto.Hooks) {
		t.Fatalf("system auto install from a person's own home = %v, want %v", got, auto.Hooks)
	}
	cfg.UserHooks = endpointconfig.UserHooksOff
	if got := endpointInstallHookTargets(auto); len(got) != 0 {
		t.Fatalf("system auto install with user_hooks off = %v, want nothing, the managed Codex hooks included", got)
	}
	named := endpointTargetSelection{Hooks: []string{"claude", "cursor"}}
	if got := endpointInstallHookTargets(named); !slices.Equal(got, named.Hooks) {
		t.Fatalf("named list = %v, want it unchanged", got)
	}
	endpointOpts.systemMode = false
	if got := endpointInstallHookTargets(auto); !slices.Equal(got, auto.Hooks) {
		t.Fatalf("user-mode auto = %v, want it unchanged", got)
	}
}

// user_hooks off takes out the managed Codex hooks an earlier install wrote, which would otherwise
// go on recording every account's Codex sessions.
func TestInstallEndpointHooksRemovesManagedCodexHooksWhenOff(t *testing.T) {
	oldOpts, oldPrivileged, oldConfig, oldUninstall := endpointOpts, codexHooksPrivileged, installedEndpointConfig, uninstallCodexManagedHooks
	t.Cleanup(func() {
		endpointOpts, codexHooksPrivileged, installedEndpointConfig, uninstallCodexManagedHooks = oldOpts, oldPrivileged, oldConfig, oldUninstall
	})
	if !endpointhooks.CodexManagedSupported() {
		t.Skip("no managed Codex hooks on this platform")
	}
	testenv.SetHome(t, t.TempDir())
	endpointOpts.logPath = filepath.Join(t.TempDir(), "runtime.jsonl")
	endpointOpts.hookLevel = "user"
	endpointOpts.userMode, endpointOpts.systemMode = true, true
	codexHooksPrivileged = func() bool { return true }
	cfg := endpointconfig.Default(false, endpointOpts.logPath)
	cfg.UserHooks = endpointconfig.UserHooksOff
	installedEndpointConfig = func() endpointconfig.Config { return cfg }
	removed := 0
	uninstallCodexManagedHooks = func() (endpointhooks.CodexStatus, error) {
		removed++
		return endpointhooks.CodexStatus{Managed: true, HooksPath: "/etc/codex/hooks.json", Message: "Codex CLI managed hooks removed"}, nil
	}

	var report, out bytes.Buffer
	installEndpointHooks(&report, &out, endpointTargetSelection{Automatic: true, Hooks: []string{"claude", "codex"}})
	if removed != 1 || !strings.Contains(report.String(), "user_hooks is off") {
		t.Fatalf("removed %d times, report %q; want the managed Codex hooks removed once", removed, report.String())
	}

	cfg.UserHooks = ""
	removed = 0
	installEndpointHooks(&bytes.Buffer{}, &bytes.Buffer{}, endpointTargetSelection{Automatic: true})
	if removed != 0 {
		t.Fatal("the managed Codex hooks were removed under auto")
	}
	cfg.UserHooks = endpointconfig.UserHooksOff
	installEndpointHooks(&bytes.Buffer{}, &bytes.Buffer{}, endpointTargetSelection{Hooks: []string{"claude"}})
	if removed != 0 {
		t.Fatal("the managed Codex hooks were removed for a named list")
	}
}

// A person whose Codex is not on the PATH this step can see, but who has a Codex home, has Codex
// set up.
func TestApplyAutoUserConfigCountsTheCodexHome(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	discovered := []harness.Harness{
		{Name: asymptoteobserve.HarnessCodexCLI, ConfigPath: filepath.Join(home, ".codex", "config.toml")},
		{Name: asymptoteobserve.HarnessGeminiCLI, ConfigPath: filepath.Join(home, ".gemini", "settings.json")},
	}
	countCodexHome(discovered)
	if discovered[0].Detected {
		t.Fatal("Codex was detected with no Codex home")
	}
	for _, dir := range []string{".codex", ".gemini"} {
		if err := os.MkdirAll(filepath.Join(home, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	countCodexHome(discovered)
	if !discovered[0].Detected {
		t.Fatal("Codex was not detected from its home")
	}
	if discovered[1].Detected {
		t.Fatal("only Codex's home counts here")
	}
}

func TestUserBinDirsIncludesVersionManagers(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows keeps SYSTEM's PATH")
	}
	home := t.TempDir()
	nvmDefault := filepath.Join(home, ".nvm", "versions", "node", "v22.1.0", "bin")
	if err := os.MkdirAll(nvmDefault, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(home, ".nvm", "versions", "node", "v20.0.0", "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(home, ".nvm", "alias"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".nvm", "alias", "default"), []byte("22.1.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	dirs := userBinDirs(home)
	for _, want := range []string{nvmDefault, filepath.Join(home, ".asdf", "shims"), filepath.Join(home, ".local", "share", "mise", "shims")} {
		if !slices.Contains(dirs, want) {
			t.Errorf("userBinDirs = %v, want %s", dirs, want)
		}
	}
	if slices.Contains(dirs, filepath.Join(home, ".nvm", "versions", "node", "v20.0.0", "bin")) {
		t.Errorf("userBinDirs = %v, want only nvm's default version", dirs)
	}
}

// The enterprise binary's report goes where the caller says, so apply-auto's stdout holds only its
// result.
func TestEnterpriseBeaconStdoutGoesWhereTheCallerSays(t *testing.T) {
	testenv.RequirePOSIXExecutableFixtures(t)
	bin := filepath.Join(t.TempDir(), "beacon")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\necho 'Cursor hooks installed: x'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	var notes bytes.Buffer
	if err := defaultRunUserEnterpriseBeacon(withEnterpriseStdout(context.Background(), &notes), bin); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(notes.String(), "installed") {
		t.Fatalf("notes = %q, want the enterprise binary's report", notes.String())
	}
}

// A user-mode repair without --harness keeps the list its install recorded; the default (auto) is
// recorded only when nothing is yet.
func TestUserHooksOptionKeepsAUserModeRecordOnRepair(t *testing.T) {
	oldOpts, oldChanged, oldRecorded := endpointOpts, harnessFlagChanged, userHooksRecorded
	t.Cleanup(func() { endpointOpts, harnessFlagChanged, userHooksRecorded = oldOpts, oldChanged, oldRecorded })
	endpointOpts.userMode, endpointOpts.systemMode = true, false
	endpointOpts.userHooks = ""
	endpointOpts.harnesses = endpointHarnessAuto

	harnessFlagChanged = func() bool { return false }
	userHooksRecorded = func() bool { return true }
	if got, err := userHooksOption(); err != nil || got != "" {
		t.Fatalf("flagless repair = %q, %v; want the recorded list kept", got, err)
	}
	userHooksRecorded = func() bool { return false }
	if got, err := userHooksOption(); err != nil || got != endpointconfig.UserHooksAuto {
		t.Fatalf("first install = %q, %v; want auto recorded", got, err)
	}
	harnessFlagChanged = func() bool { return true }
	userHooksRecorded = func() bool { return true }
	endpointOpts.harnesses = "cursor"
	if got, err := userHooksOption(); err != nil || got != "cursor" {
		t.Fatalf("repair --harness cursor = %q, %v; want cursor recorded", got, err)
	}
}
