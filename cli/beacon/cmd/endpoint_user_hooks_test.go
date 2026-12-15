package cmd

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/harness"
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
	runAutoUserConfig = func(info consoleUserInfo, gotLog string, opts nativeConfigOptions) (autoUserConfigResult, error) {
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
	oldOpts, oldDiscover := endpointOpts, discoverUserHarnesses
	t.Cleanup(func() { endpointOpts, discoverUserHarnesses = oldOpts, oldDiscover })
	discoverUserHarnesses = func() []harness.Harness {
		return []harness.Harness{
			{Name: asymptoteobserve.HarnessClaudeCode, DisplayName: "Claude Code", Detected: true},
			{Name: asymptoteobserve.HarnessCodexCLI, DisplayName: "Codex CLI", Detected: true},
			{Name: asymptoteobserve.HarnessCursor, DisplayName: "Cursor", Detected: true},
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
	result := applyAutoUserConfig(&notes, logPath, nativeConfigOptions{GRPCPort: 4317})

	for _, want := range []string{"codex", "cursor"} {
		if !slices.Contains(result.HookTargets, want) {
			t.Errorf("hook targets = %v, want %s set up past Claude Code's unreadable settings", result.HookTargets, want)
		}
	}
	if slices.Contains(result.NativeConfigTargets, "gemini") {
		t.Errorf("native targets = %v, want no Gemini CLI, which was not detected", result.NativeConfigTargets)
	}
	if !slices.Contains(result.NativeConfigTargets, "codex") {
		t.Errorf("native targets = %v, want Codex", result.NativeConfigTargets)
	}
	data, err := os.ReadFile(filepath.Join(home, ".cursor", "hooks.json"))
	if err != nil || !strings.Contains(string(data), logPath) {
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
	endpointOpts.systemMode = false
	endpointOpts.userHooks = "off"
	if _, err := userHooksOption(); err == nil {
		t.Fatal("--user-hooks was accepted for a user-mode install")
	}
}

// A privileged system install that detected its runtimes writes no per-user hooks into root's own
// home: those are each person's, set up by the per-user step. A named list and a user-mode install
// are unchanged.
func TestEndpointInstallHookTargetsLeavesRootsHomeAloneUnderAuto(t *testing.T) {
	oldOpts, oldPrivileged := endpointOpts, codexHooksPrivileged
	t.Cleanup(func() { endpointOpts, codexHooksPrivileged = oldOpts, oldPrivileged })
	testenv.SetHome(t, t.TempDir())
	endpointOpts.logPath = filepath.Join(t.TempDir(), "runtime.jsonl")
	endpointOpts.hookLevel = "user"
	codexHooksPrivileged = func() bool { return true }
	auto := endpointTargetSelection{Automatic: true, Hooks: []string{"claude", "codex", "cursor"}}

	endpointOpts.userMode, endpointOpts.systemMode = true, true
	for _, target := range endpointInstallHookTargets(auto) {
		if target != "codex" {
			t.Fatalf("system auto install writes %v in root's home, want at most the managed Codex hooks", endpointInstallHookTargets(auto))
		}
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
