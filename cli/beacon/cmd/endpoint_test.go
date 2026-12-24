package cmd

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/dashboard"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/detect"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/diagnostics"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/harness"
	endpointinventory "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/inventory"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/lifecycle"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/selfupdate"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/service"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/updatecheck"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/textscan"
)

func TestSplitCSV(t *testing.T) {
	got := splitCSV("cursor, claude-cowork,,codex")
	want := []string{"cursor", "claude-cowork", "codex"}
	if len(got) != len(want) {
		t.Fatalf("splitCSV length = %d, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("splitCSV[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestSplitHarnessCSVAllowsCollectorOnly(t *testing.T) {
	got := splitHarnessCSV("")
	if len(got) != 0 {
		t.Fatalf("splitHarnessCSV empty = %#v, want empty slice", got)
	}
	got = splitHarnessCSV("claude,codex")
	if len(got) != 2 || got[0] != "claude" || got[1] != "codex" {
		t.Fatalf("splitHarnessCSV populated = %#v, want claude/codex", got)
	}
}

func TestSplitEndpointTargetsDedupesHookAliases(t *testing.T) {
	otlp, hooks, err := splitEndpointTargets([]string{"claude", "codex", "devin", "devin-cli", "devin_desktop", "hermes-agent"})
	if err != nil {
		t.Fatalf("splitEndpointTargets returned error: %v", err)
	}
	if got, want := strings.Join(otlp, ","), "claude,codex"; got != want {
		t.Fatalf("otlp targets = %q, want %q", got, want)
	}
	if got, want := strings.Join(hooks, ","), "claude,codex,devin-cli,devin-desktop,hermes"; got != want {
		t.Fatalf("hook targets = %q, want %q", got, want)
	}
}

// The default install list must carry the Claude Code and Codex hooks with their OTLP
// settings: a fresh `beacon endpoint install` otherwise records Claude sessions with no
// start, end, file activity, or subagent lifecycle, since Claude's OTLP export has none.
func TestDefaultInstallHarnessesCarryClaudeAndCodexHooks(t *testing.T) {
	defaultList := endpointInstallCmd.Flags().Lookup("harness").DefValue
	selection, err := resolveEndpointTargets(defaultList, []harness.Harness{
		{Name: "claude_code", DisplayName: "Claude Code", Detected: true},
		{Name: "codex_cli", DisplayName: "Codex CLI", Detected: true},
	})
	if err != nil {
		t.Fatalf("resolveEndpointTargets(%q) returned error: %v", defaultList, err)
	}
	if got, want := strings.Join(selection.OTLP, ","), "claude,codex"; got != want {
		t.Fatalf("default otlp targets = %q, want %q", got, want)
	}
	if got, want := strings.Join(selection.Hooks, ","), "claude,codex"; got != want {
		t.Fatalf("default hook targets = %q, want %q", got, want)
	}
	// Listing the explicit hook alias as well must not install Claude hooks twice.
	_, hooks, err := splitEndpointTargets([]string{"claude", "claude-hooks", "codex"})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := strings.Join(hooks, ","), "claude,codex"; got != want {
		t.Fatalf("hook targets with explicit alias = %q, want %q", got, want)
	}
}

func TestResolveEndpointTargetsAutoInstallsEveryDetectedInstallableRuntime(t *testing.T) {
	selection, err := resolveEndpointTargets("auto", []harness.Harness{
		{Name: "claude_code", DisplayName: "Claude Code", Detected: true},
		{Name: "vscode_copilot", DisplayName: "VS Code Copilot", Detected: true},
		{Name: "opencode", DisplayName: "opencode", Detected: true},
		{Name: "vercel_fx", DisplayName: "fx", Detected: true},
		{Name: "cursor", DisplayName: "Cursor", Detected: false},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := strings.Join(selection.OTLP, ","), "claude,vscode"; got != want {
		t.Fatalf("auto OTLP targets = %q, want %q", got, want)
	}
	if got, want := strings.Join(selection.Hooks, ","), "claude,vscode,opencode"; got != want {
		t.Fatalf("auto hook targets = %q, want %q", got, want)
	}
	if len(selection.Skipped) != 1 || selection.Skipped[0].Name != "fx" {
		t.Fatalf("auto skipped targets = %#v, want fx", selection.Skipped)
	}
}

func TestResolveEndpointTargetsAutoSelectsNothingWhenNoInstallableRuntimeDetected(t *testing.T) {
	selection, err := resolveEndpointTargets("auto", []harness.Harness{
		{Name: "vercel_fx", DisplayName: "fx", Detected: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(selection.OTLP) != 0 {
		t.Fatalf("auto OTLP targets = %#v, want none", selection.OTLP)
	}
	if len(selection.Hooks) != 0 {
		t.Fatalf("auto hook targets = %#v, want none", selection.Hooks)
	}
	if len(selection.Skipped) != 1 || selection.Skipped[0].Name != "fx" {
		t.Fatalf("auto skipped targets = %#v, want fx", selection.Skipped)
	}
}

func TestResolveEndpointTargetsExplicitListDoesNotAutoDetect(t *testing.T) {
	selection, err := resolveEndpointTargets("gemini,cursor", []harness.Harness{
		{Name: "opencode", DisplayName: "opencode", Detected: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := strings.Join(selection.OTLP, ","), "gemini"; got != want {
		t.Fatalf("explicit OTLP targets = %q, want %q", got, want)
	}
	if got, want := strings.Join(selection.Hooks, ","), "cursor"; got != want {
		t.Fatalf("explicit hook targets = %q, want %q", got, want)
	}
	if selection.Automatic {
		t.Fatal("explicit selection marked automatic")
	}
}

func TestResolveEndpointTargetsAllIncludesOTLPAndHookVariants(t *testing.T) {
	selection, err := resolveEndpointTargets("all", nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(selection.OTLP, ","); !strings.Contains(got, "claude") || !strings.Contains(got, "vscode") {
		t.Fatalf("all OTLP targets = %q, want Claude and VS Code", got)
	}
	if got := strings.Join(selection.Hooks, ","); !strings.Contains(got, "openhands") || !strings.Contains(got, "muse") || !strings.Contains(got, "vscode") {
		t.Fatalf("all hook targets = %q, want OpenHands, Muse, and VS Code", got)
	}
}

func TestResolveEndpointTargetsAutoSkipsUnwritableCopilotProfile(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("POSIX non-root read-only profile test")
	}
	home := t.TempDir()
	testenv.SetHome(t, home)
	t.Setenv("SHELL", "/bin/zsh")

	roTarget := filepath.Join(t.TempDir(), "nix-store-zshrc")
	if err := os.WriteFile(roTarget, []byte("export PATH=/usr/bin\n"), 0o444); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(roTarget, filepath.Join(home, ".zshrc")); err != nil {
		t.Fatal(err)
	}

	selection, err := resolveEndpointTargets("auto", []harness.Harness{
		{Name: "copilot_cli", DisplayName: "GitHub Copilot CLI", Detected: true},
	})
	if err != nil {
		t.Fatalf("resolveEndpointTargets(auto): %v", err)
	}
	if len(selection.OTLP) != 0 {
		t.Fatalf("OTLP = %v, want empty when ~/.zshrc is unwritable", selection.OTLP)
	}
	if got := strings.Join(selection.Hooks, ","); got != "copilot" {
		t.Fatalf("Hooks = %q, want copilot hooks still selected", got)
	}
	if len(selection.Skipped) != 1 || !strings.Contains(selection.Skipped[0].Reason, "not writable") {
		t.Fatalf("Skipped = %+v, want Copilot OTLP skipped as not writable", selection.Skipped)
	}
}

func TestResolveTargetsDropsCopilotOTLPButKeepsHooksForUnsupportedShell(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	t.Setenv("SHELL", "/usr/bin/fish")

	for _, flag := range []string{"copilot", "all"} {
		selection, err := resolveEndpointTargets(flag, nil)
		if err != nil {
			t.Fatalf("resolveEndpointTargets(%q): %v", flag, err)
		}
		for _, otlp := range selection.OTLP {
			if otlp == "copilot" {
				t.Fatalf("resolveEndpointTargets(%q) OTLP still contains copilot under fish: %v", flag, selection.OTLP)
			}
		}
		foundHook := false
		for _, hook := range selection.Hooks {
			if hook == "copilot" {
				foundHook = true
			}
		}
		if !foundHook {
			t.Fatalf("resolveEndpointTargets(%q) Hooks = %v, want copilot hooks kept", flag, selection.Hooks)
		}
		if len(selection.Skipped) == 0 {
			t.Fatalf("resolveEndpointTargets(%q) Skipped = empty, want Copilot OTLP skip note", flag)
		}
	}

	// applyNativeRuntimeConfig evaluates the target user's own SHELL/profile inside the per-user
	// run and skips Copilot OTLP cleanly without returning an error under fish.
	nativeRes, err := applyNativeRuntimeConfig([]string{"copilot"}, nativeConfigOptions{GRPCPort: 4317, HTTPPort: 54318})
	if err != nil {
		t.Fatalf("applyNativeRuntimeConfig(copilot) under fish returned error: %v", err)
	}
	if len(nativeRes.Targets) != 0 || len(nativeRes.Paths) != 0 {
		t.Fatalf("applyNativeRuntimeConfig(copilot) under fish = %+v, want skipped (empty)", nativeRes)
	}
}

func TestAutoEndpointTargetsCoversDiscoveryRegistry(t *testing.T) {
	for _, discovered := range harness.DiscoverAll() {
		if _, ok := autoEndpointTargets[discovered.Name]; !ok {
			t.Errorf("discovery target %q (%s) has no automatic install or skip rule", discovered.Name, discovered.DisplayName)
		}
	}
}

func TestCanonicalHookTargetsNormalizesAliasesToSwitchNames(t *testing.T) {
	got, err := canonicalHookTargets([]string{"claude_code", "codex_cli", "vs_code", "droid", "devin", "devin_desktop", "antigravity_cli", "hermes-agent"})
	if err != nil {
		t.Fatalf("canonicalHookTargets returned error: %v", err)
	}
	want := []string{"claude", "codex", "vscode", "factory", "devin-cli", "devin-desktop", "antigravity", "hermes"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("canonicalHookTargets = %#v, want %#v", got, want)
	}
}

// hostSchedulesJobs reports whether this host can schedule Beacon's jobs (launchd on macOS,
// systemd as PID 1 on Linux, Task Scheduler on Windows; not a container), so a plan test expects what the install
// would do here. TestPlannedInstallActionsSkipJobsForASupervisedCollector covers the skip on any host.
func hostSchedulesJobs() bool { return service.InventoryManager{UserMode: true}.Supported() }

func TestPlannedInstallActionsSeparatesHookHarnesses(t *testing.T) {
	old := endpointOpts
	t.Cleanup(func() { endpointOpts = old })
	endpointOpts.userMode = true
	endpointOpts.harnesses = "claude,devin,devin-cli,devin-desktop"
	endpointOpts.logPath = filepath.Join(t.TempDir(), "runtime.jsonl")
	endpointOpts.noStart = true

	otlp, hooks, err := splitEndpointTargets(splitHarnessCSV(endpointOpts.harnesses))
	if err != nil {
		t.Fatal(err)
	}
	actions := plannedInstallActions(false, service.KindAuto, otlp, hooks)
	counts := map[string]int{}
	hookRows := map[string]int{}
	for _, action := range actions {
		if action.Action == "configure_harness" {
			counts[action.Target]++
			if action.Message != "" {
				hookRows[action.Target]++
			}
		}
	}
	// claude is planned twice on purpose: its OTLP settings and its hooks are two
	// separate writes, and the plan names each of them.
	if counts["claude"] != 2 || hookRows["claude"] != 1 || counts["devin-cli"] != 1 || counts["devin-desktop"] != 1 {
		t.Fatalf("configure_harness counts = %#v (hook rows %#v), want claude OTLP+hook, devin-cli/devin-desktop once", counts, hookRows)
	}
	if counts["devin"] != 0 {
		t.Fatalf("legacy devin alias should be deduped, counts=%#v", counts)
	}
	// A host with no scheduler skips the job, and the plan says so once instead.
	inventoryLine := "write_unit"
	if !hostSchedulesJobs() {
		inventoryLine = "skip_unit"
	}
	inventoryLines := 0
	for _, action := range actions {
		if action.Action == inventoryLine && strings.HasPrefix(action.Message, "scheduled inventory heartbeat job") {
			inventoryLines++
		}
		if action.Action == "load_service" {
			t.Fatalf("--no-start plan must not load anything: %+v", action)
		}
	}
	if inventoryLines != 1 {
		t.Fatalf("plan should name the scheduled inventory job once as %s, got %d in %+v", inventoryLine, inventoryLines, actions)
	}
}

// The plan names the session sync job only when the install will turn it on or remove it.
func TestPlannedInstallActionsFollowSessionSync(t *testing.T) {
	testenv.SetHome(t, t.TempDir())
	old := endpointOpts
	t.Cleanup(func() { endpointOpts = old })
	endpointOpts.userMode, endpointOpts.systemMode = true, false
	endpointOpts.logPath = filepath.Join(t.TempDir(), "runtime.jsonl")
	endpointOpts.noStart = false

	plan := func() (units, loads, removals, skips int) {
		for _, action := range plannedInstallActions(false, service.KindAuto, nil, nil) {
			switch {
			case action.Action == "write_unit" && action.Message == "scheduled session sync job":
				units++
			case action.Action == "load_service" && action.Message == "start scheduled session sync job":
				loads++
			case action.Action == "unload_service" && action.Message == "remove scheduled session sync job if present":
				removals++
			case action.Action == "skip_unit" && strings.HasPrefix(action.Message, "scheduled session sync job"):
				skips++
			}
		}
		return units, loads, removals, skips
	}
	endpointOpts.sessionSync, endpointOpts.noSessionSync = false, false
	if u, l, r, s := plan(); u+l+r+s != 0 {
		t.Fatalf("default plan names the session sync job: units=%d loads=%d removals=%d skips=%d", u, l, r, s)
	}
	// --session-sync writes and starts the job, or on a host with no scheduler says it is skipped.
	endpointOpts.sessionSync = true
	wantScheduled, wantSkips := 1, 0
	if !hostSchedulesJobs() {
		wantScheduled, wantSkips = 0, 1
	}
	if u, l, r, s := plan(); u != wantScheduled || l != wantScheduled || r != 0 || s != wantSkips {
		t.Fatalf("--session-sync plan: units=%d loads=%d removals=%d skips=%d", u, l, r, s)
	}
	endpointOpts.sessionSync, endpointOpts.noSessionSync = false, true
	if u, l, r, s := plan(); u != 0 || l != 0 || r != 1 || s != 0 {
		t.Fatalf("--no-session-sync plan: units=%d loads=%d removals=%d skips=%d", u, l, r, s)
	}
}

// A supervised collector has no scheduler on any platform, so the install skips the inventory and
// session sync jobs and says why. The plan has to say the same: it used to name a launchd unit and
// a start step for each.
func TestPlannedInstallActionsSkipJobsForASupervisedCollector(t *testing.T) {
	testenv.SetHome(t, t.TempDir())
	old := endpointOpts
	t.Cleanup(func() { endpointOpts = old })
	endpointOpts.userMode, endpointOpts.systemMode = true, false
	endpointOpts.logPath = filepath.Join(t.TempDir(), "runtime.jsonl")
	endpointOpts.noStart = false
	endpointOpts.sessionSync, endpointOpts.noSessionSync = true, false

	skipped, collectorStarts := 0, 0
	for _, action := range plannedInstallActions(false, service.KindSupervised, nil, nil) {
		if action.Action == "load_service" && action.Message == "start endpoint collector service" {
			collectorStarts++
		}
		if strings.Contains(action.Target, "LaunchAgents") || strings.Contains(action.Target, "LaunchDaemons") {
			t.Errorf("plan names a launchd unit for a supervised collector: %+v", action)
		}
		if action.Action == "load_service" && strings.Contains(action.Message, "scheduled") {
			t.Errorf("plan starts a scheduled job a supervised collector cannot run: %+v", action)
		}
		if action.Action == "skip_unit" {
			skipped++
			if !strings.Contains(action.Message, "needs launchd, systemd or Windows Task Scheduler") {
				t.Errorf("skipped job does not say why: %+v", action)
			}
		}
	}
	if skipped != 2 {
		t.Errorf("plan should skip the inventory and session sync jobs, skipped %d", skipped)
	}
	// The collector is not a scheduled job: the plan still starts it.
	if collectorStarts != 1 {
		t.Errorf("plan should start the collector once, got %d", collectorStarts)
	}
}

// writeNativeConfigInProcess runs native config repair in this process, the non-root path, so a
// test that checks what the writers produce does not depend on whether the suite runs as root.
func writeNativeConfigInProcess(t *testing.T) {
	t.Helper()
	old := writeAsConsoleUser
	t.Cleanup(func() { writeAsConsoleUser = old })
	writeAsConsoleUser = func() bool { return false }
}

func TestRepairInstalledEndpointUserConfigConfiguresNativeAndHooks(t *testing.T) {
	writeNativeConfigInProcess(t)
	oldOpts := endpointOpts
	oldActiveConsoleUser := activeConsoleUser
	oldRunHookRepairAsUser := runHookRepairAsUser
	oldLoadConfigForUserRepair := loadConfigForUserRepair
	t.Cleanup(func() {
		endpointOpts = oldOpts
		activeConsoleUser = oldActiveConsoleUser
		runHookRepairAsUser = oldRunHookRepairAsUser
		loadConfigForUserRepair = oldLoadConfigForUserRepair
	})

	home := t.TempDir()
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	claudeSettingsPath := filepath.Join(home, ".claude", "settings.json")
	if err := os.MkdirAll(filepath.Dir(claudeSettingsPath), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(claudeSettingsPath, []byte(`{"env":{"KEEP_ME":"yes"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	endpointOpts.userMode = true
	endpointOpts.systemMode = true
	endpointOpts.logPath = logPath
	endpointOpts.userConfigHarnesses = "claude,codex,cursor,gemini"
	endpointOpts.hookLevel = "user"
	loadConfigForUserRepair = func(userMode bool, logPath string) endpointconfig.Config {
		return endpointconfig.Default(userMode, logPath)
	}
	stubConsoleUsers(t, consoleUserInfo{Username: "alice", HomeDir: home})
	var repairArgs []string
	runHookRepairAsUser = func(info consoleUserInfo, args ...string) error {
		if info.Username != "alice" || info.HomeDir != home {
			t.Fatalf("repair user = %#v, want alice/%s", info, home)
		}
		repairArgs = append([]string(nil), args...)
		return nil
	}

	result, err := repairInstalledEndpointUserConfig()
	if err != nil {
		t.Fatalf("repairInstalledEndpointUserConfig returned error: %v", err)
	}
	if got, want := strings.Join(result.NativeConfigTargets, ","), "claude,codex,gemini"; got != want {
		t.Fatalf("native targets = %q, want %q", got, want)
	}
	if got, want := strings.Join(result.HookTargets, ","), "claude,codex,cursor"; got != want {
		t.Fatalf("hook targets = %q, want %q", got, want)
	}
	if got := strings.Join(repairArgs, " "); !strings.Contains(got, "endpoint hooks install") ||
		!strings.Contains(got, "--harness claude,codex,cursor") ||
		!strings.Contains(got, "--log-path "+logPath) {
		t.Fatalf("hook repair args = %q, want endpoint hooks install for requested targets", got)
	}
	claudeSettings, err := os.ReadFile(claudeSettingsPath)
	if err != nil {
		t.Fatalf("read Claude settings: %v", err)
	}
	for _, want := range []string{
		`"CLAUDE_CODE_ENABLE_TELEMETRY": "1"`,
		`"OTEL_EXPORTER_OTLP_ENDPOINT": "http://127.0.0.1:4317"`,
		`"OTEL_LOG_TOOL_DETAILS": "1"`,
	} {
		if !strings.Contains(string(claudeSettings), want) {
			t.Fatalf("Claude settings missing %q:\n%s", want, claudeSettings)
		}
	}
	if !strings.Contains(string(claudeSettings), `"KEEP_ME": "yes"`) {
		t.Fatalf("Claude settings did not preserve existing env:\n%s", claudeSettings)
	}
	claudeBackup, err := os.ReadFile(claudeSettingsPath + ".beacon.bak")
	if err != nil {
		t.Fatalf("read rolling Claude backup: %v", err)
	}
	if !strings.Contains(string(claudeBackup), `"KEEP_ME":"yes"`) {
		t.Fatalf("rolling Claude backup did not preserve original config: %s", claudeBackup)
	}
	timestampedBackups, err := filepath.Glob(claudeSettingsPath + ".beacon.*.bak")
	if err != nil {
		t.Fatal(err)
	}
	if len(timestampedBackups) != 0 {
		t.Fatalf("timestamped Claude backups = %v, want collapsed rolling backup only", timestampedBackups)
	}
	codexConfig, err := os.ReadFile(filepath.Join(home, ".codex", "config.toml"))
	if err != nil {
		t.Fatalf("read Codex config: %v", err)
	}
	for _, want := range []string{
		"[otel]",
		`endpoint = "http://127.0.0.1:4318/v1/logs"`,
		"[otel.trace_exporter.\"otlp-http\"]",
	} {
		if !strings.Contains(string(codexConfig), want) {
			t.Fatalf("Codex config missing %q:\n%s", want, codexConfig)
		}
	}
	geminiSettings, err := os.ReadFile(filepath.Join(home, ".gemini", "settings.json"))
	if err != nil {
		t.Fatalf("read Gemini settings: %v", err)
	}
	for _, want := range []string{
		`"enabled": true`,
		`"otlpEndpoint": "http://127.0.0.1:4317"`,
	} {
		if !strings.Contains(string(geminiSettings), want) {
			t.Fatalf("Gemini settings missing %q:\n%s", want, geminiSettings)
		}
	}
}

func TestRepairInstalledEndpointUserConfigAllowsNativeOnlyHarness(t *testing.T) {
	writeNativeConfigInProcess(t)
	oldOpts := endpointOpts
	oldActiveConsoleUser := activeConsoleUser
	oldRunHookRepairAsUser := runHookRepairAsUser
	t.Cleanup(func() {
		endpointOpts = oldOpts
		activeConsoleUser = oldActiveConsoleUser
		runHookRepairAsUser = oldRunHookRepairAsUser
	})

	home := t.TempDir()
	endpointOpts.userMode = true
	endpointOpts.systemMode = true
	endpointOpts.userConfigHarnesses = "gemini"
	stubConsoleUsers(t, consoleUserInfo{Username: "alice", HomeDir: home})
	runHookRepairAsUser = func(info consoleUserInfo, args ...string) error {
		t.Fatalf("native-only Gemini repair should not invoke hook repair, args=%v", args)
		return nil
	}

	result, err := repairInstalledEndpointUserConfig()
	if err != nil {
		t.Fatalf("repairInstalledEndpointUserConfig returned error: %v", err)
	}
	if got, want := strings.Join(result.NativeConfigTargets, ","), "gemini"; got != want {
		t.Fatalf("native targets = %q, want %q", got, want)
	}
	if len(result.HookTargets) != 0 {
		t.Fatalf("hook targets = %#v, want none", result.HookTargets)
	}
	if _, err := os.Stat(filepath.Join(home, ".gemini", "settings.json")); err != nil {
		t.Fatalf("Gemini settings not written: %v", err)
	}
}

func TestRepairInstalledEndpointUserConfigHonorsHookOnlyAliases(t *testing.T) {
	writeNativeConfigInProcess(t)
	oldOpts := endpointOpts
	oldActiveConsoleUser := activeConsoleUser
	oldRunHookRepairAsUser := runHookRepairAsUser
	t.Cleanup(func() {
		endpointOpts = oldOpts
		activeConsoleUser = oldActiveConsoleUser
		runHookRepairAsUser = oldRunHookRepairAsUser
	})

	home := t.TempDir()
	endpointOpts.userMode = true
	endpointOpts.systemMode = true
	endpointOpts.userConfigHarnesses = "claude-hooks"
	stubConsoleUsers(t, consoleUserInfo{Username: "alice", HomeDir: home})
	var repairArgs []string
	runHookRepairAsUser = func(info consoleUserInfo, args ...string) error {
		repairArgs = append([]string(nil), args...)
		return nil
	}

	result, err := repairInstalledEndpointUserConfig()
	if err != nil {
		t.Fatalf("repairInstalledEndpointUserConfig returned error: %v", err)
	}
	if len(result.NativeConfigTargets) != 0 || len(result.NativeConfigPaths) != 0 {
		t.Fatalf("native config = %v %v, want none for hook-only alias", result.NativeConfigTargets, result.NativeConfigPaths)
	}
	if got, want := strings.Join(result.HookTargets, ","), "claude"; got != want {
		t.Fatalf("hook targets = %q, want %q", got, want)
	}
	if _, err := os.Stat(filepath.Join(home, ".claude", "settings.json")); !os.IsNotExist(err) {
		t.Fatalf("Claude native settings should not be written for hook-only alias, err=%v", err)
	}
	if got := strings.Join(repairArgs, " "); !strings.Contains(got, "--harness claude") {
		t.Fatalf("hook repair args = %q, want claude hook install", got)
	}
}

func TestFalconHECOptionsDefaultIsNil(t *testing.T) {
	old := endpointOpts
	t.Cleanup(func() { endpointOpts = old })
	endpointOpts.falconSource = endpointconfig.DefaultFalconSource
	endpointOpts.falconSourcetype = endpointconfig.DefaultFalconSourcetype
	if got := falconHECOptions(); got != nil {
		t.Fatalf("falconHECOptions() = %#v, want nil", got)
	}
}

func TestOTLPForwardOptions(t *testing.T) {
	old := endpointOpts
	t.Cleanup(func() { endpointOpts = old })

	endpointOpts.otlpForwardProtocol = endpointconfig.OTLPForwardProtocolGRPC
	if got, err := otlpForwardOptions(); err != nil || got != nil {
		t.Fatalf("otlpForwardOptions() with no flags = %#v, %v; want nil, nil so repair keeps the existing forward", got, err)
	}

	endpointOpts.otlpForwardEndpoint = "otel.backend.example:4317"
	endpointOpts.otlpForwardHeaders = []string{"authorization=Bearer a=b", "x-org=example"}
	got, err := otlpForwardOptions()
	if err != nil {
		t.Fatal(err)
	}
	if got.Endpoint != "otel.backend.example:4317" || got.Headers["authorization"] != "Bearer a=b" || got.Headers["x-org"] != "example" {
		t.Fatalf("otlpForwardOptions() = %#v", got)
	}

	endpointOpts.otlpForwardHeaders = []string{"no-equals"}
	if _, err := otlpForwardOptions(); err == nil {
		t.Fatal("expected an error for a header without =")
	}

	endpointOpts.otlpForwardHeaders = nil
	endpointOpts.noOTLPForward = true
	if _, err := otlpForwardOptions(); err == nil {
		t.Fatal("expected --no-otlp-forward with an endpoint to be refused")
	}
	endpointOpts.otlpForwardEndpoint = ""
	got, err = otlpForwardOptions()
	if err != nil || got == nil || got.Enabled || got.Endpoint != "" {
		t.Fatalf("--no-otlp-forward = %#v, %v; want an empty forward that removes it", got, err)
	}
}

// A package install takes the forward's headers from a file, so a value may hold commas (the
// VictoriaLogs stream fields header does) and none reaches a command line; the file is refused
// unless only its owner can open it, and an error never quotes a value.
func TestOTLPForwardHeadersFile(t *testing.T) {
	testenv.RequirePOSIXFileModes(t)
	old := endpointOpts
	t.Cleanup(func() { endpointOpts = old })

	path := filepath.Join(t.TempDir(), "otlp-forward-headers")
	content := "\ufeff# Managed by Salt\r\n" +
		"x-tenant=devtools\r\n" +
		"\r\n" +
		"  VL-Stream-Fields = service.name,host.name  \r\n" +
		"authorization=Bearer a=b\n" +
		"x-overridden=from-file"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	endpointOpts.otlpForwardProtocol = endpointconfig.OTLPForwardProtocolGRPC
	endpointOpts.otlpForwardHeadersFile = path
	if _, err := otlpForwardOptions(); err == nil || !strings.Contains(err.Error(), "--otlp-forward-endpoint is required") {
		t.Fatalf("a headers file without an endpoint = %v, want the endpoint required", err)
	}

	endpointOpts.otlpForwardEndpoint = "https://otel.backend.example"
	endpointOpts.otlpForwardHeaders = []string{"x-overridden=from-flag"}
	got, err := otlpForwardOptions()
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"x-tenant":         "devtools",
		"VL-Stream-Fields": "service.name,host.name",
		"authorization":    "Bearer a=b",
		"x-overridden":     "from-flag",
	}
	if !reflect.DeepEqual(got.Headers, want) {
		t.Fatalf("headers = %#v, want %#v", got.Headers, want)
	}

	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := otlpForwardOptions(); err == nil || !strings.Contains(err.Error(), "open to other accounts") {
		t.Fatalf("a world-readable headers file = %v, want it refused", err)
	}

	if err := os.WriteFile(path, []byte("x-tenant=devtools\nsecret-value-without-a-name\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = otlpForwardOptions()
	if err == nil || !strings.Contains(err.Error(), "line 2 must be name=value") {
		t.Fatalf("a line without = = %v, want it refused by line number", err)
	}
	if strings.Contains(err.Error(), "secret-value") || strings.Contains(err.Error(), "devtools") {
		t.Fatalf("the error quotes the file: %v", err)
	}
}

// HTTP headers and gRPC metadata ignore case, so two spellings of one name would both be sent and
// the backend would see either: the later one replaces the earlier, file or flag.
func TestOTLPForwardHeadersMergeWithoutRegardToCase(t *testing.T) {
	testenv.RequirePOSIXFileModes(t)
	old := endpointOpts
	t.Cleanup(func() { endpointOpts = old })

	path := filepath.Join(t.TempDir(), "otlp-forward-headers")
	if err := os.WriteFile(path, []byte("Authorization=Bearer old\nX-Tenant=a\nx-tenant=b\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	endpointOpts.otlpForwardProtocol = endpointconfig.OTLPForwardProtocolGRPC
	endpointOpts.otlpForwardEndpoint = "otel.example.com:4317"
	endpointOpts.otlpForwardHeadersFile = path
	endpointOpts.otlpForwardHeaders = []string{"authorization=Bearer new", "X-Org=1", "x-org=2"}
	got, err := otlpForwardOptions()
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"authorization": "Bearer new", "x-tenant": "b", "x-org": "2"}
	if !reflect.DeepEqual(got.Headers, want) {
		t.Fatalf("headers = %#v, want %#v", got.Headers, want)
	}
}

// A header written as "Authorization: Bearer <token>" has no =; the error reaches package logs, so
// it must not quote the header.
func TestOTLPForwardHeaderErrorDoesNotQuoteTheHeader(t *testing.T) {
	old := endpointOpts
	t.Cleanup(func() { endpointOpts = old })
	endpointOpts.otlpForwardProtocol = endpointconfig.OTLPForwardProtocolGRPC
	endpointOpts.otlpForwardEndpoint = "otel.example.com:4317"
	endpointOpts.otlpForwardHeaders = []string{"x-org=1", "Authorization: Bearer s3cret-token"}
	_, err := otlpForwardOptions()
	if err == nil || !strings.Contains(err.Error(), "number 2 must be name=value") {
		t.Fatalf("err = %v, want the header refused by its position", err)
	}
	if strings.Contains(err.Error(), "s3cret-token") {
		t.Fatalf("the error quotes the header: %v", err)
	}
}

// Install and repair build the forward once and hand that value on: the headers file is not read
// again, so a file changed or removed mid-run cannot turn into nil, which keeps the old forward.
func TestEndpointInstallOptionsUseTheForwardBuiltOnce(t *testing.T) {
	old := endpointOpts
	t.Cleanup(func() { endpointOpts = old })
	endpointOpts.otlpForwardProtocol = endpointconfig.OTLPForwardProtocolGRPC
	endpointOpts.otlpForwardEndpoint = "otel.example.com:4317"
	endpointOpts.otlpForwardHeadersFile = filepath.Join(t.TempDir(), "gone")
	built := &endpointconfig.OTLPForward{Endpoint: "otel.example.com:4317", Headers: map[string]string{"x-org": "1"}}
	opts := endpointInstallOptions(endpointTargetSelection{}, service.KindAuto, built, nil)
	if opts.OTLPForward != built {
		t.Fatalf("OTLPForward = %#v, want the forward built up front", opts.OTLPForward)
	}
	var out bytes.Buffer
	warnMissingOTLPForwardHeaders(&out, built)
	if out.Len() != 0 {
		t.Fatalf("a forward given on this run warned about missing headers: %s", out.String())
	}
}

func TestOTLPForwardHarnesses(t *testing.T) {
	got, err := otlpForwardHarnesses("claude, codex")
	if err != nil || strings.Join(got, ",") != "claude_code,codex_cli,codex_desktop" {
		t.Fatalf("otlpForwardHarnesses(claude, codex) = %v, %v", got, err)
	}
	if got, err := otlpForwardHarnesses(""); err != nil || got != nil {
		t.Fatalf("empty = %v, %v; want nil so the default applies", got, err)
	}
	// A name Beacon does not know is kept as given, matched against the resource's own name.
	if got, err := otlpForwardHarnesses("my-agent"); err != nil || strings.Join(got, ",") != "my-agent" {
		t.Fatalf("otlpForwardHarnesses(my-agent) = %v, %v", got, err)
	}
}

// The missing-headers warning prints the whole forward: --otlp-forward-endpoint replaces it, so a
// command that restated only the headers would drop the protocol and the rest.
func TestOTLPForwardFlagsRestateTheWholeForward(t *testing.T) {
	got := otlpForwardFlags(&endpointconfig.OTLPForward{
		Endpoint:    "https://otel.backend.example",
		Protocol:    endpointconfig.OTLPForwardProtocolHTTP,
		Harnesses:   []string{"claude_code"},
		Content:     endpointconfig.OTLPForwardContentMetadata,
		CAFile:      "/etc/ssl/backend ca.pem",
		HeaderNames: []string{"authorization", "x-org"},
	})
	want := "--otlp-forward-endpoint https://otel.backend.example --otlp-forward-protocol http/protobuf --otlp-forward-harness claude_code --otlp-forward-content metadata" +
		" --otlp-forward-ca-file '/etc/ssl/backend ca.pem' --otlp-forward-header 'authorization=<value>' --otlp-forward-header 'x-org=<value>'"
	if got != want {
		t.Fatalf("otlpForwardFlags =\n  %s\nwant\n  %s", got, want)
	}
	if got := otlpForwardFlags(&endpointconfig.OTLPForward{Endpoint: "otel.example:4317", Protocol: "grpc", Harnesses: endpointconfig.DefaultOTLPForwardHarnesses, Insecure: true}); got != "--otlp-forward-endpoint otel.example:4317 --otlp-forward-insecure" {
		t.Fatalf("defaults not left out: %s", got)
	}
}

func TestRepairCollectorServiceRollsBackWhenReadinessFails(t *testing.T) {
	oldOpts := endpointOpts
	oldLoadConfig := repairLoadEndpointConfig
	oldSaveConfig := repairSaveEndpointConfig
	oldResolveBinary := repairResolveCollectorBinary
	oldWriteConfig := repairWriteCollectorConfig
	oldWaitReady := repairWaitCollectorReady
	oldNewManager := newRepairServiceManager
	t.Cleanup(func() {
		endpointOpts = oldOpts
		repairLoadEndpointConfig = oldLoadConfig
		repairSaveEndpointConfig = oldSaveConfig
		repairResolveCollectorBinary = oldResolveBinary
		repairWriteCollectorConfig = oldWriteConfig
		repairWaitCollectorReady = oldWaitReady
		newRepairServiceManager = oldNewManager
	})

	home := t.TempDir()
	testenv.SetHome(t, home)
	collectorConfigPath := filepath.Join(home, "otelcol.yaml")
	plistPath := filepath.Join(home, "agent.plist")
	cfg := endpointconfig.Config{
		UserMode: true,
		LogPath:  filepath.Join(home, "old-runtime.jsonl"),
		Collector: endpointconfig.Collector{
			ConfigPath: collectorConfigPath,
			SpoolPath:  filepath.Join(home, "spool", "otlp.jsonl"),
			GRPCPort:   endpointconfig.DefaultGRPCPort,
			HTTPPort:   endpointconfig.DefaultHTTPPort,
		},
	}
	if _, err := endpointconfig.Save(cfg); err != nil {
		t.Fatalf("save original config: %v", err)
	}
	if err := os.WriteFile(collectorConfigPath, []byte("old collector config"), 0644); err != nil {
		t.Fatalf("write original collector config: %v", err)
	}
	if err := os.WriteFile(plistPath, []byte("old plist"), 0644); err != nil {
		t.Fatalf("write original plist: %v", err)
	}
	originalConfig, err := os.ReadFile(endpointconfig.ConfigPath(true))
	if err != nil {
		t.Fatalf("read original config: %v", err)
	}

	fakeManager := &fakeRepairServiceManager{plistPath: plistPath}
	newRepairServiceManager = func(userMode bool) repairServiceManager {
		if !userMode {
			t.Fatal("repair should use effective user mode")
		}
		return fakeManager
	}
	repairResolveCollectorBinary = func(configured string) (string, error) {
		return filepath.Join(home, "beacon-otelcol"), nil
	}
	repairWriteCollectorConfig = func(cfg endpointconfig.Config) error {
		return os.WriteFile(cfg.Collector.ConfigPath, []byte("new collector config"), 0644)
	}
	repairWaitCollectorReady = func(cfg endpointconfig.Config, timeout time.Duration) error {
		return errors.New("collector did not become ready before timeout")
	}
	endpointOpts.logPath = filepath.Join(home, "new-runtime.jsonl")

	err = repairCollectorServiceFromStatus(lifecycle.Status{
		RuntimeLog: lifecycle.RuntimeLogSource{EffectiveUserMode: true},
		Service:    service.Status{Loaded: true, Running: true},
	})
	if err == nil || !strings.Contains(err.Error(), "collector did not become ready") {
		t.Fatalf("repairCollectorServiceFromStatus error = %v, want readiness failure", err)
	}
	if fakeManager.loads != 2 {
		t.Fatalf("Load calls = %d, want repair load plus rollback reload", fakeManager.loads)
	}
	if fakeManager.unloads != 1 {
		t.Fatalf("Unload calls = %d, want rollback unload", fakeManager.unloads)
	}
	assertFileContent(t, endpointconfig.ConfigPath(true), string(originalConfig))
	assertFileContent(t, collectorConfigPath, "old collector config")
	assertFileContent(t, plistPath, "old plist")
}

type fakeRepairServiceManager struct {
	plistPath string
	loads     int
	unloads   int
}

func (m *fakeRepairServiceManager) UnitPath() (string, error) {
	return m.plistPath, nil
}

func (m *fakeRepairServiceManager) WriteUnit(program, configPath string) (string, error) {
	return m.plistPath, os.WriteFile(m.plistPath, []byte("new plist"), 0644)
}

func (m *fakeRepairServiceManager) Load() error {
	m.loads++
	return nil
}

func (m *fakeRepairServiceManager) Unload() error {
	m.unloads++
	return nil
}

func assertFileContent(t *testing.T, path, want string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	if string(data) != want {
		t.Fatalf("%s = %q, want %q", path, string(data), want)
	}
}

func TestEnsureElasticPackDoesNotOverwriteExistingPack(t *testing.T) {
	dir := t.TempDir()
	composePath := filepath.Join(dir, "docker-compose.yml")
	if err := os.WriteFile(composePath, []byte("custom compose"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := ensureElasticPack(dir, "/tmp/beacon/runtime.jsonl"); err != nil {
		t.Fatalf("ensureElasticPack returned error: %v", err)
	}
	got, err := os.ReadFile(composePath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "custom compose" {
		t.Fatalf("ensureElasticPack overwrote existing pack: %s", got)
	}
}

func TestRunEndpointElasticDownIgnoresMissingPack(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("elastic down is currently macOS-only")
	}
	oldPackDir := endpointOpts.elasticPackDir
	endpointOpts.elasticPackDir = filepath.Join(t.TempDir(), "missing-pack")
	t.Cleanup(func() {
		endpointOpts.elasticPackDir = oldPackDir
	})
	if err := runEndpointElasticDown(t.Context()); err != nil {
		t.Fatalf("runEndpointElasticDown returned error for missing pack: %v", err)
	}
}

func TestEnvDefault(t *testing.T) {
	t.Setenv("BEACON_TEST_VALUE", "")
	if got := envDefault("BEACON_TEST_VALUE", "fallback"); got != "fallback" {
		t.Fatalf("envDefault empty = %q", got)
	}
	t.Setenv("BEACON_TEST_VALUE", "  12345  ")
	if got := envDefault("BEACON_TEST_VALUE", "fallback"); got != "12345" {
		t.Fatalf("envDefault value = %q", got)
	}
}

func TestParseNgrokURL(t *testing.T) {
	line := `lvl=info msg="started tunnel" obj=tunnels name=command_line addr=http://localhost:4318 url=https://abc-123.ngrok-free.app`
	if got, want := parseNgrokURL(line), "https://abc-123.ngrok-free.app"; got != want {
		t.Fatalf("parseNgrokURL = %q, want %q", got, want)
	}
}

func TestBasicAuthHeader(t *testing.T) {
	got := basicAuthHeader("beacon", "secret")
	if got != "Authorization=Basic YmVhY29uOnNlY3JldA==" {
		t.Fatalf("basicAuthHeader = %q", got)
	}
}

func TestRunEndpointDashboardPassesRequestedLogPathToHandler(t *testing.T) {
	oldOpts := endpointOpts
	oldListen := dashboardListenAndServe
	t.Cleanup(func() {
		endpointOpts = oldOpts
		dashboardListenAndServe = oldListen
	})
	home := t.TempDir()
	testenv.SetHome(t, home)
	configuredLog := filepath.Join(home, ".beacon", "endpoint", "logs", "runtime.jsonl")
	if _, err := endpointconfig.Save(endpointconfig.Default(true, configuredLog)); err != nil {
		t.Fatalf("save endpoint config: %v", err)
	}

	var got dashboard.Options
	dashboardListenAndServe = func(opts dashboard.Options) error {
		got = opts
		return nil
	}
	endpointOpts.userMode = true
	endpointOpts.systemMode = false
	endpointOpts.logPath = ""
	endpointOpts.dashboardAddr = "127.0.0.1:0"

	if err := runEndpointDashboard(nil, nil); err != nil {
		t.Fatalf("runEndpointDashboard returned error: %v", err)
	}
	if got.LogPath != "" {
		t.Fatalf("dashboard LogPath = %q, want empty requested log path so Handler can resolve runtime source", got.LogPath)
	}
	if !got.UserMode {
		t.Fatal("dashboard UserMode = false, want requested user mode")
	}
}

func TestWriteInventoryEventsAppendsInventorySnapshot(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	cfg := endpointconfig.Default(true, logPath)
	result := endpointinventory.Result{
		Configs: []endpointinventory.Config{
			{
				Runtime:      "claude_code",
				Path:         filepath.Join(t.TempDir(), ".claude", "settings.json"),
				PathHash:     "sha256:path",
				Scope:        endpointinventory.ScopeUser,
				Exists:       true,
				Readable:     true,
				ParserStatus: endpointinventory.StatusOK,
				Redaction:    endpointinventory.RedactionFull,
			},
			{
				Runtime:      "cursor",
				PathHash:     "sha256:missing",
				Scope:        endpointinventory.ScopeUser,
				Exists:       false,
				ParserStatus: endpointinventory.StatusNotFound,
				Redaction:    endpointinventory.RedactionFull,
			},
		},
		MCPServers: []endpointinventory.MCPServer{
			{
				Runtime:        "claude_code",
				ServerName:     "filesystem",
				SourcePathHash: "sha256:path",
				SourceScope:    endpointinventory.ScopeUser,
				Transport:      endpointinventory.TransportStdio,
				DefinitionHash: "sha256:def",
				ParserStatus:   endpointinventory.StatusOK,
				Redaction:      endpointinventory.RedactionFull,
			},
		},
		Skills: []endpointinventory.Skill{
			{
				Runtime:          "claude_code",
				SkillName:        "deploy",
				SkillNameHash:    "sha256:skill",
				RootPathHash:     "sha256:root",
				SourceScope:      endpointinventory.ScopeUser,
				ManifestPath:     filepath.Join(t.TempDir(), ".claude", "skills", "deploy", "SKILL.md"),
				ManifestPathHash: "sha256:manifest",
				Exists:           true,
				Readable:         true,
				ParserStatus:     endpointinventory.StatusOK,
				FileSHA256:       "sha256:body",
				Redaction:        endpointinventory.RedactionFull,
			},
			{
				Runtime:      "cursor",
				RootPathHash: "sha256:missing-skill-root",
				SourceScope:  endpointinventory.ScopeUser,
				Exists:       false,
				ParserStatus: endpointinventory.StatusNotFound,
				Redaction:    endpointinventory.RedactionFull,
			},
		},
	}

	if err := writeInventoryEvents(cfg, result); err != nil {
		t.Fatalf("writeInventoryEvents returned error: %v", err)
	}
	if data, err := os.ReadFile(logPath); err == nil && strings.Contains(string(data), "inventory.") {
		t.Fatalf("runtime log should not contain inventory events: %s", string(data))
	}
	inventoryLogPath := endpointinventory.LogPath(logPath, cfg.UserMode)
	data, err := os.ReadFile(inventoryLogPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if strings.Count(text, "inventory.heartbeat") != 1 {
		t.Fatalf("heartbeat events = %d, want 1; log=%s", strings.Count(text, "inventory.heartbeat"), text)
	}
	if strings.Count(text, "inventory.snapshot") != 1 {
		t.Fatalf("snapshot events = %d, want 1; log=%s", strings.Count(text, "inventory.snapshot"), text)
	}
	if !strings.Contains(text, "filesystem") {
		t.Fatalf("inventory log missing MCP server summary: %s", text)
	}
	if !strings.Contains(text, "deploy") {
		t.Fatalf("inventory log missing skill summary: %s", text)
	}
	if strings.Contains(text, "missing-skill-root") {
		t.Fatalf("inventory log should not include missing skill roots: %s", text)
	}
}

func TestWriteInventoryEventsHonorsConfiguredRuntimes(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	cfg := endpointconfig.Default(true, logPath)
	cfg.Inventory = &endpointconfig.Inventory{Runtimes: []string{"cursor"}}
	result := endpointinventory.Result{
		Configs: []endpointinventory.Config{
			{Runtime: "cursor", PathHash: "sha256:cursor", Exists: true, ParserStatus: endpointinventory.StatusOK, Redaction: endpointinventory.RedactionFull},
			{Runtime: "claude_code", PathHash: "sha256:claude", Exists: true, ParserStatus: endpointinventory.StatusOK, Redaction: endpointinventory.RedactionFull},
		},
		MCPServers: []endpointinventory.MCPServer{
			{Runtime: "cursor", ServerName: "cursor-server", SourcePathHash: "sha256:cursor", DefinitionHash: "sha256:cursor-def", ParserStatus: endpointinventory.StatusOK, Redaction: endpointinventory.RedactionFull},
			{Runtime: "claude_code", ServerName: "claude-server", SourcePathHash: "sha256:claude", DefinitionHash: "sha256:claude-def", ParserStatus: endpointinventory.StatusOK, Redaction: endpointinventory.RedactionFull},
		},
		Skills: []endpointinventory.Skill{
			{Runtime: "cursor", SkillName: "cursor-skill", Exists: true, ParserStatus: endpointinventory.StatusOK, Redaction: endpointinventory.RedactionFull},
			{Runtime: "claude_code", SkillName: "claude-skill", Exists: true, ParserStatus: endpointinventory.StatusOK, Redaction: endpointinventory.RedactionFull},
		},
	}

	if err := writeInventoryEvents(cfg, result); err != nil {
		t.Fatalf("writeInventoryEvents returned error: %v", err)
	}
	data, err := os.ReadFile(endpointinventory.LogPath(logPath, cfg.UserMode))
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, want := range []string{"cursor-server", "cursor-skill"} {
		if !strings.Contains(text, want) {
			t.Fatalf("inventory log missing %q: %s", want, text)
		}
	}
	for _, forbidden := range []string{"claude-server", "claude-skill"} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("inventory log should not include filtered runtime %q: %s", forbidden, text)
		}
	}
}

func TestScheduledInventoryHeartbeatAlwaysWritesAndSnapshotsOnChange(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	writeTestFile(t, filepath.Join(home, ".cursor", "mcp.json"), `{"mcpServers":{"one":{"command":"npx"}}}`)
	writeTestFile(t, filepath.Join(home, ".codex", "config.toml"), `[mcp_servers.github]
command = "gh"
`)
	cfg := endpointconfig.Default(true, logPath)
	settings := endpointconfig.InventoryConfig(cfg)

	first, err := writeInventoryHeartbeat(cfg, settings, false, inventoryTriggerScheduled, heartbeatScope{})
	if err != nil {
		t.Fatalf("first heartbeat returned error: %v", err)
	}
	if !first.Written || !first.SnapshotWritten || first.SnapshotDigest == "" {
		t.Fatalf("first heartbeat = %#v, want heartbeat and snapshot", first)
	}
	// Nothing changed: the heartbeat (liveness) is still written, the snapshot is not. No TTL.
	second, err := writeInventoryHeartbeat(cfg, settings, false, inventoryTriggerScheduled, heartbeatScope{})
	if err != nil {
		t.Fatalf("second heartbeat returned error: %v", err)
	}
	if !second.Written || second.SnapshotWritten || second.SkippedReason != "" {
		t.Fatalf("unchanged heartbeat = %#v, want heartbeat only", second)
	}

	writeTestFile(t, filepath.Join(home, ".cursor", "mcp.json"), `{"mcpServers":{"one":{"command":"npx"},"two":{"command":"uvx"}}}`)
	changed, err := writeInventoryHeartbeat(cfg, settings, false, inventoryTriggerScheduled, heartbeatScope{})
	if err != nil {
		t.Fatalf("changed heartbeat returned error: %v", err)
	}
	if !changed.Written || !changed.SnapshotWritten || changed.SnapshotDigest == second.SnapshotDigest {
		t.Fatalf("changed heartbeat = %#v, want new snapshot digest", changed)
	}

	if data, err := os.ReadFile(logPath); err == nil && strings.Contains(string(data), "inventory.") {
		t.Fatalf("runtime log should not contain inventory events: %s", string(data))
	}
	inventoryLogPath := endpointinventory.LogPath(logPath, cfg.UserMode)
	data, err := os.ReadFile(inventoryLogPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if strings.Count(text, "inventory.heartbeat") != 3 {
		t.Fatalf("heartbeat count = %d, want 3; log=%s", strings.Count(text, "inventory.heartbeat"), text)
	}
	if strings.Count(text, "inventory.snapshot") != 2 {
		t.Fatalf("snapshot count = %d, want 2; log=%s", strings.Count(text, "inventory.snapshot"), text)
	}
	for _, want := range []string{`"trigger":"scheduled"`, `"server_name":"two"`, `"server_name":"github"`} {
		if !strings.Contains(text, want) {
			t.Fatalf("inventory log missing %q: %s", want, text)
		}
	}
	for _, forbidden := range []string{"ttl_seconds", "trigger_harness", `"scope":"project"`} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("inventory log must not contain %q: %s", forbidden, text)
		}
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(logPath), "inventory-state.json")); err != nil {
		t.Fatalf("inventory state should live beside inventory log: %v", err)
	}
	if _, err := os.Stat(filepath.Join(home, ".beacon", "endpoint", "inventory-state.json")); !os.IsNotExist(err) {
		t.Fatalf("inventory state should not use endpoint config base, err=%v", err)
	}
}

func TestInventoryHeartbeatAppendFailureLeavesStateUntouched(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	logDir := t.TempDir()
	logPath := filepath.Join(logDir, "runtime.jsonl")
	inventoryLogPath := endpointinventory.LogPath(logPath, true)
	if err := os.MkdirAll(inventoryLogPath, 0755); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(home, ".cursor", "mcp.json"), `{"mcpServers":{"one":{"command":"npx"}}}`)
	cfg := endpointconfig.Default(true, logPath)
	cfg.Inventory = &endpointconfig.Inventory{Runtimes: []string{"cursor"}}
	settings := endpointconfig.InventoryConfig(cfg)

	first, err := writeInventoryHeartbeat(cfg, settings, false, inventoryTriggerScheduled, heartbeatScope{})
	if err == nil {
		t.Fatal("writeInventoryHeartbeat should fail when inventory log path is a directory")
	}
	if first.SnapshotDigest == "" {
		t.Fatalf("failed heartbeat should still report snapshot digest: %#v", first)
	}
	state, err := endpointinventory.ReadState(endpointinventory.StatePathForLog(logPath, true))
	if err != nil {
		t.Fatal(err)
	}
	if state.LastEmittedAt != "" || state.LastSnapshotDigest != "" {
		t.Fatalf("failed append must leave the state untouched: %#v", state)
	}
	// No backoff: the next scheduled run is a plain retry.
	if _, err := writeInventoryHeartbeat(cfg, settings, false, inventoryTriggerScheduled, heartbeatScope{}); err == nil {
		t.Fatal("second run should retry and fail again, not be skipped")
	}
}

func TestScheduledHeartbeatInSystemModeScansTheConsoleUsersHome(t *testing.T) {
	consoleHome := t.TempDir()
	writeTestFile(t, filepath.Join(consoleHome, ".cursor", "mcp.json"), `{"mcpServers":{"console-one":{"command":"npx"}}}`)
	testenv.SetHome(t, t.TempDir()) // root's home: must not be what gets scanned
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	cfg := endpointconfig.Default(false, logPath)
	settings := endpointconfig.InventoryConfig(cfg)

	oldResolver := activeConsoleUser
	t.Cleanup(func() { activeConsoleUser = oldResolver })
	activeConsoleUser = func() (consoleUserInfo, bool, error) {
		return consoleUserInfo{Username: "console", HomeDir: consoleHome}, true, nil
	}
	if _, err := writeInventoryHeartbeat(cfg, settings, false, inventoryTriggerScheduled, systemHeartbeatScope()); err != nil {
		t.Fatalf("heartbeat with console user: %v", err)
	}
	inventoryLogPath := endpointinventory.LogPath(logPath, false)
	data, err := os.ReadFile(inventoryLogPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"server_name":"console-one"`) {
		t.Fatalf("system-mode heartbeat should inventory the console user's home: %s", data)
	}
	stateBefore, _ := endpointinventory.ReadState(endpointinventory.StatePathForLog(logPath, false))

	// Nobody logged in: liveness only, no snapshot, digest untouched.
	activeConsoleUser = func() (consoleUserInfo, bool, error) { return consoleUserInfo{}, false, nil }
	result, err := writeInventoryHeartbeat(cfg, settings, false, inventoryTriggerScheduled, systemHeartbeatScope())
	if err != nil {
		t.Fatalf("heartbeat without console user: %v", err)
	}
	if !result.Written || result.SnapshotWritten {
		t.Fatalf("no-console-user heartbeat = %#v, want heartbeat only", result)
	}
	data, _ = os.ReadFile(inventoryLogPath)
	if strings.Count(string(data), "inventory.heartbeat") != 2 || strings.Count(string(data), "inventory.snapshot") != 1 {
		t.Fatalf("expected a second heartbeat and no second snapshot: %s", data)
	}
	if !strings.Contains(string(data), `"mode":"no_console_user"`) {
		t.Fatalf("the liveness heartbeat must say nobody was at the console: %s", data)
	}
	stateAfter, _ := endpointinventory.ReadState(endpointinventory.StatePathForLog(logPath, false))
	// last_emitted_at has second resolution, so only the digest is a reliable assertion here.
	if stateAfter.LastSnapshotDigest != stateBefore.LastSnapshotDigest || stateAfter.LastEmittedAt == "" {
		t.Fatalf("no-console-user run must keep the digest: before=%#v after=%#v", stateBefore, stateAfter)
	}
}

// Hooks installed by older versions still run `inventory heartbeat --trigger hook` on every prompt.
func TestHeartbeatHookTriggerIsRetired(t *testing.T) {
	testenv.SetHome(t, t.TempDir())
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	oldOpts := endpointOpts
	t.Cleanup(func() { endpointOpts = oldOpts })
	endpointOpts.userMode, endpointOpts.systemMode = true, false
	endpointOpts.logPath = logPath
	endpointOpts.inventoryTrigger = "hook"
	endpointOpts.inventoryTriggerHarness = "claude"
	endpointOpts.inventoryWorkingDir = "/tmp"
	endpointOpts.jsonOutput = false
	if err := runEndpointInventoryHeartbeat(nil, nil); err != nil {
		t.Fatalf("retired hook trigger must exit cleanly: %v", err)
	}
	if _, err := os.Stat(endpointinventory.LogPath(logPath, true)); !os.IsNotExist(err) {
		t.Fatalf("retired hook trigger must not write inventory, stat err=%v", err)
	}
}

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestFilterInventorySectionsKeepsOnlyRequestedBuckets(t *testing.T) {
	old := endpointOpts
	t.Cleanup(func() { endpointOpts = old })
	result := inventoryResult{
		Hooks: map[string]hookTargetResult{
			"cursor": {Target: "cursor", Status: "ok"},
		},
		Configs: []endpointinventory.Config{
			{Runtime: "cursor", ConfigKind: endpointinventory.KindNativeConfig, MCPServerCount: 1},
			{Runtime: "cursor", ConfigKind: endpointinventory.KindHookConfig},
			{Runtime: "claude_code", ConfigKind: endpointinventory.KindNativeConfig},
		},
		MCPServers: []endpointinventory.MCPServer{
			{Runtime: "cursor", ServerName: "filesystem"},
		},
		Skills: []endpointinventory.Skill{
			{Runtime: "cursor", SkillName: "review"},
		},
	}

	endpointOpts.inventoryMCP = true
	filtered := filterInventorySections(result)
	if len(filtered.MCPServers) != 1 || len(filtered.Configs) != 1 {
		t.Fatalf("mcp filter kept wrong inventory: %#v", filtered)
	}
	if filtered.Hooks != nil || filtered.Skills != nil {
		t.Fatalf("mcp filter should drop hooks and skills: %#v", filtered)
	}
	if filtered.Configs[0].MCPServerCount != 1 {
		t.Fatalf("mcp filter kept wrong config: %#v", filtered.Configs)
	}

	endpointOpts.inventoryMCP = false
	endpointOpts.inventoryHooks = true
	endpointOpts.inventorySkills = true
	filtered = filterInventorySections(result)
	if len(filtered.Skills) != 1 || len(filtered.Hooks) != 1 {
		t.Fatalf("hooks+skills filter dropped requested inventory: %#v", filtered)
	}
	if len(filtered.MCPServers) != 0 {
		t.Fatalf("hooks+skills filter should drop MCP servers: %#v", filtered.MCPServers)
	}
	if len(filtered.Configs) != 1 || filtered.Configs[0].ConfigKind != endpointinventory.KindHookConfig {
		t.Fatalf("hooks filter kept wrong configs: %#v", filtered.Configs)
	}
}

func TestEndpointInventoryHooksJSONIncludesDefaultHookStatuses(t *testing.T) {
	old := endpointOpts
	t.Cleanup(func() { endpointOpts = old })
	testenv.SetHome(t, t.TempDir())
	endpointOpts.userMode = true
	endpointOpts.logPath = filepath.Join(t.TempDir(), "runtime.jsonl")
	endpointOpts.jsonOutput = true
	endpointOpts.inventoryHooks = true
	endpointOpts.hookHarnesses = ""

	output, err := captureStdout(t, func() error {
		return runEndpointInventory(endpointInventoryCmd, nil)
	})
	if err != nil {
		t.Fatalf("runEndpointInventory returned error: %v", err)
	}
	var result inventoryResult
	if err := json.Unmarshal([]byte(output), &result); err != nil {
		t.Fatalf("inventory JSON did not decode: %v output=%s", err, output)
	}
	if len(result.Hooks) == 0 {
		t.Fatalf("hooks inventory was empty: %#v", result)
	}
	if hook, ok := result.Hooks["cursor"]; !ok || hook.Target != "cursor" {
		t.Fatalf("hooks inventory missing cursor status: %#v", result.Hooks)
	}
}

func TestRepairInstalledEndpointHooksUsesExplicitHarnesses(t *testing.T) {
	oldOpts := endpointOpts
	oldConsoleUser := activeConsoleUser
	oldRunAsUser := runHookRepairAsUser
	t.Cleanup(func() {
		endpointOpts = oldOpts
		activeConsoleUser = oldConsoleUser
		runHookRepairAsUser = oldRunAsUser
	})

	home := t.TempDir()
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	activeConsoleUser = func() (consoleUserInfo, bool, error) {
		return consoleUserInfo{Username: "shad", HomeDir: home}, true, nil
	}
	var gotUser consoleUserInfo
	var gotArgs []string
	runHookRepairAsUser = func(info consoleUserInfo, args ...string) error {
		gotUser = info
		gotArgs = append([]string(nil), args...)
		return nil
	}
	endpointOpts.logPath = logPath
	endpointOpts.repairHookHarnesses = "claude,codex,cursor"
	endpointOpts.hookLevel = "user"

	result, err := repairInstalledEndpointHooks()
	if err != nil {
		t.Fatalf("repairInstalledEndpointHooks returned error: %v", err)
	}
	if result.User != "shad" || result.HomeDir != home {
		t.Fatalf("result user/home = %#v", result)
	}
	wantArgs := []string{"endpoint", "hooks", "install", "--harness", "claude,codex,cursor", "--level", "user", "--log-path", logPath}
	if strings.Join(gotArgs, "\x00") != strings.Join(wantArgs, "\x00") {
		t.Fatalf("repair args = %#v, want %#v", gotArgs, wantArgs)
	}
	if gotUser.Username != "shad" || gotUser.HomeDir != home {
		t.Fatalf("run user = %#v, want shad/%s", gotUser, home)
	}
}

func TestRepairInstalledEndpointHooksDetectsAlreadyInstalledBeaconHooks(t *testing.T) {
	oldOpts := endpointOpts
	oldConsoleUser := activeConsoleUser
	oldRunAsUser := runHookRepairAsUser
	t.Cleanup(func() {
		endpointOpts = oldOpts
		activeConsoleUser = oldConsoleUser
		runHookRepairAsUser = oldRunAsUser
	})

	home := t.TempDir()
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	writeTestFile(t, filepath.Join(home, ".claude", "settings.json"), `{"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"echo keep"},{"type":"command","command":"BEACON_ENDPOINT_MODE=1 old-beacon-hooks --platform claude session-start"}]}]}}`)
	writeTestFile(t, filepath.Join(home, ".codex", "hooks.json"), `{"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"echo keep"}]}]}}`)
	writeTestFile(t, filepath.Join(home, ".factory", "settings.json"), `{"hooks":{"PostToolUse":[{"hooks":[{"type":"command","command":"BEACON_ENDPOINT_MODE=1 beacon-hooks --platform factory post-tool"}]}]}}`)
	writeTestFile(t, filepath.Join(home, ".gemini", "config", "hooks.json"), `{"beacon-endpoint":{"Stop":[{"hooks":[{"type":"command","command":"BEACON_ENDPOINT_MODE=1 beacon-hooks --platform antigravity stop"}]}]}}`)
	activeConsoleUser = func() (consoleUserInfo, bool, error) {
		return consoleUserInfo{Username: "shad", HomeDir: home}, true, nil
	}
	var gotArgs []string
	runHookRepairAsUser = func(info consoleUserInfo, args ...string) error {
		gotArgs = append([]string(nil), args...)
		return nil
	}
	endpointOpts.logPath = logPath
	endpointOpts.repairHookHarnesses = ""
	endpointOpts.hookLevel = "user"

	result, err := repairInstalledEndpointHooks()
	if err != nil {
		t.Fatalf("repairInstalledEndpointHooks returned error: %v", err)
	}
	if strings.Join(result.Targets, ",") != "claude,factory,antigravity" {
		t.Fatalf("targets = %#v, want claude,factory,antigravity", result.Targets)
	}
	wantArgs := []string{"endpoint", "hooks", "install", "--harness", "claude,factory,antigravity", "--level", "user", "--log-path", logPath}
	if strings.Join(gotArgs, "\x00") != strings.Join(wantArgs, "\x00") {
		t.Fatalf("repair args = %#v, want %#v", gotArgs, wantArgs)
	}
	data, err := os.ReadFile(filepath.Join(home, ".claude", "settings.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "echo keep") {
		t.Fatalf("detection should not modify hook file or drop non-Beacon hook: %s", string(data))
	}
}

func TestRunEndpointInventoryWriteEventHonorsConfigContentOptIn(t *testing.T) {
	old := endpointOpts
	t.Cleanup(func() { endpointOpts = old })
	home := t.TempDir()
	testenv.SetHome(t, home)
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	writeTestFile(t, filepath.Join(home, ".cursor", "mcp.json"), `{"mcpServers":{"one":{"command":"npx","env":{"API_TOKEN":"secret"}}}}`)
	include := true
	cfg := endpointconfig.Default(true, logPath)
	cfg.Inventory = &endpointconfig.Inventory{
		Runtimes:        []string{"cursor"},
		IncludeContents: &include,
		MaxContentBytes: 4096,
	}
	if _, err := endpointconfig.Save(cfg); err != nil {
		t.Fatal(err)
	}
	endpointOpts.userMode = true
	endpointOpts.logPath = logPath
	endpointOpts.jsonOutput = true
	endpointOpts.writeInventoryEvent = true
	endpointOpts.inventoryContents = false

	output, err := captureStdout(t, func() error {
		return runEndpointInventory(endpointInventoryCmd, nil)
	})
	if err != nil {
		t.Fatalf("runEndpointInventory returned error: %v", err)
	}
	var result inventoryResult
	if err := json.Unmarshal([]byte(output), &result); err != nil {
		t.Fatalf("inventory JSON did not decode: %v output=%s", err, output)
	}
	foundContent := false
	for _, config := range result.Configs {
		if config.Runtime == "cursor" && config.Exists && config.Content != nil {
			foundContent = true
			break
		}
	}
	if !foundContent {
		t.Fatalf("manual inventory JSON did not include opted-in content: %#v", result.Configs)
	}
	data, err := os.ReadFile(endpointinventory.LogPath(logPath, true))
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if !strings.Contains(text, `"content"`) || !strings.Contains(text, "mcpServers") {
		t.Fatalf("manual inventory snapshot log did not include opted-in content: %s", text)
	}
	if strings.Contains(text, "secret") {
		t.Fatalf("manual inventory snapshot log leaked secret content: %s", text)
	}
}

// inventorySnapshot runs `beacon endpoint inventory --json` with event writing and content capture
// on, and returns the JSON it printed and the inventory.snapshot line it wrote.
func inventorySnapshot(t *testing.T, runtimes []string, maxContentBytes int) (inventoryResult, string) {
	t.Helper()
	old := endpointOpts
	t.Cleanup(func() { endpointOpts = old })
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	include := true
	cfg := endpointconfig.Default(true, logPath)
	cfg.Inventory = &endpointconfig.Inventory{Runtimes: runtimes, IncludeContents: &include, MaxContentBytes: maxContentBytes}
	if _, err := endpointconfig.Save(cfg); err != nil {
		t.Fatal(err)
	}
	endpointOpts.userMode = true
	endpointOpts.logPath = logPath
	endpointOpts.jsonOutput = true
	endpointOpts.writeInventoryEvent = true
	endpointOpts.inventoryContents = false
	output, err := captureStdout(t, func() error { return runEndpointInventory(endpointInventoryCmd, nil) })
	if err != nil {
		t.Fatalf("runEndpointInventory returned error: %v", err)
	}
	var result inventoryResult
	if err := json.Unmarshal([]byte(output), &result); err != nil {
		t.Fatalf("inventory JSON did not decode: %v output=%s", err, output)
	}
	data, err := os.ReadFile(endpointinventory.LogPath(logPath, true))
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.Contains(line, `"inventory.snapshot"`) {
			return result, line
		}
	}
	t.Fatalf("no inventory.snapshot in %s", data)
	return result, ""
}

// The snapshot keeps opted-in content to max_content_bytes rather than the raw-field limit the event
// writer applies to other raw strings, and keeps env_keys, a list of variable names, as names. A
// definition's values held under keys named for a credential are redacted even when nothing about
// the value itself looks like one.
func TestInventorySnapshotKeepsContentToItsLimit(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	description := strings.Repeat("a long server description ", 200)
	writeTestFile(t, filepath.Join(home, ".cursor", "mcp.json"), `{"mcpServers":{"one":{"command":"npx","description":"`+description+
		`","env":{"NODE_ENV":"production","API_KEY":"hunter2"},"headers":{"Authorization":"plain"}}}}`)
	_, snapshot := inventorySnapshot(t, []string{"cursor"}, 16384)
	for _, secret := range []string{"hunter2", `plain"`, `plain\"`} {
		if strings.Contains(snapshot, secret) {
			t.Fatalf("snapshot leaked %s: %s", secret, snapshot)
		}
	}
	for _, want := range []string{`"API_KEY":"[REDACTED]"`, `"Authorization":"[REDACTED]"`} {
		if !strings.Contains(snapshot, want) {
			t.Fatalf("snapshot definition missing %s: %.400s", want, snapshot)
		}
	}
	if !strings.Contains(snapshot, description) {
		t.Fatalf("snapshot cut the captured content short of max_content_bytes: %.400s", snapshot)
	}
	if !strings.Contains(snapshot, `"env_keys":["NODE_ENV"]`) {
		t.Fatalf("snapshot did not keep env_keys as names: %.400s", snapshot)
	}
}

// A small max_content_bytes limits captured contents only: paths, server names and hashes in the
// snapshot stay whole.
func TestInventorySnapshotKeepsMetadataWholeUnderASmallContentLimit(t *testing.T) {
	home := filepath.Join(t.TempDir(), strings.Repeat("deep-directory-name-", 4))
	testenv.SetHome(t, home)
	name := strings.Repeat("server-with-a-long-name-", 4)
	writeTestFile(t, filepath.Join(home, ".cursor", "mcp.json"), `{"mcpServers":{"`+name+`":{"command":"npx"}}}`)
	result, snapshot := inventorySnapshot(t, []string{"cursor"}, 64)
	var kept []string
	for _, config := range result.Configs {
		if config.Exists {
			kept = append(kept, config.Path, config.PathHash)
		}
	}
	for _, server := range result.MCPServers {
		kept = append(kept, server.ServerName, server.ServerNameHash, server.DefinitionHash)
	}
	long := 0
	for _, value := range kept {
		if len(value) <= 64 {
			continue
		}
		long++
		quoted, _ := json.Marshal(value)
		if !strings.Contains(snapshot, string(quoted)) {
			t.Errorf("snapshot cut %s: %.600s", quoted, snapshot)
		}
	}
	if long == 0 {
		t.Fatalf("no path, name or hash over 64 bytes to check: %q", kept)
	}
}

// max_content_bytes set to the largest int, as a configuration may for "unlimited", keeps captured
// contents whole and redacted rather than panicking where the redaction window is worked out.
func TestInventorySnapshotTakesAnUnlimitedContentLimit(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	description := strings.Repeat("a long server description ", 400)
	writeTestFile(t, filepath.Join(home, ".cursor", "mcp.json"), `{"mcpServers":{"one":{"command":"npx","description":"`+description+
		`","args":["--token","ghp_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"],"env":{"API_KEY":"hunter2"}}}}`)
	_, snapshot := inventorySnapshot(t, []string{"cursor"}, math.MaxInt)
	for _, secret := range []string{"hunter2", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"} {
		if strings.Contains(snapshot, secret) {
			t.Fatalf("snapshot leaked %s: %.400s", secret, snapshot)
		}
	}
	if strings.Count(snapshot, description) < 2 {
		t.Fatalf("snapshot did not keep the content and the definition whole: %.400s", snapshot)
	}
}

// One MCP server whose definition JSON cannot represent (a TOML nan) leaves the other servers, and
// the rest of its own definition, in the scheduled snapshot; only the value itself is null.
func TestInventorySnapshotKeepsServersBesideAnUnrepresentableValue(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	t.Setenv("CODEX_HOME", filepath.Join(home, ".codex"))
	writeTestFile(t, filepath.Join(home, ".codex", "config.toml"), "[mcp_servers.first]\ncommand = \"npx\"\n\n"+
		"[mcp_servers.broken]\ncommand = \"uvx\"\nstartup_timeout_sec = nan\n\n[mcp_servers.last]\ncommand = \"node\"\n")
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	cfg := endpointconfig.Default(true, logPath)
	settings := endpointconfig.InventoryConfig(cfg)
	settings.Runtimes = []string{"codex_cli"}
	settings.IncludeContents = true
	result, err := writeInventoryHeartbeat(cfg, settings, false, inventoryTriggerScheduled, heartbeatScope{})
	if err != nil || !result.SnapshotWritten {
		t.Fatalf("heartbeat = %#v, %v; want a snapshot written", result, err)
	}
	data, err := os.ReadFile(endpointinventory.LogPath(logPath, true))
	if err != nil {
		t.Fatal(err)
	}
	var snapshot string
	for _, line := range strings.Split(string(data), "\n") {
		if strings.Contains(line, `"inventory.snapshot"`) {
			snapshot = line
		}
	}
	for _, want := range []string{`"server_name":"first"`, `"server_name":"broken"`, `"server_name":"last"`, `"command":"uvx"`, `"startup_timeout_sec":null`} {
		if !strings.Contains(snapshot, want) {
			t.Errorf("snapshot missing %s: %.3000s", want, snapshot)
		}
	}
}

func TestConfigAutoUpdateModeDoesNotFallBackOnSystemLoadError(t *testing.T) {
	systemErr := fmt.Errorf("invalid system config")
	got := configAutoUpdateModeFrom(
		func() (string, error) { return "", systemErr },
		func() (string, error) { return "check-only", nil },
	)
	if got != "" {
		t.Fatalf("mode = %q, want empty when system config load fails", got)
	}
}

func TestAutoUpdateModeIgnoresDestinationValidation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	writeTestFile(t, path, `{
  "user_mode": false,
  "log_path": "/var/log/beacon-agent/runtime.jsonl",
  "collector": {"grpc_port":4317,"http_port":4318},
  "harnesses": ["claude"],
  "destinations": {"splunk_hec": {"endpoint": "https://splunk.example"}},
  "auto_update": {"mode": "check-only"}
}`)
	got, err := autoUpdateModeFromPath(path)
	if err != nil {
		t.Fatalf("autoUpdateModeFromPath: %v", err)
	}
	if got != "check-only" {
		t.Fatalf("mode = %q, want check-only", got)
	}
	if err := setConfigAutoUpdateModeAt(path, "off"); err != nil {
		t.Fatalf("setConfigAutoUpdateModeAt: %v", err)
	}
	if info, err := os.Stat(path); err != nil {
		t.Fatal(err)
	} else if got := info.Mode().Perm(); testenv.HasPOSIXFileModes() && got != 0o600 {
		t.Fatalf("config permissions = %v, want 0600", got)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	if _, ok := raw["destinations"]; !ok {
		t.Fatalf("destinations were not preserved: %s", data)
	}
	mode, err := autoUpdateModeFromPath(path)
	if err != nil {
		t.Fatal(err)
	}
	if mode != "off" {
		t.Fatalf("mode after set = %q, want off", mode)
	}
}

func TestEndpointSystemLogPathUsesSystemPathForPackageInstall(t *testing.T) {
	oldDetect := detectUpdateInstall
	oldLogPath := endpointOpts.logPath
	oldUserMode := endpointOpts.userMode
	oldSystemMode := endpointOpts.systemMode
	t.Cleanup(func() {
		detectUpdateInstall = oldDetect
		endpointOpts.logPath = oldLogPath
		endpointOpts.userMode = oldUserMode
		endpointOpts.systemMode = oldSystemMode
	})
	detectUpdateInstall = func() selfupdate.Install {
		return selfupdate.Install{Kind: selfupdate.InstallSystemPkg, BinaryPath: "/opt/beacon/bin/beacon"}
	}
	endpointOpts.logPath = ""
	endpointOpts.userMode = true
	endpointOpts.systemMode = false

	// The POSIX location is a published contract, so it stays a literal. Windows has no /var/log
	// and keeps the system log beside its machine-wide config under %ProgramData%.
	want := "/var/log/beacon-agent/system.jsonl"
	if runtime.GOOS == "windows" {
		want = filepath.Join(endpointconfig.SystemLogDir(), "system.jsonl")
	}
	if got := endpointSystemLogPath(); got != want {
		t.Fatalf("endpointSystemLogPath = %q, want %q", got, want)
	}
}

func TestRequireSystemPackageForUpdater(t *testing.T) {
	if err := requireSystemPackageForUpdater(selfupdate.Install{Kind: selfupdate.InstallSystemPkg}); err != nil {
		t.Fatalf("system package rejected: %v", err)
	}
	if err := requireSystemPackageForUpdater(selfupdate.Install{Kind: selfupdate.InstallHomebrew}); err == nil {
		t.Fatal("homebrew install should not be allowed to install system updater")
	}
	if err := requireSystemPackageForUpdater(selfupdate.Install{Kind: selfupdate.InstallOther}); err == nil {
		t.Fatal("other install should not be allowed to install system updater")
	}
}

// TestApplyUpdateRequiresElevation asks the same question the code now asks.
//
// It used to check for the literal words "requires root", which is the POSIX spelling. That phrasing
// was wrong on Windows in both directions: os.Geteuid returns -1 there so the guard could never pass,
// and the advice it printed -- rerun with sudo -- names a command the platform does not have. The
// requirement is elevation; what elevation is called is the platform's business.
func TestApplyUpdateRequiresElevation(t *testing.T) {
	if lifecycle.HasSystemPrivileges() {
		t.Skip("an elevated process can apply updates")
	}
	oldAllow := endpointUpdateOpts.allowInsecure
	t.Cleanup(func() { endpointUpdateOpts.allowInsecure = oldAllow })
	endpointUpdateOpts.allowInsecure = false
	err := applyUpdate(context.Background(), "0.0.1")
	if err == nil {
		t.Fatal("applyUpdate succeeded without elevation")
	}
	if !strings.Contains(err.Error(), "elevated privileges") {
		t.Fatalf("applyUpdate error = %v, want it to name the elevation requirement", err)
	}
	// The advice has to be runnable on the platform that printed it.
	if !strings.Contains(err.Error(), lifecycle.SystemPrivilegeHint()) {
		t.Fatalf("applyUpdate error = %v, want it to carry this platform's hint (%q)",
			err, lifecycle.SystemPrivilegeHint())
	}
}

func TestApplyUpdateInsecureRequiresInstallPrefix(t *testing.T) {
	oldAllow := endpointUpdateOpts.allowInsecure
	oldPrefix := endpointUpdateOpts.installPrefix
	t.Cleanup(func() {
		endpointUpdateOpts.allowInsecure = oldAllow
		endpointUpdateOpts.installPrefix = oldPrefix
	})
	endpointUpdateOpts.allowInsecure = true
	endpointUpdateOpts.installPrefix = ""
	if err := applyUpdate(context.Background(), "0.0.1"); err == nil || !strings.Contains(err.Error(), "requires --install-prefix") {
		t.Fatalf("applyUpdate error = %v, want install-prefix requirement", err)
	}
}

func TestEndpointUpdateCheckWinsOverApply(t *testing.T) {
	oldCheck := endpointUpdateOpts.check
	oldApply := endpointUpdateOpts.apply
	t.Cleanup(func() {
		endpointUpdateOpts.check = oldCheck
		endpointUpdateOpts.apply = oldApply
	})
	endpointUpdateOpts.check = true
	endpointUpdateOpts.apply = true
	// Homebrew would be rejected by --apply, so a nil return here can only come from --check.
	res := selfupdate.CheckResult{
		ManifestResult: updatecheck.ManifestResult{UpdateAvailable: true},
		Install:        selfupdate.Install{Kind: selfupdate.InstallHomebrew},
		HasArtifact:    true,
	}
	if err := maybeReturnAfterUpdateReport(res); err != nil {
		t.Fatalf("maybeReturnAfterUpdateReport = %v, want nil check-only return", err)
	}
}

func TestEndpointUpdateApplyRejectsHomebrew(t *testing.T) {
	oldCheck := endpointUpdateOpts.check
	oldApply := endpointUpdateOpts.apply
	oldInsecure := endpointUpdateOpts.allowInsecure
	t.Cleanup(func() {
		endpointUpdateOpts.check = oldCheck
		endpointUpdateOpts.apply = oldApply
		endpointUpdateOpts.allowInsecure = oldInsecure
	})
	endpointUpdateOpts.check = false
	endpointUpdateOpts.apply = true
	endpointUpdateOpts.allowInsecure = false
	res := selfupdate.CheckResult{
		ManifestResult: updatecheck.ManifestResult{UpdateAvailable: true},
		Install:        selfupdate.Install{Kind: selfupdate.InstallHomebrew},
		HasArtifact:    true,
	}
	if err := maybeReturnAfterUpdateReport(res); err == nil || !strings.Contains(err.Error(), "Homebrew") {
		t.Fatalf("maybeReturnAfterUpdateReport = %v, want Homebrew apply rejection", err)
	}
}

func TestEndpointUpdateOtherInstallSaysHowToUpdate(t *testing.T) {
	oldCheck := endpointUpdateOpts.check
	oldApply := endpointUpdateOpts.apply
	oldInsecure := endpointUpdateOpts.allowInsecure
	t.Cleanup(func() {
		endpointUpdateOpts.check = oldCheck
		endpointUpdateOpts.apply = oldApply
		endpointUpdateOpts.allowInsecure = oldInsecure
	})
	endpointUpdateOpts.check = false
	endpointUpdateOpts.allowInsecure = false
	res := selfupdate.CheckResult{
		ManifestResult: updatecheck.ManifestResult{UpdateAvailable: true},
		Install:        selfupdate.Install{Kind: selfupdate.InstallOther},
	}
	for _, apply := range []bool{false, true} {
		endpointUpdateOpts.apply = apply
		got, err := captureStdout(t, func() error { return maybeReturnAfterUpdateReport(res) })
		if apply != (err != nil) {
			t.Fatalf("apply=%v: maybeReturnAfterUpdateReport = %v", apply, err)
		}
		if !strings.Contains(got, "Download: "+beaconReleasesURL) {
			t.Fatalf("apply=%v: output = %q, want the release download", apply, got)
		}
	}
}

func TestRedactConfigScrubsDestinationTokens(t *testing.T) {
	cfg := endpointconfig.Default(true, "/tmp/runtime.jsonl")
	cfg.Destinations = &endpointconfig.Destinations{
		SplunkHEC: &endpointconfig.SplunkHEC{Endpoint: "https://splunk.example/services/collector", Token: "secret-token"},
		FalconHEC: &endpointconfig.FalconHEC{Endpoint: "https://cloud.us.humio.com/api/v1/ingest/hec", Token: "secret-token"},
	}
	redacted := redactConfig(cfg)
	if redacted.Destinations.SplunkHEC.Token != "[REDACTED]" {
		t.Fatalf("Splunk token was not redacted: %#v", redacted.Destinations.SplunkHEC)
	}
	if redacted.Destinations.FalconHEC.Token != "[REDACTED]" {
		t.Fatalf("Falcon token was not redacted: %#v", redacted.Destinations.FalconHEC)
	}
	if cfg.Destinations.SplunkHEC.Token != "secret-token" || cfg.Destinations.FalconHEC.Token != "secret-token" {
		t.Fatal("redactConfig mutated input config")
	}
}

func TestAggregateCheckStatus(t *testing.T) {
	if got := aggregateCheckStatus([]diagnostics.Check{{Status: "ok"}}); got != "ok" {
		t.Fatalf("ok aggregate = %q", got)
	}
	if got := aggregateCheckStatus([]diagnostics.Check{{Status: "ok"}, {Status: "warn"}}); got != "warn" {
		t.Fatalf("warn aggregate = %q", got)
	}
	if got := aggregateCheckStatus([]diagnostics.Check{{Status: "warn"}, {Status: "fail"}}); got != "fail" {
		t.Fatalf("fail aggregate = %q", got)
	}
}

func TestConfigValidationCheckReportsInvalidConfig(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	path := endpointconfig.ConfigPath(true)
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatalf("mkdir config dir: %v", err)
	}
	if err := os.WriteFile(path, []byte("{not-json"), 0644); err != nil {
		t.Fatalf("write config: %v", err)
	}

	check := configValidationCheck(true)
	if check.Status != diagnostics.StatusFail {
		t.Fatalf("config validation status = %#v, want fail", check)
	}
	if !strings.Contains(check.Action, "fix the endpoint config JSON") {
		t.Fatalf("config validation action = %q", check.Action)
	}
}

func TestActionableChecksUsesRequestedRuntimeLogMode(t *testing.T) {
	checks := actionableChecks([]diagnostics.Check{{
		Name:   "runtime_log_source",
		Status: diagnostics.StatusWarn,
	}}, lifecycle.RuntimeLogSource{
		RequestedUserMode: true,
		EffectiveUserMode: false,
	})
	if len(checks) != 1 {
		t.Fatalf("actionableChecks returned %d checks", len(checks))
	}
	if !strings.Contains(checks[0].Action, "stop the system collector") {
		t.Fatalf("runtime log source action = %q", checks[0].Action)
	}
}

func TestPlanDoctorFixesAllowsRuntimeLogCreationAndSkipsInvalidConfig(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	status := lifecycle.Status{
		LogPath:    logPath,
		RuntimeLog: lifecycle.RuntimeLogSource{EffectiveUserMode: true},
	}
	result := doctorResult{
		Checks: []diagnostics.Check{
			{Name: "config_valid", Target: "/tmp/config.json", Status: diagnostics.StatusFail, Message: "invalid json"},
			{Name: "runtime_log_permissions", Target: logPath, Status: diagnostics.StatusWarn, Evidence: "runtime_log_missing"},
			{Name: "collector_reachability", Status: diagnostics.StatusFail},
		},
	}

	plan := planDoctorFixes(result, status)
	if len(plan.Fixes) != 1 || plan.Fixes[0].Action != "create_runtime_log" {
		t.Fatalf("fix plan = %#v, want runtime log creation only", plan)
	}
	foundSkip := false
	for _, skipped := range plan.Skipped {
		if skipped.Action == "repair_collector_service" {
			foundSkip = true
		}
	}
	if !foundSkip {
		t.Fatalf("fix plan did not skip endpoint repair for invalid config: %#v", plan)
	}
}

func TestPlanDoctorFixesDoesNotTreatMissingEventAsAppliedFix(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	status := lifecycle.Status{
		LogPath:    logPath,
		RuntimeLog: lifecycle.RuntimeLogSource{EffectiveUserMode: true},
	}
	result := doctorResult{
		Checks: []diagnostics.Check{
			{Name: "last_event", Target: logPath, Status: diagnostics.StatusWarn, Evidence: "last_event_missing"},
		},
	}

	plan := planDoctorFixes(result, status)
	if len(plan.Fixes) != 0 {
		t.Fatalf("missing last event should not be applied as a fix: %#v", plan)
	}
	if len(plan.Skipped) != 1 || !strings.Contains(plan.Skipped[0].Message, "test-event") {
		t.Fatalf("missing last event should suggest test-event: %#v", plan)
	}
}

// An external-volume home that Beacon can stage is informational, so --fix must not repair it; one it
// cannot stage is skipped with the manual bootstrap as the message (#639).
func TestPlanDoctorFixesTreatsLaunchAgentsVolumeAsManual(t *testing.T) {
	status := lifecycle.Status{RuntimeLog: lifecycle.RuntimeLogSource{EffectiveUserMode: true}}
	staged := planDoctorFixes(doctorResult{Checks: []diagnostics.Check{
		{Name: "launch_agents_volume", Target: "/Volumes/Ext/Library/LaunchAgents", Status: diagnostics.StatusWarn,
			Evidence: "launch_agents_external_volume_staged", Action: "beacon endpoint repair --user"},
	}}, status)
	if len(staged.Fixes) != 0 || len(staged.Skipped) != 0 {
		t.Fatalf("a staged external-volume home needs no fix: %#v", staged)
	}
	unstaged := planDoctorFixes(doctorResult{Checks: []diagnostics.Check{
		{Name: "launch_agents_volume", Target: "/Volumes/Ext/Library/LaunchAgents", Status: diagnostics.StatusFail,
			Evidence: "launch_agents_external_volume_unstaged", Action: "install with --no-start, then launchctl bootstrap"},
	}}, status)
	if len(unstaged.Fixes) != 0 || len(unstaged.Skipped) != 1 || unstaged.Skipped[0].Action != "manual_fix" ||
		!strings.Contains(unstaged.Skipped[0].Message, "--no-start") {
		t.Fatalf("an unstaged external-volume home should be a manual skip: %#v", unstaged)
	}
}

// doctor --fix writes a plan the writers cannot use again, as install and repair do, and the check
// it was planned from then passes; a rule file that does not load is the operator's to fix.
func TestDoctorFixWritesTheExcerptPlan(t *testing.T) {
	testenv.SetHome(t, t.TempDir())
	store := detect.StoreDir(true)
	if err := os.MkdirAll(store, 0o700); err != nil {
		t.Fatal(err)
	}
	plan := textscan.PlanPath(store)
	if err := os.WriteFile(plan, []byte(`{"version": 99}`), 0o644); err != nil {
		t.Fatal(err)
	}
	status := lifecycle.Status{RuntimeLog: lifecycle.RuntimeLogSource{EffectiveUserMode: true}}
	fixes := planDoctorFixes(doctorResult{Checks: []diagnostics.Check{
		{Name: "excerpt_plan", Target: plan, Status: diagnostics.StatusWarn, Evidence: "excerpt_plan_unusable"},
		{Name: "rules_store", Target: store, Status: diagnostics.StatusWarn, Evidence: "rules_store_rules_set_aside", Action: "fix or remove them"},
	}}, status)
	if len(fixes.Fixes) != 1 || fixes.Fixes[0].Action != "write_excerpt_plan" || len(fixes.Skipped) != 1 || fixes.Skipped[0].Action != "manual_fix" {
		t.Fatalf("planned %#v", fixes)
	}
	if err := applyDoctorFixes(fixes, status); err != nil {
		t.Fatal(err)
	}
	if _, err := textscan.ReadPlanFile(plan); err != nil {
		t.Fatalf("the plan doctor --fix wrote: %v", err)
	}
}

// A collector config that leaves out the plan the collector takes is repaired; one for a collector
// that does not take a plan is not, since repair would write it the same way: replacing the
// collector is the operator's.
func TestDoctorFixRepairsOnlyACollectorConfigRepairChanges(t *testing.T) {
	testenv.SetHome(t, t.TempDir())
	plan := textscan.PlanPath(detect.StoreDir(true))
	status := lifecycle.Status{RuntimeLog: lifecycle.RuntimeLogSource{EffectiveUserMode: true}}
	stale := planDoctorFixes(doctorResult{Checks: []diagnostics.Check{
		{Name: "excerpt_plan", Target: plan, Status: diagnostics.StatusWarn, Evidence: "excerpt_plan_not_in_collector_config", Action: "beacon endpoint repair --user"},
	}}, status)
	if len(stale.Fixes)+len(stale.Skipped) != 1 || !slices.ContainsFunc(append(stale.Fixes, stale.Skipped...), func(a plannedAction) bool { return a.Action == "repair_collector_service" }) {
		t.Fatalf("a stale collector config: %#v", stale)
	}
	old := planDoctorFixes(doctorResult{Checks: []diagnostics.Check{
		{Name: "excerpt_plan", Target: plan, Status: diagnostics.StatusWarn, Evidence: "excerpt_plan_collector_predates_excerpts", Action: "replace the collector with the beacon-otelcol shipped with this Beacon"},
	}}, status)
	if len(old.Fixes) != 0 || len(old.Skipped) != 1 || old.Skipped[0].Action != "manual_fix" || !strings.Contains(old.Skipped[0].Message, "replace the collector") {
		t.Fatalf("a collector that predates excerpts: %#v", old)
	}
}

func TestApplyDoctorFixesContinuesAfterCollectorRepairFailure(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	logPath := filepath.Join(t.TempDir(), "logs", "runtime.jsonl")
	status := lifecycle.Status{
		LogPath:    logPath,
		RuntimeLog: lifecycle.RuntimeLogSource{EffectiveUserMode: true},
	}
	plan := doctorFixPlan{
		Fixes: []plannedAction{
			{Action: "repair_collector_service", Target: filepath.Join(home, "missing-config.json")},
			{Action: "create_runtime_log", Target: logPath},
		},
	}

	err := applyDoctorFixes(plan, status)
	if err == nil {
		t.Fatal("applyDoctorFixes returned nil, want collector repair error")
	}
	if !strings.Contains(err.Error(), "repair_collector_service") {
		t.Fatalf("applyDoctorFixes error = %q, want repair action context", err)
	}
	if _, statErr := os.Stat(logPath); statErr != nil {
		t.Fatalf("runtime log was not created after collector repair failure: %v", statErr)
	}
}

func TestEndpointIntegrationsValidateAllReturnsErrorForBrokenJSON(t *testing.T) {
	oldAllTargets := endpointOpts.allTargets
	oldJSONOutput := endpointOpts.jsonOutput
	oldLogPath := endpointOpts.logPath
	endpointOpts.allTargets = true
	endpointOpts.jsonOutput = true
	endpointOpts.logPath = filepath.Join(t.TempDir(), "missing.jsonl")
	t.Cleanup(func() {
		endpointOpts.allTargets = oldAllTargets
		endpointOpts.jsonOutput = oldJSONOutput
		endpointOpts.logPath = oldLogPath
	})

	output, err := captureStdout(t, func() error {
		return runEndpointIntegrationsValidate(endpointIntegrationsValidateCmd, nil)
	})
	if err == nil {
		t.Fatal("runEndpointIntegrationsValidate returned nil for broken integrations")
	}
	var results map[string]validationStage
	if err := json.Unmarshal([]byte(output), &results); err != nil {
		t.Fatalf("json output did not decode: %v output=%s", err, output)
	}
	for _, target := range []string{"claude-cowork", "openclaw"} {
		if got := results[target].Status; got != "broken" {
			t.Fatalf("%s status = %q, want broken", target, got)
		}
	}
}

func TestSyntheticEventDestinations(t *testing.T) {
	event := syntheticEvent("pipeline")
	data, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	if event.Destination.Type != "pipeline" || event.Destination.Mode != "local_jsonl" {
		t.Fatalf("pipeline destination = %#v json=%s", event.Destination, data)
	}

	rapid7Event := syntheticEvent("rapid7")
	if rapid7Event.Destination.Type != "rapid7" || rapid7Event.Destination.Mode != "custom_logs_webhook_ndjson" {
		t.Fatalf("rapid7 destination = %#v", rapid7Event.Destination)
	}
	if rapid7Event.Message != "Beacon endpoint Rapid7 validation event" {
		t.Fatalf("rapid7 message = %q", rapid7Event.Message)
	}

	s3Event := syntheticEvent("s3")
	if s3Event.Destination.Type != "s3" || s3Event.Destination.Mode != "aws_s3_jsonl" {
		t.Fatalf("s3 destination = %#v", s3Event.Destination)
	}
	if s3Event.Message != "Beacon endpoint S3 validation event" {
		t.Fatalf("s3 message = %q", s3Event.Message)
	}

	cloudwatchEvent := syntheticEvent("cloudwatch")
	if cloudwatchEvent.Destination.Type != "cloudwatch" || cloudwatchEvent.Destination.Mode != "aws_cloudwatch_logs" {
		t.Fatalf("cloudwatch destination = %#v", cloudwatchEvent.Destination)
	}
	if cloudwatchEvent.Message != "Beacon endpoint AWS CloudWatch Logs validation event" {
		t.Fatalf("cloudwatch message = %q", cloudwatchEvent.Message)
	}

	gcsEvent := syntheticEvent("gcs")
	if gcsEvent.Destination.Type != "gcs" || gcsEvent.Destination.Mode != "google_cloud_storage_jsonl" {
		t.Fatalf("gcs destination = %#v", gcsEvent.Destination)
	}
	if gcsEvent.Message != "Beacon endpoint GCS validation event" {
		t.Fatalf("gcs message = %q", gcsEvent.Message)
	}

	asymptoteEvent := syntheticEvent("asymptote")
	if asymptoteEvent.Destination.Type != "asymptote" || asymptoteEvent.Destination.Mode != "asymptote_managed_http" {
		t.Fatalf("asymptote destination = %#v", asymptoteEvent.Destination)
	}
	if asymptoteEvent.Message != "Beacon endpoint Asymptote validation event" {
		t.Fatalf("asymptote message = %q", asymptoteEvent.Message)
	}
}

func captureStdout(t *testing.T, fn func() error) (string, error) {
	t.Helper()
	oldStdout := os.Stdout
	readEnd, writeEnd, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	// Drain the pipe while fn runs rather than after it returns. A pipe holds only a fixed buffer,
	// and a writer that fills it blocks until someone reads: reading afterwards deadlocks as soon as
	// fn prints more than that. Linux buffers 64 KiB, so the inventory JSON fits and the bug hid;
	// Windows buffers far less, and `endpoint inventory --json` hung in its Encode for the full test
	// timeout.
	type readResult struct {
		data []byte
		err  error
	}
	drained := make(chan readResult, 1)
	go func() {
		data, err := io.ReadAll(readEnd)
		drained <- readResult{data, err}
	}()
	os.Stdout = writeEnd
	runErr := fn()
	os.Stdout = oldStdout
	if err := writeEnd.Close(); err != nil {
		t.Fatal(err)
	}
	result := <-drained
	output, err := result.data, result.err
	if err != nil {
		t.Fatal(err)
	}
	if err := readEnd.Close(); err != nil {
		t.Fatal(err)
	}
	return string(output), runErr
}

// captureStdout must not depend on the output fitting in a pipe buffer. It used to read only after
// fn returned, which deadlocked `endpoint inventory --json` on Windows for the full test timeout;
// a megabyte is past the buffer on every platform, so this pins the fix on Linux and macOS too.
func TestCaptureStdoutDrainsOutputLargerThanAPipeBuffer(t *testing.T) {
	payload := strings.Repeat("x", 1<<20)
	realStdout := os.Stdout
	done := make(chan string, 1)
	go func() {
		out, _ := captureStdout(t, func() error {
			_, err := os.Stdout.WriteString(payload)
			return err
		})
		done <- out
	}()
	select {
	case out := <-done:
		if len(out) != len(payload) {
			t.Fatalf("captured %d bytes, want %d", len(out), len(payload))
		}
	case <-time.After(30 * time.Second):
		// Put stdout back first: the testing package reports through it, and a deadlocked
		// capture has left it pointing at the full pipe, so the failure would hang too.
		os.Stdout = realStdout
		t.Fatal("captureStdout deadlocked: fn filled the pipe and nothing was reading it")
	}
}

// A shared Mac alternates console users. Switching between them is not a change in anyone's
// inventory, so the second visit to each home must write a heartbeat and no snapshot.
func TestScheduledHeartbeatKeepsOneDigestPerConsoleUser(t *testing.T) {
	alice, bob := t.TempDir(), t.TempDir()
	writeTestFile(t, filepath.Join(alice, ".cursor", "mcp.json"), `{"mcpServers":{"alice-one":{"command":"npx"}}}`)
	writeTestFile(t, filepath.Join(bob, ".cursor", "mcp.json"), `{"mcpServers":{"bob-one":{"command":"npx"},"bob-two":{"command":"uvx"}}}`)
	testenv.SetHome(t, t.TempDir())
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	cfg := endpointconfig.Default(false, logPath)
	settings := endpointconfig.InventoryConfig(cfg)

	run := func(home string) inventoryHeartbeatWriteResult {
		t.Helper()
		r, err := writeInventoryHeartbeat(cfg, settings, false, inventoryTriggerScheduled, heartbeatScope{HomeDir: home})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if r := run(alice); !r.SnapshotWritten {
		t.Fatalf("first visit to alice must snapshot: %+v", r)
	}
	if r := run(bob); !r.SnapshotWritten {
		t.Fatalf("first visit to bob must snapshot: %+v", r)
	}
	if r := run(alice); r.SnapshotWritten || !r.Written {
		t.Fatalf("returning to alice with nothing changed must be heartbeat only: %+v", r)
	}
	if r := run(bob); r.SnapshotWritten {
		t.Fatalf("returning to bob with nothing changed must be heartbeat only: %+v", r)
	}
	writeTestFile(t, filepath.Join(alice, ".cursor", "mcp.json"), `{"mcpServers":{"alice-one":{"command":"npx"},"alice-two":{"command":"uvx"}}}`)
	if r := run(alice); !r.SnapshotWritten {
		t.Fatalf("a real change for alice must snapshot: %+v", r)
	}
	state, err := endpointinventory.ReadState(endpointinventory.StatePathForLog(logPath, false))
	if err != nil {
		t.Fatal(err)
	}
	if len(state.LastSnapshotDigests) != 2 {
		t.Fatalf("state should remember one digest per home: %+v", state)
	}
}

func TestSystemHeartbeatScopeIgnoresServiceAccountsAtTheConsole(t *testing.T) {
	oldResolver := activeConsoleUser
	t.Cleanup(func() { activeConsoleUser = oldResolver })
	for _, tc := range []struct {
		name string
		info consoleUserInfo
		want bool // NoConsoleUser
	}{
		{"setup assistant", consoleUserInfo{Username: "_mbsetupuser", HomeDir: "/var/empty"}, true},
		{"root", consoleUserInfo{Username: "root", HomeDir: "/var/root"}, true},
		{"loginwindow", consoleUserInfo{Username: "loginwindow", HomeDir: "/"}, true},
		{"empty home", consoleUserInfo{Username: "someone", HomeDir: ""}, true},
		{"real user", consoleUserInfo{Username: "zac", HomeDir: t.TempDir()}, false},
	} {
		info := tc.info
		activeConsoleUser = func() (consoleUserInfo, bool, error) { return info, true, nil }
		if got := systemHeartbeatScope().NoConsoleUser; got != tc.want {
			t.Errorf("%s: NoConsoleUser = %t, want %t", tc.name, got, tc.want)
		}
	}
}

// A hook that cannot be written must not turn a complete install into an error: the
// collector, config, service, and OTLP settings are already in place, and the retry is one
// command. Every other target is still attempted.
func TestEndpointInstallHookFailureIsAWarningAndOtherHooksStillInstall(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	old := endpointOpts
	t.Cleanup(func() { endpointOpts = old })
	endpointOpts.userMode = true
	endpointOpts.logPath = filepath.Join(home, "runtime.jsonl")
	endpointOpts.hookLevel = ""

	// A settings file whose hooks key is not an object cannot be merged into.
	claudeDir := filepath.Join(home, ".claude")
	if err := os.MkdirAll(claudeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(claudeDir, "settings.json"), []byte(`{"hooks": "not-an-object"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	var report, out bytes.Buffer
	installHookTargetsFromEndpointInstall(&report, &out, []string{"claude", "codex"})
	if !strings.Contains(report.String(), "Codex CLI hooks installed:") || strings.Contains(report.String(), "Warning:") {
		t.Fatalf("report = %q, want the Codex hooks written and no warnings", report.String())
	}

	if !strings.Contains(out.String(), "Warning: claude hooks were not installed") {
		t.Fatalf("expected a claude warning, got:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "Retry with: beacon endpoint hooks install --harness claude") {
		t.Fatalf("expected a retry command naming only the failed target, got:\n%s", out.String())
	}
	if _, err := os.Stat(filepath.Join(home, ".codex", "hooks.json")); err != nil {
		t.Fatalf("codex hooks must still be installed after the claude failure: %v", err)
	}
	if data, _ := os.ReadFile(filepath.Join(claudeDir, "settings.json")); string(data) != `{"hooks": "not-an-object"}` {
		t.Fatalf("a settings file the merge cannot read must be left untouched, got %s", data)
	}
}

// stubConsoleUsers makes users the people a system install resolves: the first is the console user,
// and all of them are who repair-installed configures.
func stubConsoleUsers(t *testing.T, users ...consoleUserInfo) {
	t.Helper()
	oldUser, oldUsers := activeConsoleUser, activeConsoleUsers
	t.Cleanup(func() { activeConsoleUser, activeConsoleUsers = oldUser, oldUsers })
	activeConsoleUser = func() (consoleUserInfo, bool, error) {
		if len(users) == 0 {
			return consoleUserInfo{}, false, nil
		}
		return users[0], true, nil
	}
	activeConsoleUsers = func() ([]consoleUserInfo, error) {
		return append([]consoleUserInfo(nil), users...), nil
	}
}

// Every logged-in person is configured, each in their own home and as themselves, and one person's
// failure neither stops the others nor goes unreported.
func TestRepairInstalledEndpointUserConfigConfiguresEveryLoggedInUser(t *testing.T) {
	writeNativeConfigInProcess(t)
	oldOpts := endpointOpts
	oldRunHookRepairAsUser := runHookRepairAsUser
	oldLoadConfigForUserRepair := loadConfigForUserRepair
	t.Cleanup(func() {
		endpointOpts = oldOpts
		runHookRepairAsUser = oldRunHookRepairAsUser
		loadConfigForUserRepair = oldLoadConfigForUserRepair
	})
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	endpointOpts.userMode = true
	endpointOpts.systemMode = true
	endpointOpts.logPath = logPath
	// A named list, which root sets up itself; auto, which each person's own run detects, is
	// TestRepairInstalledEndpointUserConfigAutoRunsAsEachPerson.
	endpointOpts.userConfigHarnesses = "claude,codex,cursor"
	endpointOpts.hookLevel = "user"
	loadConfigForUserRepair = func(userMode bool, logPath string) endpointconfig.Config {
		return endpointconfig.Default(userMode, logPath)
	}
	alice := consoleUserInfo{Username: "alice", HomeDir: t.TempDir()}
	bob := consoleUserInfo{Username: "bob", HomeDir: t.TempDir()}
	carol := consoleUserInfo{Username: "carol", HomeDir: t.TempDir()}
	stubConsoleUsers(t, alice, bob, carol)
	hooked := map[string]string{}
	runHookRepairAsUser = func(info consoleUserInfo, args ...string) error {
		if info.Username == "bob" {
			return fmt.Errorf("refresh hooks for bob: runuser refused")
		}
		hooked[info.Username] = strings.Join(args, " ")
		return nil
	}

	result, err := repairInstalledEndpointUserConfig()
	if err == nil || !strings.Contains(err.Error(), "bob") {
		t.Fatalf("err = %v, want bob's failure reported", err)
	}
	if len(result.Users) != 3 {
		t.Fatalf("users = %+v, want alice, bob and carol", result.Users)
	}
	for _, u := range []consoleUserInfo{alice, carol} {
		if !strings.Contains(hooked[u.Username], "--harness claude,codex,cursor") {
			t.Errorf("%s hooks = %q, want the default hook targets installed", u.Username, hooked[u.Username])
		}
		settings, err := os.ReadFile(filepath.Join(u.HomeDir, ".claude", "settings.json"))
		if err != nil || !strings.Contains(string(settings), "127.0.0.1:4317") {
			t.Errorf("%s's Claude Code settings do not point at the collector: %v %s", u.Username, err, settings)
		}
	}
	if result.Users[1].User != "bob" || result.Users[1].Error == "" {
		t.Errorf("bob's entry = %+v, want his error", result.Users[1])
	}
	if result.Users[2].User != "carol" || result.Users[2].Error != "" {
		t.Errorf("carol's entry = %+v, want configured after bob failed", result.Users[2])
	}
	// When the first person fails, the single-user fields carry the error too, so a reader of the
	// older shape never sees their user without it.
	bobFirst, err := func() (endpointUserConfigRepairResult, error) {
		stubConsoleUsers(t, bob, alice)
		return repairInstalledEndpointUserConfig()
	}()
	if err == nil || bobFirst.User != "bob" || bobFirst.Error == "" {
		t.Fatalf("bob first = %+v, %v; want bob with his error at the top level", bobFirst, err)
	}
	stubConsoleUsers(t, alice, bob, carol)
	if result.Error != "" {
		t.Errorf("top-level error = %q when the first person succeeded", result.Error)
	}

	// The single-user fields still describe the first person, for readers of the older shape.
	if result.User != "alice" || result.HomeDir != alice.HomeDir || strings.Join(result.HookTargets, ",") != "claude,codex,cursor" {
		t.Errorf("top-level result = %+v, want alice's", result)
	}

	var out strings.Builder
	reportUserConfigRepair(&out, result)
	text := out.String()
	for _, want := range []string{
		"Configured alice (" + alice.HomeDir + "): telemetry for claude, codex; hooks for claude, codex, cursor, writing to " + logPath,
		"Could not configure bob (" + bob.HomeDir + "): refresh hooks for bob: runuser refused",
		"Configured carol (" + carol.HomeDir + ")",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("report missing %q:\n%s", want, text)
		}
	}
}

// With nobody to configure the command says so and says what to run, instead of printing nothing
// after a package install that otherwise reported success.
func TestRepairInstalledEndpointUserConfigReportsNobodyToConfigure(t *testing.T) {
	oldOpts := endpointOpts
	t.Cleanup(func() { endpointOpts = oldOpts })
	endpointOpts.userMode = true
	endpointOpts.systemMode = true
	stubConsoleUsers(t)

	result, err := repairInstalledEndpointUserConfig()
	if err != nil || result.SkippedReason != "no_active_console_user" {
		t.Fatalf("result, err = %+v, %v; want a no_active_console_user skip", result, err)
	}
	var out strings.Builder
	reportUserConfigRepair(&out, result)
	if !strings.Contains(out.String(), "No logged-in user to configure") ||
		!strings.Contains(out.String(), diagnostics.ElevatedCommand("beacon endpoint user-config repair-installed --system")) {
		t.Fatalf("report = %q, want the skip explained with the command to run", out.String())
	}
}

// A header name with a colon passes "name=value" but the config refuses it, quoting the name, so a
// colon-style header whose token holds = ("x-api-key:abc123==") is refused here, by position.
func TestOTLPForwardHeaderNameWithAColonIsRefused(t *testing.T) {
	old := endpointOpts
	t.Cleanup(func() { endpointOpts = old })
	endpointOpts.otlpForwardProtocol = endpointconfig.OTLPForwardProtocolGRPC
	endpointOpts.otlpForwardEndpoint = "otel.example.com:4317"
	endpointOpts.otlpForwardHeaders = []string{"x-api-key:abc123=="}
	_, err := otlpForwardOptions()
	if err == nil || !strings.Contains(err.Error(), "number 1 must be name=value") || strings.Contains(err.Error(), "abc123") {
		t.Fatalf("err = %v, want the header refused by its position without its token", err)
	}

	testenv.RequirePOSIXFileModes(t)
	endpointOpts.otlpForwardHeaders = nil
	endpointOpts.otlpForwardHeadersFile = filepath.Join(t.TempDir(), "headers")
	if err := os.WriteFile(endpointOpts.otlpForwardHeadersFile, []byte("x-org=1\nx-api-key:abc123==\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = otlpForwardOptions()
	if err == nil || !strings.Contains(err.Error(), "line 2 must be name=value") || strings.Contains(err.Error(), "abc123") {
		t.Fatalf("err = %v, want line 2 refused without its token", err)
	}
}

// Windows PowerShell 5.1 writes UTF-16 with a byte order mark by default (Out-File, >), and the
// Windows install script's check decodes it, so the CLI takes it too.
func TestOTLPForwardHeadersFileInUTF16(t *testing.T) {
	testenv.RequirePOSIXFileModes(t)
	encode := func(text string, order binary.AppendByteOrder, bom []byte) []byte {
		out := append([]byte{}, bom...)
		for _, unit := range utf16.Encode([]rune(text)) {
			out = order.AppendUint16(out, unit)
		}
		return out
	}
	text := "x-org=1\r\nAuthorization=Bearer é=\r\n"
	for name, data := range map[string][]byte{
		"little endian": encode(text, binary.LittleEndian, []byte{0xff, 0xfe}),
		"big endian":    encode(text, binary.BigEndian, []byte{0xfe, 0xff}),
	} {
		path := filepath.Join(t.TempDir(), "headers")
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := readOTLPForwardHeadersFile(path)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		want := map[string]string{"x-org": "1", "Authorization": "Bearer é="}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("%s: headers = %#v, want %#v", name, got, want)
		}
	}
}
