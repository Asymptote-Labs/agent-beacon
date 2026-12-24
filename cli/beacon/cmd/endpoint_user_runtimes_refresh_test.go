package cmd

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/harness"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// withRefreshRecord points the refresh's record at a directory of the test's own.
func withRefreshRecord(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	old := userRuntimesRefreshPath
	userRuntimesRefreshPath = func(userMode bool) string {
		if userMode {
			return filepath.Join(dir, "user", "user-runtimes-refresh.json")
		}
		return filepath.Join(dir, "system", "user-runtimes-refresh.json")
	}
	oldLoaded := userRuntimesConfigLoaded
	userRuntimesConfigLoaded = func(bool) bool { return true }
	t.Cleanup(func() { userRuntimesRefreshPath, userRuntimesConfigLoaded = old, oldLoaded })
}

// A system refresh runs the per-user step for every signed-in person, leaving out the accounts that
// hold the console without being a person, asks it to write only what is missing, and records what
// each run set up and what failed, without failing itself.
func TestRefreshUserRuntimesRunsEachSignedInPerson(t *testing.T) {
	withRefreshRecord(t)
	oldUsers, oldRun := activeConsoleUsers, runAutoUserConfig
	t.Cleanup(func() { activeConsoleUsers, runAutoUserConfig = oldUsers, oldRun })
	activeConsoleUsers = func() ([]consoleUserInfo, error) {
		return []consoleUserInfo{
			{Username: "alice", HomeDir: "/home/alice"},
			{Username: "_mbsetupuser", HomeDir: "/var/setup"},
			{Username: "bob", HomeDir: "/home/bob"},
		}, nil
	}
	var ran []string
	runAutoUserConfig = func(info consoleUserInfo, logPath string, opts nativeConfigOptions, run userConfigRun) (autoUserConfigResult, error) {
		ran = append(ran, info.Username)
		if !run.OnlyMissing || run.Selection != endpointconfig.UserHooksAuto {
			t.Errorf("%s run = %+v, want auto writing only what is missing", info.Username, run)
		}
		if info.Username == "bob" {
			return autoUserConfigResult{HookTargets: []string{}, Failures: []string{"crush hooks: unreadable crush.json"}}, errors.New("set up runtimes for bob")
		}
		return autoUserConfigResult{Detected: []string{"cursor"}, HookTargets: []string{"cursor"}, NativeConfigTargets: []string{}}, nil
	}

	cfg := endpointconfig.Default(false, filepath.Join(t.TempDir(), "runtime.jsonl"))
	record, ran2 := refreshUserRuntimes(cfg, &bytes.Buffer{}, time.Now())
	if !ran2 {
		t.Fatal("the refresh did not run")
	}
	if !slices.Equal(ran, []string{"alice", "bob"}) {
		t.Fatalf("refreshed %v, want alice and bob and no service account", ran)
	}
	if len(record.Users) != 2 || !slices.Equal(record.Users[0].SetUp, []string{"cursor"}) || len(record.Users[1].Failures) != 1 {
		t.Fatalf("record = %+v", record)
	}

	saved, ok := loadUserRuntimesRefresh(false)
	if !ok || !saved.Failed() || saved.Users[0].User != "alice" {
		t.Fatalf("saved record = %+v, %v", saved, ok)
	}
	line := userRuntimesRefreshStatusLine(saved, ok)
	if !strings.Contains(line, "alice: set up cursor") || !strings.Contains(line, "bob: 1 failed") {
		t.Fatalf("status line = %q", line)
	}
	check, ok := userRuntimesRefreshCheck(false)
	if !ok || !strings.Contains(check.Message, "bob: crush hooks") || !strings.Contains(check.Action, "user-config repair-installed --system") {
		t.Fatalf("doctor check = %+v, %v", check, ok)
	}
}

// user_hooks off stops the refresh, and nobody signed in is recorded as such.
func TestRefreshUserRuntimesSkips(t *testing.T) {
	withRefreshRecord(t)
	oldUsers, oldRun := activeConsoleUsers, runAutoUserConfig
	t.Cleanup(func() { activeConsoleUsers, runAutoUserConfig = oldUsers, oldRun })
	activeConsoleUsers = func() ([]consoleUserInfo, error) {
		return []consoleUserInfo{{Username: "alice", HomeDir: "/home/alice"}}, nil
	}
	runAutoUserConfig = func(info consoleUserInfo, _ string, _ nativeConfigOptions, _ userConfigRun) (autoUserConfigResult, error) {
		t.Fatalf("refreshed %s with user_hooks off", info.Username)
		return autoUserConfigResult{}, nil
	}
	cfg := endpointconfig.Default(false, filepath.Join(t.TempDir(), "runtime.jsonl"))
	cfg.UserHooks = endpointconfig.UserHooksOff
	if record, _ := refreshUserRuntimes(cfg, &bytes.Buffer{}, time.Now()); record.SkippedReason != endpointconfig.UserHooksOff {
		t.Fatalf("record = %+v, want it skipped as off", record)
	}
	if _, ok := userRuntimesRefreshCheck(false); ok {
		t.Fatal("doctor reported a refresh that was switched off")
	}

	cfg.UserHooks = ""
	activeConsoleUsers = func() ([]consoleUserInfo, error) { return nil, nil }
	if record, _ := refreshUserRuntimes(cfg, &bytes.Buffer{}, time.Now()); record.SkippedReason != "no_active_console_user" {
		t.Fatalf("record = %+v, want nobody signed in", record)
	}
}

// A refresh that finds another one running skips rather than set up the same homes twice at once.
func TestRefreshUserRuntimesSkipsWhileAnotherRuns(t *testing.T) {
	withRefreshRecord(t)
	release, ok := lockUserRuntimesRefresh(false)
	if !ok {
		t.Fatal("could not take the refresh lock")
	}
	defer release()
	cfg := endpointconfig.Default(false, filepath.Join(t.TempDir(), "runtime.jsonl"))
	if _, ran := refreshUserRuntimes(cfg, &bytes.Buffer{}, time.Now()); ran {
		t.Fatal("a refresh ran while another held the lock")
	}
}

// On a user-mode endpoint the refresh is the person's own: it does nothing until the endpoint has
// recorded which runtimes it wants (an endpoint installed before the setting may have chosen a
// list), and then sets up what is missing in this home and leaves what is set up alone.
func TestRefreshUserRuntimesInUserMode(t *testing.T) {
	withRefreshRecord(t)
	home := t.TempDir()
	testenv.SetHome(t, home)
	oldDiscover, oldName := discoverUserHarnesses, currentAccountName
	t.Cleanup(func() { discoverUserHarnesses, currentAccountName = oldDiscover, oldName })
	currentAccountName = func() (string, bool) { return "alice", true }
	discoverUserHarnesses = func() []harness.Harness {
		return []harness.Harness{{Name: asymptoteobserve.HarnessCursor, DisplayName: "Cursor", Detected: true}}
	}
	cfg := endpointconfig.Default(true, filepath.Join(t.TempDir(), "runtime.jsonl"))

	if record, _ := refreshUserRuntimes(cfg, &bytes.Buffer{}, time.Now()); record.SkippedReason != "not_recorded" {
		t.Fatalf("record = %+v, want it skipped until the endpoint records its choice", record)
	}
	hooksPath := filepath.Join(home, ".cursor", "hooks.json")
	if _, err := os.Stat(hooksPath); !os.IsNotExist(err) {
		t.Fatalf("Cursor hooks written by a refresh with nothing recorded: %v", err)
	}

	cfg.UserHooks = endpointconfig.UserHooksAuto
	first, _ := refreshUserRuntimes(cfg, &bytes.Buffer{}, time.Now())
	if len(first.Users) != 1 || first.Users[0].User != "alice" || !slices.Contains(first.Users[0].SetUp, "cursor") {
		t.Fatalf("first refresh = %+v, want Cursor set up for alice", first)
	}
	before, err := os.Stat(hooksPath)
	if err != nil {
		t.Fatal(err)
	}
	second, _ := refreshUserRuntimes(cfg, &bytes.Buffer{}, time.Now())
	if len(second.Users) != 1 || len(second.Users[0].SetUp) != 0 || !slices.Contains(second.Users[0].Unchanged, "cursor") {
		t.Fatalf("second refresh = %+v, want Cursor left as it was", second)
	}
	after, err := os.Stat(hooksPath)
	if err != nil || !after.ModTime().Equal(before.ModTime()) {
		t.Fatalf("Cursor hooks rewritten by a refresh that found them set up: %v", err)
	}

	// Hooks the person removed come back on the next run.
	if err := os.Remove(hooksPath); err != nil {
		t.Fatal(err)
	}
	third, _ := refreshUserRuntimes(cfg, &bytes.Buffer{}, time.Now())
	if !slices.Contains(third.Users[0].SetUp, "cursor") {
		t.Fatalf("third refresh = %+v, want the removed Cursor hooks set up again", third)
	}
}

// Without the endpoint's own config, or with a user_hooks value that does not parse, the refresh
// sets up nobody: the default it would otherwise read (auto) must never override an
// administrator's off or list.
func TestRefreshUserRuntimesSkipsWithoutTheEndpointsSetting(t *testing.T) {
	withRefreshRecord(t)
	oldUsers, oldRun := activeConsoleUsers, runAutoUserConfig
	t.Cleanup(func() { activeConsoleUsers, runAutoUserConfig = oldUsers, oldRun })
	activeConsoleUsers = func() ([]consoleUserInfo, error) {
		return []consoleUserInfo{{Username: "alice", HomeDir: t.TempDir()}}, nil
	}
	ran := 0
	runAutoUserConfig = func(consoleUserInfo, string, nativeConfigOptions, userConfigRun) (autoUserConfigResult, error) {
		ran++
		return autoUserConfigResult{}, nil
	}
	cfg := endpointconfig.Default(false, filepath.Join(t.TempDir(), "runtime.jsonl"))

	userRuntimesConfigLoaded = func(bool) bool { return false }
	if record, _ := refreshUserRuntimes(cfg, &bytes.Buffer{}, time.Now()); record.SkippedReason != "config_unreadable" || ran != 0 {
		t.Fatalf("record = %+v, %d runs; want it skipped without the endpoint's config", record, ran)
	}
	userRuntimesConfigLoaded = func(bool) bool { return true }
	cfg.UserHooks = "off,claude"
	if record, _ := refreshUserRuntimes(cfg, &bytes.Buffer{}, time.Now()); record.SkippedReason != "user_hooks_invalid" || ran != 0 {
		t.Fatalf("record = %+v, %d runs; want it skipped for a user_hooks that does not parse", record, ran)
	}
}

// The refresh judges a native config by the file Beacon writes: once written, it is not written
// again, whatever discovery reads (a Claude Code managed settings file, when one exists).
func TestNativeConfigCurrentReadsTheWrittenFile(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("APPDATA", filepath.Join(home, "AppData", "Roaming"))
	opts := nativeConfigOptions{GRPCPort: 4317, HTTPPort: 54318}
	if nativeConfigCurrent("claude", opts) {
		t.Fatal("Claude Code counted as set up with no settings file")
	}
	if _, err := applyNativeRuntimeConfig([]string{"claude"}, opts); err != nil {
		t.Fatal(err)
	}
	if !nativeConfigCurrent("claude", opts) {
		t.Fatal("Claude Code not counted as set up after Beacon wrote its settings")
	}
	// A temporality chosen after the file was written makes it stale, so the scheduled refresh
	// reaches people who were not signed in when the administrator changed it.
	cumulative := opts
	cumulative.MetricsTemporality = "cumulative"
	if nativeConfigCurrent("claude", cumulative) {
		t.Fatal("Claude Code settings written with delta counted as current for cumulative")
	}
	if _, err := applyNativeRuntimeConfig([]string{"claude"}, cumulative); err != nil {
		t.Fatal(err)
	}
	if !nativeConfigCurrent("claude", cumulative) || nativeConfigCurrent("claude", opts) {
		t.Fatal("Claude Code settings not judged by the temporality they hold")
	}
	// A file another loopback endpoint wrote (a user-mode endpoint beside a system one, on its own
	// port) keeps that endpoint's temporality: the refresh must not rewrite it on every run.
	other := cumulative
	other.GRPCPort = 54317
	if !nativeConfigCurrent("claude", other) {
		t.Fatal("Claude Code settings another endpoint wrote counted as stale for this endpoint's temporality")
	}
	other.MetricsTemporality = "delta"
	if !nativeConfigCurrent("claude", other) {
		t.Fatal("refresh would rewrite another endpoint's temporality choice")
	}
	if nativeConfigCurrent("vscode", opts) {
		t.Fatal("VS Code counted as set up with no settings file")
	}
	if _, err := applyNativeRuntimeConfig([]string{"vscode"}, opts); err != nil {
		t.Fatal(err)
	}
	if !nativeConfigCurrent("vscode", opts) {
		t.Fatal("VS Code not counted as set up after Beacon wrote its settings")
	}
	// A user-mode endpoint running beside a system endpoint on another loopback port must not
	// treat the other mode's local OTLP HTTP endpoint as stale and flip-flop settings.json.
	if !nativeConfigCurrent("vscode", nativeConfigOptions{GRPCPort: 4317, HTTPPort: 4318}) {
		t.Fatal("VS Code should remain current for another local loopback HTTP port")
	}
	// Non-local OTLP endpoints still count as non-current so refresh re-points them locally.
	vscodePath, err := harness.VSCodeUserSettingsPath()
	if err != nil {
		t.Fatalf("VSCodeUserSettingsPath: %v", err)
	}
	if err := os.WriteFile(vscodePath, []byte(`{"github.copilot.chat.otel.enabled":true,"github.copilot.chat.otel.otlpEndpoint":"https://remote.example:4318"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if nativeConfigCurrent("vscode", opts) {
		t.Fatal("VS Code counted as current when pointing at a non-local endpoint")
	}
}

func TestOnlyMissingRefreshClearsVSCodeOutfileWithoutLooping(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("APPDATA", filepath.Join(home, "AppData", "Roaming"))

	vscodePath, err := harness.VSCodeUserSettingsPath()
	if err != nil {
		t.Fatalf("VSCodeUserSettingsPath: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(vscodePath), 0o755); err != nil {
		t.Fatal(err)
	}
	initial := "{\n  \"github.copilot.chat.otel.exporterType\": \"file\",\n  \"github.copilot.chat.otel.outfile\": \"/tmp/copilot-otel.jsonl\"\n}\n"
	if err := os.WriteFile(vscodePath, []byte(initial), 0o600); err != nil {
		t.Fatal(err)
	}

	oldDiscover := discoverUserHarnesses
	t.Cleanup(func() { discoverUserHarnesses = oldDiscover })
	discoverUserHarnesses = func() []harness.Harness {
		return []harness.Harness{{Name: asymptoteobserve.HarnessVSCodeCopilot, DisplayName: "VS Code Copilot", Detected: true}}
	}

	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	opts := nativeConfigOptions{GRPCPort: 4317, HTTPPort: 54318}
	run := userConfigRun{Selection: endpointconfig.UserHooksAuto, OnlyMissing: true}

	first := applyAutoUserConfig(&bytes.Buffer{}, logPath, opts, run)
	if len(first.Failures) > 0 {
		t.Fatalf("first refresh failures = %v", first.Failures)
	}
	if !slices.Contains(first.NativeConfigTargets, "vscode") {
		t.Fatalf("first refresh native targets = %v, want vscode", first.NativeConfigTargets)
	}
	if !nativeConfigCurrent("vscode", opts) {
		t.Fatal("VS Code not counted as current after clearing outfile")
	}
	beforeStat, err := os.Stat(vscodePath)
	if err != nil {
		t.Fatal(err)
	}
	beforeBackups, err := filepath.Glob(vscodePath + ".beacon*.bak")
	if err != nil {
		t.Fatal(err)
	}

	second := applyAutoUserConfig(&bytes.Buffer{}, logPath, opts, run)
	if len(second.Failures) > 0 {
		t.Fatalf("second refresh failures = %v", second.Failures)
	}
	if slices.Contains(second.NativeConfigTargets, "vscode") {
		t.Fatalf("second refresh rewrote vscode: %+v", second)
	}
	if !slices.Contains(second.Unchanged, "vscode") {
		t.Fatalf("second refresh unchanged = %v, want vscode", second.Unchanged)
	}
	afterStat, err := os.Stat(vscodePath)
	if err != nil {
		t.Fatal(err)
	}
	if !afterStat.ModTime().Equal(beforeStat.ModTime()) {
		t.Fatalf("settings.json was rewritten on second --only-missing refresh")
	}
	afterBackups, err := filepath.Glob(vscodePath + ".beacon*.bak")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(afterBackups, beforeBackups) {
		t.Fatalf("backups changed from %v to %v on second --only-missing refresh", beforeBackups, afterBackups)
	}
}

// Once an administrator asks for metadata content, a person whose settings Beacon wrote with full
// content is no longer current, so the scheduled refresh rewrites them.
func TestNativeConfigCurrentFollowsTheContentSetting(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	t.Setenv("CODEX_HOME", "")
	full := nativeConfigOptions{GRPCPort: 4317, HTTPPort: 4318}
	metadata := full
	metadata.OmitContent = true
	for _, target := range []string{"claude", "codex"} {
		if _, err := applyNativeRuntimeConfig([]string{target}, full); err != nil {
			t.Fatal(err)
		}
		if !nativeConfigCurrent(target, full) {
			t.Fatalf("%s not current for full content after a full-content write", target)
		}
		if nativeConfigCurrent(target, metadata) {
			t.Fatalf("%s counted current for metadata content while its file exports prompts", target)
		}
		if _, err := applyNativeRuntimeConfig([]string{target}, metadata); err != nil {
			t.Fatal(err)
		}
		if !nativeConfigCurrent(target, metadata) {
			t.Fatalf("%s not current for metadata content after a metadata write", target)
		}
		// Switching back to full rewrites a file Beacon turned content off in, so the refresh
		// turns content back on for people who were not signed in at the repair.
		if nativeConfigCurrent(target, full) {
			t.Fatalf("%s counted current for full content after Beacon wrote metadata there", target)
		}
		if _, err := applyNativeRuntimeConfig([]string{target}, full); err != nil {
			t.Fatal(err)
		}
		if !nativeConfigCurrent(target, full) {
			t.Fatalf("%s not current for full content after a full-content write", target)
		}
	}
	// Beacon's last write was full, so a person who now turns content off themselves, with the
	// very values metadata writes, keeps it off: the refresh does not undo their opt-out.
	claudePath := filepath.Join(home, ".claude", "settings.json")
	data, err := os.ReadFile(claudePath)
	if err != nil {
		t.Fatal(err)
	}
	var settings map[string]any
	if err := json.Unmarshal(data, &settings); err != nil {
		t.Fatal(err)
	}
	env := settings["env"].(map[string]any)
	env["OTEL_LOG_USER_PROMPTS"] = "0"
	env["OTEL_LOG_TOOL_DETAILS"] = "0"
	if data, err = json.Marshal(settings); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(claudePath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	codexPath := filepath.Join(home, ".codex", "config.toml")
	text, err := os.ReadFile(codexPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(codexPath, []byte(strings.Replace(string(text), "log_user_prompt = true", "log_user_prompt = false", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"claude", "codex"} {
		if !nativeConfigCurrent(target, full) {
			t.Fatalf("full content would undo a person's own %s opt-out", target)
		}
	}
}

// A user-mode endpoint beside a system one, each with its own content setting: a file one endpoint
// wrote keeps that endpoint's choice, so neither refresh rewrites what the other wrote, and the
// full endpoint never reverts metadata the other endpoint recorded.
func TestNativeConfigCurrentLeavesAnotherEndpointsContentAlone(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	t.Setenv("CODEX_HOME", "")
	system := nativeConfigOptions{GRPCPort: 4317, HTTPPort: 4318, OmitContent: true}
	user := nativeConfigOptions{GRPCPort: 14317, HTTPPort: 14318}
	for _, target := range []string{"claude", "codex"} {
		if _, err := applyNativeRuntimeConfig([]string{target}, system); err != nil {
			t.Fatal(err)
		}
		if !nativeConfigCurrent(target, user) {
			t.Fatalf("the full endpoint would rewrite the metadata %s file another endpoint wrote", target)
		}
		if _, err := applyNativeRuntimeConfig([]string{target}, user); err != nil {
			t.Fatal(err)
		}
		if !nativeConfigCurrent(target, system) {
			t.Fatalf("the metadata endpoint would rewrite the full %s file another endpoint wrote", target)
		}
		if !nativeConfigCurrent(target, user) {
			t.Fatalf("%s not current for the endpoint that just wrote it", target)
		}
	}
}

// A Codex config sending over gRPC to this endpoint's collector (what an earlier Beacon wrote,
// and what the MDM guides once told administrators to push) is not rewritten by the refresh for
// the transport alone, which would fight an MDM policy on every run, and a person's own prompt
// opt-out in it is kept. It is still this endpoint's file: switching to metadata rewrites it.
func TestNativeConfigCurrentLeavesCodexOverGRPC(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	t.Setenv("CODEX_HOME", "")
	opts := nativeConfigOptions{GRPCPort: 4317, HTTPPort: 54318}
	path := filepath.Join(home, ".codex", "config.toml")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, prompt := range []string{"true", "false"} {
		old := "[otel]\nenvironment = \"dev\"\nlog_user_prompt = " + prompt + "\n\n[otel.exporter.\"otlp-grpc\"]\nendpoint = \"http://127.0.0.1:4317\"\n"
		if err := os.WriteFile(path, []byte(old), 0o600); err != nil {
			t.Fatal(err)
		}
		if !nativeConfigCurrent("codex", opts) {
			t.Fatalf("a gRPC config with log_user_prompt = %s is rewritten by the refresh; want it left alone", prompt)
		}
		metadata := opts
		metadata.OmitContent = true
		if got, want := nativeConfigCurrent("codex", metadata), prompt == "false"; got != want {
			t.Fatalf("with metadata content, gRPC config with log_user_prompt = %s current = %v, want %v", prompt, got, want)
		}
	}
	if _, err := harness.ConfigureCodex(harness.ConfigureOptions{Endpoint: opts.endpointFor("codex"), UserMode: true}); err != nil {
		t.Fatal(err)
	}
	if !nativeConfigCurrent("codex", opts) {
		data, _ := os.ReadFile(path)
		t.Fatalf("the OTLP/HTTP config Beacon just wrote is not current:\n%s", data)
	}
}

// When an administrator switches codex_otlp_protocol, a config of the other kind that Beacon
// itself last wrote is stale, so the refresh reaches people who were not signed in at the install.
// The same table pushed by someone else (an MDM policy) is left alone, so the refresh never fights
// a policy.
func TestNativeConfigCurrentSwitchesOnlyBeaconsOwnCodexTable(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	t.Setenv("CODEX_HOME", "")
	path := filepath.Join(home, ".codex", "config.toml")
	grpc := nativeConfigOptions{GRPCPort: 4317, HTTPPort: 54318, CodexOTLPProtocol: "grpc"}
	http := nativeConfigOptions{GRPCPort: 4317, HTTPPort: 54318}
	write := func(opts nativeConfigOptions) {
		t.Helper()
		if _, err := harness.ConfigureCodex(harness.ConfigureOptions{Endpoint: opts.endpointFor("codex"), UserMode: true, CodexGRPC: opts.codexGRPC()}); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct{ wrote, want nativeConfigOptions }{{http, grpc}, {grpc, http}} {
		write(tc.wrote)
		if !nativeConfigCurrent("codex", tc.wrote) {
			t.Fatalf("the %q config Beacon just wrote is not current", tc.wrote.CodexOTLPProtocol)
		}
		if nativeConfigCurrent("codex", tc.want) {
			t.Fatalf("Beacon's own %q config is current under %q; want it rewritten", tc.wrote.CodexOTLPProtocol, tc.want.CodexOTLPProtocol)
		}
		// The same exporter, written by someone else: a comment and a reordered key change the
		// text, and an extra key the decoded table.
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		pushed := strings.Replace(string(data), "environment = \"dev\"", "environment = \"prod\" # pushed by MDM", 1)
		if err := os.WriteFile(path, []byte(pushed), 0o600); err != nil {
			t.Fatal(err)
		}
		if !nativeConfigCurrent("codex", tc.want) {
			t.Fatalf("a pushed %q table is rewritten by the refresh under %q; want it left alone", tc.wrote.CodexOTLPProtocol, tc.want.CodexOTLPProtocol)
		}
	}
}
