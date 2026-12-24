package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/claudeotel"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/cliaccess"
	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/harness"
	endpointhooks "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/hooks"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/telemetry"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/userfile"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/spf13/cobra"
)

const userHooksUsage = "Which agent runtimes Beacon sets up, and keeps set up, in each person's own config: " +
	"auto (the default), the runtimes found in that person's home and on their PATH; off; all; or a comma-separated list. " +
	"A system install sets up each signed-in person; a user-mode install records its --harness choice unless this is given. " +
	"Empty keeps the recorded setting"

func registerUserHooksFlag(c *cobra.Command) {
	c.Flags().StringVar(&endpointOpts.userHooks, "user-hooks", "", userHooksUsage)
}

// userHooksOption turns --user-hooks into the install option: "" when not given, so repair and
// package upgrades keep the recorded setting. A list is checked here, at install, rather than when
// the per-user step meets a name it does not know. A user-mode install given no --user-hooks
// records its own --harness choice, which is what the scheduled refresh then keeps set up for the
// person: a refresh must not add runtimes to an endpoint that chose a list.
func userHooksOption() (string, error) {
	selection, err := endpointconfig.ParseUserHooks(endpointOpts.userHooks)
	if err != nil {
		return "", err
	}
	if selection == "" && endpointUserMode() {
		// A repair run without --harness has auto as its default, which must not replace the list
		// an install recorded; the default is recorded only when nothing is yet.
		if !harnessFlagChanged() && userHooksRecorded() {
			return "", nil
		}
		derived, err := endpointconfig.ParseUserHooks(endpointOpts.harnesses)
		if err != nil || derived == "" {
			return "", nil
		}
		if _, err := resolveUserConfigTargets(splitCSV(derived)); err != nil {
			return "", nil
		}
		return derived, nil
	}
	if selection == "" {
		return "", nil
	}
	if _, err := resolveUserConfigTargets(splitCSV(selection)); err != nil {
		return "", fmt.Errorf("--user-hooks: %w", err)
	}
	return selection, nil
}

// harnessFlagChanged reports whether this install or repair was given --harness. A seam for tests;
// set in init, since the commands themselves reach userHooksOption.
var harnessFlagChanged func() bool

func init() {
	harnessFlagChanged = func() bool {
		return endpointInstallCmd.Flags().Changed("harness") || endpointRepairCmd.Flags().Changed("harness")
	}
}

// userHooksRecorded reports whether this user-mode endpoint's config already records user_hooks.
// A seam for tests.
var userHooksRecorded = func() bool {
	cfg, err := endpointconfig.Load(true)
	return err == nil && strings.TrimSpace(cfg.UserHooks) != ""
}

// autoUserConfigResult is what the apply-auto child reports back to the root-side repair: what it
// found and set up in its own home, and each target that failed, so one runtime's unreadable config
// is reported beside the others rather than stopping them.
type autoUserConfigResult struct {
	Detected            []string `json:"detected"`
	NativeConfigTargets []string `json:"native_config_targets"`
	NativeConfigPaths   []string `json:"native_config_paths"`
	HookTargets         []string `json:"hook_targets"`
	// Unchanged are the targets a run that writes only what is missing (OnlyMissing) found set up
	// already and left alone.
	Unchanged []string `json:"unchanged,omitempty"`
	Failures  []string `json:"failures,omitempty"`
}

// userConfigRun says what one person's run sets up. Selection is the endpoint's user_hooks
// setting: "auto", the runtimes detected in that person's home, or "all" or a list, set up whether
// or not they are detected. OnlyMissing, which the scheduled refresh asks for, leaves alone what is
// already set up, so a run every few hours writes nothing until something is missing.
type userConfigRun struct {
	Selection   string
	OnlyMissing bool
}

var endpointUserConfigApplyAutoCmd = &cobra.Command{
	Use:          "apply-auto",
	Short:        "Set up this user's detected agent runtimes for a system endpoint",
	Hidden:       true,
	SilenceUsage: true,
	Args:         cobra.NoArgs,
	RunE:         runEndpointUserConfigApplyAuto,
}

var applyAutoOpts struct {
	logPath             string
	grpcPort            int
	httpPort            int
	captureModelContext bool
	content             string
	metricsTemporality  string
	codexOTLPProtocol   string
	selection           string
	onlyMissing         bool
}

var (
	// discoverUserHarnesses is what the apply-auto child detects with. A seam for tests.
	discoverUserHarnesses = harness.DiscoverAll
	// runAutoUserConfig runs apply-auto as one person. A seam for tests.
	runAutoUserConfig = defaultRunAutoUserConfig
)

// runEndpointUserConfigApplyAuto is the child side of `user-config repair-installed --harness auto`:
// it runs as the person (or, on Windows, as SYSTEM in their profile) and both detects and writes in
// that person's own home. Detection belongs here rather than in the root-side repair: root's PATH
// is not the person's, so the runtimes found only on PATH (Codex, Gemini CLI, Factory) would be
// missed, and root may not run a program the person installed to ask its version (rootexec).
func runEndpointUserConfigApplyAuto(cmd *cobra.Command, _ []string) error {
	if applyAutoOpts.grpcPort <= 0 || applyAutoOpts.grpcPort > 65535 {
		return fmt.Errorf("--grpc-port must be a TCP port, got %d", applyAutoOpts.grpcPort)
	}
	if applyAutoOpts.httpPort <= 0 || applyAutoOpts.httpPort > 65535 {
		return fmt.Errorf("--http-port must be a TCP port, got %d", applyAutoOpts.httpPort)
	}
	if strings.TrimSpace(applyAutoOpts.logPath) == "" {
		return fmt.Errorf("--log-path is required")
	}
	omitContent, err := parseChildContent(applyAutoOpts.content)
	if err != nil {
		return err
	}
	metricsTemporality, err := endpointconfig.ParseClaudeMetricsTemporality(applyAutoOpts.metricsTemporality)
	if err != nil {
		return err
	}
	codexProtocol, err := endpointconfig.ParseCodexOTLPProtocol(applyAutoOpts.codexOTLPProtocol)
	if err != nil {
		return err
	}
	result := applyAutoUserConfig(cmd.ErrOrStderr(), applyAutoOpts.logPath, nativeConfigOptions{
		GRPCPort:            applyAutoOpts.grpcPort,
		HTTPPort:            applyAutoOpts.httpPort,
		CaptureModelContext: applyAutoOpts.captureModelContext,
		OmitContent:         omitContent,
		MetricsTemporality:  metricsTemporality,
		CodexOTLPProtocol:   codexProtocol,
	}, userConfigRun{Selection: applyAutoOpts.selection, OnlyMissing: applyAutoOpts.onlyMissing})
	if err := json.NewEncoder(cmd.OutOrStdout()).Encode(result); err != nil {
		return err
	}
	if len(result.Failures) > 0 {
		cmd.SilenceErrors = true
		return fmt.Errorf("%d runtime(s) could not be set up", len(result.Failures))
	}
	return nil
}

// applyAutoUserConfig sets up the runtimes run.Selection names in this process's home: with auto,
// the native OTLP configs for those of Claude Code, Codex and Gemini CLI that are present and the
// hooks auto selects; with all or a list, what it names. Any Beacon hooks already installed there
// are refreshed too. Every target is attempted; what failed is listed in the result. With
// run.OnlyMissing a target already set up is left alone and listed as unchanged. Messages for the
// person go to notes, so stdout carries only the result.
func applyAutoUserConfig(notes io.Writer, logPath string, opts nativeConfigOptions, run userConfigRun) autoUserConfigResult {
	restorePath := extendPathWithUserBins()
	defer restorePath()
	if runtime.GOOS == "windows" && userfile.Privileged() {
		// SYSTEM detecting with the person's PATH must not run what it finds there.
		defer harness.WithoutVersionProbes()()
	}

	result := autoUserConfigResult{Detected: []string{}, NativeConfigTargets: []string{}, NativeConfigPaths: []string{}, HookTargets: []string{}}
	discovered := discoverUserHarnesses()
	countCodexHome(discovered)
	for _, found := range discovered {
		if found.Detected {
			result.Detected = append(result.Detected, found.Name)
		}
	}
	native, hooks, err := userConfigSelection(notes, run.Selection, discovered)
	if err != nil {
		result.Failures = append(result.Failures, err.Error())
		return result
	}

	for _, target := range native {
		if run.OnlyMissing && nativeConfigCurrent(target, opts) {
			result.Unchanged = append(result.Unchanged, target)
			continue
		}
		applied, err := applyNativeRuntimeConfig([]string{target}, opts)
		if err != nil {
			result.Failures = append(result.Failures, fmt.Sprintf("%s telemetry: %v", target, err))
			continue
		}
		result.NativeConfigTargets = append(result.NativeConfigTargets, applied.Targets...)
		result.NativeConfigPaths = append(result.NativeConfigPaths, applied.Paths...)
	}

	cfg := endpointconfig.Default(false, logPath)
	targetSet := map[string]bool{}
	for _, target := range hooks {
		targetSet[target] = true
	}
	statuses := hookStatusesWithConfig(endpointhooks.TargetNames(), cfg)
	for name, status := range statuses {
		if status.Installed && !isManagedOnlyHookStatus(status.Raw) {
			targetSet[name] = true
		}
	}
	targets := orderedRepairTargets(targetSet)
	if run.OnlyMissing {
		missing := []string{}
		for _, target := range targets {
			if status, ok := statuses[target]; ok && !hookTargetNeedsWrite(status) {
				result.Unchanged = append(result.Unchanged, target)
				continue
			}
			missing = append(missing, target)
		}
		targets = missing
	}
	if len(targets) == 0 {
		return result
	}
	// The same install `beacon endpoint hooks install --harness <targets> --log-path <log>` does as
	// this person, including the enterprise build's own installer where one enforces.
	hookCfg := loadUserHookConfig(logPath)
	if bin, ok := enforcedHookBeacon(context.Background(), notes, hookCfg); ok {
		// The enterprise binary reports what it installed on its stdout, which here must hold only
		// the result.
		ctx := withEnterpriseStdout(context.Background(), notes)
		if err := installHooksWithEnterpriseBeacon(ctx, bin, hookCfg, "--harness", strings.Join(targets, ",")); err != nil {
			result.Failures = append(result.Failures, fmt.Sprintf("hooks: %v", err))
			return result
		}
		result.HookTargets = targets
		return result
	}
	for _, target := range targets {
		if err := installEndpointHookTargetTo(notes, notes, target, hookCfg); err != nil {
			if skipInHookSweep(notes, err) {
				continue
			}
			result.Failures = append(result.Failures, fmt.Sprintf("%s hooks: %v", target, err))
			continue
		}
		result.HookTargets = append(result.HookTargets, target)
	}
	return result
}

// userConfigSelection turns a user_hooks setting into the native configs and hook targets one
// person's run sets up: auto selects from what was discovered in their home, anything else is
// resolved as `user-config repair-installed --harness` resolves it.
func userConfigSelection(notes io.Writer, selection string, discovered []harness.Harness) (native, hooks []string, err error) {
	if selection == "" || normalizeHarnessKey(selection) == endpointconfig.UserHooksAuto {
		chosen, err := resolveEndpointTargets(endpointHarnessAuto, discovered)
		if err != nil {
			return nil, nil, err
		}
		for _, skipped := range chosen.Skipped {
			fmt.Fprintf(notes, "Skipped %s: %s\n", skipped.Name, skipped.Reason)
		}
		for _, target := range chosen.OTLP {
			switch target {
			case "claude", "codex", "gemini", "vscode", "copilot":
				native = append(native, target)
			}
		}
		return native, chosen.Hooks, nil
	}
	targets, err := resolveUserConfigTargets(splitCSV(selection))
	if err != nil {
		return nil, nil, err
	}
	if targets.off {
		return nil, nil, nil
	}
	return targets.native, targets.hooks, nil
}

// nativeConfigCurrent reports whether the file Beacon writes for target already sends its
// telemetry to a local collector, so the refresh does not rewrite (and back up) it again. It
// reads that file rather than discovery's status, which for Claude Code comes from a managed
// settings file when one exists and so would never change after a write. Accepting any loopback
// port (matching claude, codex, and gemini) prevents a user-mode endpoint running beside a system
// endpoint on an alternate HTTP port from fighting over settings.json on each refresh. It also
// compares the values the endpoint's settings choose (nativeConfigWanted), so changing one reaches
// people who were not signed in when it changed, but only in a file that sends to this endpoint's
// collector: a file another loopback endpoint wrote keeps that endpoint's choices; and the content
// setting (nativeConfigHasWantedValues).
func nativeConfigCurrent(target string, opts nativeConfigOptions) bool {
	status, ok := harness.WrittenTelemetryStatus(target)
	return ok && status == harness.TelemetryEnabled &&
		harness.WrittenValuesMatch(target, opts.grpcEndpoint(), nativeConfigWanted(target, opts)) &&
		nativeConfigHasWantedValues(target, opts)
}

// nativeConfigHasWantedValues reports whether the file Beacon writes for target already holds the
// content setting of opts, so a scheduled refresh rewrites it after an administrator changes the
// setting, in either direction. With metadata, a file that still logs content is stale. With full,
// a file is stale only when Beacon's own last write there was metadata (harness.
// WrittenContentWasMetadata) and the file still holds what that write set (Claude Code's two
// content toggles both off; Codex's [otel] table, which Beacon writes whole, with prompt logging
// off): a person's own opt-out on an endpoint that never wrote metadata for them is left as it
// was. A file that sends to another endpoint's collector keeps that endpoint's choice, as
// nativeConfigWanted's values do, so a user-mode endpoint beside a system one never takes turns
// rewriting it. A target with no such values always has them.
func nativeConfigHasWantedValues(target string, opts nativeConfigOptions) bool {
	// A Codex config of the other exporter kind than codex_otlp_protocol names, sent to this
	// endpoint's collector, is still this endpoint's file. When its [otel] table is exactly what
	// Beacon last wrote there, the setting changed since, so it is rewritten: a person who was not
	// signed in when an administrator switched the kind gets it at the next refresh. Otherwise
	// (an earlier release wrote it, which recorded nothing, or an administrator's own block, such
	// as the gRPC one the MDM guides once gave) it is not rewritten for the transport alone, which
	// would fight an MDM policy on every run; its content setting is still judged, under the
	// endpoint it was recorded for. Install, repair and upgrades rewrite it.
	written := harness.WrittenEndpoint(target)
	contentKey := opts.endpointFor(target)
	switch {
	case harness.SameEndpoint(written, contentKey):
	case target == "codex" && (harness.SameEndpoint(written, opts.grpcEndpoint()) || harness.SameEndpoint(written, opts.httpEndpoint())):
		if harness.WrittenCodexOTELIsBeacons() {
			return false
		}
		contentKey = written
	case target == "claude" || target == "codex":
		return true
	}
	switch target {
	case "claude":
		env := harness.WrittenClaudeEnv()
		if !opts.OmitContent {
			return !(harness.WrittenContentWasMetadata(target, opts.grpcEndpoint()) && claudeHoldsMetadataContent(env))
		}
		for key, value := range claudeWantedEnv(opts) {
			if env[key] != value {
				return false
			}
		}
	case "codex":
		otel := harness.WrittenCodexOTEL()
		logUserPrompt, set := otel["log_user_prompt"].(bool)
		if !opts.OmitContent {
			return !(harness.WrittenContentWasMetadata(target, contentKey) && set && !logUserPrompt)
		}
		return set && !logUserPrompt
	}
	return true
}

// claudeHoldsMetadataContent reports whether env holds every value metadata content writes.
func claudeHoldsMetadataContent(env map[string]string) bool {
	metadata := claudeWantedEnv(nativeConfigOptions{OmitContent: true})
	for key, value := range metadata {
		if env[key] != value {
			return false
		}
	}
	return len(metadata) > 0
}

// claudeWantedEnv is the part of a person's Claude Code env that metadata content sets.
func claudeWantedEnv(opts nativeConfigOptions) map[string]string {
	want := map[string]string{}
	if opts.OmitContent {
		claudeotel.OmitContent(want)
	}
	return want
}

// nativeConfigWanted is what target's file must hold for the endpoint's chosen settings.
func nativeConfigWanted(target string, opts nativeConfigOptions) map[string]string {
	want := map[string]string{}
	if target == "claude" {
		temporality := opts.MetricsTemporality
		if temporality == "" {
			temporality = "delta"
		}
		want[claudeotel.MetricsTemporalityKey] = temporality
	}
	return want
}

// hookTargetNeedsWrite reports whether a target's hooks are missing or written in a form the
// runtime will not run. An installed target with a condition of its own (goose "disabled" in its
// settings) is left alone: rewriting its hooks would not change it.
func hookTargetNeedsWrite(status hookTargetResult) bool {
	return !status.Installed || status.Status == "needs_reinstall" || copilotManagedNeedsUserHook(status.Raw)
}

// countCodexHome counts Codex as detected when this person has a Codex home (CODEX_HOME, else
// ~/.codex), which Codex creates on first run. Discovery finds Codex only on PATH, and the per-user
// step misses the many places a person's Codex lives that PATH does not reach here: a version
// manager's directory, or on Windows the per-user npm directory, which the child running as SYSTEM
// must not run anyway. Only this step counts the home: the endpoint's own discovery deliberately
// does not.
func countCodexHome(discovered []harness.Harness) {
	for i := range discovered {
		found := &discovered[i]
		if found.Name != asymptoteobserve.HarnessCodexCLI || found.Detected || found.ConfigPath == "" {
			continue
		}
		if info, err := os.Stat(filepath.Dir(found.ConfigPath)); err == nil && info.IsDir() {
			found.Detected = true
		}
	}
}

// loadUserHookConfig is the config `beacon endpoint hooks install --log-path <log>` uses when a
// system repair runs it as the person: their own user-mode config if they have one, pointed at the
// system log.
func loadUserHookConfig(logPath string) endpointconfig.Config {
	if cfg, err := endpointconfig.Load(true); err == nil {
		cfg.LogPath = logPath
		return cfg
	}
	return endpointconfig.Default(true, logPath)
}

// userBinDirs are where a person's own command-line runtimes are usually installed. sudo and
// runuser hand the child a fixed PATH, which would hide every runtime found only on PATH.
func userBinDirs(home string) []string {
	if runtime.GOOS == "windows" {
		// On Windows the child runs as SYSTEM with the person's profile swapped in and SYSTEM's
		// PATH, so the person's own PATH is read from their registry environment.
		env := userEnvironment(home)
		return windowsUserBinDirs(personGetenv(env.Vars, os.Getenv), env.Path)
	}
	dirs := []string{
		filepath.Join(home, ".local", "bin"),
		filepath.Join(home, "bin"),
		filepath.Join(home, ".npm-global", "bin"),
		filepath.Join(home, ".bun", "bin"),
		filepath.Join(home, ".volta", "bin"),
		filepath.Join(home, ".cargo", "bin"),
		// Version managers' shims and default versions, where npm -g installs under them.
		filepath.Join(home, ".asdf", "shims"),
		filepath.Join(home, ".local", "share", "mise", "shims"),
		filepath.Join(home, ".local", "share", "fnm", "aliases", "default", "bin"),
		filepath.Join(home, ".local", "share", "pnpm"),
	}
	dirs = append(dirs, nvmBinDirs(home)...)
	switch runtime.GOOS {
	case "darwin":
		dirs = append(dirs,
			filepath.Join(home, "Library", "Application Support", "fnm", "aliases", "default", "bin"),
			filepath.Join(home, "Library", "pnpm"),
			"/opt/homebrew/bin")
	case "linux":
		dirs = append(dirs, filepath.Join(home, ".linuxbrew", "bin"), "/home/linuxbrew/.linuxbrew/bin")
	}
	return append(dirs, "/usr/local/bin")
}

// nvmBinDirs is nvm's default version's bin directory when its alias names an installed version,
// else every installed version's, newest name last.
func nvmBinDirs(home string) []string {
	versions := filepath.Join(home, ".nvm", "versions", "node")
	if alias, err := os.ReadFile(filepath.Join(home, ".nvm", "alias", "default")); err == nil {
		name := strings.TrimSpace(string(alias))
		if !strings.HasPrefix(name, "v") {
			name = "v" + name
		}
		if dir := filepath.Join(versions, name, "bin"); filepath.Dir(filepath.Dir(dir)) == versions {
			if info, err := os.Stat(dir); err == nil && info.IsDir() {
				return []string{dir}
			}
		}
	}
	matches, _ := filepath.Glob(filepath.Join(versions, "v*", "bin"))
	return matches
}

// windowsUserBinDirs is a Windows person's PATH for detection: the Path of their own registry
// environment (HKU\<SID>\Environment), its %VARIABLES% expanded from the profile getenv names,
// then where npm, scoop, winget, uv, bun and cargo put a person's commands. A function of its
// inputs so it is tested off Windows.
func windowsUserBinDirs(getenv func(string) string, registryPath string) []string {
	var dirs []string
	for _, dir := range strings.Split(registryPath, ";") {
		if dir = strings.TrimSpace(expandPercentVariables(dir, getenv)); dir != "" {
			dirs = append(dirs, dir)
		}
	}
	join := func(base string, parts ...string) string {
		if base == "" {
			return ""
		}
		return strings.Join(append([]string{strings.TrimRight(base, `\`)}, parts...), `\`)
	}
	profile, appData, localAppData := getenv("USERPROFILE"), getenv("APPDATA"), getenv("LOCALAPPDATA")
	for _, dir := range []string{
		join(appData, "npm"),
		join(profile, ".local", "bin"),
		join(profile, "scoop", "shims"),
		join(localAppData, "Microsoft", "WinGet", "Links"),
		join(localAppData, "Programs"),
		join(profile, ".bun", "bin"),
		join(profile, ".cargo", "bin"),
	} {
		if dir != "" {
			dirs = append(dirs, dir)
		}
	}
	return dirs
}

// expandPercentVariables expands %NAME% as a REG_EXPAND_SZ value is expanded, leaving a name
// getenv does not know as written.
func expandPercentVariables(value string, getenv func(string) string) string {
	var out strings.Builder
	for {
		start := strings.IndexByte(value, '%')
		if start < 0 {
			break
		}
		end := strings.IndexByte(value[start+1:], '%')
		if end < 0 {
			break
		}
		name := value[start+1 : start+1+end]
		out.WriteString(value[:start])
		if expanded := getenv(name); name != "" && expanded != "" {
			out.WriteString(expanded)
		} else {
			out.WriteString(value[start : start+end+2])
		}
		value = value[start+end+2:]
	}
	out.WriteString(value)
	return out.String()
}

// userEnvironmentVars is a person's own environment from the registry: their Path, and their
// other variables by upper-cased name, all unexpanded.
type userEnvironmentVars struct {
	Path string
	Vars map[string]string
}

// userEnvironment reads the environment of the person whose profile is home from the registry;
// empty off Windows and when it cannot be read. A seam for tests.
var userEnvironment = readUserEnvironment

// personGetenv looks a variable up as the person's own session would: the profile folders the child
// was given (which name this person's profile), then the person's own variables, expanded from
// those, then the child's environment.
func personGetenv(vars map[string]string, base func(string) string) func(string) string {
	return func(name string) string {
		switch strings.ToUpper(name) {
		case "USERPROFILE", "APPDATA", "LOCALAPPDATA", "HOME":
			return base(name)
		}
		if value, ok := vars[strings.ToUpper(name)]; ok {
			return expandPercentVariables(value, base)
		}
		return base(name)
	}
}

// extendPathWithUserBins adds the person's usual bin directories to PATH, after what PATH already
// holds, and returns a function that puts PATH back.
func extendPathWithUserBins() func() {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return func() {}
	}
	previous, existed := os.LookupEnv("PATH")
	have := map[string]bool{}
	parts := filepath.SplitList(previous)
	for _, dir := range parts {
		have[dir] = true
	}
	for _, dir := range userBinDirs(home) {
		if !have[dir] {
			parts = append(parts, dir)
			have[dir] = true
		}
	}
	_ = os.Setenv("PATH", strings.Join(parts, string(os.PathListSeparator)))
	return func() {
		if existed {
			_ = os.Setenv("PATH", previous)
		} else {
			_ = os.Unsetenv("PATH")
		}
	}
}

// defaultRunAutoUserConfig runs apply-auto as one person: as that person through sudo or runuser
// on POSIX, so root never reads or writes their files itself, and as SYSTEM with their profile
// swapped in on Windows, as the hook repair does there (runHookRepairInProfile).
func defaultRunAutoUserConfig(info consoleUserInfo, logPath string, opts nativeConfigOptions, run userConfigRun) (autoUserConfigResult, error) {
	bin, err := cliaccess.PerPersonProgram()
	if err != nil {
		return autoUserConfigResult{}, err
	}
	args := []string{"endpoint", "user-config", "apply-auto",
		"--log-path", logPath,
		"--grpc-port", strconv.Itoa(opts.GRPCPort),
		"--http-port", strconv.Itoa(opts.effectiveHTTPPort())}
	args = append(args, opts.childArgs()...)
	if run.Selection != "" {
		args = append(args, "--harness", run.Selection)
	}
	if run.OnlyMissing {
		args = append(args, "--only-missing")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	var child *exec.Cmd
	if runtime.GOOS == "windows" {
		child = exec.CommandContext(ctx, bin, args...)
		env := os.Environ()
		for _, entry := range profileEnvironment(info.HomeDir) {
			env = append(env, entry[0]+"="+entry[1])
		}
		env = append(env, telemetry.OptOutEnv()...)
		child.Env = append(env, telemetry.InternalChildEnv())
	} else {
		child = consoleUserCommand(ctx, info, bin, args...)
	}
	var stderr bytes.Buffer
	child.Stderr = &stderr
	out, runErr := child.Output()
	var result autoUserConfigResult
	if err := json.Unmarshal(bytes.TrimSpace(out), &result); err != nil {
		if runErr != nil {
			return autoUserConfigResult{}, fmt.Errorf("set up runtimes for %s: %s: %w", info.Username, strings.TrimSpace(stderr.String()), runErr)
		}
		return autoUserConfigResult{}, fmt.Errorf("set up runtimes for %s: read result: %w", info.Username, err)
	}
	if text := strings.TrimSpace(stderr.String()); text != "" {
		fmt.Println(text)
	}
	if len(result.Failures) > 0 {
		return result, fmt.Errorf("set up runtimes for %s: %s", info.Username, strings.Join(result.Failures, "; "))
	}
	if runErr != nil {
		return result, fmt.Errorf("set up runtimes for %s: %w", info.Username, runErr)
	}
	return result, nil
}
