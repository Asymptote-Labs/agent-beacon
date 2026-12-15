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

	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/harness"
	endpointhooks "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/hooks"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/telemetry"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/spf13/cobra"
)

const userHooksUsage = "Which agent runtimes a system install (--system) sets up in each signed-in person's own config: " +
	"auto (the default), the runtimes found in that person's home and on their PATH; off; all; or a comma-separated list. " +
	"Empty keeps the recorded setting"

func registerUserHooksFlag(c *cobra.Command) {
	c.Flags().StringVar(&endpointOpts.userHooks, "user-hooks", "", userHooksUsage)
}

// userHooksOption turns --user-hooks into the install option: "" when not given, so repair and
// package upgrades keep the recorded setting. A list is checked here, at install, rather than when
// the per-user step meets a name it does not know.
func userHooksOption() (string, error) {
	selection, err := endpointconfig.ParseUserHooks(endpointOpts.userHooks)
	if err != nil {
		return "", err
	}
	if selection == "" {
		return "", nil
	}
	if endpointUserMode() {
		return "", fmt.Errorf("--user-hooks %s applies to a system install; add --system (a user-mode endpoint is set up by `beacon endpoint install --harness`)", selection)
	}
	if _, err := resolveUserConfigTargets(splitCSV(selection)); err != nil {
		return "", fmt.Errorf("--user-hooks: %w", err)
	}
	return selection, nil
}

// autoUserConfigResult is what the apply-auto child reports back to the root-side repair: what it
// found and set up in its own home, and each target that failed, so one runtime's unreadable config
// is reported beside the others rather than stopping them.
type autoUserConfigResult struct {
	Detected            []string `json:"detected"`
	NativeConfigTargets []string `json:"native_config_targets"`
	NativeConfigPaths   []string `json:"native_config_paths"`
	HookTargets         []string `json:"hook_targets"`
	Failures            []string `json:"failures,omitempty"`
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
	captureModelContext bool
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
	if strings.TrimSpace(applyAutoOpts.logPath) == "" {
		return fmt.Errorf("--log-path is required")
	}
	result := applyAutoUserConfig(cmd.ErrOrStderr(), applyAutoOpts.logPath, nativeConfigOptions{
		GRPCPort:            applyAutoOpts.grpcPort,
		CaptureModelContext: applyAutoOpts.captureModelContext,
	})
	if err := json.NewEncoder(cmd.OutOrStdout()).Encode(result); err != nil {
		return err
	}
	if len(result.Failures) > 0 {
		cmd.SilenceErrors = true
		return fmt.Errorf("%d runtime(s) could not be set up", len(result.Failures))
	}
	return nil
}

// applyAutoUserConfig sets up the runtimes detected in this process's home: the native OTLP
// configs for those of Claude Code, Codex and Gemini CLI that are present, and the hooks auto
// selects, plus any Beacon hooks already installed there, refreshed. Every target is attempted;
// what failed is listed in the result. Messages for the person go to notes, so stdout carries only
// the result.
func applyAutoUserConfig(notes io.Writer, logPath string, opts nativeConfigOptions) autoUserConfigResult {
	restorePath := extendPathWithUserBins()
	defer restorePath()

	result := autoUserConfigResult{Detected: []string{}, NativeConfigTargets: []string{}, NativeConfigPaths: []string{}, HookTargets: []string{}}
	discovered := discoverUserHarnesses()
	countCodexHome(discovered)
	for _, found := range discovered {
		if found.Detected {
			result.Detected = append(result.Detected, found.Name)
		}
	}
	selection, err := resolveEndpointTargets(endpointHarnessAuto, discovered)
	if err != nil {
		result.Failures = append(result.Failures, err.Error())
		return result
	}
	for _, skipped := range selection.Skipped {
		fmt.Fprintf(notes, "Skipped %s: %s\n", skipped.Name, skipped.Reason)
	}

	for _, target := range selection.OTLP {
		switch target {
		case "claude", "codex", "gemini":
		default:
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
	for _, target := range selection.Hooks {
		targetSet[target] = true
	}
	statuses := hookStatusesWithConfig(endpointhooks.TargetNames(), cfg)
	for name, status := range statuses {
		if status.Installed {
			targetSet[name] = true
		}
	}
	targets := orderedRepairTargets(targetSet)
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
		// On Windows the child runs as SYSTEM with the person's profile swapped in, and keeps
		// SYSTEM's PATH; the runtimes found only on PATH are missed there unless installed machine
		// wide. Their config directories in the profile still count.
		return nil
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
func defaultRunAutoUserConfig(info consoleUserInfo, logPath string, opts nativeConfigOptions) (autoUserConfigResult, error) {
	bin, err := os.Executable()
	if err != nil {
		return autoUserConfigResult{}, err
	}
	args := []string{"endpoint", "user-config", "apply-auto",
		"--log-path", logPath,
		"--grpc-port", strconv.Itoa(opts.GRPCPort)}
	if opts.CaptureModelContext {
		args = append(args, "--claude-capture-model-context")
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
