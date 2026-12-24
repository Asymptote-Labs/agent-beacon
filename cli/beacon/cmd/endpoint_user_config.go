package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/cliaccess"
	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/diagnostics"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/harness"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/writer"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/userfile"
	"github.com/spf13/cobra"
)

var endpointUserConfigCmd = &cobra.Command{
	Use:    "user-config",
	Short:  "Repair active user endpoint runtime configuration",
	Hidden: true,
}

var endpointUserConfigRepairInstalledCmd = &cobra.Command{
	Use:          "repair-installed",
	Short:        "Repair active console user runtime configuration for a system endpoint",
	Hidden:       true,
	SilenceUsage: true,
	RunE:         runEndpointUserConfigRepairInstalled,
}

type endpointUserConfigRepairResult struct {
	User                string   `json:"user,omitempty"`
	HomeDir             string   `json:"home_dir,omitempty"`
	RuntimeLogPath      string   `json:"runtime_log_path,omitempty"`
	NativeConfigTargets []string `json:"native_config_targets,omitempty"`
	NativeConfigPaths   []string `json:"native_config_paths,omitempty"`
	HookTargets         []string `json:"hook_targets,omitempty"`
	SkippedReason       string   `json:"skipped_reason,omitempty"`
	// Users holds one result per person configured, in the order they were resolved. The fields
	// above repeat the first of them, which is who this command configured when it configured only
	// one person, so a reader of the older single-user shape keeps working.
	Users []endpointUserConfigRepairResult `json:"users,omitempty"`
	// Error says why configuring this person failed, in a Users entry.
	Error string `json:"error,omitempty"`
}

type userConfigTargets struct {
	native []string
	hooks  []string
	// auto leaves the choice to each person's own run (apply-auto), which detects the runtimes in
	// their home and on their PATH.
	auto bool
	// off is a selection that sets up nobody.
	off bool
}

var (
	loadConfigForUserRepair = loadConfigForMode
	userConfigGOOS          = runtime.GOOS
)

func runEndpointUserConfigRepairInstalled(cmd *cobra.Command, args []string) error {
	result, err := repairInstalledEndpointUserConfig()
	if endpointOpts.jsonOutput {
		_ = json.NewEncoder(cmd.OutOrStdout()).Encode(result)
	} else {
		reportUserConfigRepair(cmd.OutOrStdout(), result)
	}
	return err
}

// reportUserConfigRepair says, in words, whose agent runtimes a root install pointed at the
// collector. A package postinstall runs as root, and the lines `endpoint install` prints before this
// describe root's own settings, so without this the install read as a success that had configured
// nobody who uses the machine -- or did configure them and never said so.
func reportUserConfigRepair(w io.Writer, result endpointUserConfigRepairResult) {
	if result.SkippedReason == "user_hooks_off" {
		fmt.Fprintln(w, "Not configuring anyone's agent runtimes: this endpoint's user_hooks setting is off.")
		return
	}
	if result.SkippedReason == "no_active_console_user" {
		fmt.Fprintln(w, "No logged-in user to configure: nobody is logged in, or only root is, so no one's agent runtime points at the collector yet.")
		fmt.Fprintln(w, "Each person who runs agents on this machine configures themselves once, logged in: "+
			diagnostics.ElevatedCommand("beacon endpoint user-config repair-installed --system"))
		return
	}
	for _, user := range result.Users {
		if user.Error != "" {
			fmt.Fprintf(w, "Could not configure %s (%s): %s\n", user.User, user.HomeDir, user.Error)
			continue
		}
		parts := []string{}
		if len(user.NativeConfigTargets) > 0 {
			parts = append(parts, "telemetry for "+strings.Join(user.NativeConfigTargets, ", "))
		}
		if len(user.HookTargets) > 0 {
			parts = append(parts, "hooks for "+strings.Join(user.HookTargets, ", "))
		}
		if len(parts) == 0 {
			parts = append(parts, "nothing to configure")
		}
		fmt.Fprintf(w, "Configured %s (%s): %s, writing to %s\n", user.User, user.HomeDir, strings.Join(parts, "; "), user.RuntimeLogPath)
	}
}

func repairInstalledEndpointUserConfig() (endpointUserConfigRepairResult, error) {
	if len(endpointOpts.configAccounts) > 0 && userConfigGOOS == "windows" {
		err := fmt.Errorf("--account is supported on Linux and macOS only")
		return endpointUserConfigRepairResult{Error: err.Error()}, err
	}
	if endpointUserMode() {
		return endpointUserConfigRepairResult{SkippedReason: "requires_system_endpoint"}, fmt.Errorf("endpoint user-config repair-installed is intended for system endpoint installs; pass --system")
	}
	var users []consoleUserInfo
	var err error
	if len(endpointOpts.configAccounts) > 0 {
		seen := map[string]bool{}
		var errs []error
		for _, name := range endpointOpts.configAccounts {
			name = strings.TrimSpace(name)
			info, ok, lookupErr := lookupConsoleUser(name)
			if lookupErr != nil {
				errs = append(errs, fmt.Errorf("cannot configure account %q: %w", name, lookupErr))
				continue
			}
			if !ok {
				errs = append(errs, fmt.Errorf("cannot configure account %q: no such account, or it is root or has no home directory", name))
				continue
			}
			if !seen[info.Username] {
				users = append(users, info)
				seen[info.Username] = true
			}
		}
		if len(errs) > 0 {
			joinedErr := errors.Join(errs...)
			return endpointUserConfigRepairResult{Error: joinedErr.Error()}, joinedErr
		}
	} else {
		users, err = activeConsoleUsers()
	}
	if err != nil {
		return endpointUserConfigRepairResult{}, err
	}
	if len(users) == 0 {
		return endpointUserConfigRepairResult{SkippedReason: "no_active_console_user"}, nil
	}

	cfg := loadConfigForUserRepair(false, endpointOpts.logPath)
	if cfg.LogPath == "" {
		cfg.LogPath = writer.DefaultPath(false)
	}
	// --harness wins; without it, what the endpoint records (`--user-hooks`, from a package's
	// BEACON_ENDPOINT_HARNESSES), and auto when it records nothing.
	selection := strings.TrimSpace(endpointOpts.userConfigHarnesses)
	if selection == "" {
		selection = cfg.UserHooksSelection()
	}
	targets, err := resolveUserConfigTargets(splitCSV(selection))
	if err != nil {
		return endpointUserConfigRepairResult{}, err
	}
	if targets.off {
		return endpointUserConfigRepairResult{SkippedReason: "user_hooks_off"}, nil
	}
	if !targets.auto && len(targets.native) == 0 && len(targets.hooks) == 0 {
		targets = userConfigTargets{auto: true}
	}

	// One person's broken home (a config file they made unparseable, a launcher that refuses them)
	// must not leave everyone after them unconfigured, so each is attempted and the failures are
	// reported together.
	var result endpointUserConfigRepairResult
	var errs []error
	for _, info := range users {
		one, err := repairEndpointUserConfigFor(info, cfg, targets)
		if err != nil {
			one.Error = err.Error()
			errs = append(errs, err)
		}
		result.Users = append(result.Users, one)
	}
	first := result.Users[0]
	result.User, result.HomeDir, result.RuntimeLogPath = first.User, first.HomeDir, first.RuntimeLogPath
	result.NativeConfigTargets, result.NativeConfigPaths, result.HookTargets = first.NativeConfigTargets, first.NativeConfigPaths, first.HookTargets
	// With its error, so a reader of the single-user shape never takes a failure for success.
	result.Error = first.Error
	return result, errors.Join(errs...)
}

// repairEndpointUserConfigFor points one person's runtimes at the collector.
func repairEndpointUserConfigFor(info consoleUserInfo, cfg endpointconfig.Config, targets userConfigTargets) (endpointUserConfigRepairResult, error) {
	result := endpointUserConfigRepairResult{User: info.Username, HomeDir: info.HomeDir, RuntimeLogPath: cfg.LogPath}
	if targets.auto {
		auto, err := runAutoUserConfig(info, cfg.LogPath, nativeConfigOptions{
			GRPCPort:            cfg.Collector.GRPCPort,
			HTTPPort:            cfg.Collector.HTTPPort,
			CaptureModelContext: cfg.ClaudeCaptureModelContext,
			OmitContent:         cfg.RuntimeTelemetryOmitsContent(),
			MetricsTemporality:  cfg.ClaudeMetricsTemporalityMode(),
			CodexOTLPProtocol:   cfg.CodexOTLPProtocolMode(),
		}, userConfigRun{Selection: endpointconfig.UserHooksAuto})
		result.NativeConfigTargets, result.NativeConfigPaths, result.HookTargets = auto.NativeConfigTargets, auto.NativeConfigPaths, auto.HookTargets
		return result, err
	}
	var errs []error
	nativeTargets, nativePaths, err := repairNativeRuntimeConfigForUser(info, cfg, targets.native)
	result.NativeConfigTargets, result.NativeConfigPaths = nativeTargets, nativePaths
	if err != nil {
		errs = append(errs, err)
	}
	if len(targets.hooks) > 0 {
		hookTargets, err := repairHookTargetsForUser(info, cfg.LogPath, targets.hooks)
		result.HookTargets = hookTargets
		if err != nil {
			errs = append(errs, err)
		}
	}
	return result, errors.Join(errs...)
}

func resolveUserConfigTargets(values []string) (userConfigTargets, error) {
	if len(values) == 1 {
		switch normalizeHarnessKey(values[0]) {
		case endpointconfig.UserHooksAuto:
			return userConfigTargets{auto: true}, nil
		case endpointconfig.UserHooksOff:
			return userConfigTargets{off: true}, nil
		case endpointconfig.UserHooksAll:
			all := allInstallableEndpointTargets()
			return resolveUserConfigTargets(append(append([]string{}, all.OTLP...), all.Hooks...))
		}
	}
	seenNative := map[string]bool{}
	seenHooks := map[string]bool{}
	targets := userConfigTargets{native: []string{}, hooks: []string{}}
	for _, value := range values {
		if strings.TrimSpace(value) == "" {
			continue
		}
		endpointTarget, endpointOK := normalizeEndpointTarget(value)
		hookTarget, hookOK := normalizeHookTarget(value)
		if !endpointOK && !hookOK {
			return userConfigTargets{}, fmt.Errorf("unsupported user config harness %q", value)
		}
		if endpointOK && endpointTarget.Kind == endpointTargetOTLP {
			switch endpointTarget.Name {
			case "claude", "codex", "gemini", "vscode", "copilot":
				// On Windows the OS-level skip applies to every account; on Unix each
				// account's SHELL, ZDOTDIR, and profile permissions are evaluated inside
				// that account's own applyNativeRuntimeConfig run.
				if endpointTarget.Name == "copilot" && runtime.GOOS == "windows" {
					break
				}
				if !seenNative[endpointTarget.Name] {
					targets.native = append(targets.native, endpointTarget.Name)
					seenNative[endpointTarget.Name] = true
				}
			}
		}
		if hookOK && !seenHooks[hookTarget] {
			targets.hooks = append(targets.hooks, hookTarget)
			seenHooks[hookTarget] = true
		}
	}
	return targets, nil
}

// nativeConfigOptions is what the native runtime configs are rendered from. It is passed to the
// child process on its command line, so it holds only plain values.
type nativeConfigOptions struct {
	GRPCPort            int
	HTTPPort            int
	CaptureModelContext bool
	// OmitContent is runtime_telemetry_content metadata, passed to the child as
	// --runtime-telemetry-content metadata.
	OmitContent bool
	// MetricsTemporality is the endpoint's claude_metrics_temporality, "delta" or "cumulative".
	MetricsTemporality string
	// CodexOTLPProtocol is the endpoint's codex_otlp_protocol, "http" (or empty) or "grpc", passed
	// to the child as --codex-otlp-protocol grpc.
	CodexOTLPProtocol string
}

// childArgs are the flags that carry o's options to an apply-native or apply-auto child.
func (o nativeConfigOptions) childArgs() []string {
	var args []string
	if o.CaptureModelContext {
		args = append(args, "--claude-capture-model-context")
	}
	if o.OmitContent {
		args = append(args, "--runtime-telemetry-content", endpointconfig.RuntimeTelemetryContentMetadata)
	}
	if o.codexGRPC() {
		args = append(args, "--codex-otlp-protocol", endpointconfig.CodexOTLPGRPC)
	}
	return appendMetricsTemporalityArg(args, o.MetricsTemporality)
}

func (o nativeConfigOptions) codexGRPC() bool {
	return o.CodexOTLPProtocol == endpointconfig.CodexOTLPGRPC
}

// parseChildContent reads a child's --runtime-telemetry-content.
func parseChildContent(value string) (bool, error) {
	mode, err := endpointconfig.ParseRuntimeTelemetryContent(value)
	return mode == endpointconfig.RuntimeTelemetryContentMetadata, err
}

// grpcEndpoint is the collector address Beacon writes for Claude Code.
func (o nativeConfigOptions) grpcEndpoint() string {
	return fmt.Sprintf("http://127.0.0.1:%d", o.GRPCPort)
}

// endpointFor is the collector address Beacon writes for target: Codex sends to the OTLP/HTTP
// receiver (codexOTELBlock says why) unless codex_otlp_protocol is grpc, Claude Code to the gRPC
// one.
func (o nativeConfigOptions) endpointFor(target string) string {
	if target == "codex" && !o.codexGRPC() {
		return o.httpEndpoint()
	}
	return o.grpcEndpoint()
}

func (o nativeConfigOptions) httpEndpoint() string {
	return fmt.Sprintf("http://127.0.0.1:%d", o.effectiveHTTPPort())
}

func (o nativeConfigOptions) effectiveHTTPPort() int {
	if o.HTTPPort > 0 {
		return o.HTTPPort
	}
	return endpointconfig.Default(false, "").Collector.HTTPPort
}

// nativeConfigResult is what apply-native reports back to the root-side repair.
type nativeConfigResult struct {
	Targets []string `json:"native_config_targets"`
	Paths   []string `json:"native_config_paths"`
}

var (
	// writeAsConsoleUser reports whether native config must be written by a child process running
	// as the console user rather than by this process. True for root on POSIX: see
	// repairNativeRuntimeConfigForUser.
	writeAsConsoleUser    = defaultWriteAsConsoleUser
	runNativeConfigAsUser = defaultRunNativeConfigAsUser
)

func defaultWriteAsConsoleUser() bool {
	return runtime.GOOS != "windows" && os.Geteuid() == 0
}

// repairNativeRuntimeConfigForUser points the console user's Claude Code, Codex and Gemini configs
// at the collector.
//
// A system install runs this as root, and root must not write into a home directory its owner
// controls. The writers read and write paths such as ~/.claude/settings.json and their backups with
// ordinary file calls, which follow symlinks: with ~/.claude linked to /etc, or settings.json to
// /etc/shadow, a root writer edits or copies system files, and the chown that used to hand the
// results back to the user then gave them ownership of the target. A package postinstall and the
// scheduled updater both run this unattended, so any code running as that user -- a package script,
// a prompt-injected agent -- could turn the next upgrade into root.
//
// So as root on POSIX the work runs in a child process that has dropped to the user, through the
// same runuser/sudo launcher hook repair uses. Every file is then created by the user, with the
// user's own permissions, and nothing needs chowning; a symlink the user planted can only lead to
// files they could already write. Windows keeps the in-process path, as LocalSystem from the MSI's
// custom action: there the writers go through internal/userfile, which confines every read and
// write to the profile with an os.Root, so a symlink or junction the user planted cannot lead out
// of it, and backups are created exclusively, never through a name planted in advance.
func repairNativeRuntimeConfigForUser(info consoleUserInfo, cfg endpointconfig.Config, targets []string) ([]string, []string, error) {
	if len(targets) == 0 {
		return nil, nil, nil
	}
	opts := nativeConfigOptions{
		GRPCPort:            cfg.Collector.GRPCPort,
		HTTPPort:            cfg.Collector.HTTPPort,
		CaptureModelContext: cfg.ClaudeCaptureModelContext,
		OmitContent:         cfg.RuntimeTelemetryOmitsContent(),
		MetricsTemporality:  cfg.ClaudeMetricsTemporalityMode(),
		CodexOTLPProtocol:   cfg.CodexOTLPProtocolMode(),
	}
	var result nativeConfigResult
	var err error
	if writeAsConsoleUser() {
		result, err = runNativeConfigAsUser(info, targets, opts)
	} else {
		result, err = withUserHome(info.HomeDir, func() (nativeConfigResult, error) {
			return applyNativeRuntimeConfig(targets, opts)
		})
	}
	return result.Targets, result.Paths, err
}

// applyNativeRuntimeConfig writes the native runtime configs into the home directory of whoever
// runs it.
func applyNativeRuntimeConfig(targets []string, opts nativeConfigOptions) (nativeConfigResult, error) {
	grpcEndpoint := opts.grpcEndpoint()
	httpEndpoint := fmt.Sprintf("http://127.0.0.1:%d", opts.effectiveHTTPPort())
	seen := map[string]bool{}
	result := nativeConfigResult{Targets: []string{}, Paths: []string{}}
	var errs []error
	for _, target := range targets {
		target = strings.TrimSpace(target)
		if seen[target] {
			continue
		}
		seen[target] = true
		var path string
		var err error
		switch target {
		case "claude":
			path, err = harness.ConfigureClaude(harness.ConfigureOptions{Endpoint: grpcEndpoint, UserMode: true, CaptureModelContext: opts.CaptureModelContext, OmitContent: opts.OmitContent, MetricsTemporality: opts.MetricsTemporality})
		case "codex":
			path, err = harness.ConfigureCodex(harness.ConfigureOptions{Endpoint: opts.endpointFor("codex"), UserMode: true, OmitContent: opts.OmitContent, CodexGRPC: opts.codexGRPC()})
		case "gemini":
			path, err = harness.ConfigureGemini(harness.ConfigureOptions{Endpoint: grpcEndpoint, UserMode: true})
		case "copilot":
			// Evaluate shell/profile support in the target user's own environment so a
			// root-run repair skips fish/tcsh/nu or read-only profiles per user instead
			// of checking root's SHELL/HOME or failing the repair.
			if harness.CopilotOTelAutoSkipReason() != "" {
				continue
			}
			res, err := harness.ConfigureCopilotCLI(harness.ConfigureOptions{Endpoint: httpEndpoint, UserMode: true})
			if err != nil {
				errs = append(errs, err)
				continue
			}
			if res.SettingsPath != "" {
				if err := collapseUserConfigBackups(res.SettingsPath); err != nil {
					errs = append(errs, err)
					continue
				}
				result.Paths = append(result.Paths, res.SettingsPath)
			}
			result.Paths = append(result.Paths, res.ProfilePaths...)
			result.Targets = append(result.Targets, target)
			continue
		case "vscode":
			path, err = harness.ConfigureVSCode(harness.VSCodeConfigOptions{Endpoint: httpEndpoint, PreserveCaptureContent: true})
		default:
			continue
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if err := collapseUserConfigBackups(path); err != nil {
			errs = append(errs, err)
			continue
		}
		result.Targets = append(result.Targets, target)
		result.Paths = append(result.Paths, path)
	}
	return result, errors.Join(errs...)
}

var endpointUserConfigApplyNativeCmd = &cobra.Command{
	Use:          "apply-native",
	Short:        "Point this user's native runtime configs at the local collector",
	Hidden:       true,
	SilenceUsage: true,
	Args:         cobra.NoArgs,
	RunE:         runEndpointUserConfigApplyNative,
}

var applyNativeOpts struct {
	harnesses           string
	grpcPort            int
	httpPort            int
	captureModelContext bool
	content             string
	metricsTemporality  string
	codexOTLPProtocol   string
}

// runEndpointUserConfigApplyNative is the child side of a root repair: it runs as the console user
// and writes only into that user's own home.
func runEndpointUserConfigApplyNative(cmd *cobra.Command, _ []string) error {
	if applyNativeOpts.grpcPort <= 0 || applyNativeOpts.grpcPort > 65535 {
		return fmt.Errorf("--grpc-port must be a TCP port, got %d", applyNativeOpts.grpcPort)
	}
	if applyNativeOpts.httpPort <= 0 || applyNativeOpts.httpPort > 65535 {
		return fmt.Errorf("--http-port must be a TCP port, got %d", applyNativeOpts.httpPort)
	}
	omitContent, err := parseChildContent(applyNativeOpts.content)
	if err != nil {
		return err
	}
	metricsTemporality, err := endpointconfig.ParseClaudeMetricsTemporality(applyNativeOpts.metricsTemporality)
	if err != nil {
		return err
	}
	codexProtocol, err := endpointconfig.ParseCodexOTLPProtocol(applyNativeOpts.codexOTLPProtocol)
	if err != nil {
		return err
	}
	result, err := applyNativeRuntimeConfig(splitCSV(applyNativeOpts.harnesses), nativeConfigOptions{
		GRPCPort:            applyNativeOpts.grpcPort,
		HTTPPort:            applyNativeOpts.httpPort,
		CaptureModelContext: applyNativeOpts.captureModelContext,
		OmitContent:         omitContent,
		MetricsTemporality:  metricsTemporality,
		CodexOTLPProtocol:   codexProtocol,
	})
	if encodeErr := json.NewEncoder(cmd.OutOrStdout()).Encode(result); encodeErr != nil && err == nil {
		return encodeErr
	}
	return err
}

func defaultRunNativeConfigAsUser(info consoleUserInfo, targets []string, opts nativeConfigOptions) (nativeConfigResult, error) {
	bin, err := cliaccess.PerPersonProgram()
	if err != nil {
		return nativeConfigResult{}, err
	}
	args := []string{"endpoint", "user-config", "apply-native",
		"--harness", strings.Join(targets, ","),
		"--grpc-port", strconv.Itoa(opts.GRPCPort),
		"--http-port", strconv.Itoa(opts.effectiveHTTPPort())}
	args = append(args, opts.childArgs()...)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := consoleUserCommand(ctx, info, bin, args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	var result nativeConfigResult
	unmarshalErr := json.Unmarshal(bytes.TrimSpace(out), &result)
	if err != nil {
		return result, fmt.Errorf("configure runtimes for %s: %s: %w", info.Username, strings.TrimSpace(stderr.String()), err)
	}
	if unmarshalErr != nil {
		return nativeConfigResult{}, fmt.Errorf("configure runtimes for %s: read result: %w", info.Username, unmarshalErr)
	}
	return result, nil
}

func collapseUserConfigBackups(path string) error {
	matches, err := filepath.Glob(path + ".beacon.*.bak")
	if err != nil || len(matches) == 0 {
		return err
	}
	sort.Strings(matches)
	latest := matches[len(matches)-1]
	// Through userfile: on Windows this runs as SYSTEM in the console user's profile, where any of
	// these names may be a link the user planted.
	data, err := userfile.ReadFile(latest)
	if err != nil {
		return err
	}
	if err := userfile.WriteFile(path+".beacon.bak", data, 0600); err != nil {
		return err
	}
	for _, match := range matches {
		if err := userfile.Remove(match); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

// appendMetricsTemporalityArg passes a per-person child a temporality other than the default, so
// the default leaves the child's command line as it was.
func appendMetricsTemporalityArg(args []string, temporality string) []string {
	if temporality == "" || temporality == endpointconfig.ClaudeMetricsDelta {
		return args
	}
	return append(args, "--claude-metrics-temporality", temporality)
}
