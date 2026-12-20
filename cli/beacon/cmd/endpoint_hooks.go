package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/claudesession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/codexsession"
	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	endpointhooks "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/hooks"
	"github.com/spf13/cobra"
)

var endpointHooksCmd = &cobra.Command{
	Use:   "hooks",
	Short: "Manage endpoint hook integrations",
}

var endpointHooksInstallCmd = &cobra.Command{
	Use:          "install",
	Short:        "Install endpoint hooks for supported harnesses",
	Args:         cobra.NoArgs,
	SilenceUsage: true,
	RunE:         runEndpointHooksInstall,
}

var endpointHooksUninstallCmd = &cobra.Command{
	Use:          "uninstall",
	Short:        "Uninstall endpoint hooks for supported harnesses",
	Args:         cobra.NoArgs,
	SilenceUsage: true,
	RunE:         runEndpointHooksUninstall,
}

var endpointHooksStatusCmd = &cobra.Command{
	Use:          "status",
	Short:        "Show endpoint hook integration status",
	Args:         cobra.NoArgs,
	SilenceUsage: true,
	RunE:         runEndpointHooksStatus,
}

func runEndpointHooksInstall(cmd *cobra.Command, args []string) error {
	targets, err := hookTargets()
	if err != nil {
		return err
	}
	if endpointOpts.dryRun {
		actions := []plannedAction{}
		for _, name := range targets {
			actions = append(actions, plannedAction{Action: "configure_harness", Target: name, Message: "install endpoint hook integration"})
		}
		return printPlannedActions(actions)
	}
	cfg := loadOrDefaultConfig()
	if bin, ok := enforcedHookBeacon(cmd.Context(), os.Stderr, cfg); ok {
		selection := []string{"--harness", strings.Join(targets, ",")}
		if endpointOpts.allTargets {
			// A sweep, so the enterprise binary skips what a sweep skips.
			selection = []string{"--all"}
		}
		if err := installHooksWithEnterpriseBeacon(cmd.Context(), bin, cfg, selection...); err != nil {
			// The enterprise binary has already said what went wrong.
			cmd.SilenceErrors = true
			return err
		}
		return nil
	}
	return withSystemPrivilegeHint(installEndpointHookTargets(os.Stderr, targets, cfg, endpointOpts.allTargets), cfg.UserMode)
}

// installEndpointHookTargets installs every target and returns the errors together, so one
// runtime's unreadable config never leaves the runtimes after it unconfigured. A target refused for
// a property of the machine rather than a failed write (a DeepSeek Harness that cannot load the
// hook bridge, a runtime config Beacon cannot parse, a Muse Code managed hooks slot another tool
// holds) is skipped with a warning when it was swept up by --all rather than named. Named
// explicitly it is an error.
func installEndpointHookTargets(warnings io.Writer, targets []string, cfg endpointconfig.Config, sweep bool) error {
	var errs []error
	for _, name := range targets {
		if err := installEndpointHookTarget(name, cfg); err != nil {
			if sweep && skipInHookSweep(warnings, err) {
				continue
			}
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// skipInHookSweep reports whether a --all sweep should go on past err, and warns when it does.
func skipInHookSweep(warnings io.Writer, err error) bool {
	var unavailable *endpointhooks.DshBridgeUnavailableError
	if errors.As(err, &unavailable) {
		fmt.Fprintf(warnings, "Warning: skipped DeepSeek Harness: %v\n", err)
		return true
	}
	var unreadable *endpointhooks.UnreadableConfigError
	if errors.As(err, &unreadable) {
		fmt.Fprintf(warnings, "Warning: skipped %s: %v\n", unreadable.Runtime, err)
		return true
	}
	var occupied *endpointhooks.MuseManagedHooksOccupiedError
	if errors.As(err, &occupied) {
		fmt.Fprintf(warnings, "Warning: skipped Muse Code: %v\n", err)
		return true
	}
	return false
}

func installEndpointHookTarget(name string, cfg endpointconfig.Config) error {
	return installEndpointHookTargetTo(os.Stdout, os.Stdout, name, cfg)
}

// installEndpointHookTargetTo installs one hook target. report gets the files written; notes gets
// what the person still has to do or know for the runtime to collect (a restart, a trust prompt, a
// scope caveat). The onboarding wizard's short closing drops the first and keeps the second.
func installEndpointHookTargetTo(report, notes io.Writer, name string, cfg endpointconfig.Config) error {
	target, ok, err := lookupHookTarget(name)
	if !ok {
		return err
	}
	if managed, err := installManagedHookTarget(report, target.Name, cfg); managed || err != nil {
		return err
	}
	status, err := target.Install(hookTargetOptions(cfg))
	if err != nil {
		return err
	}
	fmt.Fprintf(report, "%s installed: %s\n", target.Label, status.Path)
	printHookInstallNotes(report, notes, target.Name, status.Raw)
	return nil
}

// installManagedHookTarget writes target's hooks into its runtime's administrator layer when cfg
// puts them there (Codex, Copilot CLI, Cursor, Grok Build), and reports whether it did. Those
// files sit outside every home and serve every account, so they are root's to write whoever's home
// the run is in. False with no error means the target's hooks go into a home. A seam for tests.
var installManagedHookTarget = defaultInstallManagedHookTarget

func defaultInstallManagedHookTarget(report io.Writer, target string, cfg endpointconfig.Config) (bool, error) {
	switch {
	case target == "codex" && writesManagedCodexHooks(cfg):
		return installCodexHooksForSystem(report, cfg)
	case target == "copilot" && writesManagedCopilotHooks(cfg):
		return installCopilotHooksForSystem(report, cfg)
	case target == "cursor" && writesManagedCursorHooks(cfg):
		return installCursorHooksForSystem(report, cfg)
	case target == "grok" && writesManagedGrokHooks(cfg):
		return installGrokHooksForSystem(report, cfg)
	}
	return false, nil
}

// lookupHookTarget resolves a canonical target name. An empty name is no target and no error; an
// unknown one is an error.
func lookupHookTarget(name string) (endpointhooks.Target, bool, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return endpointhooks.Target{}, false, nil
	}
	target, ok := endpointhooks.LookupTarget(name)
	if !ok {
		return endpointhooks.Target{}, false, fmt.Errorf("unsupported hook harness %q", name)
	}
	return target, true, nil
}

func hookTargetOptions(cfg endpointconfig.Config) endpointhooks.RuntimeOptions {
	return endpointhooks.RuntimeOptions{
		Level:    endpointhooks.Level(endpointOpts.hookLevel),
		LogPath:  cfg.LogPath,
		UserMode: cfg.UserMode,
	}
}

// printHookInstallNotes prints what one runtime's install leaves to say beyond the file written:
// extra files to report, and what the person still has to do or know for the runtime to collect.
func printHookInstallNotes(report, notes io.Writer, name string, raw any) {
	project := endpointhooks.Level(endpointOpts.hookLevel) == endpointhooks.LevelProject
	switch name {
	case "claude":
		// Orca points CLAUDE_CONFIG_DIR at a profile it rebuilds from the person's own config, so
		// the installer wrote the own config instead; said so the env var does not look ignored.
		if _, orca := claudesession.InstallConfigDir(""); orca && !project {
			fmt.Fprintln(notes, "CLAUDE_CONFIG_DIR here is the profile Orca rebuilds from your own Claude Code config for the account it manages, so Beacon configured your own instead.")
		}
	case "codex":
		if _, orca, _ := codexsession.InstallHomeDir(""); orca && !project {
			fmt.Fprintln(notes, "CODEX_HOME here is the home Orca rebuilds from ~/.codex for the account it manages, so Beacon configured ~/.codex instead.")
		}
	case "opencode":
		status := raw.(endpointhooks.OpenCodeStatus)
		if len(status.IgnoredPluginPaths) > 0 {
			fmt.Fprintln(notes, status.Message)
		}
		if status.DefaultPluginPath != "" {
			fmt.Fprintf(notes, "Beacon's opencode plugin is also at %s, which OpenCode sessions started without OPENCODE_CONFIG_DIR use. OpenCode 1.x sessions started with it load both copies and record each event twice. If every OpenCode session sets OPENCODE_CONFIG_DIR, remove that file.\n", status.DefaultPluginPath)
		}
	case "kilo":
		// Kilo loads plugins from both directories, so a stale default copy would have
		// double-reported every event; install removed it, and the message says so.
		if status := raw.(endpointhooks.KiloStatus); status.DefaultPluginPath != "" {
			fmt.Fprintln(notes, status.Message)
		}
	case "pi":
		if project {
			fmt.Fprintln(notes, "Project-level Pi extensions are subject to Pi's project-trust prompt; a user-level install needs no further interaction.")
		}
	case "omp":
		if project {
			// Unlike Pi, Oh My Pi has no per-directory trust gate -- its own isProjectTrusted()
			// always returns true because `.omp` project inputs are loaded unconditionally. So the
			// note here is about scope rather than about a prompt: a project install covers one
			// checkout, and the operator's other Oh My Pi sessions stay uninstrumented.
			fmt.Fprintln(notes, "Project-level Oh My Pi extensions cover only this working directory; a user-level install follows the operator across checkouts.")
		}
	case "amp":
		// Amp loads plugins at startup and on its "plugins: reload" command, so a running Amp does
		// not record anything until one of the two happens. It goes to notes, which is still printed
		// when the onboarding wizard's short close discards the report of files written.
		fmt.Fprintln(notes, "Restart Amp, or run \"plugins: reload\" from its command palette, to load it.")
	case "openclaw":
		if project {
			// OpenClaw reads a workspace plugin root relative to the gateway's working directory,
			// which for a daemonized gateway is wherever the service manager started it rather
			// than the checkout the operator is thinking of. A user-level install follows the
			// gateway regardless, which is why it is the default.
			fmt.Fprintln(notes, "Project-level OpenClaw plugins are discovered relative to the gateway's workspace, not the directory you install from; a user-level install follows the gateway.")
		}
		// OpenClaw gates conversation hooks behind a config key Beacon does not write, and an
		// allowlisted config has to name the plugin. Printed at install time because the symptom
		// otherwise is partial telemetry that looks like working telemetry.
		for _, advice := range raw.(endpointhooks.OpenClawStatus).ConfigAdvice {
			fmt.Fprintln(notes, advice)
		}
		fmt.Fprintln(notes, "Restart the gateway, or run `openclaw plugins reload beacon-endpoint`, for OpenClaw to pick the plugin up.")
	case "grok":
		if status := raw.(endpointhooks.GrokStatus); strings.Contains(status.Message, "/hooks-trust") {
			fmt.Fprintln(notes, status.Message)
		}
	case "openhands":
		// Said at user scope only, because it is the case where a successful install still collects
		// nothing. OpenHands reads the first hooks.json it finds rather than merging the two, and
		// the agent server behind the CLI and the GUI reads only the project file -- so a
		// user-scope install is right for someone driving the SDK directly and silently inert for
		// everyone else. Better to say it here than to have somebody discover it from an empty log.
		if !project {
			fmt.Fprintln(notes, "OpenHands reads a repository's own .openhands/hooks.json in preference to this one, "+
				"and its agent server (used by the CLI and the GUI) reads only the repository file. "+
				"Run the install again with --level project inside a repository to cover those.")
		}
	case "dsh":
		status := raw.(endpointhooks.DshStatus)
		// Both paths, because the install is two files and the mount is the half an operator is
		// least likely to guess at. Naming only the hooks file would send somebody looking for a
		// mount that is not there.
		if status.PathMounted {
			fmt.Fprintf(report, "DeepSeek Harness hook bridge: already mounted by path, no row written (%s)\n", status.Bridge.Summary())
		} else {
			fmt.Fprintf(report, "DeepSeek Harness hook bridge mounted in: %s\n", status.PatchPath)
		}
		// A row mounted by package name resolves only in profiles that have the bridge installed;
		// the others boot with "1 entry did not activate" and run without hooks. Said here so
		// that warning is expected rather than a surprise.
		if status.Bridge != nil && !status.PathMounted {
			if missing := status.Bridge.ProfilesWithoutBridge(); len(missing) > 0 {
				fmt.Fprintf(notes, "DeepSeek Harness profile(s) %s do not have the hook bridge installed and will boot without hooks. "+
					"To add it to one: %s\n", strings.Join(missing, ", "), status.Bridge.InstallCommand(missing[0]))
			}
		}
		// Said on every install, because a running dsh will not pick this up on its own unless the
		// profile enabled HMR -- and the symptom otherwise is a successful install collecting
		// nothing until the next restart, which reads as a broken install.
		fmt.Fprintln(notes, "Restart dsh (or rely on its config watcher, if your profile enables HMR) for the hooks to take effect.")
	case "auggie":
		// Not confirmed whether a running Auggie session reloads its settings, so say what is
		// certain to work.
		fmt.Fprintln(notes, "Auggie CLI: a session already running may keep the hooks it loaded; start a new one to be sure Beacon's run.")
	case "crush":
		fmt.Fprintln(notes, "Crush: start a new session for the hooks to load. Crush hooks carry no prompt text and no token usage, so prompts and tokens are not recorded on this runtime yet.")
	case "vibe":
		// Vibe reads hooks.toml when a session starts, so a running session keeps the hooks it
		// started with.
		fmt.Fprintln(notes, "Start a new Vibe session for the hooks to take effect.")
	case "goose":
		// A disabledPlugins entry or a project plugin of the same name keeps goose from running
		// the hooks just written; the message names which, and it is said only then.
		if status := raw.(endpointhooks.GooseStatus); status.Condition() != "" {
			fmt.Fprintln(notes, status.Message)
		}
		fmt.Fprintln(notes, "Start a new goose session (or restart the desktop app) for the plugin to be discovered.")
	case "junie":
		// Junie reloads config.json when it changes, so a running session picks the hooks up. What
		// is worth saying is the one event Beacon leaves alone on purpose.
		fmt.Fprintln(notes, "Junie CLI: no PermissionRequest hook is installed, because on Junie a hook there that exits 0 approves the action; approvals are not recorded on this runtime.")
	case "kimi":
		// Said on every install, because Kimi Code reads config.toml once at startup: a running
		// session will not pick these up, and the symptom is a successful install collecting
		// nothing until the next `kimi`, which reads as a broken install.
		fmt.Fprintln(notes, "Start a new Kimi Code session (or run /reload) for the hooks to take effect.")
	case "cortex":
		// Cortex Code reads its hooks when a session starts, so a running session keeps the
		// hooks it started with.
		fmt.Fprintln(notes, "Start a new Cortex Code session for the hooks to take effect.")
	case "muse":
		// Both paths, because an install is only complete with both and neither is guessable from
		// the other: Beacon owns the hooks file, while the settings key that makes Muse read it
		// lives in the user's own settings.json. Anyone verifying the install by hand needs to look
		// at both files.
		fmt.Fprintf(report, "Muse Code settings updated: %s\n", raw.(endpointhooks.MuseStatus).SettingsPath)
	case "qwen":
		// Printed only when it applies. A project-level install into an untrusted folder writes a
		// file that does nothing until the user trusts the folder, and silence there would read as
		// "collecting".
		if status := raw.(endpointhooks.QwenStatus); strings.Contains(status.Message, "trusted") {
			fmt.Fprintln(notes, status.Message)
		}
	case "hermes":
		fmt.Fprintln(notes, "Hermes may prompt to trust new shell hooks on first use; use HERMES_ACCEPT_HOOKS=1 or hooks_auto_accept: true for non-TTY runs.")
	case "devin-desktop":
		fmt.Fprintln(notes, "Devin Desktop hook files are installed; generate a Desktop event and check the runtime log to validate execution.")
	}
}

func runEndpointHooksUninstall(cmd *cobra.Command, args []string) error {
	if endpointOpts.hooksOnlyLog != "" {
		return uninstallHooksWritingTo(os.Stdout, endpointOpts.hooksOnlyLog, endpointhooks.Level(endpointOpts.hookLevel))
	}
	targets, err := hookTargets()
	if err != nil {
		return err
	}
	if endpointOpts.dryRun {
		actions := []plannedAction{}
		for _, name := range targets {
			actions = append(actions, plannedAction{Action: "remove_hook", Target: name, Message: "uninstall endpoint hook integration"})
		}
		return printPlannedActions(actions)
	}
	return uninstallEndpointHookTargets(os.Stderr, targets, loadOrDefaultConfig(), endpointOpts.allTargets)
}

// uninstallEndpointHookTargets removes each target in turn and stops at the first error, with the
// same sweep exceptions as installEndpointHookTargets.
func uninstallEndpointHookTargets(warnings io.Writer, targets []string, cfg endpointconfig.Config, sweep bool) error {
	for _, name := range targets {
		if err := uninstallEndpointHookTarget(name, cfg); err != nil {
			if sweep && skipInHookSweep(warnings, err) {
				continue
			}
			return err
		}
	}
	return nil
}

func uninstallEndpointHookTarget(name string, cfg endpointconfig.Config) error {
	target, ok, err := lookupHookTarget(name)
	if !ok {
		return err
	}
	if target.Name == "codex" && writesManagedCodexHooks(cfg) {
		status, err := endpointhooks.UninstallCodexManaged()
		if err != nil {
			return err
		}
		fmt.Println(status.Message)
	}
	if target.Name == "copilot" && writesManagedCopilotHooks(cfg) {
		status, err := endpointhooks.UninstallCopilotManaged()
		if err != nil {
			return err
		}
		fmt.Println(status.Message)
	}
	if target.Name == "cursor" && writesManagedCursorHooks(cfg) {
		status, err := endpointhooks.UninstallCursorManaged()
		if err != nil {
			return err
		}
		fmt.Println(status.Message)
	}
	if target.Name == "grok" && writesManagedGrokHooks(cfg) {
		status, err := endpointhooks.UninstallGrokManaged()
		if err != nil {
			return err
		}
		fmt.Println(status.Message)
	}
	status, err := target.Uninstall(hookTargetOptions(cfg))
	if err != nil {
		return err
	}
	fmt.Println(status.Message)
	return nil
}

func runEndpointHooksStatus(cmd *cobra.Command, args []string) error {
	names, err := hookTargets()
	if err != nil {
		return err
	}
	cfg := loadOrDefaultConfig()
	type row struct {
		target endpointhooks.Target
		status endpointhooks.TargetStatus
	}
	rows := []row{}
	raw := map[string]any{}
	for _, name := range names {
		target, ok, err := lookupHookTarget(name)
		if !ok {
			if err != nil {
				return err
			}
			continue
		}
		status := target.Status(hookTargetOptions(cfg))
		rows = append(rows, row{target, status})
		raw[target.Name] = status.Raw
	}
	if endpointOpts.jsonOutput {
		return json.NewEncoder(os.Stdout).Encode(raw)
	}
	for _, row := range rows {
		status := row.status
		fmt.Printf("%s: installed=%t", row.target.Label, status.Installed)
		if status.NeedsReinstall {
			fmt.Print(" needs_reinstall=true")
		}
		if status.Condition != "" {
			fmt.Printf(" %s=true", status.Condition)
		}
		fmt.Printf(" path=%s", status.Path)
		switch row.target.Name {
		case "dsh":
			// Both paths, and here it is diagnostic rather than informational: installed is the
			// conjunction of the two files, so an operator reading installed=false needs to know
			// which one to look at.
			dsh := status.Raw.(endpointhooks.DshStatus)
			fmt.Printf(" active=%t patch=%s", dsh.Active, dsh.PatchPath)
		case "muse":
			fmt.Printf(" settings=%s", status.Raw.(endpointhooks.MuseStatus).SettingsPath)
		case "crush":
			// Installed covers stale and modified entries too, so the state says which.
			fmt.Printf(" state=%s", status.Raw.(endpointhooks.CrushStatus).State)
		}
		fmt.Println()
		fmt.Println(status.Message)
		switch row.target.Name {
		case "dsh":
			if dsh := status.Raw.(endpointhooks.DshStatus); dsh.Bridge != nil && !dsh.Installed {
				fmt.Println(dsh.Bridge.Summary())
			}
		case "openclaw":
			// An installed plugin with conversation access withheld collects everything except
			// tokens and agent messages, which reads as working until somebody looks for a token
			// count. Surfaced on every status check rather than only at install.
			for _, advice := range status.Raw.(endpointhooks.OpenClawStatus).ConfigAdvice {
				fmt.Println(advice)
			}
		}
	}
	return nil
}
