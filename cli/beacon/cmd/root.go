package cmd

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/charmbracelet/lipgloss"
	"github.com/spf13/cobra"
	"github.com/spf13/cobra/doc"
	"golang.org/x/term"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/cliaccess"
	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/selfupdate"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/service"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/onboarding"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/telemetry"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/updatecheck"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/version"
)

var rootCmd = &cobra.Command{
	Use:   "beacon",
	Short: "Beacon Endpoint Agent - local AI runtime telemetry",
	Long: `Beacon Endpoint Agent discovers local AI agent runtimes, configures
local telemetry, and writes Wazuh-compatible JSON logs without requiring an
Beacon-hosted backend.`,
	Version:          version.GetVersion(),
	PersistentPreRun: startTelemetry,
	Run: func(cmd *cobra.Command, args []string) {
		if maybePrintRootUpdateNotice(cmd) {
			// This process is the old binary; the person runs the new one.
			return
		}
		printRootSplash(cmd)
	},
}

const (
	beaconPurple = "\x1b[38;5;141m"
	beaconOrange = "\x1b[38;5;208m"
	resetColor   = "\x1b[0m"
	boldColor    = "\x1b[1m"
	dimColor     = "\x1b[2m"
	underline    = "\x1b[4m"

	beaconCLIChangelogURL = "https://docs.beacon.sh/changelog/cli"
	beaconReleasesURL     = "https://github.com/asymptote-labs/agent-beacon/releases/latest"
)

var (
	rootNow                = time.Now
	rootStartUpdateRefresh = startDetachedUpdateRefresh
	rootDetectInstall      = selfupdate.DetectInstall
	rootChooseUpdate       = onboarding.ChooseWithNote
	rootRunUpdate          = runUpdateSteps
)

var beaconBanner = []string{
	"██████╗ ███████╗ █████╗  ██████╗ ██████╗ ███╗   ██╗",
	"██╔══██╗██╔════╝██╔══██╗██╔════╝██╔═══██╗████╗  ██║",
	"██████╔╝█████╗  ███████║██║     ██║   ██║██╔██╗ ██║",
	"██╔══██╗██╔══╝  ██╔══██║██║     ██║   ██║██║╚██╗██║",
	"██████╔╝███████╗██║  ██║╚██████╗╚██████╔╝██║ ╚████║",
	"╚═════╝ ╚══════╝╚═╝  ╚═╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═══╝",
}

// maybePrintRootUpdateNotice follows the Codex/Claude Code pattern: the notice comes from the
// cached result of an earlier lookup, so bare `beacon` never waits on the network. When the
// cache is older than updatecheck.CacheTTL it starts a detached `beacon version refresh` that
// updates the cache for the next run. BEACON_UPDATE_CHECK=0 or CI turns all of it off.
// It reports whether Beacon was just updated, in which case the caller stops.
func maybePrintRootUpdateNotice(cmd *cobra.Command) bool {
	in, inOK := cmd.InOrStdin().(*os.File)
	out, outOK := cmd.OutOrStdout().(*os.File)
	if !inOK || !outOK || !isTerminal(in) || !isTerminal(out) {
		return false
	}
	return showCachedUpdateNotice(in, out, shouldUseColor(out), os.Getenv)
}

// showCachedUpdateNotice offers the update as a prompt when this install has a command that
// updates it (Homebrew, the system package) and in is given, and otherwise draws the notice box.
func showCachedUpdateNotice(in io.Reader, out io.Writer, color bool, getenv func(string) string) bool {
	current := version.GetVersion()
	if updatecheck.Disabled(getenv) || !updatecheck.CanCheckVersion(current) {
		return false
	}

	path := updateCachePath()
	cache := updatecheck.LoadCache(path)
	if cache.Stale(rootNow()) {
		_ = rootStartUpdateRefresh()
	}
	result := cache.Notice(current)
	if !result.UpdateAvailable || cache.Skipped() {
		return false
	}
	install := rootDetectInstall()
	if steps := updateSteps(install); in != nil && len(steps) > 0 {
		return promptRootUpdate(in, out, result, adviceFor(install, "").command, steps, func() error {
			cache.SkippedVersion = cache.LatestVersion
			return updatecheck.SaveCache(path, cache)
		})
	}
	printRootUpdateNotice(out, result, color, install)
	return false
}

const (
	updateNow       = 0
	updateSkip      = 1
	updateSkipUntil = 2
)

// promptRootUpdate asks Codex's three questions: update now, skip, or skip this release.
// Esc and ^C skip. It reports whether the update ran and succeeded.
func promptRootUpdate(in io.Reader, out io.Writer, result updatecheck.Result, command string, steps [][]string, skipVersion func() error) bool {
	question := fmt.Sprintf("Update available · %s -> %s", result.CurrentVersion, result.LatestVersion)
	choice, err := rootChooseUpdate(in, out, question, "Release notes: "+beaconCLIChangelogURL, []onboarding.Option{
		{Label: fmt.Sprintf("Update now (runs `%s`)", command)},
		{Label: "Skip"},
		{Label: "Skip until next version"},
	})
	if err != nil {
		choice = updateSkip
	}
	switch choice {
	case updateNow:
		fmt.Fprintln(out)
		if err := rootRunUpdate(steps, in, out); err != nil {
			fmt.Fprintf(out, "\nUpdate failed: %v\nRun `%s` to try again.\n\n", err, command)
			return false
		}
		fmt.Fprintf(out, "\nBeacon updated to %s. Run `beacon` again to use it.\n", result.LatestVersion)
		return true
	case updateSkipUntil:
		if err := skipVersion(); err != nil {
			fmt.Fprintf(out, "Could not save the choice to skip %s: %v\n", result.LatestVersion, err)
		}
	}
	fmt.Fprintln(out)
	return false
}

// updateSteps are the commands that update this install in place, or none when nothing does.
func updateSteps(install selfupdate.Install) [][]string {
	switch install.Kind {
	case selfupdate.InstallHomebrew:
		return [][]string{{"brew", "update"}, {"brew", "upgrade", "beacon"}}
	case selfupdate.InstallSystemPkg:
		if runtime.GOOS == "windows" {
			return nil
		}
		bin := install.BinaryPath
		if bin == "" {
			bin = selfupdate.SystemBeaconPath()
		}
		apply := []string{bin, "endpoint", "update", "--apply"}
		if os.Geteuid() == 0 {
			return [][]string{apply}
		}
		return [][]string{append([]string{"sudo"}, apply...)}
	}
	return nil
}

// runUpdateSteps runs each step in this terminal, so brew's progress and sudo's password
// prompt reach the person, and stops at the first that fails.
func runUpdateSteps(steps [][]string, in io.Reader, out io.Writer) error {
	for _, step := range steps {
		child := exec.Command(step[0], step[1:]...)
		child.Stdin, child.Stdout, child.Stderr = in, out, os.Stderr
		if err := child.Run(); err != nil {
			return fmt.Errorf("%s: %w", strings.Join(step, " "), err)
		}
	}
	return nil
}

func updateCachePath() string {
	return filepath.Join(endpointconfig.BaseDir(true), updatecheck.CacheFile)
}

// startDetachedUpdateRefresh runs `beacon version refresh` in the background with no standard
// streams, so it outlives this process and never writes to the terminal.
func startDetachedUpdateRefresh() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	child := exec.Command(exe, "version", "refresh")
	child.Stdin, child.Stdout, child.Stderr = nil, nil, nil
	// Its own session, so closing the terminal right after `beacon` does not kill the lookup.
	child.SysProcAttr = service.DetachedProcAttrs()
	if err := child.Start(); err != nil {
		return err
	}
	return child.Process.Release()
}

// printRootUpdateNotice draws the notice as a box above the splash, the way Codex does, so an
// out-of-date install is hard to miss. A terminal too narrow for the box gets the same lines
// unboxed rather than a border that wraps.
func printRootUpdateNotice(out io.Writer, result updatecheck.Result, color bool, install selfupdate.Install) {
	style := func(code, text string) string {
		if !color {
			return text
		}
		return code + text + resetColor
	}
	lines := []string{
		"✨ " + style(boldColor+beaconOrange, "Update available!") + " " +
			style(boldColor, result.CurrentVersion+" -> "+result.LatestVersion),
	}
	advice := adviceFor(install, releaseDownloadURL(result))
	if advice.command != "" {
		lines = append(lines, "Run "+style(beaconPurple, advice.command)+" to update.")
	} else {
		lines = append(lines, "Download the new release:", style(underline+beaconPurple, advice.download))
		if advice.msi {
			lines = append(lines, msiAdvice)
		}
	}
	lines = append(lines, "", "See full release notes:", style(underline+beaconPurple, beaconCLIChangelogURL))

	inner := 0
	for _, line := range lines {
		inner = max(inner, lipgloss.Width(line))
	}
	if width := terminalWidth(out); width > 0 && inner+4 > width {
		for _, line := range lines {
			fmt.Fprintln(out, line)
		}
		fmt.Fprintln(out)
		return
	}
	border := func(text string) string { return style(dimColor, text) }
	fmt.Fprintln(out, border("╭"+strings.Repeat("─", inner+2)+"╮"))
	for _, line := range lines {
		pad := strings.Repeat(" ", inner-lipgloss.Width(line))
		fmt.Fprintln(out, border("│")+" "+line+pad+" "+border("│"))
	}
	fmt.Fprintln(out, border("╰"+strings.Repeat("─", inner+2)+"╯"))
	fmt.Fprintln(out)
}

func terminalWidth(out io.Writer) int {
	file, ok := out.(*os.File)
	if !ok || !isTerminal(file) {
		return 0
	}
	width, _, err := term.GetSize(int(file.Fd()))
	if err != nil {
		return 0
	}
	return width
}

// updateAdvice says how to update this install: the command for the tool that owns it, or the
// release download for installs that nothing updates in place.
type updateAdvice struct {
	command  string // run this to update, or
	download string // download the release from here
	msi      bool   // and then run the new MSI
}

func adviceFor(install selfupdate.Install, downloadURL string) updateAdvice {
	switch install.Kind {
	case selfupdate.InstallHomebrew:
		return updateAdvice{command: "brew update && brew upgrade beacon"}
	case selfupdate.InstallSystemPkg:
		return updateAdvice{command: "sudo beacon endpoint update --apply"}
	}
	// Tarballs, go install, the MSI and source builds have no in-place updater:
	// `beacon endpoint update` only applies to the system package.
	return updateAdvice{download: downloadURL, msi: isMSIInstall(install)}
}

const msiAdvice = "Then run the new BeaconEndpointAgent MSI; it upgrades this install in place."

func printUpdateAdvice(out io.Writer, install selfupdate.Install, downloadURL string) {
	advice := adviceFor(install, downloadURL)
	if advice.command != "" {
		fmt.Fprintf(out, "Update with: %s\n", advice.command)
		return
	}
	fmt.Fprintf(out, "Download: %s\n", advice.download)
	if advice.msi {
		fmt.Fprintln(out, msiAdvice)
	}
}

// msiBeaconPath is the beacon.exe the Windows MSI installs, or "" on other platforms.
var msiBeaconPath = func() string {
	if runtime.GOOS != "windows" {
		return ""
	}
	return selfupdate.SystemBeaconPath()
}

func isMSIInstall(install selfupdate.Install) bool {
	path := msiBeaconPath()
	return path != "" && strings.EqualFold(install.BinaryPath, path)
}

func releaseDownloadURL(result updatecheck.Result) string {
	if result.ReleaseURL != "" {
		return result.ReleaseURL
	}
	return beaconReleasesURL
}

func printRootSplash(cmd *cobra.Command) {
	out := cmd.OutOrStdout()
	cmd.SetOut(out)
	printBeaconBanner(out, shouldUseColor(out))
	fmt.Fprintln(out, "Self-improving memory for coding agents.")
	fmt.Fprintln(out)
	fmt.Fprintln(out, "Start with:")
	fmt.Fprintln(out, "  beacon endpoint install")
	fmt.Fprintln(out, "  beacon traces")
	fmt.Fprintln(out, "  beacon endpoint status")
	fmt.Fprintln(out, "  beacon endpoint wazuh print-config")
	fmt.Fprintln(out)
	_ = cmd.Usage()
}

func printBeaconBanner(out io.Writer, color bool) {
	if color {
		fmt.Fprint(out, beaconPurple)
	}
	for _, line := range beaconBanner {
		fmt.Fprintln(out, line)
	}
	if color {
		fmt.Fprint(out, resetColor)
	}
}

func shouldUseColor(out io.Writer) bool {
	if os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return false
	}
	file, ok := out.(*os.File)
	if !ok {
		return false
	}
	return isTerminal(file)
}

// isTerminal reports whether a file is an interactive terminal rather than a pipe,
// a redirect, or a file.
//
// Onboarding and the trace browser depend on this to stay out of the way of every
// non-interactive path: package postinstall scripts, MDM helpers, CI, and the
// packaging smoke tests all reach `endpoint install` without a terminal, and a
// full-screen prompt there would hang a fleet deployment.
//
// This used to test os.ModeCharDevice, which is also set on /dev/null and /dev/zero.
// `beacon endpoint install < /dev/null` therefore looked interactive, launched the
// wizard against an input that was already at EOF, and failed the install with
// "onboarding cancelled" -- the exact deployment shape the check exists to protect.
// A real isatty has no such hole.
func isTerminal(file *os.File) bool {
	if file == nil {
		return false
	}
	return term.IsTerminal(int(file.Fd()))
}

var completionCmd = &cobra.Command{
	Use:   "completion [bash|zsh|fish|powershell]",
	Short: "Generate shell completion scripts",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		switch args[0] {
		case "bash":
			return rootCmd.GenBashCompletion(os.Stdout)
		case "zsh":
			return rootCmd.GenZshCompletion(os.Stdout)
		case "fish":
			return rootCmd.GenFishCompletion(os.Stdout, true)
		case "powershell":
			return rootCmd.GenPowerShellCompletion(os.Stdout)
		default:
			return fmt.Errorf("unsupported shell %q", args[0])
		}
	},
}

var docsCmd = &cobra.Command{
	Use:          "docs --output <dir>",
	Short:        "Generate command reference markdown",
	SilenceUsage: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		output, err := cmd.Flags().GetString("output")
		if err != nil {
			return err
		}
		if output == "" {
			return fmt.Errorf("--output is required")
		}
		if err := os.MkdirAll(output, 0755); err != nil {
			return err
		}
		return doc.GenMarkdownTree(rootCmd, output)
	},
}

// Execute runs the root command
func Execute() {
	startDebugStackTimer(os.Stderr)
	if cliaccess.IsHelper() {
		if err := helperGate(rootCmd, os.Args[1:]); err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			exitProcess(1)
		}
	}
	if err := rootCmd.Execute(); err != nil {
		// A program beacon ran for the person (beacon packages run) ends beacon with its own status.
		var status *exitStatusError
		if errors.As(err, &status) {
			exitProcess(status.code)
		}
		exitProcess(1)
	}
	telemetry.Close()
}

// helperGate refuses, in the per-person helper of a system install with restricted CLI access,
// every command but the per-person steps (cliaccess.HelperCommands), before anything runs.
func helperGate(root *cobra.Command, args []string) error {
	found, _, err := root.Find(args)
	path := ""
	if err == nil && found != nil {
		path = strings.TrimSpace(strings.TrimPrefix(found.CommandPath(), root.Name()))
	}
	if err != nil || !cliaccess.HelperAllows(path) {
		return fmt.Errorf("this program is the per-person helper of a system Beacon install, and runs only the setup steps the install runs as each person; the beacon CLI on this machine is restricted to administrators (cli_access restricted)")
	}
	return nil
}

func init() {
	// Set version template
	rootCmd.SetVersionTemplate(`{{printf "beacon version %s\n" .Version}}`)

	// Add version flag shorthand
	rootCmd.Flags().BoolP("version", "v", false, "Print the version number")
	docsCmd.Flags().String("output", "", "Output directory for markdown command docs")
	rootCmd.AddCommand(completionCmd)
	rootCmd.AddCommand(docsCmd)
}
