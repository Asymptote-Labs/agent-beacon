package cmd

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"
)

// e2bHooksDropIn is the Claude Code managed-settings drop-in the E2B setup script writes. An E2B
// sandbox runs commands as `user`, and a template may switch to any other account, so the hooks go
// where Claude Code reads them for every account rather than into one user's settings.
const e2bHooksDropIn = "/etc/claude-code/managed-settings.d/beacon-e2b-hooks.json"

// e2bRunID is the run id a hook records and the shuttle names its object after; without a run id
// the shuttle uploads nothing. E2B sets E2B_SANDBOX_ID, the id its SDK, CLI and dashboard show, for
// every command started through the SDK or CLI, and Claude Code passes it on to its hooks.
const e2bRunID = `BEACON_RUN_ID="${BEACON_RUN_ID:-$E2B_SANDBOX_ID}"`

// E2B empties /tmp when it boots a template it has built, so the setup script installs
// beacon-hooks outside it, and has systemd-tmpfiles make /tmp/beacon, where the hooks write the log
// and the upload state, on every boot, writable by every account with the sticky bit.
const (
	e2bBinDir   = "/opt/beacon/bin"
	e2bTmpfiles = "/etc/tmpfiles.d/beacon.conf"
)

var cloudE2BCmd = &cobra.Command{
	Use:   "e2b",
	Short: "Generate E2B sandbox telemetry setup",
}

var cloudE2BPrintHooksCmd = &cobra.Command{
	Use:          "print-hooks",
	Short:        "Print Claude hook settings for agents running in E2B",
	SilenceUsage: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		if strings.TrimSpace(cloudOpts.binaryPath) == "" {
			return fmt.Errorf("--binary-path is required")
		}
		logPath, err := cloudLogPath(cloudOpts.logPath)
		if err != nil {
			return err
		}
		fmt.Print(renderE2BHooks(cloudOpts.binaryPath, logPath))
		return nil
	},
}

var cloudE2BPrintSetupCmd = &cobra.Command{
	Use:          "print-setup",
	Short:        "Print a script that installs Beacon and its Claude hooks while an E2B template builds",
	SilenceUsage: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		rendered, err := renderE2BSetup(cloudOpts.version)
		if err != nil {
			return err
		}
		fmt.Print(rendered)
		return nil
	},
}

func init() {
	cloudCmd.AddCommand(cloudE2BCmd)
	cloudE2BCmd.AddCommand(cloudE2BPrintHooksCmd)
	cloudE2BCmd.AddCommand(cloudE2BPrintSetupCmd)

	cloudE2BPrintHooksCmd.Flags().StringVar(&cloudOpts.binaryPath, "binary-path", "", "Path to beacon-hooks inside the E2B sandbox")
	cloudE2BPrintHooksCmd.Flags().StringVar(&cloudOpts.logPath, "log-path", "/tmp/beacon/runtime.jsonl", "Cloud sandbox runtime JSONL path")
	cloudE2BPrintSetupCmd.Flags().StringVar(&cloudOpts.version, "version", "", "Beacon release tag to download, such as v1.3.71")
}

// renderE2BHooks is the Claude hook set for an E2B sandbox. Each command marks the session as a
// cloud run, which turns the shuttle on, and names the provider and run.
func renderE2BHooks(binaryPath, logPath string) string {
	prefix := fmt.Sprintf("BEACON_ENDPOINT_MODE=1 BEACON_ORIGIN=cloud BEACON_RUN_PROVIDER=e2b BEACON_RUN_EPHEMERAL=true %s BEACON_ENDPOINT_LOG=%s %s --platform claude",
		e2bRunID, shellQuote(logPath), shellQuote(binaryPath))
	return renderClaudeCloudHooks(prefix)
}

// renderE2BSetup is the script an E2B template runs as root while it builds. The template keeps
// what it writes outside /tmp, so every sandbox started from the template records its agent
// sessions.
func renderE2BSetup(version string) (string, error) {
	return renderClaudeDropInSetup(version, `# Beacon for E2B. Run it as root while the template builds, from a template that copies it in:
#   .copy("beacon-e2b-setup.sh", "/opt/beacon-e2b-setup.sh")
#   .run_cmd("bash /opt/beacon-e2b-setup.sh", user="root")
# Run one Claude Code session at a time in each sandbox: no overlapping claude processes from
# parallel or background commands. Sessions in one sandbox share one log and run id, so a session
# that starts while another runs loses the earlier one's events. Sessions one after another are
# each uploaded.`,
		`install curl and ca-certificates in the template before this step`,
		e2bBinDir, `# E2B empties /tmp when it boots the built template; systemd-tmpfiles makes /tmp/beacon again.
mkdir -p "$(dirname `+e2bTmpfiles+`)"
echo 'd /tmp/beacon 1777 root root -' > `+e2bTmpfiles+`
`, e2bHooksDropIn, renderE2BHooks(e2bBinDir+"/beacon-hooks", "/tmp/beacon/runtime.jsonl"))
}
