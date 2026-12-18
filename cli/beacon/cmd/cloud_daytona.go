package cmd

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"
)

// daytonaHooksDropIn is the Claude Code managed-settings drop-in the Daytona setup script writes, for
// the reason modalHooksDropIn gives: a Daytona sandbox runs as root unless its image or create
// request names another user, and Claude Code refuses --dangerously-skip-permissions as root.
const daytonaHooksDropIn = "/etc/claude-code/managed-settings.d/beacon-daytona-hooks.json"

// daytonaRunID is the run id a hook records and the shuttle names its object after; without a run
// id the shuttle uploads nothing. A Daytona v2 sandbox sets DAYTONA_SANDBOX_ID to its internal
// UUID, not the sbx_… id the API, CLI and dashboard show, so a run that wants the dashboard's id
// sets BEACON_RUN_ID to it after create (sandbox.update_env), and the hooks keep that.
const daytonaRunID = `BEACON_RUN_ID="${BEACON_RUN_ID:-$DAYTONA_SANDBOX_ID}"`

var cloudDaytonaCmd = &cobra.Command{
	Use:   "daytona",
	Short: "Generate Daytona sandbox telemetry setup",
}

var cloudDaytonaPrintHooksCmd = &cobra.Command{
	Use:          "print-hooks",
	Short:        "Print Claude hook settings for agents running in Daytona",
	SilenceUsage: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		if strings.TrimSpace(cloudOpts.binaryPath) == "" {
			return fmt.Errorf("--binary-path is required")
		}
		logPath, err := cloudLogPath(cloudOpts.logPath)
		if err != nil {
			return err
		}
		fmt.Print(renderDaytonaHooks(cloudOpts.binaryPath, logPath))
		return nil
	},
}

var cloudDaytonaPrintSetupCmd = &cobra.Command{
	Use:          "print-setup",
	Short:        "Print a script that installs Beacon and its Claude hooks while a Daytona image builds",
	SilenceUsage: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		rendered, err := renderDaytonaSetup(cloudOpts.version)
		if err != nil {
			return err
		}
		fmt.Print(rendered)
		return nil
	},
}

func init() {
	cloudCmd.AddCommand(cloudDaytonaCmd)
	cloudDaytonaCmd.AddCommand(cloudDaytonaPrintHooksCmd)
	cloudDaytonaCmd.AddCommand(cloudDaytonaPrintSetupCmd)

	cloudDaytonaPrintHooksCmd.Flags().StringVar(&cloudOpts.binaryPath, "binary-path", "", "Path to beacon-hooks inside the Daytona sandbox")
	cloudDaytonaPrintHooksCmd.Flags().StringVar(&cloudOpts.logPath, "log-path", "/tmp/beacon/runtime.jsonl", "Cloud sandbox runtime JSONL path")
	cloudDaytonaPrintSetupCmd.Flags().StringVar(&cloudOpts.version, "version", "", "Beacon release tag to download, such as v1.3.71")
}

// renderDaytonaHooks is the Claude hook set for a Daytona sandbox. Each command marks the session
// as a cloud run, which turns the shuttle on, and names the provider and run.
func renderDaytonaHooks(binaryPath, logPath string) string {
	prefix := fmt.Sprintf("BEACON_ENDPOINT_MODE=1 BEACON_ORIGIN=cloud BEACON_RUN_PROVIDER=daytona BEACON_RUN_EPHEMERAL=true %s BEACON_ENDPOINT_LOG=%s %s --platform claude",
		daytonaRunID, shellQuote(logPath), shellQuote(binaryPath))
	return renderClaudeCloudHooks(prefix)
}

// renderDaytonaSetup is the script a Daytona image runs while it builds, from a Dockerfile that
// copies it in from the build context. The image keeps what it writes, so every sandbox started
// from the image records its agent sessions.
func renderDaytonaSetup(version string) (string, error) {
	return renderClaudeDropInSetup(version, `# Beacon for Daytona. Run it as root while the image builds, from a Dockerfile in the build context:
#   COPY beacon-daytona-setup.sh /opt/beacon-daytona-setup.sh
#   RUN bash /opt/beacon-daytona-setup.sh
# Run one Claude Code session at a time in each sandbox: no overlapping claude processes from
# parallel process.run or session commands. Sessions in one sandbox share one log and run id, so a
# session that starts while another runs loses the earlier one's events. Sessions one after another
# are each uploaded.`,
		`install curl and ca-certificates in the Dockerfile before this step`,
		cloudSandboxDir+"/bin", "", daytonaHooksDropIn, renderDaytonaHooks("/tmp/beacon/bin/beacon-hooks", "/tmp/beacon/runtime.jsonl"))
}
