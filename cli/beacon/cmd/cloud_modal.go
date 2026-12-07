package cmd

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"
)

// modalHooksDropIn is the Claude Code managed-settings drop-in the Modal setup script writes. Claude
// Code reads managed settings for every account on the machine and adds their hooks to the
// account's own, so the hooks run whichever user the agent runs as (Claude Code refuses
// --dangerously-skip-permissions as root, so it is often not the user that built the image), and
// nothing the image put in that user's settings is replaced.
const modalHooksDropIn = "/etc/claude-code/managed-settings.d/beacon-modal-hooks.json"

// modalRunID is the run id a hook records and the shuttle names its object after. Modal sets
// MODAL_SANDBOX_ID in a Sandbox and MODAL_TASK_ID in every container, Functions included; without a
// run id the shuttle uploads nothing. A BEACON_RUN_ID the image or a Secret sets is kept.
const modalRunID = `BEACON_RUN_ID="${BEACON_RUN_ID:-${MODAL_SANDBOX_ID:-$MODAL_TASK_ID}}"`

var cloudModalCmd = &cobra.Command{
	Use:   "modal",
	Short: "Generate Modal sandbox telemetry setup",
}

var cloudModalPrintHooksCmd = &cobra.Command{
	Use:          "print-hooks",
	Short:        "Print Claude hook settings for agents running in Modal",
	SilenceUsage: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		if strings.TrimSpace(cloudOpts.binaryPath) == "" {
			return fmt.Errorf("--binary-path is required")
		}
		logPath, err := cloudLogPath(cloudOpts.logPath)
		if err != nil {
			return err
		}
		fmt.Print(renderModalHooks(cloudOpts.binaryPath, logPath))
		return nil
	},
}

var cloudModalPrintSetupCmd = &cobra.Command{
	Use:          "print-setup",
	Short:        "Print a script that installs Beacon and its Claude hooks while a Modal image builds",
	SilenceUsage: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		rendered, err := renderModalSetup(cloudOpts.version)
		if err != nil {
			return err
		}
		fmt.Print(rendered)
		return nil
	},
}

func init() {
	cloudCmd.AddCommand(cloudModalCmd)
	cloudModalCmd.AddCommand(cloudModalPrintHooksCmd)
	cloudModalCmd.AddCommand(cloudModalPrintSetupCmd)

	cloudModalPrintHooksCmd.Flags().StringVar(&cloudOpts.binaryPath, "binary-path", "", "Path to beacon-hooks inside the Modal container")
	cloudModalPrintHooksCmd.Flags().StringVar(&cloudOpts.logPath, "log-path", "/tmp/beacon/runtime.jsonl", "Cloud sandbox runtime JSONL path")
	cloudModalPrintSetupCmd.Flags().StringVar(&cloudOpts.version, "version", "", "Beacon release tag to download, such as v1.3.71")
}

// renderModalHooks is the Claude hook set for a Modal container. Each command marks the session as
// a cloud run, which turns the shuttle on, and names the provider and run.
func renderModalHooks(binaryPath, logPath string) string {
	prefix := fmt.Sprintf("BEACON_ENDPOINT_MODE=1 BEACON_ORIGIN=cloud BEACON_RUN_PROVIDER=modal BEACON_RUN_EPHEMERAL=true %s BEACON_ENDPOINT_LOG=%s %s --platform claude",
		modalRunID, shellQuote(logPath), shellQuote(binaryPath))
	return renderClaudeCloudHooks(prefix)
}

// renderModalSetup is the script a Modal image runs while it builds, through
// Image.add_local_file(..., copy=True).run_commands("bash <script>"). The image keeps what it
// writes, so every Sandbox or Function started from the image records its agent sessions.
func renderModalSetup(version string) (string, error) {
	if err := checkCloudReleaseTag(version); err != nil {
		return "", err
	}
	hooks := renderModalHooks("/tmp/beacon/bin/beacon-hooks", "/tmp/beacon/runtime.jsonl")
	if err := checkHereDocBody(hooks, cloudHooksDelimiter); err != nil {
		return "", err
	}
	return fmt.Sprintf(`#!/usr/bin/env bash
# Beacon for Modal. Run it while the image builds:
#   image.add_local_file("beacon-modal-setup.sh", "/opt/beacon-modal-setup.sh", copy=True)
#        .run_commands("bash /opt/beacon-modal-setup.sh")
# Run one Claude Code session at a time in each container: no @modal.concurrent on the Function,
# and no overlapping claude processes from parallel Sandbox.exec calls. Sessions in one container
# share one log and run id, so a session that starts while another runs loses the earlier one's
# events. Sessions one after another are each uploaded.
set -euo pipefail
# The agent may run as another account, which must read the binary and the hooks drop-in whatever
# umask the base image builds under.
umask 022
command -v curl >/dev/null || { echo 'Beacon needs curl: add .apt_install("curl", "ca-certificates") before this step' >&2; exit 1; }

BEACON_VERSION=%q
OS="linux"
case "$(uname -m)" in
  x86_64|amd64) ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  *) echo "unsupported arch $(uname -m)" >&2; exit 1 ;;
esac

ARCHIVE="beacon_${BEACON_VERSION#v}_${OS}_${ARCH}.tar.gz"
BASE="https://github.com/asymptote-labs/agent-beacon/releases/download/${BEACON_VERSION}"
mkdir -p /tmp/beacon/bin
curl -fsSL "${BASE}/${ARCHIVE}" -o "/tmp/beacon/${ARCHIVE}"
# Extracted as root, tar would keep the archive's owner (a CI uid), and an account with that uid
# could replace the binary every hook runs.
tar --no-same-owner -xzf "/tmp/beacon/${ARCHIVE}" -C /tmp/beacon/bin beacon-hooks
rm -f "/tmp/beacon/${ARCHIVE}"
chmod 0755 /tmp/beacon/bin /tmp/beacon/bin/beacon-hooks
# The agent may run as any account. The hooks write the log and the upload state here, so anyone may
# create files, and the sticky bit keeps them, and the root-owned bin directory, from being replaced.
chmod 1777 /tmp/beacon
echo "Beacon installed /tmp/beacon/bin/beacon-hooks"

mkdir -p "$(dirname %[2]s)"
cat > %[2]s <<'%[4]s'
%[3]s%[4]s
echo "Beacon wrote %[2]s"
`, version, modalHooksDropIn, hooks, cloudHooksDelimiter), nil
}
