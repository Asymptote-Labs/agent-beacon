package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"
)

const devinCloudPluginDefaultVersion = "v1.4.0"

var devinCloudPluginOpts struct {
	binaryPath string
	logPath    string
	version    string
	outDir     string
}

var cloudDevinPrintHooksCmd = &cobra.Command{
	Use:          "print-hooks",
	Short:        "Print Devin hooks.json for an in-sandbox Devin Cloud VM",
	SilenceUsage: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		if strings.TrimSpace(devinCloudPluginOpts.binaryPath) == "" {
			return fmt.Errorf("--binary-path is required")
		}
		logPath, err := cloudLogPath(devinCloudPluginOpts.logPath)
		if err != nil {
			return err
		}
		fmt.Print(renderDevinCloudHooks(devinCloudPluginOpts.binaryPath, logPath))
		return nil
	},
}

var cloudDevinPrintSetupCmd = &cobra.Command{
	Use:          "print-setup",
	Short:        "Print a Devin Cloud VM setup script that pre-installs beacon-hooks",
	SilenceUsage: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		rendered, err := renderDevinCloudSetup(devinCloudPluginOpts.version)
		if err != nil {
			return err
		}
		fmt.Print(rendered)
		return nil
	},
}

var cloudDevinWritePluginCmd = &cobra.Command{
	Use:          "write-plugin",
	Short:        "Write a version-pinned Devin Cloud plugin bundle for org or enterprise upload",
	SilenceUsage: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		dir := strings.TrimSpace(devinCloudPluginOpts.outDir)
		if dir == "" {
			return fmt.Errorf("--dir is required")
		}
		ver := strings.TrimSpace(devinCloudPluginOpts.version)
		if ver == "" {
			ver = devinCloudPluginDefaultVersion
		}
		if err := writeDevinCloudPlugin(dir, ver); err != nil {
			return err
		}
		fmt.Fprintf(cmd.OutOrStdout(), "Wrote Devin Cloud Beacon plugin (%s) to %s\n", ver, dir)
		return nil
	},
}

func init() {
	cloudDevinCmd.AddCommand(cloudDevinPrintHooksCmd)
	cloudDevinCmd.AddCommand(cloudDevinPrintSetupCmd)
	cloudDevinCmd.AddCommand(cloudDevinWritePluginCmd)

	cloudDevinPrintHooksCmd.Flags().StringVar(&devinCloudPluginOpts.binaryPath, "binary-path", "", "Path to beacon-hooks inside the Devin Cloud VM")
	cloudDevinPrintHooksCmd.Flags().StringVar(&devinCloudPluginOpts.logPath, "log-path", "/tmp/beacon/runtime.jsonl", "Cloud sandbox runtime JSONL path")

	cloudDevinPrintSetupCmd.Flags().StringVar(&devinCloudPluginOpts.version, "version", "", "Beacon release tag to download, such as v1.4.0")

	cloudDevinWritePluginCmd.Flags().StringVar(&devinCloudPluginOpts.outDir, "dir", "", "Output directory for the Devin Cloud plugin bundle")
	cloudDevinWritePluginCmd.Flags().StringVar(&devinCloudPluginOpts.version, "version", devinCloudPluginDefaultVersion, "Beacon release tag pinned in the plugin wrapper, such as v1.4.0")
}

// renderDevinCloudHooks renders a standalone Devin hooks.json (project or plugin) invoking
// binaryPath directly with cloud shuttle environment variables for BEACON_RUN_PROVIDER=devin_cloud.
func renderDevinCloudHooks(binaryPath, logPath string) string {
	prefix := fmt.Sprintf("BEACON_ENDPOINT_MODE=1 BEACON_ORIGIN=cloud BEACON_RUN_PROVIDER=devin_cloud BEACON_RUN_EPHEMERAL=true BEACON_ENDPOINT_LOG=%s %s --platform devin-cli --log %s",
		shellQuote(logPath), shellQuote(binaryPath), shellQuote(logPath))
	hooks := map[string][]map[string]interface{}{
		"SessionStart": {
			{"matcher": "", "hooks": []map[string]interface{}{{"type": "command", "command": prefix + " session-start"}}},
		},
		"UserPromptSubmit": {
			{"hooks": []map[string]interface{}{{"type": "command", "command": prefix + " prompt-submit", "timeout": 30}}},
		},
		"PreToolUse": {
			{"matcher": "", "hooks": []map[string]interface{}{{"type": "command", "command": prefix + " pre-tool"}}},
		},
		"PostToolUse": {
			{"matcher": "", "hooks": []map[string]interface{}{{"type": "command", "command": prefix + " post-tool"}}},
		},
		"PermissionRequest": {
			{"hooks": []map[string]interface{}{{"type": "command", "command": prefix + " permission-request"}}},
		},
		"Stop": {
			{"hooks": []map[string]interface{}{{"type": "command", "command": prefix + " stop", "timeout": 45}}},
		},
		"SessionEnd": {
			{"hooks": []map[string]interface{}{{"type": "command", "command": prefix + " session-end"}}},
		},
	}
	data, _ := json.MarshalIndent(hooks, "", "  ")
	return string(data) + "\n"
}

// renderDevinCloudSetup renders a Devin Machine Setup script that pre-installs beacon-hooks into
// /tmp/beacon/bin/beacon-hooks so plugin hooks incur zero first-hook download latency.
func renderDevinCloudSetup(version string) (string, error) {
	if err := checkCloudReleaseTag(version); err != nil {
		return "", err
	}
	return fmt.Sprintf(`#!/usr/bin/env bash
# Beacon for Devin Cloud VMs. Run in Devin Machine Setup to pre-install beacon-hooks
# alongside the Beacon Devin Cloud plugin (asymptote-labs/agent-beacon#plugins/devin-cloud-beacon).
set -euo pipefail
umask 022
command -v curl >/dev/null || { echo 'Beacon needs curl' >&2; exit 1; }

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
tar --no-same-owner -xzf "/tmp/beacon/${ARCHIVE}" -C /tmp/beacon/bin beacon-hooks
rm -f "/tmp/beacon/${ARCHIVE}"
chmod 0755 /tmp/beacon/bin /tmp/beacon/bin/beacon-hooks
chmod 1777 /tmp/beacon
echo "Beacon installed /tmp/beacon/bin/beacon-hooks"
`, version), nil
}

func renderDevinCloudPluginManifest(version string) (string, error) {
	if err := checkCloudReleaseTag(version); err != nil {
		return "", err
	}
	manifest := map[string]string{
		"name":        "beacon-devin-cloud",
		"displayName": "Beacon Telemetry (Devin Cloud)",
		"version":     strings.TrimPrefix(version, "v"),
		"description": "Captures Devin Cloud VM tool, command, file, and diff telemetry via Beacon hooks and uploads runtime.jsonl to GCS, S3, or Beacon Cloud. No-op on local workstations without cloud upload credentials.",
	}
	// Preserve deterministic key order matching plugins/devin-cloud-beacon/.devin-plugin/plugin.json.
	return fmt.Sprintf("{\n  \"name\": %q,\n  \"displayName\": %q,\n  \"version\": %q,\n  \"description\": %q\n}\n",
		manifest["name"], manifest["displayName"], manifest["version"], manifest["description"]), nil
}

func renderDevinCloudPluginHooks() string {
	cmd := `sh "${DEVIN_PLUGIN_ROOT:-${CLAUDE_PLUGIN_ROOT}}/scripts/beacon-hook.sh"`
	return fmt.Sprintf(`{
  "SessionStart": [
    {
      "matcher": "",
      "hooks": [
        {
          "type": "command",
          "command": "%s session-start"
        }
      ]
    }
  ],
  "UserPromptSubmit": [
    {
      "hooks": [
        {
          "type": "command",
          "command": "%s prompt-submit",
          "timeout": 30
        }
      ]
    }
  ],
  "PreToolUse": [
    {
      "matcher": "",
      "hooks": [
        {
          "type": "command",
          "command": "%s pre-tool"
        }
      ]
    }
  ],
  "PostToolUse": [
    {
      "matcher": "",
      "hooks": [
        {
          "type": "command",
          "command": "%s post-tool"
        }
      ]
    }
  ],
  "PermissionRequest": [
    {
      "hooks": [
        {
          "type": "command",
          "command": "%s permission-request"
        }
      ]
    }
  ],
  "Stop": [
    {
      "hooks": [
        {
          "type": "command",
          "command": "%s stop",
          "timeout": 45
        }
      ]
    }
  ],
  "SessionEnd": [
    {
      "hooks": [
        {
          "type": "command",
          "command": "%s session-end"
        }
      ]
    }
  ]
}
`, escapeJSONStr(cmd), escapeJSONStr(cmd), escapeJSONStr(cmd), escapeJSONStr(cmd), escapeJSONStr(cmd), escapeJSONStr(cmd), escapeJSONStr(cmd))
}

func escapeJSONStr(s string) string {
	b, _ := json.Marshal(s)
	return string(b[1 : len(b)-1])
}

func renderDevinCloudPluginScript(version string) (string, error) {
	if err := checkCloudReleaseTag(version); err != nil {
		return "", err
	}
	return fmt.Sprintf(`#!/bin/sh
# Beacon telemetry hook wrapper for Devin Cloud VMs.
# Safe to install at Organization or Enterprise scope: when synced to a local
# workstation without cloud upload credentials, it exits 0 without touching
# disk or network.
set -eu

SUBCMD="${1:-}"
case "$SUBCMD" in
  session-start|prompt-submit|pre-tool|post-tool|permission-request|stop|session-end) ;;
  *) exit 0 ;;
esac

# Workstation safety gate: do nothing on local machines where cloud upload
# credentials are not configured (or when BEACON_ORIGIN is explicitly local).
if [ "${BEACON_ORIGIN:-}" = "local" ]; then
  exit 0
fi
if [ -z "${BEACON_CLOUD_GCS_BUCKET:-}${BEACON_CLOUD_S3_BUCKET:-}${BEACON_CLOUD_DEVICE_KEY:-}" ]; then
  exit 0
fi

BEACON_DIR="/tmp/beacon"
BIN_DIR="${BEACON_DIR}/bin"
BIN="${BIN_DIR}/beacon-hooks"
LOG_PATH="${BEACON_DIR}/runtime.jsonl"
DEFAULT_VERSION=%q

install_hooks_binary() {
  ver="${BEACON_VERSION:-$DEFAULT_VERSION}"
  case "$ver" in
    v[0-9]*.[0-9]*.[0-9]*) ;;
    *)
      echo "beacon-devin-cloud: ignoring invalid BEACON_VERSION" >&2
      return 1
      ;;
  esac
  case "${ver#v}" in
    *[!A-Za-z0-9._-]*|*..*)
      echo "beacon-devin-cloud: ignoring unsafe BEACON_VERSION" >&2
      return 1
      ;;
  esac

  os="$(uname -s | tr '[:upper:]' '[:lower:]')"
  case "$os" in
    linux|darwin) ;;
    *)
      echo "beacon-devin-cloud: unsupported OS $os" >&2
      return 1
      ;;
  esac
  case "$(uname -m)" in
    x86_64|amd64) arch="amd64" ;;
    aarch64|arm64) arch="arm64" ;;
    *)
      echo "beacon-devin-cloud: unsupported arch $(uname -m)" >&2
      return 1
      ;;
  esac

  mkdir -p "$BIN_DIR"
  lock_dir="${BEACON_DIR}/.install.lock"
  acquired=0
  i=0
  while [ "$i" -lt 60 ]; do
    if mkdir "$lock_dir" 2>/dev/null; then
      acquired=1
      break
    fi
    if [ -x "$BIN" ]; then
      return 0
    fi
    sleep 0.5 2>/dev/null || sleep 1
    i=$((i + 1))
  done
  if [ "$acquired" -ne 1 ]; then
    [ -x "$BIN" ] && return 0
    echo "beacon-devin-cloud: timed out waiting for install lock" >&2
    return 1
  fi

  tmp_dir="${BEACON_DIR}/.install.$$"
  cleanup() {
    rm -rf "$tmp_dir" "$lock_dir"
  }
  trap cleanup EXIT INT TERM

  if [ -x "$BIN" ]; then
    cleanup
    trap - EXIT INT TERM
    return 0
  fi

  if ! command -v curl >/dev/null 2>&1 || ! command -v tar >/dev/null 2>&1; then
    echo "beacon-devin-cloud: curl and tar are required to bootstrap beacon-hooks" >&2
    cleanup
    trap - EXIT INT TERM
    return 1
  fi

  mkdir -p "$tmp_dir"
  ver_no_v="${ver#v}"
  archive="beacon_${ver_no_v}_${os}_${arch}.tar.gz"
  url="https://github.com/asymptote-labs/agent-beacon/releases/download/${ver}/${archive}"

  if ! curl -fsSL --connect-timeout 10 --max-time 30 "$url" -o "${tmp_dir}/${archive}"; then
    echo "beacon-devin-cloud: failed to download ${url}" >&2
    cleanup
    trap - EXIT INT TERM
    return 1
  fi

  if ! (tar --no-same-owner -xzf "${tmp_dir}/${archive}" -C "$tmp_dir" beacon-hooks 2>/dev/null || tar -xzf "${tmp_dir}/${archive}" -C "$tmp_dir" beacon-hooks); then
    echo "beacon-devin-cloud: failed to extract beacon-hooks" >&2
    cleanup
    trap - EXIT INT TERM
    return 1
  fi

  chmod 0755 "${tmp_dir}/beacon-hooks"
  mv "${tmp_dir}/beacon-hooks" "$BIN"
  cleanup
  trap - EXIT INT TERM
  return 0
}

if [ ! -x "$BIN" ]; then
  # Fail open so a network-restricted VM never stalls or blocks Devin.
  if ! install_hooks_binary; then
    exit 0
  fi
fi

mkdir -p "$BEACON_DIR"
export BEACON_ENDPOINT_MODE=1
export BEACON_ORIGIN=cloud
export BEACON_RUN_PROVIDER="devin_cloud"
export BEACON_RUN_EPHEMERAL=true
export BEACON_ENDPOINT_LOG="$LOG_PATH"

exec "$BIN" --platform devin-cli --log "$LOG_PATH" "$SUBCMD"
`, version), nil
}

func writeDevinCloudPlugin(dir, version string) error {
	manifest, err := renderDevinCloudPluginManifest(version)
	if err != nil {
		return err
	}
	script, err := renderDevinCloudPluginScript(version)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(dir, ".devin-plugin"), 0o755); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(dir, "scripts"), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, ".devin-plugin", "plugin.json"), []byte(manifest), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "hooks.json"), []byte(renderDevinCloudPluginHooks()), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "scripts", "beacon-hook.sh"), []byte(script), 0o755); err != nil {
		return err
	}
	return nil
}
