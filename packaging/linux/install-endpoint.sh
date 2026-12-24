#!/bin/sh
# Installs the Beacon endpoint in system mode.
#
# Called by the .deb/.rpm postinstall, and usable directly for fleet tooling. Configuration is
# environment-first with positional fallbacks, matching packaging/macos/install-endpoint.sh so a
# mixed fleet has one contract rather than two.
set -eu

# The install settings a configuration manager can drop in /etc/default/beacon or
# /etc/sysconfig/beacon; see beacon-settings.sh. It sits beside this script in the package
# (/opt/beacon/scripts) and in the repository.
BEACON_SCRIPTS_DIR="${BEACON_SCRIPTS_DIR:-$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)}"
# Positional arguments are named on the command line, so like the environment they win over the
# settings file: each is resolved into its variable before the file is read, which then fills only
# what neither gave.
[ -n "${1:-}" ] && BEACON_ENDPOINT_HARNESSES="${BEACON_ENDPOINT_HARNESSES:-$1}"
[ -n "${2:-}" ] && BEACON_OTLP_GRPC_PORT="${BEACON_OTLP_GRPC_PORT:-$2}"
[ -n "${3:-}" ] && BEACON_OTLP_HTTP_PORT="${BEACON_OTLP_HTTP_PORT:-$3}"
[ -n "${4:-}" ] && BEACON_COLLECTOR="${BEACON_COLLECTOR:-$4}"
[ -n "${5:-}" ] && BEACON_NO_START="${BEACON_NO_START:-$5}"
[ -n "${6:-}" ] && BEACON_SERVICE="${BEACON_SERVICE:-$6}"
# shellcheck source=beacon-settings.sh
. "$BEACON_SCRIPTS_DIR/beacon-settings.sh"
beacon_load_settings

if [ -z "${BEACON_BIN:-}" ]; then
  if [ -x "/opt/beacon/bin/beacon" ]; then
    BEACON_BIN="/opt/beacon/bin/beacon"
  else
    BEACON_BIN="beacon"
  fi
fi

# What each signed-in person gets is recorded only when it is set: unset, an upgrade keeps the
# endpoint's user_hooks setting (auto when it records none) rather than resetting it.
beacon_user_hooks="${BEACON_ENDPOINT_HARNESSES:-}"
BEACON_ENDPOINT_HARNESSES="${BEACON_ENDPOINT_HARNESSES:-${1:-auto}}"
BEACON_OTLP_GRPC_PORT="${BEACON_OTLP_GRPC_PORT:-${2:-4317}}"
BEACON_OTLP_HTTP_PORT="${BEACON_OTLP_HTTP_PORT:-${3:-4318}}"
BEACON_COLLECTOR="${BEACON_COLLECTOR:-${4:-}}"
BEACON_NO_START="${BEACON_NO_START:-${5:-0}}"
BEACON_SERVICE="${BEACON_SERVICE:-${6:-}}"
BEACON_SPLUNK_HEC_ENDPOINT="${BEACON_SPLUNK_HEC_ENDPOINT:-}"
BEACON_SPLUNK_HEC_TOKEN="${BEACON_SPLUNK_HEC_TOKEN:-}"
BEACON_SPLUNK_INDEX="${BEACON_SPLUNK_INDEX:-}"
BEACON_SPLUNK_SOURCE="${BEACON_SPLUNK_SOURCE:-}"
BEACON_SPLUNK_SOURCETYPE="${BEACON_SPLUNK_SOURCETYPE:-}"
BEACON_SPLUNK_INSECURE_SKIP_VERIFY="${BEACON_SPLUNK_INSECURE_SKIP_VERIFY:-0}"
BEACON_SPLUNK_CA_FILE="${BEACON_SPLUNK_CA_FILE:-}"
BEACON_FALCON_HEC_ENDPOINT="${BEACON_FALCON_HEC_ENDPOINT:-}"
BEACON_FALCON_HEC_TOKEN="${BEACON_FALCON_HEC_TOKEN:-}"
BEACON_FALCON_INDEX="${BEACON_FALCON_INDEX:-}"
BEACON_FALCON_SOURCE="${BEACON_FALCON_SOURCE:-}"
BEACON_FALCON_SOURCETYPE="${BEACON_FALCON_SOURCETYPE:-}"
BEACON_FALCON_INSECURE_SKIP_VERIFY="${BEACON_FALCON_INSECURE_SKIP_VERIFY:-0}"
BEACON_FALCON_CA_FILE="${BEACON_FALCON_CA_FILE:-}"
# shared or restricted; empty keeps the mode the endpoint already has, so a package upgrade never
# changes it.
BEACON_LOG_ACCESS="${BEACON_LOG_ACCESS:-}"
# The CLI takes the mode in any case and ignores surrounding blanks, so the checks below must too:
# `Restricted` from a settings file installs a restricted log, and has to add its readers.
BEACON_LOG_ACCESS="$(printf '%s' "$BEACON_LOG_ACCESS" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')"
# A first install from the package defaults to restricted: a package is installed by root for the
# whole machine, often by a configuration manager across a fleet, and that is the install that
# should make the collector the only writer of the system log without a second step.
#
# Only a genuinely first install, and only where the collector will be a systemd service:
#   - a system config means an upgrade or a reinstall over a kept config, and a runtime log left
#     behind by `uninstall --keep-logs` means a reinstall whose old mode (recorded beside that log
#     when it was restricted) the install keeps on its own. Either way no mode is passed, so this
#     never narrows or widens an existing endpoint behind its operator's back.
#   - without systemd as PID 1 (a container, WSL without systemd) or with BEACON_SERVICE=none, the
#     collector is a supervised process nothing restarts. A restricted log there would leave every
#     hook event spooled in its user's home whenever that process is down, where a shared log keeps
#     taking them directly, so those installs stay shared unless asked.
# BEACON_LOG_ACCESS=shared opts a new install out.
BEACON_SYSTEM_CONFIG="${BEACON_SYSTEM_CONFIG:-/etc/beacon/endpoint/config.json}"
BEACON_SYSTEM_LOG="${BEACON_SYSTEM_LOG:-/var/log/beacon-agent/runtime.jsonl}"
BEACON_INIT_COMM="${BEACON_INIT_COMM:-/proc/1/comm}"
first_install=0
if [ ! -e "$BEACON_SYSTEM_CONFIG" ] && [ ! -e "$BEACON_SYSTEM_LOG" ]; then
  first_install=1
fi
if [ -z "$BEACON_LOG_ACCESS" ] && [ "$first_install" = 1 ]; then
  init="$(cat "$BEACON_INIT_COMM" 2>/dev/null || true)"
  case "$BEACON_SERVICE" in
    ''|auto|systemd)
      if [ "$init" = systemd ]; then
        BEACON_LOG_ACCESS=restricted
      fi
      ;;
  esac
fi
# Accounts to add to the beacon-log group of a restricted log, comma-separated. Set, even to
# nothing, it is exactly the list: an unattended fleet install sets BEACON_LOG_READERS= so that nobody
# is ever added implicitly. Unset, a first install that a person ran with sudo at a terminal
# (`sudo apt install`, `sudo dpkg -i`) adds that person, so whoever installed Beacon on their own
# machine can use the dashboard, `beacon traces` and `beacon share` without a second step. A
# configuration manager running as root has no SUDO_USER, and one that reaches root through sudo
# (Ansible `become`, a Packer sudo provisioner) sets SUDO_USER to its automation login, so SUDO_USER
# alone is not a person: the install must also have a controlling terminal and not run under
# DEBIAN_FRONTEND=noninteractive, which Ansible's apt module sets. Otherwise nobody is added, and the
# postinstall prints how to add someone. Automation that allocates a terminal (ssh -tt) passes this
# check, so a fleet sets BEACON_LOG_READERS= to add nobody whatever runs the install. Members are
# only ever added, never removed.
#
# beacon_person_at_terminal succeeds when a person is running this install interactively. It asks
# for a controlling terminal (/dev/tty) rather than a terminal on standard input, because rpm runs
# scriptlets with standard input on a pipe of its own even under `sudo dnf install` at a terminal;
# the controlling terminal is the session's and survives that. BEACON_INSTALL_TTY=1|0 lets the
# packaging tests, which run without a terminal, say either way.
beacon_person_at_terminal() {
  [ "${DEBIAN_FRONTEND:-}" != noninteractive ] || return 1
  case "${BEACON_INSTALL_TTY:-}" in
    1) return 0 ;;
    0) return 1 ;;
  esac
  # A subshell: a failed redirection on a builtin would end this non-interactive shell.
  ( : <"${BEACON_CONTROLLING_TTY:-/dev/tty}" ) 2>/dev/null
}
if [ -z "${BEACON_LOG_READERS+set}" ]; then
  BEACON_LOG_READERS=
  if [ "$first_install" = 1 ] && [ "$BEACON_LOG_ACCESS" = restricted ]; then
    case "${SUDO_USER:-}" in
      ''|root) ;;
      *) beacon_person_at_terminal && BEACON_LOG_READERS="$SUDO_USER" ;;
    esac
  fi
fi
# enabled or disabled: whether any account may run `beacon endpoint dashboard`. Empty keeps what the
# endpoint already has, so a package upgrade never changes it. An unattended first install (a
# configuration manager, or anything else with no person at a terminal behind sudo, by the same test
# as BEACON_LOG_READERS above) defaults to disabled: that install sets up the machine for the people
# who use it, who should not be able to open a view of its telemetry unless the administrator says
# so. A person who installs the package on their own machine keeps the dashboard.
# BEACON_DASHBOARD=enabled or disabled decides either way.
BEACON_DASHBOARD="${BEACON_DASHBOARD:-}"
BEACON_DASHBOARD="$(printf '%s' "$BEACON_DASHBOARD" | tr -d '[:space:]')"
if [ -z "$BEACON_DASHBOARD" ] && [ "$first_install" = 1 ]; then
  case "${SUDO_USER:-}" in
    ''|root) BEACON_DASHBOARD=disabled ;;
    *) beacon_person_at_terminal || BEACON_DASHBOARD=disabled ;;
  esac
fi
# 1 turns the scheduled session sync on and 0 turns it off; empty keeps what the endpoint already
# has, so a package upgrade never changes it.
BEACON_SESSION_SYNC="${BEACON_SESSION_SYNC:-}"
# managed (the default) or user: where the install writes Beacon's Codex hooks, in Codex's system
# hooks file or in each person's ~/.codex/hooks.json. Empty keeps what the endpoint already has.
BEACON_CODEX_HOOKS="${BEACON_CODEX_HOOKS:-}"
BEACON_CODEX_HOOKS="$(printf '%s' "$BEACON_CODEX_HOOKS" | tr -d '[:space:]')"
# user (the default) or managed: whether the install leaves Claude Code's and Codex's telemetry to
# each person's own settings, or also pins it to the collector in their administrator settings
# (managed-settings.d, /etc/codex/requirements.toml), which a person's own settings do not
# override. Empty keeps what the endpoint already has.
BEACON_RUNTIME_TELEMETRY="${BEACON_RUNTIME_TELEMETRY:-}"
BEACON_RUNTIME_TELEMETRY="$(printf '%s' "$BEACON_RUNTIME_TELEMETRY" | tr -d '[:space:]')"
# full (the default) or metadata: whether the telemetry settings Beacon writes for Claude Code and
# Codex ask them to export prompt text and tool details. Empty keeps what the endpoint already has.
BEACON_RUNTIME_TELEMETRY_CONTENT="${BEACON_RUNTIME_TELEMETRY_CONTENT:-}"
BEACON_RUNTIME_TELEMETRY_CONTENT="$(printf '%s' "$BEACON_RUNTIME_TELEMETRY_CONTENT" | tr -d '[:space:]')"
BEACON_CODEX_OTLP_PROTOCOL="${BEACON_CODEX_OTLP_PROTOCOL:-}"
BEACON_CODEX_OTLP_PROTOCOL="$(printf '%s' "$BEACON_CODEX_OTLP_PROTOCOL" | tr -d '[:space:]')"
# delta (the default) or cumulative: the metrics temporality Beacon asks Claude Code for, cumulative
# for a backend such as Prometheus or VictoriaMetrics. Empty keeps what the endpoint already has.
BEACON_CLAUDE_METRICS_TEMPORALITY="${BEACON_CLAUDE_METRICS_TEMPORALITY:-}"
BEACON_CLAUDE_METRICS_TEMPORALITY="$(printf '%s' "$BEACON_CLAUDE_METRICS_TEMPORALITY" | tr -d '[:space:]')"
# shared (the default) or restricted: whether every account may run the beacon CLI, or only root,
# with the setup the install runs as each person done by a helper that runs nothing else. Empty
# keeps what the endpoint already has.
BEACON_CLI_ACCESS="${BEACON_CLI_ACCESS:-}"
BEACON_CLI_ACCESS="$(printf '%s' "$BEACON_CLI_ACCESS" | tr -d '[:space:]')"

# Install-setting booleans are case-insensitive, like BEACON_LOG_ACCESS above and the Windows
# package's PowerShell comparisons.
beacon_setting_is_true() {
  case "$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')" in
    1|true|yes) return 0 ;;
  esac
  return 1
}

beacon_setting_is_false() {
  case "$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')" in
    0|false|no) return 0 ;;
  esac
  return 1
}

# The packaged collector sits beside the CLI. Auto-detected rather than required, so a manual
# invocation without BEACON_COLLECTOR still works.
if [ -z "$BEACON_COLLECTOR" ] && [ -x "/opt/beacon/bin/beacon-otelcol" ]; then
  BEACON_COLLECTOR="/opt/beacon/bin/beacon-otelcol"
fi

# BEACON_ENDPOINT_HARNESSES is also what each signed-in person gets (--user-hooks, recorded for the
# per-user step): auto, the runtimes found in their own home; off, nobody; or a list. off says
# nothing about root's own install, which then detects as usual.
beacon_root_harnesses="$BEACON_ENDPOINT_HARNESSES"
case "$(printf '%s' "$BEACON_ENDPOINT_HARNESSES" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')" in
  off) beacon_root_harnesses=auto ;;
esac

set -- endpoint install --system \
  --harness "$beacon_root_harnesses"
if [ -n "$beacon_user_hooks" ]; then
  set -- "$@" --user-hooks "$beacon_user_hooks"
fi
set -- "$@" \
  --otlp-grpc-port "$BEACON_OTLP_GRPC_PORT" \
  --otlp-http-port "$BEACON_OTLP_HTTP_PORT"

[ -n "$BEACON_COLLECTOR" ] && set -- "$@" --collector "$BEACON_COLLECTOR"
# Empty means auto-detect: systemd when it is PID 1, otherwise a supervised collector.
[ -n "$BEACON_SERVICE" ] && set -- "$@" --service "$BEACON_SERVICE"
if beacon_setting_is_true "$BEACON_NO_START"; then
  set -- "$@" --no-start
fi
[ -n "$BEACON_LOG_ACCESS" ] && set -- "$@" --log-access "$BEACON_LOG_ACCESS"
[ -n "$BEACON_LOG_READERS" ] && set -- "$@" --log-readers "$BEACON_LOG_READERS"
[ -n "$BEACON_DASHBOARD" ] && set -- "$@" --dashboard "$BEACON_DASHBOARD"
[ -n "$BEACON_CODEX_HOOKS" ] && set -- "$@" --codex-hooks "$BEACON_CODEX_HOOKS"
[ -n "$BEACON_RUNTIME_TELEMETRY" ] && set -- "$@" --runtime-telemetry "$BEACON_RUNTIME_TELEMETRY"
[ -n "$BEACON_RUNTIME_TELEMETRY_CONTENT" ] && set -- "$@" --runtime-telemetry-content "$BEACON_RUNTIME_TELEMETRY_CONTENT"
[ -n "$BEACON_CODEX_OTLP_PROTOCOL" ] && set -- "$@" --codex-otlp-protocol "$BEACON_CODEX_OTLP_PROTOCOL"
[ -n "$BEACON_CLAUDE_METRICS_TEMPORALITY" ] && set -- "$@" --claude-metrics-temporality "$BEACON_CLAUDE_METRICS_TEMPORALITY"
[ -n "$BEACON_CLI_ACCESS" ] && set -- "$@" --cli-access "$BEACON_CLI_ACCESS"
if beacon_setting_is_true "$BEACON_SESSION_SYNC"; then
  set -- "$@" --session-sync
elif beacon_setting_is_false "$BEACON_SESSION_SYNC"; then
  set -- "$@" --no-session-sync
fi

[ -n "$BEACON_SPLUNK_HEC_ENDPOINT" ] && set -- "$@" --splunk-hec-endpoint "$BEACON_SPLUNK_HEC_ENDPOINT"
[ -n "$BEACON_SPLUNK_HEC_TOKEN" ] && set -- "$@" --splunk-hec-token "$BEACON_SPLUNK_HEC_TOKEN"
[ -n "$BEACON_SPLUNK_INDEX" ] && set -- "$@" --splunk-index "$BEACON_SPLUNK_INDEX"
[ -n "$BEACON_SPLUNK_SOURCE" ] && set -- "$@" --splunk-source "$BEACON_SPLUNK_SOURCE"
[ -n "$BEACON_SPLUNK_SOURCETYPE" ] && set -- "$@" --splunk-sourcetype "$BEACON_SPLUNK_SOURCETYPE"
if beacon_setting_is_true "$BEACON_SPLUNK_INSECURE_SKIP_VERIFY"; then
  set -- "$@" --splunk-insecure-skip-verify
fi
[ -n "$BEACON_SPLUNK_CA_FILE" ] && set -- "$@" --splunk-ca-file "$BEACON_SPLUNK_CA_FILE"

[ -n "$BEACON_FALCON_HEC_ENDPOINT" ] && set -- "$@" --falcon-hec-endpoint "$BEACON_FALCON_HEC_ENDPOINT"
[ -n "$BEACON_FALCON_HEC_TOKEN" ] && set -- "$@" --falcon-hec-token "$BEACON_FALCON_HEC_TOKEN"
[ -n "$BEACON_FALCON_INDEX" ] && set -- "$@" --falcon-index "$BEACON_FALCON_INDEX"
[ -n "$BEACON_FALCON_SOURCE" ] && set -- "$@" --falcon-source "$BEACON_FALCON_SOURCE"
[ -n "$BEACON_FALCON_SOURCETYPE" ] && set -- "$@" --falcon-sourcetype "$BEACON_FALCON_SOURCETYPE"
if beacon_setting_is_true "$BEACON_FALCON_INSECURE_SKIP_VERIFY"; then
  set -- "$@" --falcon-insecure-skip-verify
fi
[ -n "$BEACON_FALCON_CA_FILE" ] && set -- "$@" --falcon-ca-file "$BEACON_FALCON_CA_FILE"

# The OTLP forward: a second OTLP backend the collector sends Claude Code and Codex OTLP on to.
# BEACON_OTLP_FORWARD_ENDPOINT sets it, and every install then sets it again from these settings
# alone, since --otlp-forward-endpoint replaces the whole forward. BEACON_OTLP_FORWARD=0 removes it.
# With neither, nothing is passed and the endpoint keeps the forward it already has, headers
# included, so an upgrade never changes it. The headers come from BEACON_OTLP_FORWARD_HEADERS_FILE, a
# file of name=value lines (values may hold commas) that the CLI refuses unless root owns it and no
# one else can open it, so no header value is ever on this command line.
beacon_forward_endpoint="$(printf '%s' "${BEACON_OTLP_FORWARD_ENDPOINT:-}" | tr -d '[:space:]')"
beacon_forward_protocol="$(printf '%s' "${BEACON_OTLP_FORWARD_PROTOCOL:-}" | tr -d '[:space:]')"
beacon_forward_content="$(printf '%s' "${BEACON_OTLP_FORWARD_CONTENT:-}" | tr -d '[:space:]' | tr '[:upper:]' '[:lower:]')"
beacon_forward_harnesses="$(printf '%s' "${BEACON_OTLP_FORWARD_HARNESSES:-}" | tr -d '[:space:]')"
beacon_forward_headers_file="${BEACON_OTLP_FORWARD_HEADERS_FILE:-}"
beacon_forward_ca_file="${BEACON_OTLP_FORWARD_CA_FILE:-}"
# A headers file the CLI would refuse (missing, open to other accounts, a line that is not
# name=value) would fail the whole install, so the forward is skipped instead, as for settings
# without an endpoint, and the endpoint keeps the one it has.
beacon_forward_headers_problem=''
if [ -n "$beacon_forward_endpoint" ] && [ -n "$beacon_forward_headers_file" ]; then
  beacon_forward_headers_problem="$(beacon_headers_file_problem "$beacon_forward_headers_file")"
fi
if beacon_setting_is_false "${BEACON_OTLP_FORWARD:-}"; then
  if [ -n "$beacon_forward_endpoint" ]; then
    echo "beacon: BEACON_OTLP_FORWARD is off, so the OTLP forward is removed and BEACON_OTLP_FORWARD_ENDPOINT is ignored" >&2
  fi
  set -- "$@" --no-otlp-forward
elif [ -n "$beacon_forward_headers_problem" ]; then
  echo "beacon: ignoring the BEACON_OTLP_FORWARD_* settings: the file BEACON_OTLP_FORWARD_HEADERS_FILE names is $beacon_forward_headers_problem, so the endpoint keeps the OTLP forward it has" >&2
elif [ -n "$beacon_forward_endpoint" ]; then
  set -- "$@" --otlp-forward-endpoint "$beacon_forward_endpoint"
  if [ -n "$beacon_forward_protocol" ]; then
    set -- "$@" --otlp-forward-protocol "$beacon_forward_protocol"
  fi
  if [ -n "$beacon_forward_content" ]; then
    set -- "$@" --otlp-forward-content "$beacon_forward_content"
  fi
  if [ -n "$beacon_forward_harnesses" ]; then
    set -- "$@" --otlp-forward-harness "$beacon_forward_harnesses"
  fi
  if [ -n "$beacon_forward_headers_file" ]; then
    set -- "$@" --otlp-forward-headers-file "$beacon_forward_headers_file"
  fi
  if beacon_setting_is_true "${BEACON_OTLP_FORWARD_INSECURE:-}"; then
    set -- "$@" --otlp-forward-insecure
  fi
  if beacon_setting_is_true "${BEACON_OTLP_FORWARD_INSECURE_SKIP_VERIFY:-}"; then
    set -- "$@" --otlp-forward-insecure-skip-verify
  fi
  if [ -n "$beacon_forward_ca_file" ]; then
    set -- "$@" --otlp-forward-ca-file "$beacon_forward_ca_file"
  fi
elif [ -n "$beacon_forward_protocol$beacon_forward_content$beacon_forward_harnesses$beacon_forward_headers_file$beacon_forward_ca_file" ] ||
  beacon_setting_is_true "${BEACON_OTLP_FORWARD_INSECURE:-}" ||
  beacon_setting_is_true "${BEACON_OTLP_FORWARD_INSECURE_SKIP_VERIFY:-}"; then
  # A partial forward would fail the whole install; keeping the forward the endpoint has does not.
  echo "beacon: ignoring the BEACON_OTLP_FORWARD_* settings: BEACON_OTLP_FORWARD_ENDPOINT is not set, so the endpoint keeps the OTLP forward it has" >&2
fi

# Custom Vector forwarder: BEACON_VECTOR_CONFIG points at a root-owned Vector config file (.toml,
# .yaml, .yml, or .json) to validate and run as beacon-vector-forwarder.service.
# BEACON_VECTOR_FORWARDER=0 removes it. With neither set, nothing is passed and any existing custom
# Vector forwarder is kept and reconciled across upgrades.
beacon_vector_config="${BEACON_VECTOR_CONFIG:-}"
if beacon_setting_is_false "${BEACON_VECTOR_FORWARDER:-}"; then
  if [ -n "$beacon_vector_config" ]; then
    echo "beacon: BEACON_VECTOR_FORWARDER is off, so the custom Vector forwarder is removed and BEACON_VECTOR_CONFIG is ignored" >&2
  fi
  set -- "$@" --no-vector-forwarder
elif [ -n "$beacon_vector_config" ]; then
  beacon_vector_config_problem="$(beacon_vector_config_problem "$beacon_vector_config")"
  if [ -n "$beacon_vector_config_problem" ]; then
    echo "beacon: ignoring BEACON_VECTOR_CONFIG: the file BEACON_VECTOR_CONFIG names is $beacon_vector_config_problem, so the endpoint keeps the custom Vector forwarder it has" >&2
  else
    set -- "$@" --vector-config "$beacon_vector_config"
  fi
fi

# Tells the CLI this install came from the package, for its install telemetry (setup_path).
export BEACON_INSTALL_SOURCE=package
exec "$BEACON_BIN" "$@"
