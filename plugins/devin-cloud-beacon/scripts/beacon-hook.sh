#!/bin/sh
# Beacon telemetry hook wrapper for Devin Cloud VMs.
# Safe to install at Organization or Enterprise scope: only runs when
# BEACON_ORIGIN=cloud is already set in the environment alongside an upload
# destination (GCS, S3, or Beacon Cloud), so local workstations — even ones
# with BEACON_CLOUD_* variables exported — remain untouched.
set -eu

SUBCMD="${1:-}"
case "$SUBCMD" in
  session-start|prompt-submit|pre-tool|post-tool|permission-request|stop|session-end) ;;
  *) exit 0 ;;
esac

if [ "${BEACON_ORIGIN:-}" = "local" ]; then
  exit 0
fi

# Devin Cloud VMs inject Organization and Repository secrets at runtime into
# /opt/.devin/.devin_secrets.sh and source it only from bash (via BASH_ENV /
# devin_bashrc), not from POSIX sh hooks. Load it here only when /opt/.devin
# and the file are real, user-owned, non-symlink paths (only present on Linux
# Devin Cloud VMs, never on local workstations).
if [ "${BEACON_ORIGIN:-}" != "cloud" ] || [ -z "${BEACON_CLOUD_GCS_BUCKET:-}${BEACON_CLOUD_S3_BUCKET:-}${BEACON_CLOUD_DEVICE_KEY:-}" ]; then
  if [ -d /opt/.devin ] && [ ! -L /opt/.devin ] \
    && [ -f /opt/.devin/.devin_secrets.sh ] && [ ! -L /opt/.devin/.devin_secrets.sh ] \
    && [ -O /opt/.devin/.devin_secrets.sh ] && [ -r /opt/.devin/.devin_secrets.sh ]; then
    set +u
    # Dry-run in a subshell first: in non-interactive POSIX sh (dash), a parse
    # or special-builtin error inside `.` exits 2 even with `|| true`, which
    # would block PreToolUse instead of failing open.
    if ( . /opt/.devin/.devin_secrets.sh ) >/dev/null 2>&1; then
      # shellcheck disable=SC1091
      . /opt/.devin/.devin_secrets.sh >/dev/null 2>&1 || true
    fi
    set -u
  fi
fi

# Explicit cloud-sandbox gate: BEACON_ORIGIN=cloud must come from the Devin
# Cloud environment/secrets, never inferred from credentials alone.
if [ "${BEACON_ORIGIN:-}" != "cloud" ]; then
  exit 0
fi
if [ -z "${BEACON_CLOUD_GCS_BUCKET:-}${BEACON_CLOUD_S3_BUCKET:-}${BEACON_CLOUD_DEVICE_KEY:-}" ]; then
  exit 0
fi

# Link uploaded traces to Devin Cloud's session id (/opt/.devin/devin_id) when
# BEACON_RUN_ID is not already set, falling back to hook session_id in beacon-hooks.
if [ -z "${BEACON_RUN_ID:-}" ] \
  && [ -d /opt/.devin ] && [ ! -L /opt/.devin ] \
  && [ -f /opt/.devin/devin_id ] && [ ! -L /opt/.devin/devin_id ] \
  && [ -O /opt/.devin/devin_id ] && [ -r /opt/.devin/devin_id ]; then
  devin_vm_id="$(tr -d ' \t\r\n' < /opt/.devin/devin_id 2>/dev/null || true)"
  case "$devin_vm_id" in
    ""|*[!A-Za-z0-9._-]*) ;;
    *) export BEACON_RUN_ID="$devin_vm_id" ;;
  esac
fi

BEACON_DIR="/tmp/beacon"
BIN_DIR="${BEACON_DIR}/bin"
BIN="${BIN_DIR}/beacon-hooks"
LOG_PATH="${BEACON_DIR}/runtime.jsonl"
FAIL_MARKER="${BEACON_DIR}/.install.failed"
DEFAULT_VERSION=""

resolve_version() {
  ver="${BEACON_VERSION:-$DEFAULT_VERSION}"
  if [ -z "$ver" ]; then
    latest_url="$(curl -fsSLI --connect-timeout 5 --max-time 10 -o /dev/null -w '%{url_effective}' "https://github.com/asymptote-labs/agent-beacon/releases/latest" 2>/dev/null || true)"
    ver="${latest_url##*/}"
  fi
  case "$ver" in
    v[0-9]*.[0-9]*.[0-9]*) ;;
    *)
      echo "beacon-devin-cloud: invalid or unresolved BEACON_VERSION" >&2
      return 1
      ;;
  esac
  case "${ver#v}" in
    *[!A-Za-z0-9._-]*|*..*)
      echo "beacon-devin-cloud: unsafe BEACON_VERSION" >&2
      return 1
      ;;
  esac
  printf '%s' "$ver"
}

remove_stale_lock() {
  lock_path="$1"
  if [ -d "$lock_path" ] && [ -n "$(find "$lock_path" -maxdepth 0 -mmin +1 2>/dev/null || true)" ]; then
    rm -rf "$lock_path" 2>/dev/null || true
  fi
}

install_hooks_binary() {
  # Back off for 10 minutes after a failed bootstrap so egress-restricted VMs
  # fail open in <1ms on subsequent hooks instead of stalling every tool call.
  if [ -f "$FAIL_MARKER" ] && [ -n "$(find "$FAIL_MARKER" -maxdepth 0 -mmin -10 2>/dev/null || true)" ]; then
    return 1
  fi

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

  mkdir -p "$BIN_DIR" || return 1
  lock_dir="${BEACON_DIR}/.install.lock"
  remove_stale_lock "$lock_dir"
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
    if [ "$((i % 10))" -eq 9 ]; then
      remove_stale_lock "$lock_dir"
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
    rm -rf "$tmp_dir" "$lock_dir" 2>/dev/null || true
  }
  trap cleanup EXIT INT TERM

  if [ -x "$BIN" ]; then
    cleanup
    trap - EXIT INT TERM
    return 0
  fi

  if ! command -v curl >/dev/null 2>&1 || ! command -v tar >/dev/null 2>&1; then
    echo "beacon-devin-cloud: curl and tar are required to bootstrap beacon-hooks" >&2
    : > "$FAIL_MARKER" 2>/dev/null || true
    cleanup
    trap - EXIT INT TERM
    return 1
  fi

  ver="$(resolve_version)" || {
    : > "$FAIL_MARKER" 2>/dev/null || true
    cleanup
    trap - EXIT INT TERM
    return 1
  }

  mkdir -p "$tmp_dir" || {
    cleanup
    trap - EXIT INT TERM
    return 1
  }
  ver_no_v="${ver#v}"
  archive="beacon_${ver_no_v}_${os}_${arch}.tar.gz"
  url="https://github.com/asymptote-labs/agent-beacon/releases/download/${ver}/${archive}"

  if ! curl -fsSL --connect-timeout 10 --max-time 30 "$url" -o "${tmp_dir}/${archive}"; then
    echo "beacon-devin-cloud: failed to download ${url}" >&2
    : > "$FAIL_MARKER" 2>/dev/null || true
    cleanup
    trap - EXIT INT TERM
    return 1
  fi

  if ! (tar --no-same-owner -xzf "${tmp_dir}/${archive}" -C "$tmp_dir" beacon-hooks 2>/dev/null || tar -xzf "${tmp_dir}/${archive}" -C "$tmp_dir" beacon-hooks); then
    echo "beacon-devin-cloud: failed to extract beacon-hooks" >&2
    : > "$FAIL_MARKER" 2>/dev/null || true
    cleanup
    trap - EXIT INT TERM
    return 1
  fi

  chmod 0755 "${tmp_dir}/beacon-hooks" || {
    cleanup
    trap - EXIT INT TERM
    return 1
  }
  mv "${tmp_dir}/beacon-hooks" "$BIN" || {
    cleanup
    trap - EXIT INT TERM
    return 1
  }
  rm -f "$FAIL_MARKER" 2>/dev/null || true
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

mkdir -p "$BEACON_DIR" 2>/dev/null || exit 0
export BEACON_ENDPOINT_MODE=1
export BEACON_RUN_PROVIDER="devin_cloud"
export BEACON_RUN_EPHEMERAL=true
export BEACON_ENDPOINT_LOG="$LOG_PATH"

exec "$BIN" --platform devin-cli --log "$LOG_PATH" "$SUBCMD"
