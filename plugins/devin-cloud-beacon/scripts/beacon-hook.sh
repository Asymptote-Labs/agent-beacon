#!/bin/sh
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
DEFAULT_VERSION="v1.4.0"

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
