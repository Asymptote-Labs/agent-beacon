#!/bin/sh
set -eu

BEACON_BIN="${BEACON_BIN:-/opt/beacon/bin/beacon}"
HOOK_HARNESSES="${BEACON_HOOK_HARNESSES:-${4:-cursor}}"
HOOK_LEVEL="${BEACON_HOOK_LEVEL:-${5:-user}}"
HOOK_LOG_PATH="${BEACON_HOOK_LOG_PATH:-${6:-/var/log/beacon-agent/runtime.jsonl}}"
CONSOLE_USER="$(stat -f %Su /dev/console 2>/dev/null || echo "")"

if [ -z "$CONSOLE_USER" ] || [ "$CONSOLE_USER" = "root" ] || [ "$CONSOLE_USER" = "loginwindow" ]; then
  echo "No interactive console user found for Cursor hook installation." >&2
  exit 1
fi

HOME_DIR="$(dscl . -read "/Users/$CONSOLE_USER" NFSHomeDirectory 2>/dev/null | awk '{print $2}')"
if [ -z "$HOME_DIR" ] || [ ! -d "$HOME_DIR" ]; then
  echo "Unable to resolve home directory for $CONSOLE_USER." >&2
  exit 1
fi

# With the CLI restricted to administrators (--cli-access restricted) the console user cannot run
# it, and the per-person helper the install wrote runs this step instead, as Beacon's own
# per-person steps do.
BEACON_HELPER="${BEACON_HELPER:-/Library/Application Support/Beacon/Endpoint/helper/beacon-user}"
USER_BIN="$BEACON_BIN"
if [ -z "$(find -L "$BEACON_BIN" -prune -perm -0001 2>/dev/null)" ] && [ -x "$BEACON_HELPER" ]; then
  USER_BIN="$BEACON_HELPER"
fi

# BEACON_INTERNAL_CHILD=1 keeps the CLI's one-time telemetry notice out of the policy log, where
# the person would never see it, so it is left for a command they run themselves.
exec sudo -u "$CONSOLE_USER" HOME="$HOME_DIR" BEACON_INTERNAL_CHILD=1 "$USER_BIN" endpoint hooks install \
  --harness "$HOOK_HARNESSES" \
  --level "$HOOK_LEVEL" \
  --log-path "$HOOK_LOG_PATH"
